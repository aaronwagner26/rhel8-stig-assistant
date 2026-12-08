#!/usr/bin/env python3
"""RHEL 8 storage controls. Invoked with an Ansible-generated JSON policy."""

import collections
import datetime
import errno
import functools
import glob
import grp
import itertools
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile


KEEP_LOCAL = {"btrfs", "bcachefs", "ext2", "ext3", "ext4", "f2fs", "jfs", "xfs", "zfs"}
BLOCK_OPTIONS = re.compile(r"^\s*(blacklist|install)\s+usb[-_]storage(?:\s+(.*?))?\s*$")
USB_DRIVERS = re.compile(r"(?:^|/)(?:usb[-_]storage|uas)\.ko(?:\.[^\s]+)?(?:\s|$)", re.M)


def run(*argv):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


def checked(*argv):
    result = run(*argv)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError("{} exited {}: {}".format(argv[0], result.returncode, detail[:500]))
    return result.stdout


def unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), value)


def underneath(path, root):
    return os.path.commonpath((path, root)) == root


def path_parts(path):
    if not isinstance(path, str) or not path.startswith("/") or os.path.normpath(path) != path or path.startswith("//"):
        raise ValueError("Use a normalized absolute path: {!r}".format(path))
    return path[1:].split("/") if path != "/" else []


def open_path(path):
    """Open a stable Linux file reference without following any path component."""
    parts = path_parts(path)
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            flags = os.O_PATH | os.O_NOFOLLOW
            if index < len(parts) - 1:
                flags |= os.O_DIRECTORY
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def mount_inventory():
    mounts = {}
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as source:
        for line in source:
            left, right = line.rstrip("\n").split(" - ", 1)
            details = left.split()
            fs_type, device, _ = right.split(" ", 2)
            path = unescape(details[4])
            block = os.path.exists("/sys/dev/block/" + details[2]) or device.startswith("/dev/")
            mounts[path] = {"block": block, "local": block or fs_type in KEEP_LOCAL,
                            "options": set(details[5].split(",")), "device": unescape(device)}
    return mounts


def mount_for(path, mounts):
    while path not in mounts and path != "/":
        path = os.path.dirname(path)
    return mounts.get(path, {})


def backup_file(path):
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = "{}.stig-{}.bak".format(path, timestamp)
    source_stat = os.stat(path, follow_symlinks=False)
    with open(path, "rb") as source, os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as destination:
        shutil.copyfileobj(source, destination)
        os.fchown(destination.fileno(), source_stat.st_uid, source_stat.st_gid)
        os.fchmod(destination.fileno(), stat.S_IMODE(source_stat.st_mode))
        destination.flush()
        os.fsync(destination.fileno())
    shutil.copystat(path, backup, follow_symlinks=False)
    return backup


def read_config(path, allow_absent=False):
    try:
        state = os.lstat(path)
    except FileNotFoundError:
        if allow_absent:
            return "", None
        raise
    if not stat.S_ISREG(state.st_mode) or state.st_uid != 0 or state.st_nlink != 1:
        raise ValueError("Review nonstandard config path {} (expected a root-owned regular file)".format(path))
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as stream:
        return stream.read(), state


def write_config(path, text, original, state, backup, dry_run, validate=None):
    if text == original:
        return False, ""
    if dry_run:
        return True, ""
    directory = os.path.dirname(path)
    fd, candidate = tempfile.mkstemp(prefix=".rhel8-stig-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as stream:
            stream.write(text)
            if state:
                os.fchown(stream.fileno(), state.st_uid, state.st_gid)
                shutil.copystat(path, candidate, follow_symlinks=False)
            else:
                os.fchmod(stream.fileno(), 0o644)
            stream.flush()
            os.fsync(stream.fileno())
        if validate:
            validate(candidate)
        current, current_state = read_config(path, allow_absent=True)
        if (current != original or (current_state is None) != (state is None)
                or (state and not same_file(state, current_state))):
            raise ValueError("{} changed during the transaction".format(path))
        backup_path = backup_file(path) if state and backup else ""
        os.replace(candidate, path)
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return True, backup_path
    finally:
        if os.path.lexists(candidate):
            os.unlink(candidate)


def add_line(lines, value):
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    lines.append(value + "\n")


def comment_line(rule, line, replacement):
    ending = "\r\n" if line.endswith("\r\n") else "\n"
    return "# STIG {} previous: {}{}{}".format(rule, line.rstrip("\r\n"), ending, replacement)


def fstab_entry(line):
    return re.match(r"^\s*([^\s#]+)\s+(\S+)\s+(\S+)\s+(\S+)", line)


def update_fstab(original, approved):
    lines = original.splitlines(keepends=True)
    entries = collections.defaultdict(list)
    for index, line in enumerate(lines):
        match = fstab_entry(line)
        if match:
            entries[unescape(match.group(2))].append((index, match))
    persistent = set()
    changes = {}
    unresolved = []
    for path, records in entries.items():
        if len(records) != 1:
            if path in approved:
                unresolved.append("{} (multiple active fstab entries)".format(path))
            continue
        index, match = records[0]
        options = match.group(4).split(",")
        if "nodev" in options and "dev" not in options:
            persistent.add(path)
        elif path in approved:
            options = [option for option in options if option not in ("nodev", "dev")]
            options.append("nodev")
            start, end = match.span(4)
            line = lines[index]
            changes[index] = comment_line("V-230301", line, line[:start] + ",".join(options) + line[end:])
            persistent.add(path)
    unresolved.extend("{} (no active fstab entry)".format(path) for path in approved - entries.keys())
    for index, replacement in changes.items():
        lines[index] = replacement
    return "".join(lines), persistent, unresolved


def nodev(policy, mounts):
    targets = {path for path, entry in mounts.items() if entry["block"] and path != "/"}
    requested = set(policy["nodev_mounts"])
    for path in requested:
        path_parts(path)
    path = "/etc/fstab"
    original, state = read_config(path)
    updated, persistent, unresolved = update_fstab(original, requested & targets)
    unresolved.extend("{} (not a mounted non-root block filesystem)".format(path) for path in sorted(requested - targets))
    unresolved.extend("{} (review its mount source/options)".format(path) for path in sorted(targets - persistent)
                      if not any(entry.startswith(path + " (") for entry in unresolved))
    changed, backup = write_config(path, updated, original, state, policy["backup"], policy["dry_run"],
                                   lambda candidate: checked("findmnt", "--verify", "--tab-file", candidate))
    pending = [path for path in sorted(targets & persistent) if "nodev" not in mounts[path]["options"]]
    return {"changed": changed, "reboot_required": bool(pending), "backup": backup,
            "detail": {"block_mounts": len(targets), "review": unresolved,
                       "nodev_pending_reboot": pending}}


def usb_mounted_devices():
    devices = json.loads(checked("lsblk", "--json", "--paths", "--output", "NAME,TYPE,TRAN,MOUNTPOINT"))

    def walk(entries, seen_usb=False):
        for entry in entries:
            on_usb = seen_usb or entry["tran"] == "usb"
            if on_usb and entry["mountpoint"]:
                yield entry["name"]
            yield from walk(entry.get("children", []), on_usb)

    return sorted(set(walk(devices["blockdevices"])))


def usb_settings(original):
    lines = original.splitlines(keepends=True)
    canonical = {"install": "install usb-storage /bin/false", "blacklist": "blacklist usb-storage"}
    seen = set()
    for index, line in enumerate(lines):
        match = BLOCK_OPTIONS.fullmatch(line.partition("#")[0].strip())
        if not match:
            continue
        kind = match.group(1)
        if line.rstrip().endswith("\\"):
            raise ValueError("Review a continued USB modprobe directive before applying this control")
        if kind in seen:
            lines[index] = "# STIG V-230503 duplicate: " + line
        elif (kind == "install" and match.group(2) != "/bin/false") or (kind == "blacklist" and match.group(2)):
            ending = "\r\n" if line.endswith("\r\n") else "\n"
            lines[index] = comment_line("V-230503", line, canonical[kind] + ending)
        seen.add(kind)
    for kind in ("install", "blacklist"):
        if kind not in seen:
            add_line(lines, canonical[kind])
    return "".join(lines)


def usb_images(policy):
    path = "/etc/dracut.conf.d/90-rhel8-stig-usb-storage.conf"
    original, state = read_config(path, allow_absent=True)
    setting = 'omit_drivers+=" usb-storage uas "'
    config_lines = original.splitlines(keepends=True)
    if setting not in (line.strip() for line in config_lines):
        add_line(config_lines, setting)
    changed, backup = write_config(path, "".join(config_lines), original, state, policy["backup"], policy["dry_run"])
    old = []
    rebuilt = []
    errors = []
    backups = [backup] if backup else []
    for image in sorted(glob.glob("/boot/initramfs-*.img")):
        if not re.fullmatch(r"/boot/initramfs-[^-].*\.img", image) or image.endswith("kdump.img"):
            continue
        try:
            includes_driver = USB_DRIVERS.search(checked("lsinitrd", image))
        except (OSError, ValueError) as exc:
            old.append(image)
            errors.append(str(exc))
            continue
        if not includes_driver:
            continue
        version = image[len("/boot/initramfs-"):-len(".img")]
        if not policy["usb_rebuild"] or version.startswith("0-rescue-") or not os.path.isdir("/lib/modules/" + version):
            old.append(image)
            continue
        if policy["dry_run"]:
            rebuilt.append(image)
            continue
        state = os.lstat(image)
        if not stat.S_ISREG(state.st_mode) or state.st_uid != 0 or state.st_nlink != 1:
            old.append(image)
            continue
        fd, candidate = tempfile.mkstemp(prefix=".rhel8-stig-usb-", suffix=".img", dir="/boot")
        os.close(fd)
        try:
            checked("dracut", "--force", "--omit-drivers", "usb-storage uas", candidate, version)
            if USB_DRIVERS.search(checked("lsinitrd", candidate)):
                raise ValueError("Generated initramfs still includes USB storage drivers: {}".format(image))
            os.chown(candidate, state.st_uid, state.st_gid)
            shutil.copystat(image, candidate, follow_symlinks=False)
            # Boot artifacts always get a rollback copy when explicitly rebuilt.
            backups.append(backup_file(image))
            os.replace(candidate, image)
            rebuilt.append(image)
        except (OSError, ValueError) as exc:
            old.append(image)
            errors.append(str(exc))
        finally:
            if os.path.exists(candidate):
                os.unlink(candidate)
    return changed or bool(rebuilt), backups, old, rebuilt, errors


def disable_usb(policy):
    in_use = usb_mounted_devices()
    if in_use:
        return {"detail": {"review": ["USB-backed filesystems or swap are active: " + ", ".join(in_use)]}}
    module = run("modinfo", "-F", "filename", "usb-storage")
    if module.returncode == 0 and "builtin" in module.stdout.lower():
        return {"detail": {"review": ["Running kernel includes built-in USB storage; review kernel/boot configuration"]}}
    # Avoid shadowing a same-named vendor config when no local blacklist file exists.
    path = "/etc/modprobe.d/blacklist.conf"
    if not os.path.lexists(path):
        path = "/etc/modprobe.d/90-rhel8-stig-usb-storage.conf"
    original, state = read_config(path, allow_absent=True)
    existing = checked("modprobe", "--showconfig")
    blockers = collections.Counter(match.group(2) for match in map(BLOCK_OPTIONS.fullmatch, existing.splitlines())
                                   if match and match.group(1) == "install" and match.group(2) != "/bin/false")
    local = collections.Counter(match.group(2) for line in original.splitlines()
                                for match in [BLOCK_OPTIONS.fullmatch(line.partition("#")[0].strip())]
                                if match and match.group(1) == "install")
    if blockers - local:
        return {"detail": {"review": ["A conflicting USB install directive exists outside " + path]}}
    changed, backup = write_config(path, usb_settings(original), original, state, policy["backup"], policy["dry_run"])
    try:
        if not policy["dry_run"]:
            effective = [match.groups() for match in map(BLOCK_OPTIONS.fullmatch, checked("modprobe", "--showconfig").splitlines()) if match]
            if ("install", "/bin/false") not in effective or not any(kind == "blacklist" for kind, _ in effective):
                raise ValueError("Effective modprobe configuration does not show both USB restrictions; review " + path)
        dracut_changed, image_backups, old, rebuilt, errors = usb_images(policy)
    except (OSError, ValueError) as exc:
        return {"changed": changed, "detail": {"review": [str(exc)], "backups": [backup] if backup else []}}
    loaded = any(os.path.isdir("/sys/module/" + module) for module in ("usb_storage", "uas"))
    review = ["Inspect remaining boot image {} for USB drivers".format(image) for image in old] + errors
    normal_old = [image for image in old if not image.startswith("/boot/initramfs-0-rescue-")]
    return {"changed": changed or dracut_changed, "reboot_required": (changed or loaded or dracut_changed) and not normal_old,
            "detail": {"review": review, "loaded": loaded, "rebuilt_images": rebuilt,
                       "backups": ([backup] if backup else []) + image_backups}}


class ScanResult:
    def __init__(self, sample_limit):
        self.sample_limit = sample_limit
        self.changed = 0
        self.open = 0
        self.samples = []
        self.adjustments = []

    def record(self, path, reason):
        self.open += 1
        if len(self.samples) < self.sample_limit:
            self.samples.append({"path": path, "reason": reason})

    def render(self, scope):
        detail = {"scope": scope, "adjusted": self.changed, "remaining_or_review": self.open,
                  "samples": self.samples, "adjustment_samples": self.adjustments}
        if self.open:
            detail["review"] = ["{} paths or scan issues need review".format(self.open)]
        return {"changed": bool(self.changed), "detail": detail}

    def adjust(self, path, previous, desired):
        self.changed += 1
        if len(self.adjustments) < self.sample_limit:
            self.adjustments.append({"path": path, "from": previous, "to": desired})


def same_file(first, second):
    return (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)


def edit_mode(path, state, mode, dry_run, result):
    try:
        fd = open_path(path)
        try:
            actual = os.fstat(fd)
            if not same_file(state, actual) or stat.S_IMODE(state.st_mode) != stat.S_IMODE(actual.st_mode):
                result.record(path, "inode or permissions changed during scan")
            elif stat.S_ISLNK(actual.st_mode) or (not stat.S_ISDIR(actual.st_mode) and actual.st_nlink != 1):
                result.record(path, "symlink or hard-linked file needs explicit review")
            else:
                if not dry_run:
                    os.chmod("/proc/self/fd/{}".format(fd), mode)
                    if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
                        result.record(path, "requested mode was not effective")
                        return
                result.adjust(path, "{:04o}".format(stat.S_IMODE(state.st_mode)), "{:04o}".format(mode))
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno != errno.ENOENT:
            result.record(path, str(exc))


def walk_tree(root, other_mounts, on_error, hidden=True):
    def report(exc):
        if exc.errno != errno.ENOENT:
            on_error(exc.filename or root, str(exc))

    # os.fwalk does not descend directory symlinks and provides stable stat dirfds.
    for directory, subdirs, files, dir_fd in os.fwalk(root, follow_symlinks=False, onerror=report):
        names = subdirs + files
        if not hidden:
            names = [name for name in names if not name.startswith(".")]
        subdirs[:] = [name for name in subdirs if name in names and os.path.join(directory, name) not in other_mounts]
        for name in names:
            path = os.path.join(directory, name)
            if path in other_mounts:
                continue
            try:
                yield path, os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError as exc:
                report(exc)


@functools.lru_cache(maxsize=None)
def id_exists(attribute, number):
    try:
        if attribute == "owner":
            pwd.getpwuid(number)
        else:
            grp.getgrgid(number)
    except KeyError:
        return False
    return True


def ownership(path, attribute, value, state, dry_run, result):
    try:
        if attribute == "owner":
            intended = pwd.getpwnam(value).pw_uid
        else:
            intended = grp.getgrnam(value).gr_gid
        fd = open_path(path)
        try:
            actual = os.fstat(fd)
            identity_field = "st_uid" if attribute == "owner" else "st_gid"
            if not same_file(state, actual) or getattr(state, identity_field) != getattr(actual, identity_field):
                result.record(path, "inode or ownership changed during scan")
            elif not stat.S_ISDIR(actual.st_mode) and (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1):
                result.record(path, "special or hard-linked file needs explicit review")
            elif actual.st_mode & (stat.S_ISUID | stat.S_ISGID):
                result.record(path, "setuid or setgid object needs explicit review before chown")
            else:
                target = "/proc/self/fd/{}".format(fd)
                try:
                    os.getxattr(target, "security.capability")
                except OSError as exc:
                    if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
                        raise
                else:
                    result.record(path, "file capabilities need explicit review before chown")
                    return
                uid, gid = (intended, -1) if attribute == "owner" else (-1, intended)
                if not dry_run:
                    os.chown(target, uid, gid)
                    current = os.fstat(fd)
                    if (attribute == "owner" and current.st_uid != uid) or (attribute == "group" and current.st_gid != gid):
                        result.record(path, "requested ownership was not effective")
                        return
                result.adjust(path, getattr(state, identity_field), intended)
        finally:
            os.close(fd)
    except (ValueError, TypeError, OSError, KeyError) as exc:
        result.record(path, "approved ownership could not be applied: {}".format(exc))


def scan_filesystems(policy, mounts, enabled):
    ids = {"V-230326": "owner", "V-230327": "group", "V-230243": "sticky"}
    scans = {ids[rule]: ScanResult(policy["sample_limit"]) for rule in enabled}
    local_roots = sorted(path for path, details in mounts.items() if details["local"])

    def report(path, reason):
        for result in scans.values():
            result.record(path, reason)

    def inspect(path, state):
        if "sticky" in scans and stat.S_ISDIR(state.st_mode) and state.st_mode & 0o002 and not state.st_mode & stat.S_ISVTX:
            edit_mode(path, state, stat.S_IMODE(state.st_mode) | stat.S_ISVTX, policy["dry_run"], scans["sticky"])
        for attribute, number in (("owner", state.st_uid), ("group", state.st_gid)):
            if attribute not in scans or id_exists(attribute, number):
                continue
            result = scans[attribute]
            repairs = policy[attribute + "_repairs"]
            if path in repairs:
                ownership(path, attribute, repairs[path], state, policy["dry_run"], result)
            else:
                result.record(path, "unassigned {} ID {}".format(attribute, number))

    if not local_roots:
        report("/", "no supported local persistent mount found")
    for root in local_roots:
        try:
            root_state = os.stat(root, follow_symlinks=False)
            if stat.S_ISLNK(root_state.st_mode):
                report(root, "symlink mount path needs review")
                continue
            inspect(root, root_state)
            for path, state in walk_tree(root, set(mounts) - {root}, report):
                inspect(path, state)
        except OSError as exc:
            report(root, str(exc))
    return {rule: scans[ids[rule]].render("{} local persistent mounts".format(len(local_roots))) for rule in enabled}


def ssh_key_modes(policy):
    result = ScanResult(policy["sample_limit"])
    keys = set(glob.glob("/etc/ssh/ssh_host*key"))
    if os.path.exists("/usr/sbin/sshd"):
        effective = run("/usr/sbin/sshd", "-T")
        if effective.returncode == 0:
            keys.update(line.split(None, 1)[1] for line in effective.stdout.splitlines()
                        if line.startswith("hostkey /") and os.path.lexists(line.split(None, 1)[1]))
        elif not keys:
            result.record("/etc/ssh", "sshd -T failed and the standard key glob returned no paths")
    if not keys:
        return result.render("no SSH private host-key files detected")
    for path in sorted(keys):
        try:
            state = os.lstat(path)
            if not stat.S_ISREG(state.st_mode):
                result.record(path, "review a non-regular SSH private key path")
                continue
            mode = stat.S_IMODE(state.st_mode)
            if mode & ~0o600:
                edit_mode(path, state, mode & 0o600, policy["dry_run"], result)
        except OSError as exc:
            result.record(path, str(exc))
    return result.render("{} SSH private host-key paths".format(len(keys)))


def home_modes(policy, mounts):
    result = ScanResult(policy["sample_limit"])
    login, _ = read_config("/etc/login.defs")
    limits = re.findall(r"^\s*UID_MIN\s+(\d+)\b", login, re.M)
    uid_min = int(limits[-1]) if limits else 1000
    local, _ = read_config("/etc/passwd")
    homes = set()
    for line in local.splitlines():
        fields = line.split(":")
        if len(fields) != 7 or not fields[2].isdigit():
            raise ValueError("Review malformed /etc/passwd before scanning home modes")
        uid = int(fields[2])
        home, shell = fields[5:7]
        if uid < uid_min or uid == 65534 or shell.rsplit("/", 1)[-1] in ("false", "nologin", "sync", "shutdown", "halt"):
            continue
        try:
            path_parts(home)
        except ValueError as exc:
            result.record(home, str(exc))
            continue
        if not os.path.lexists(home):
            continue
        home_state = os.lstat(home)
        if (home == "/" or os.path.realpath(home) != home or not stat.S_ISDIR(home_state.st_mode)
                or home_state.st_uid != uid or not mount_for(home, mounts).get("local")):
            result.record(home, "home is a link, nonlocal, root path, or not owned by the account")
            continue
        homes.add(home)
    for home in sorted(homes):
        submounts = {path for path in mounts if path != home and underneath(path, home)}
        for path in sorted(submounts):
            result.record(path, "nested home mount excluded")
        for path, state in walk_tree(home, submounts, result.record, hidden=False):
            mode = stat.S_IMODE(state.st_mode)
            if (stat.S_ISDIR(state.st_mode) or stat.S_ISREG(state.st_mode)) and mode & ~0o750:
                edit_mode(path, state, mode & 0o750, policy["dry_run"], result)
    return result.render("{} local interactive homes, excluding dot paths".format(len(homes)))


def command_modes(policy, mounts):
    result = ScanResult(policy["sample_limit"])
    command_paths = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin")
    roots = {os.path.realpath(path) for path in command_paths if os.path.isdir(path)}
    seen = set()
    for root in sorted(roots):
        if root not in command_paths or not mount_for(root, mounts).get("local"):
            result.record(root, "command root resolves outside the expected local paths")
            continue
        submounts = {path for path in mounts if path != root and underneath(path, root)}
        for submount in sorted(submounts):
            result.record(submount, "nested command mount excluded")
        entries = [(root, os.lstat(root))]
        for path, state in itertools.chain(entries, walk_tree(root, submounts, result.record)):
            if stat.S_ISLNK(state.st_mode):
                linked = os.path.realpath(path)
                if not mount_for(linked, mounts).get("local"):
                    result.record(path, "command link target is nonlocal")
                    continue
                try:
                    state = os.lstat(linked)
                except FileNotFoundError:
                    continue
                if not any(underneath(linked, candidate) for candidate in roots):
                    if state.st_mode & 0o022 or stat.S_ISDIR(state.st_mode):
                        result.record(path, "review command link to {} outside managed command trees".format(linked))
                    continue
                path = linked
            if path not in seen and (stat.S_ISREG(state.st_mode) or stat.S_ISDIR(state.st_mode)):
                seen.add(path)
                mode = stat.S_IMODE(state.st_mode)
                if mode & 0o022:
                    edit_mode(path, state, mode & ~0o022, policy["dry_run"], result)
    return result.render("{} local system-command roots".format(len(roots)))


def main():
    policy = json.loads(sys.argv[1])
    if not 0 <= policy["sample_limit"] <= 1000:
        raise ValueError("stig_storage_sample_limit must be between 0 and 1000")
    for name in ("owner_repairs", "group_repairs"):
        if not isinstance(policy[name], dict):
            raise ValueError("{} must be a mapping of absolute paths to approved names".format(name))
        for path, value in policy[name].items():
            path_parts(path)
            if not isinstance(value, str) or not value:
                raise ValueError("{} requires a nonempty account or group name".format(path))
    if not isinstance(policy["nodev_mounts"], list):
        raise ValueError("stig_nodev_mounts must be a list of reviewed absolute mount paths")
    mounts = mount_inventory()
    controls = {
        "V-230301": lambda: nodev(policy, mounts),
        "V-230503": lambda: disable_usb(policy),
        "V-230287": lambda: ssh_key_modes(policy),
        "V-244531": lambda: home_modes(policy, mounts),
        "V-230257": lambda: command_modes(policy, mounts),
    }
    results = {}
    disk_scan_ids = {"V-230326", "V-230327", "V-230243"} & set(policy["enabled"])
    if disk_scan_ids:
        results.update(scan_filesystems(policy, mounts, disk_scan_ids))
    for rule in policy["enabled"]:
        if rule not in controls:
            continue
        try:
            results[rule] = controls[rule]()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            results[rule] = {"detail": {"review": [str(exc)]}}
    for result in results.values():
        result.setdefault("changed", False)
        result.setdefault("reboot_required", False)
        if result["detail"].get("review"):
            result["status"] = "Review required"
        elif result["changed"] and policy["dry_run"]:
            result["status"] = "Would change"
        elif result["reboot_required"]:
            result["status"] = "Pending reboot"
        else:
            result["status"] = "Changed and checked" if result["changed"] else "Checked"
    print(json.dumps({"controls": results, "changed": any(row["changed"] for row in results.values()),
                      "reboot_required": any(row["reboot_required"] for row in results.values())}))


if __name__ == "__main__":
    main()
