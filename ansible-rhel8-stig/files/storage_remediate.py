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
NFS_TYPES = {"nfs", "nfs4"}
NFS_RESTRICTIONS = (
    ("V-230306", "noexec", "exec"),
    ("V-230307", "nodev", "dev"),
    ("V-230308", "nosuid", "suid"),
)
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
                            "options": set(details[5].split(",")), "device": unescape(device),
                            "fstype": fs_type}
    return mounts


def mounted_path(path, mounts):
    while path not in mounts and path != "/":
        path = os.path.dirname(path)
    return path


def mount_for(path, mounts):
    return mounts.get(mounted_path(path, mounts), {})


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


def fstab_entries(lines):
    entries = collections.defaultdict(list)
    for index, line in enumerate(lines):
        match = fstab_entry(line)
        if match:
            entries[unescape(match.group(2))].append((index, match))
    return entries


def update_fstab(original, settings, entries=None):
    """Stage each reviewed mount with all selected restrictions in one edit."""
    lines = original.splitlines(keepends=True)
    if entries is None:
        entries = fstab_entries(lines)
    persistent = {rule: set() for rule in settings}
    changed = {rule: set() for rule in settings}
    unresolved = {rule: [] for rule in settings}
    candidates = collections.defaultdict(list)
    for rule, control in settings.items():
        for path in sorted(control["targets"]):
            candidates[path].append(rule)
    for path, rules in sorted(candidates.items()):
        records = entries.get(path, [])
        if len(records) != 1:
            reason = "multiple active fstab entries" if records else "no active fstab entry"
            for rule in rules:
                unresolved[rule].append("{} ({})".format(path, reason))
            continue
        index, match = records[0]
        options = match.group(4).split(",")
        changed_rules = []
        for rule in rules:
            control = settings[rule]
            required_types = control.get("fstypes")
            if required_types and match.group(3) not in required_types:
                unresolved[rule].append("{} (the fstab entry does not describe the detected NFS mount)".format(path))
                continue
            managed_reason = control.get("manual_only", {}).get(path)
            if managed_reason:
                unresolved[rule].append("{} ({})".format(path, managed_reason))
                continue
            option, opposite = control["option"], control["opposite"]
            if option in options and opposite not in options:
                persistent[rule].add(path)
            elif path in control["approved"]:
                options = [value for value in options if value not in (option, opposite)] + [option]
                persistent[rule].add(path)
                changed[rule].add(path)
                changed_rules.append(rule)
            else:
                unresolved[rule].append("{} ({} needs reviewed approval)".format(path, option))
        if changed_rules:
            start, end = match.span(4)
            line = lines[index]
            lines[index] = comment_line(", ".join(changed_rules), line, line[:start] + ",".join(options) + line[end:])
    return "".join(lines), persistent, changed, unresolved


def home_mounts(mounts):
    targets, review = set(), []
    for _, (_, _, home) in interactive_accounts().items():
        try:
            path_parts(home)
            if os.path.realpath(home) != home:
                review.append("{} (resolve the home symlink/mount boundary manually)".format(home))
                continue
            target = mounted_path(home, mounts)
            if target == "/" or not mounts.get(target, {}).get("local"):
                review.append("{} ({} is the root or a nonlocal mount)".format(home, target))
            else:
                targets.add(target)
        except ValueError as exc:
            review.append(str(exc))
    return targets, review


def mount_restrictions(policy, mounts, enabled):
    path = "/etc/fstab"
    original, state = read_config(path)
    entries = fstab_entries(original.splitlines(keepends=True))
    settings = {}
    if "V-230301" in enabled:
        settings["V-230301"] = {"option": "nodev", "opposite": "dev", "review": [],
                               "targets": {path for path, entry in mounts.items() if entry["block"] and path != "/"},
                               "approved": set(policy["nodev_mounts"])}
    if "V-230302" in enabled:
        targets, review = home_mounts(mounts)
        settings["V-230302"] = {"option": "noexec", "opposite": "exec", "review": review,
                               "targets": targets, "approved": set(policy["noexec_home_mounts"])}
    if any(rule in enabled for rule, _, _ in NFS_RESTRICTIONS):
        configured_nfs = {path for path, records in entries.items()
                          if any(record.group(3) in NFS_TYPES for _, record in records)}
        live_nfs = {path for path, entry in mounts.items() if entry.get("fstype") in NFS_TYPES}
        targets = configured_nfs | live_nfs
        manual_only = {path: "an active non-NFS mount occupies the configured NFS mountpoint"
                       for path in (configured_nfs & mounts.keys()) - live_nfs
                       if mounts[path].get("fstype") != "autofs"}
        if "/" in targets:
            manual_only["/"] = "the root filesystem requires manual review"
        for rule, option, opposite in NFS_RESTRICTIONS:
            if rule in enabled:
                settings[rule] = {"option": option, "opposite": opposite, "review": [], "targets": targets,
                                  "approved": set(policy.get("nfs_mounts", [])), "fstypes": NFS_TYPES,
                                  "live_nfs": live_nfs, "manual_only": manual_only}
    updated, persistent, changed, unresolved = update_fstab(original, settings, entries)
    _, backup = write_config(path, updated, original, state, policy["backup"], policy["dry_run"],
                             lambda candidate: checked("findmnt", "--verify", "--tab-file", candidate))
    results = {}
    for rule, control in settings.items():
        option = control["option"]
        review = control["review"] + unresolved[rule]
        review.extend("{} (approved path is outside this control's detected mount scope)".format(path)
                      for path in sorted(control["approved"] - control["targets"]))
        live = persistent[rule] & control.get("live_nfs", mounts.keys())
        pending = [path for path in sorted(live) if option not in mounts[path]["options"]]
        detail = {"mounts_examined": len(control["targets"]), "review": review,
                  "fstab_adjustments": sorted(changed[rule]), option + "_pending_reboot": pending}
        if "live_nfs" in control:
            detail["persistent_only"] = sorted(persistent[rule] - control["live_nfs"])
            manual_activation = []
            for target in pending:
                options = set(entries[target][0][1].group(4).split(","))
                if "noauto" in options and "x-systemd.automount" not in options:
                    manual_activation.append(target)
            if manual_activation:
                pending = [target for target in pending if target not in manual_activation]
                detail[option + "_pending_reboot"] = pending
                detail[option + "_pending_mount"] = manual_activation
                review.extend("{} ({} takes effect at the next approved mount; noauto does not mount at boot)".format(target, option)
                              for target in manual_activation)
            if not control["targets"]:
                detail["scope"] = "No configured or mounted NFS filesystems detected."
        results[rule] = {"changed": bool(changed[rule]), "reboot_required": bool(pending),
                         "backup": backup if changed[rule] else "",
                         "applicable": bool(control["targets"]) if "live_nfs" in control else True,
                         "detail": detail}
    return results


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


def account_id(attribute, name):
    return pwd.getpwnam(name).pw_uid if attribute == "owner" else grp.getgrnam(name).gr_gid


def ownership(path, attribute, value, state, dry_run, result):
    try:
        intended = account_id(attribute, value)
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
                return intended
        finally:
            os.close(fd)
    except (ValueError, TypeError, OSError, KeyError) as exc:
        result.record(path, "approved ownership could not be applied: {}".format(exc))


def scan_filesystems(policy, mounts, enabled):
    ids = {"V-230326": "owner", "V-230327": "group", "V-230243": "sticky",
           "V-230318": "public_owner", "V-230319": "public_group"}
    scans = {ids[rule]: ScanResult(policy["sample_limit"]) for rule in enabled}
    local_roots = sorted(path for path, details in mounts.items() if details["local"])

    def report(path, reason):
        for result in scans.values():
            result.record(path, reason)

    def inspect(path, state):
        public = stat.S_ISDIR(state.st_mode) and state.st_mode & 0o002
        if "sticky" in scans and public and not state.st_mode & stat.S_ISVTX:
            edit_mode(path, state, stat.S_IMODE(state.st_mode) | stat.S_ISVTX, policy["dry_run"], scans["sticky"])
        for attribute, number in (("owner", state.st_uid), ("group", state.st_gid)):
            public_key = "public_" + attribute
            if attribute not in scans and (not public or public_key not in scans):
                continue
            assigned = id_exists(attribute, number)
            orphan = attribute in scans and not assigned
            reviewed = policy[public_key + "_repairs"].get(path)
            public_needs_review = (public and public_key in scans
                                   and not public_identity_approved(attribute, number, assigned, reviewed))
            if not orphan and not public_needs_review:
                continue
            orphan_target = policy[attribute + "_repairs"].get(path) if orphan else None
            if public_needs_review:
                result = scans[public_key]
                if not reviewed or (orphan_target and orphan_target != reviewed):
                    reason = ("conflicting reviewed ownership mappings" if reviewed else
                              "public directory has unapproved {} ID {}".format(attribute, number))
                    result.record(path, reason)
                    if orphan:
                        scans[attribute].record(path, reason)
                    continue
                assigned_to = ownership(path, attribute, reviewed, state, policy["dry_run"], result)
                if orphan and assigned_to is not None:
                    scans[attribute].adjust(path, number, assigned_to)
                elif orphan:
                    scans[attribute].record(path, "review the public-directory ownership repair")
            elif orphan_target:
                ownership(path, attribute, orphan_target, state, policy["dry_run"], scans[attribute])
            else:
                scans[attribute].record(path, "unassigned {} ID {}".format(attribute, number))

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


def public_identity_approved(attribute, number, assigned, reviewed):
    if not assigned:
        return False
    if number < 1000:
        return True
    try:
        entry = pwd.getpwuid(number) if attribute == "owner" else grp.getgrgid(number)
        current = entry.pw_name if attribute == "owner" else entry.gr_name
        return current in {"root", "sys", "bin"} or (reviewed is not None and account_id(attribute, reviewed) == number)
    except KeyError:
        return False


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


def interactive_accounts():
    login, _ = read_config("/etc/login.defs")
    limits = re.findall(r"^\s*UID_MIN\s+(\d+)\b", login, re.M)
    uid_min = min(int(limits[-1]), 1000) if limits else 1000
    local, _ = read_config("/etc/passwd")
    accounts = {}
    for line in local.splitlines():
        fields = line.split(":")
        if len(fields) != 7 or not fields[2].isdigit() or not fields[3].isdigit():
            raise ValueError("Review malformed /etc/passwd before scanning interactive homes")
        uid = int(fields[2])
        home, shell = fields[5:7]
        if uid == 0 or uid < uid_min or uid == 65534 or shell.rsplit("/", 1)[-1] in ("false", "nologin", "sync", "shutdown", "halt"):
            continue
        name = fields[0]
        if not name or name in accounts:
            raise ValueError("Review duplicate or empty account names in /etc/passwd")
        accounts[name] = (uid, int(fields[3]), home)
    return accounts


def approved_home_records(mounts, report):
    candidates = collections.defaultdict(list)
    for name, (uid, primary_gid, home) in interactive_accounts().items():
        candidates[home].append((name, uid, primary_gid))
    homes = {}
    for home, accounts in candidates.items():
        if len(accounts) != 1:
            report(home, "shared between multiple local accounts")
            continue
        name, uid, primary_gid = accounts[0]
        try:
            path_parts(home)
            home_state = os.lstat(home)
        except (OSError, ValueError) as exc:
            report(home, str(exc))
            continue
        if (home == "/" or os.path.realpath(home) != home or not stat.S_ISDIR(home_state.st_mode)
                or home_state.st_uid != uid or not mount_for(home, mounts).get("local")):
            report(home, "home is a link, nonlocal, root path, or not owned by the account")
            continue
        homes[home] = (name, uid, primary_gid, home_state)
    return homes


def repair_home_group(path, state, approved_group, allowed_groups, dry_run, result):
    if not approved_group:
        result.record(path, "group ID {} requires a reviewed mapping".format(state.st_gid))
        return
    try:
        intended = account_id("group", approved_group)
    except KeyError:
        result.record(path, "approved group {} does not resolve".format(approved_group))
        return
    if intended not in allowed_groups:
        result.record(path, "approved group {} is outside this home's required group scope".format(approved_group))
        return
    ownership(path, "group", approved_group, state, dry_run, result)


def scan_homes(policy, mounts, enabled):
    scans = {rule: ScanResult(policy["sample_limit"]) for rule in enabled}

    def report(path, reason):
        for result in scans.values():
            result.record(path, reason)

    homes = approved_home_records(mounts, report)
    root_groups = scans.get("V-230322")
    content_groups = scans.get("V-244532")
    modes = scans.get("V-244531")

    def report_contents(path, reason):
        if modes:
            modes.record(path, reason)
        if content_groups:
            content_groups.record(path, reason)

    for home, (name, uid, primary_gid, home_state) in sorted(homes.items()):
        if root_groups and (home_state.st_gid != primary_gid or not id_exists("group", primary_gid)):
            repair_home_group(home, home_state, policy["home_root_group_repairs"].get(home),
                              {primary_gid}, policy["dry_run"], root_groups)
        if not content_groups and not modes:
            continue
        groups = None
        if content_groups:
            try:
                account = pwd.getpwnam(name)
                if (account.pw_uid, account.pw_gid) != (uid, primary_gid):
                    raise ValueError("NSS account and local passwd identity disagree")
                groups = set(os.getgrouplist(name, primary_gid))
            except (KeyError, OSError, ValueError) as exc:
                content_groups.record(home, str(exc))
        submounts = {path for path in mounts if path != home and underneath(path, home)}
        for path in sorted(submounts):
            report_contents(path, "nested home mount excluded")
        nested_homes = {path for path in homes if path != home and underneath(path, home)}
        for path in sorted(nested_homes):
            if content_groups:
                content_groups.record(path, "nested account home is assessed independently")
        for path, state in walk_tree(home, submounts | nested_homes, report_contents, hidden=bool(content_groups)):
            if not stat.S_ISDIR(state.st_mode) and not stat.S_ISREG(state.st_mode):
                continue
            if groups is not None and (state.st_gid not in groups or not id_exists("group", state.st_gid)):
                if state.st_uid != uid:
                    content_groups.record(path, "file or directory is owned by another account")
                else:
                    repair_home_group(path, state, policy["home_content_group_repairs"].get(path),
                                      groups, policy["dry_run"], content_groups)
            mode = stat.S_IMODE(state.st_mode)
            if modes and mode & ~0o750 and not any(part.startswith(".") for part in os.path.relpath(path, home).split(os.sep)):
                edit_mode(path, state, mode & 0o750, policy["dry_run"], modes)
    scope = {"V-230322": "top-level directories", "V-244532": "file and directory group memberships",
             "V-244531": "file and directory modes excluding dot paths"}
    return {rule: result.render("{} local interactive homes, {}".format(len(homes), scope[rule]))
            for rule, result in scans.items()}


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


def validate_repair_maps(policy):
    rule_maps = {
        "V-230326": ("owner", "owner_repairs"),
        "V-230318": ("owner", "public_owner_repairs"),
        "V-230327": ("group", "group_repairs"),
        "V-230319": ("group", "public_group_repairs"),
        "V-230322": ("group", "home_root_group_repairs"),
        "V-244532": ("group", "home_content_group_repairs"),
    }
    assignments = {}
    for rule, (attribute, name) in rule_maps.items():
        repairs = policy.setdefault(name, {})
        if not isinstance(repairs, dict):
            raise ValueError("{} must be a mapping of absolute paths to approved names".format(name))
        for path, value in repairs.items():
            path_parts(path)
            if not isinstance(value, str) or not value:
                raise ValueError("{} requires a nonempty account or group name".format(path))
            if rule not in policy["enabled"]:
                continue
            key = (attribute, path)
            prior = assignments.get(key)
            if prior and prior[1] != value:
                raise ValueError("{} has conflicting {} mappings for {} and {}".format(path, attribute, prior[0], rule))
            assignments[key] = (rule, value)


def main():
    policy = json.loads(sys.argv[1])
    if not 0 <= policy["sample_limit"] <= 1000:
        raise ValueError("stig_storage_sample_limit must be between 0 and 1000")
    validate_repair_maps(policy)
    for name in ("nodev_mounts", "noexec_home_mounts", "nfs_mounts"):
        mount_paths = policy.setdefault(name, [])
        if not isinstance(mount_paths, list):
            raise ValueError("stig_{} must be a list of reviewed absolute mount paths".format(name))
        for path in mount_paths:
            path_parts(path)
    mounts = mount_inventory()
    controls = {
        "V-230503": lambda: disable_usb(policy),
        "V-230287": lambda: ssh_key_modes(policy),
        "V-230257": lambda: command_modes(policy, mounts),
    }
    results = {}
    selected = set(policy["enabled"])
    for action, rules in (
        (mount_restrictions, {"V-230301", "V-230302"} | {rule for rule, _, _ in NFS_RESTRICTIONS}),
        (scan_filesystems, {"V-230326", "V-230327", "V-230243", "V-230318", "V-230319"}),
        (scan_homes, {"V-244531", "V-244532", "V-230322"}),
    ):
        applicable = selected & rules
        if not applicable:
            continue
        try:
            results.update(action(policy, mounts, applicable))
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            results.update({rule: {"detail": {"review": [str(exc)]}} for rule in applicable})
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
        elif not result.get("applicable", True):
            result["status"] = "Not applicable"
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
