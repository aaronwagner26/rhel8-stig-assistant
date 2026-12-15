"""Local filesystem checks and reviewed repairs for the STIG CLI."""

import ctypes
import errno
import json
import os
import stat
import tempfile

import storage_remediate as storage


ORPHAN = {"V-230326": "owner", "V-230327": "group"}
RULES = frozenset(ORPHAN) | {"V-230243", "V-230319", "V-244531"}
MAX_INPUT = 16 * 1024 * 1024
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
RENAME_NOREPLACE = 1


def add_options(parser):
    parser.add_argument("--repairs", help="JSON object mapping paths to approved owner or group names")
    parser.add_argument("--approved-group", dest="approved_groups", action="append", default=[],
                        help="Site-designated system group for V-230319; repeat for each group")
    parser.add_argument("--quarantine-list", help="JSON array of reviewed exact orphan file paths")
    parser.add_argument("--quarantine-dir", help="Existing root-owned mode 0700 directory on the source filesystem")
    parser.add_argument("--metadata-dir", default="/var/lib/rhel8-stig",
                        help="Root-owned mode 0700 directory for before-change metadata")


def unique_pairs(pairs):
    values = dict(pairs)
    if len(pairs) != len(values):
        raise ValueError("Duplicate path in JSON input")
    return values


def read_json(path):
    parent, name = os.path.split(os.path.abspath(path))
    directory = directory_fd(parent)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("Review inputs must be root-owned regular files protected from other writers: {!r}".format(path))
        payload = source.read(MAX_INPUT + 1)
    if len(payload) > MAX_INPUT:
        raise ValueError("Review input exceeds 16 MiB: {!r}".format(path))
    return json.loads(payload.decode("utf-8-sig"), object_pairs_hook=unique_pairs)


def inputs(rule, args):
    if args.repairs and rule not in ORPHAN and rule != "V-230319":
        raise ValueError("--repairs is supported for V-230326, V-230327, and V-230319")
    if args.approved_groups and rule != "V-230319":
        raise ValueError("--approved-group is supported for V-230319")
    if (args.quarantine_list or args.quarantine_dir) and rule not in ORPHAN:
        raise ValueError("Quarantine is supported for V-230326 and V-230327")
    if bool(args.quarantine_dir) != bool(args.quarantine_list):
        raise ValueError("Use --quarantine-list and --quarantine-dir together")
    repairs = read_json(args.repairs) if args.repairs else {}
    paths = read_json(args.quarantine_list) if args.quarantine_list else []
    if not isinstance(repairs, dict) or any(not isinstance(value, str) or not value for value in repairs.values()):
        raise ValueError("--repairs must be a JSON object with nonempty account or group names")
    if not isinstance(paths, list) or any(not isinstance(path, str) for path in paths):
        raise ValueError("--quarantine-list must be a JSON array of absolute paths")
    if len(set(paths)) != len(paths) or set(paths).intersection(repairs):
        raise ValueError("Supply each path once across the repair and quarantine inputs")
    for path in list(repairs) + paths:
        if not storage.path_parts(path) or "\0" in path:
            raise ValueError("Use a non-root file or directory path: {!r}".format(path))
    attribute = ORPHAN.get(rule, "group")
    try:
        approved = {storage.account_id("group", group) for group in args.approved_groups}
        for path, name in repairs.items():
            number = storage.account_id(attribute, name)
            if rule == "V-230319" and number >= 1000:
                raise ValueError("{}: the benchmark check requires a system group GID below 1000".format(path))
    except KeyError as exc:
        raise ValueError("The approved account or group does not resolve: {}".format(exc))
    return repairs, set(paths), approved


def directory_fd(path, private=False, create=False):
    """Open only root-controlled directory chains; optionally create the private leaf."""
    parts = storage.path_parts(path)
    if private and not parts:
        raise ValueError("Choose a private directory below /")
    fd = os.open("/", DIR_FLAGS)
    try:
        for index, part in enumerate(parts):
            if create and index == len(parts) - 1:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("Directory chain must be root-owned and protected from other writers: {!r}".format(path))
        if private and stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            raise ValueError("Private directory must have mode 0700: {!r}".format(path))
        return fd
    except BaseException:
        os.close(fd)
        raise


def metadata(state):
    return {"uid": state.st_uid, "gid": state.st_gid, "mode": "{:04o}".format(stat.S_IMODE(state.st_mode)),
            "device": state.st_dev, "inode": state.st_ino, "links": state.st_nlink}


class ChangeLog:
    def __init__(self, directory, rule):
        self.directory = directory
        self.rule = rule
        self.file = None
        self.path = None

    def record(self, path, state, action, expected):
        if self.file is None:
            directory = directory_fd(self.directory, private=True, create=True)
            try:
                fd, name = tempfile.mkstemp(prefix=self.rule + "-", suffix=".jsonl",
                                           dir="/proc/self/fd/{}".format(directory))
                self.file = os.fdopen(fd, "w", encoding="utf-8")
                self.path = os.path.join(self.directory, os.path.basename(name))
                os.fsync(directory)
            finally:
                os.close(directory)
        item = {"rule": self.rule, "path": path, "before": metadata(state), "action": action,
                "expected": expected}
        self.file.write(json.dumps(item) + "\n")
        self.file.flush()
        os.fsync(self.file.fileno())

    def close(self):
        if self.file is not None:
            self.file.close()


def filesystem_entries(mounts, on_error):
    local = sorted(path for path, details in mounts.items() if details["local"])
    if not local:
        on_error("/", "no managed local persistent filesystem was found")
    for root in local:
        try:
            root_state = os.lstat(root)
            if os.path.realpath(root) != root or not stat.S_ISDIR(root_state.st_mode):
                on_error(root, "unexpected or linked mount root")
                continue
            yield root, root_state
            yield from storage.walk_tree(root, set(mounts) - {root}, on_error)
        except OSError as exc:
            on_error(root, str(exc))


def home_entries(mounts, on_error):
    homes = storage.approved_home_records(mounts, on_error)
    for home in sorted(homes):
        nested = {path for path in set(mounts) | set(homes)
                  if path != home and storage.underneath(path, home)}
        for mount in sorted(nested.intersection(mounts)):
            on_error(mount, "nested mount excluded from interactive home scan")
        for path, state in storage.walk_tree(home, nested, on_error, hidden=False):
            if stat.S_ISREG(state.st_mode) or stat.S_ISDIR(state.st_mode):
                yield path, state


def directory_in_use(state):
    """Return a visible process using the inode as its cwd, root, or an open descriptor."""
    with os.scandir("/proc") as processes:
        for process in processes:
            if not process.name.isdigit() or int(process.name) == os.getpid():
                continue
            try:
                with os.scandir(os.path.join(process.path, "fd")) as entries:
                    paths = [entry.path for entry in entries]
                paths.extend(os.path.join(process.path, name) for name in ("cwd", "root"))
                for path in paths:
                    try:
                        if storage.same_file(state, os.stat(path)):
                            return process.name
                    except OSError as exc:
                        if exc.errno not in (errno.ENOENT, errno.ESRCH, errno.ENOTDIR):
                            raise
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.ESRCH, errno.ENOTDIR):
                    raise
    return None


def quarantine_path(rule, path, state, destination, mounts, dry_run, log):
    """Move one reviewed file or empty directory and replace only its unresolved identity."""
    attribute = ORPHAN[rule]
    field = "st_uid" if attribute == "owner" else "st_gid"
    if path in mounts or storage.underneath(path, destination):
        raise ValueError("source is a mountpoint or inside the quarantine directory")
    is_directory = stat.S_ISDIR(state.st_mode)
    if not (is_directory or (stat.S_ISREG(state.st_mode) and state.st_nlink == 1)):
        raise ValueError("quarantine accepts only regular, single-link files and empty directories")
    if state.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ValueError("quarantine excludes set-ID files and directories")
    if is_directory and state.st_mode & 0o022:
        raise ValueError("review writable directories with group/other access manually or use an ownership mapping")
    if not storage.mount_for(destination, mounts).get("local") or (
            storage.mounted_path(path, mounts) != storage.mounted_path(destination, mounts)):
        raise ValueError("quarantine directory must be on the same local persistent mount")
    parent, name = os.path.split(path)
    parent_fd = directory_fd(parent)
    empty_fd = None
    try:
        quarantine_fd = directory_fd(destination, private=True)
        try:
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if metadata(current) != metadata(state) or os.fstat(quarantine_fd).st_dev != state.st_dev:
                raise ValueError("source changed after the scan or is on another filesystem")
            if is_directory:
                empty_fd = os.open(name, DIR_FLAGS, dir_fd=parent_fd)
                if not storage.same_file(state, os.fstat(empty_fd)) or os.listdir(empty_fd):
                    raise ValueError("directory is nonempty or changed; use an ownership mapping or review it manually")
                process = directory_in_use(state)
                if process is not None:
                    raise ValueError("directory is in use by process {}".format(process))
            storage.id_exists.cache_clear()
            if storage.id_exists(attribute, getattr(current, field)):
                raise ValueError("the original identity now resolves; check the site identity service")
            root_name = storage.pwd.getpwuid(0).pw_name if attribute == "owner" else storage.grp.getgrgid(0).gr_name
            result = storage.ScanResult(1)
            # This also rejects files with capabilities.
            if storage.ownership(path, attribute, root_name, state, True, result) != 0:
                raise ValueError(result.samples[0]["reason"] if result.samples else "ownership guard refused this file")
            rename = get_rename_noreplace()
            if dry_run:
                return None
            return move_to_quarantine(rule, path, name, parent_fd, destination, quarantine_fd, state, log,
                                      rename, empty_fd)
        finally:
            os.close(quarantine_fd)
    finally:
        if empty_fd is not None:
            os.close(empty_fd)
        os.close(parent_fd)


def get_rename_noreplace():
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise ValueError("quarantine requires libc renameat2 with no-overwrite support")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int

    def move(source_dir, source, target_dir, target):
        if rename(source_dir, os.fsencode(source), target_dir, os.fsencode(target), RENAME_NOREPLACE):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), source, None, target)
    return move


def move_to_quarantine(rule, path, name, parent_fd, destination, quarantine_fd, state, log, rename, empty_fd):
    attribute = ORPHAN[rule]
    bundle = tempfile.mkdtemp(prefix=rule + "-", dir="/proc/self/fd/{}".format(quarantine_fd))
    bundle_name = os.path.basename(bundle)
    bundle_fd = os.open(bundle_name, DIR_FLAGS, dir_fd=quarantine_fd)
    target = os.path.join(destination, bundle_name, "entry")
    moved = False
    try:
        log.record(path, state, "quarantine", {"path": target, attribute: 0})
        if empty_fd is not None and (os.listdir(empty_fd) or directory_in_use(state) is not None):
            raise ValueError("directory is no longer empty or is in use")
        rename(parent_fd, name, bundle_fd, "entry")
        moved = True
        if empty_fd is not None and os.listdir(empty_fd):
            raise ValueError("directory content appeared during quarantine")
        ids = (0, -1) if attribute == "owner" else (-1, 0)
        os.chown("entry", *ids, dir_fd=bundle_fd, follow_symlinks=False)
        final = os.stat("entry", dir_fd=bundle_fd, follow_symlinks=False)
        field = "st_uid" if attribute == "owner" else "st_gid"
        if not storage.same_file(state, final) or getattr(final, field) != 0:
            raise ValueError("quarantine ownership could not be verified")
        os.fsync(bundle_fd)
        os.fsync(parent_fd)
        os.fsync(quarantine_fd)
        return target
    except (OSError, ValueError) as exc:
        if moved:
            try:
                os.chown("entry", state.st_uid, state.st_gid, dir_fd=bundle_fd, follow_symlinks=False)
                rename(bundle_fd, "entry", parent_fd, name)
                moved = False
            except OSError as rollback:
                raise ValueError("{}; rollback requires review; retained at {!r}: {}".format(exc, target, rollback))
        raise
    finally:
        os.close(bundle_fd)
        if not moved:
            os.rmdir(bundle_name, dir_fd=quarantine_fd)


def evaluate(rule, path, state, repairs, quarantine, approved):
    mode = stat.S_IMODE(state.st_mode)
    if rule == "V-230243":
        if stat.S_ISDIR(state.st_mode) and mode & 0o002 and not mode & stat.S_ISVTX:
            return "mode", mode | stat.S_ISVTX, "world-writable directory missing the sticky bit"
    elif rule == "V-244531":
        if mode & ~0o750:
            return "mode", mode & 0o750, "interactive home content exceeds mode 0750"
    elif rule == "V-230319":
        if stat.S_ISDIR(state.st_mode) and mode & 0o002 and (
                state.st_gid >= 1000 or not storage.id_exists("group", state.st_gid)):
            reason = "world-writable directory with group ID {}".format(state.st_gid)
            if state.st_gid in approved:
                reason += "; site-designated system group still requires benchmark evidence"
            return "group", repairs.get(path), reason
    else:
        attribute = ORPHAN[rule]
        number = state.st_uid if attribute == "owner" else state.st_gid
        if not storage.id_exists(attribute, number):
            action = "quarantine" if path in quarantine else attribute
            return action, repairs.get(path), "unresolved {} ID {}".format(attribute, number)
    return None


def apply_change(rule, path, state, candidate, args, mounts, dry_run, log):
    action, desired, reason = candidate
    if action == "quarantine":
        target = quarantine_path(rule, path, state, args.quarantine_dir, mounts, dry_run, log)
        if dry_run:
            return "Would quarantine from this path to {!r}; {}".format(args.quarantine_dir, reason)
        return "Quarantined to {!r}; original metadata recorded".format(target)
    if desired is None:
        return None
    if action == "mode":
        expected = "{:04o}".format(desired)
        description = "set mode to {}".format(expected)
    else:
        expected = storage.account_id(action, desired)
        description = "set {} to {!r} ({})".format(action, desired, expected)
        if rule in ORPHAN and not dry_run:
            number = state.st_uid if action == "owner" else state.st_gid
            storage.id_exists.cache_clear()
            if storage.id_exists(action, number):
                raise ValueError("the original identity now resolves; check the site identity service")
    if not dry_run:
        log.record(path, state, action, expected)
    result = storage.ScanResult(1)
    if action == "mode":
        storage.edit_mode(path, state, desired, dry_run, result)
    else:
        storage.ownership(path, action, desired, state, dry_run, result)
    if not result.changed:
        raise ValueError(result.samples[0]["reason"] if result.samples else "path changed during scan")
    return ("Would {}; {}".format(description, reason) if dry_run else "Applied: " + description)


def run(rule, args, report):
    if rule not in RULES:
        raise ValueError("Unknown storage rule: {}".format(rule))
    if os.geteuid() != 0:
        report(False, "Run the filesystem scan as root for complete results.")
        return
    repairs, quarantine, approved = inputs(rule, args)
    mounts = storage.mount_inventory()
    if quarantine:
        os.close(directory_fd(args.quarantine_dir, private=True))
    dry_run = args.mode != "fix" or not args.approve
    scoped = set(repairs) | quarantine
    reviewed = set()
    log = ChangeLog(args.metadata_dir, rule)
    remaining = 0
    changed = 0

    def unresolved(path, message):
        nonlocal remaining
        report(False, "{}: {}".format(json.dumps(path, ensure_ascii=True), message))
        remaining += 1

    scan = home_entries if rule == "V-244531" else filesystem_entries
    storage.id_exists.cache_clear()
    try:
        for path, state in scan(mounts, unresolved):
            if path in scoped:
                reviewed.add(path)
            candidate = evaluate(rule, path, state, repairs, quarantine, approved)
            if candidate is None:
                continue
            reason = candidate[2]
            try:
                message = apply_change(rule, path, state, candidate, args, mounts, dry_run, log)
            except (OSError, ValueError, KeyError) as exc:
                unresolved(path, "{}; {}".format(reason, exc))
                continue
            if dry_run or message is None:
                if message is None and rule in ORPHAN:
                    message = "{}; candidate only. Supply a reviewed repair or quarantine entry".format(reason)
                unresolved(path, message or reason)
            else:
                report(True, "{}: {}".format(json.dumps(path, ensure_ascii=True), message))
                changed += 1
        for path in sorted(scoped - reviewed):
            if os.path.lexists(path):
                unresolved(path, "reviewed path exists outside the scanned scope")
            else:
                report(True, "{}: reviewed path absent".format(json.dumps(path, ensure_ascii=True)))
    finally:
        log.close()

    scope = "local interactive home contents excluding dot paths" if rule == "V-244531" else "local persistent filesystems"
    message = "{} changes applied; {} paths or scan issues remain in {}".format(changed, remaining, scope)
    if log.path:
        message += ". Before-change metadata: {!r}. Verify the inode before restoring recorded IDs or mode".format(log.path)
        if quarantine:
            message += ". To restore a quarantined entry, confirm its original path is vacant before moving it back"
    if args.mode == "fix" and not args.approve and remaining:
        message += ". Preview only until --approve is supplied"
    report(remaining == 0, message)
