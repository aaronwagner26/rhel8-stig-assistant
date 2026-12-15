"""Host-level checks and reviewed fixes for four RHEL 8 STIG controls."""

import glob
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

import stig_rhel8_desktop_packages as desktop
import stig_rhel8_network as network
import stig_rhel8_platform as platform
import storage_remediate as storage


USB_DRACUT_CONFIG = "/etc/dracut.conf.d/90-rhel8-stig-usb-storage.conf"
USB_DRACUT_SETTING = 'omit_drivers+=" usb-storage uas "'


def add_options(parser):
    parser.add_argument("--usb-rebuild-initramfs", action="store_true",
                        help="V-230503: rebuild verified normal initramfs images that contain USB drivers")
    parser.add_argument("--usbguard-policy-file", metavar="PATH",
                        help="V-230524: explicit host-approved USBGuard rule file")


class LocalModule:
    """Adapt the Ansible helpers that already validate and back up these files."""

    def __init__(self, check_mode, tmpdir=None, **params):
        self.check_mode = check_mode
        self.tmpdir = tmpdir
        self.params = dict(params, backup=True)

    def run_command(self, argv, environ_update=None):
        env = dict(os.environ, LC_ALL="C", PATH="/usr/sbin:/usr/bin:/sbin:/bin")
        env.update(environ_update or {})
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                                encoding="utf-8", errors="replace", timeout=120)
        return result.returncode, result.stdout, result.stderr

    @staticmethod
    def get_bin_path(name):
        return shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin")

    @staticmethod
    def backup_local(path):
        checked_file(path)
        return storage.backup_file(path)

    def atomic_move(self, source, destination):
        existed = os.path.lexists(destination)
        if existed:
            existing = checked_file(destination)
            os.chown(source, existing.st_uid, existing.st_gid)
            shutil.copystat(destination, source, follow_symlinks=False)
        os.replace(source, destination)
        if not existed and os.path.isfile("/sys/fs/selinux/enforce"):
            try:
                rc, _, stderr = self.run_command(["restorecon", destination])
                if rc:
                    raise ValueError("Could not label {}: {}".format(destination, stderr.strip()))
            except (OSError, ValueError, subprocess.SubprocessError):
                os.unlink(destination)
                raise

    @staticmethod
    def fail_json(msg, **details):
        raise ValueError(msg)


def checked_file(path):
    metadata = os.lstat(path)
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_nlink != 1
            or metadata.st_mode & 0o022 or os.path.realpath(path) != path):
        raise ValueError("Review the authoritative source of {} (expected an unlinked, root-owned file).".format(path))
    return metadata


def boot_args_ok(line):
    return [value for value in shlex.split(line) if value.split("=")[0] == "init_on_free"] == ["init_on_free=1"]


def kernel_check(report):
    module = LocalModule(True)
    defaults = platform.read("/etc/default/grub")
    entries = re.findall(r'^args="(.*)"$', platform.command(module, ["grubby", "--info=ALL"]), re.M)
    matches = re.findall(r"^[ \t]*GRUB_CMDLINE_LINUX[ \t]*=[ \t]*([^\r\n]+)", defaults, re.M)
    parsed = re.fullmatch(r'''(["'])([^"'\\$\x60]*)\1\s*''', matches[0]) if len(matches) == 1 else None
    persistent = bool(parsed and boot_args_ok(parsed.group(2)))
    boot_entries = bool(entries and all(boot_args_ok(line) for line in entries))
    current = boot_args_ok(platform.read("/proc/cmdline").strip())
    if report:
        report(persistent, "/etc/default/grub has exactly one active init_on_free=1 argument."
               if persistent else "/etc/default/grub is missing an unambiguous active init_on_free=1 argument.")
        report(boot_entries, "All kernel entries reported by grubby use init_on_free=1."
               if boot_entries else "One or more kernel entries are missing init_on_free=1, or no entries could be verified.")
        report(current, "The running kernel reports init_on_free=1."
               if current else "The running kernel does not report init_on_free=1. Recheck after an approved reboot.")
    return persistent and boot_entries, current


def run_kernel(args, report):
    persistent, _ = kernel_check(report if args.mode == "check" else None)
    if args.mode == "fix" and not persistent:
        if not args.approve:
            report(False, "Boot changes require --approve after verifying console and boot recovery.")
            return
        checked_file("/etc/default/grub")
        planned, (message, _) = platform.kernel(LocalModule(True), [])
        if not planned:
            report(False, message)
            return
        backups = []
        try:
            platform.kernel(LocalModule(False), backups)
        finally:
            announce_backups(backups, report)
    if args.mode == "fix":
        kernel_check(report)


def gssapi_check(report):
    probe = network.Network(LocalModule(True))
    main = "/etc/ssh/sshd_config"
    # Check the global defaults and explicit Match/Include settings without starting sshd.
    probe.command(["/usr/sbin/sshd", "-t"])
    effective = probe.command(["/usr/sbin/sshd", "-T"]).stdout
    directive = re.compile(r"^\s*GSSAPIAuthentication(?:\s*=\s*|\s+)(\S+)", re.I)
    settings = []
    for path, lines in probe.ssh_config_files(main):
        for line in lines:
            match = directive.match(line)
            if match:
                settings.append((path, match.group(1).lower()))
    configured = bool(settings) and all(value == "no" for _, value in settings)
    expected = bool(re.search(r"(?mi)^gssapiauthentication\s+no\s*$", effective))
    unit = probe.command(["/usr/bin/systemctl", "show", "--property=ExecStart", "--value", "sshd.service"],
                         check=False)
    standard = unit.returncode == 0 and bool(re.search(
        r"argv\[\]=/usr/sbin/sshd\s+-D(?:\s+\$OPTIONS)?(?:\s+\$CRYPTO_POLICY)?\s*(?:;|}|$)", unit.stdout))
    environment = probe.command(["/usr/bin/systemctl", "show", "--property=Environment",
                                 "--property=EnvironmentFiles", "sshd.service"], check=False)
    system_settings = dict(line.split("=", 1) for line in environment.stdout.splitlines() if "=" in line)
    inline_variables = shlex.split(system_settings.get("Environment", ""))
    environment_files = set(re.findall(r"(?:^|\s)(/\S+)", system_settings.get("EnvironmentFiles", "")))
    standard = (standard and environment.returncode == 0 and "EnvironmentFiles" in system_settings
                and not any(value.startswith(("OPTIONS=", "CRYPTO_POLICY=")) for value in inline_variables)
                and environment_files <= {"/etc/sysconfig/sshd", "/etc/crypto-policies/back-ends/opensshserver.config"})
    sysconfig = "/etc/sysconfig/sshd"
    if os.path.isfile(sysconfig):
        for line in network.read(sysconfig).splitlines():
            match = re.match(r"^\s*(?:export\s+)?OPTIONS\s*=\s*(.*)$", line)
            if match and any(shlex.split(match.group(1), comments=True)):
                standard = False
    if report:
        report(configured, "All explicit SSH GSSAPIAuthentication directives are no."
               if configured else "An explicit SSH GSSAPIAuthentication no is missing, or a scoped directive conflicts.")
        report(expected, "Effective global sshd configuration reports GSSAPIAuthentication no."
               if expected else "Effective global sshd configuration does not disable GSSAPI authentication.")
        report(standard, "The sshd unit uses the expected vendor invocation without custom OPTIONS."
               if standard else "Review the live sshd invocation or installation; custom launch arguments can override the checks.")
    return configured and expected, standard


def run_gssapi(args, report):
    compliant, standard = gssapi_check(report if args.mode == "check" else None)
    if args.mode == "check":
        return
    if not compliant and standard:
        if not args.approve:
            report(False, "SSH changes require --approve after verifying independent login and FreeIPA/IdM or Kerberos requirements.")
            return
        if os.path.lexists("/etc/ssh/sshd_config"):
            checked_file("/etc/ssh/sshd_config")
        runner = network.Network(LocalModule(False))
        for path, _ in runner.ssh_config_files("/etc/ssh/sshd_config"):
            checked_file(path)
        try:
            runner.gssapi()
        finally:
            announce_backups(runner.backups, report)
    gssapi_check(report)


def usb_storage_check(report):
    settings = [match.groups() for match in map(storage.BLOCK_OPTIONS.fullmatch,
                                                storage.checked("modprobe", "--showconfig").splitlines()) if match]
    local = []
    for name in sorted(glob.glob("/etc/modprobe.d/*.conf")):
        if not os.path.isfile(name) or os.path.islink(name):
            continue
        contents, _ = storage.read_config(name)
        local.extend(match.groups() for match in map(storage.BLOCK_OPTIONS.fullmatch,
                     (line.partition("#")[0].strip() for line in contents.splitlines())) if match)
    required = {("install", "/bin/false"), ("blacklist", None)}
    persistent = set(settings) == required and required <= set(local)
    future_config, _ = storage.read_config(USB_DRACUT_CONFIG, allow_absent=True)
    future = USB_DRACUT_SETTING in (line.strip() for line in future_config.splitlines())
    in_use = storage.usb_mounted_devices()
    loaded = [name for name in ("usb_storage", "uas") if os.path.isdir("/sys/module/" + name)]
    missing, images = [], []
    for path in sorted(glob.glob("/boot/initramfs-*.img")):
        if path.endswith("kdump.img"):
            continue
        images.append(path)
        try:
            if storage.USB_DRIVERS.search(storage.checked("lsinitrd", path)):
                missing.append(path)
        except (OSError, ValueError):
            missing.append(path)
    normal_image = any("/initramfs-0-rescue-" not in path for path in images)
    if report:
        report(persistent, "Effective and persistent modprobe settings block usb-storage."
               if persistent else "Expected active local and effective install/blacklist rules for usb-storage without conflicting settings.")
        report(future, "The persistent dracut configuration omits USB storage drivers from future boot images."
               if future else "An approved fix would configure future USB storage driver omission in " + USB_DRACUT_CONFIG + ".")
        report(not in_use, "No USB-backed mounted filesystems or swap were identified."
               if not in_use else "USB-backed storage is active: " + ", ".join(in_use))
        report(not loaded, "USB mass-storage drivers are not currently loaded."
               if not loaded else "USB mass-storage drivers are active (no live unload): " + ", ".join(loaded))
        report(normal_image and not missing, "No USB storage driver was found in the inspected initramfs images."
               if normal_image and not missing else "Review boot images {} before activation."
               .format(", ".join(missing) if missing else "(no normal initramfs found)"))
    return persistent, future, in_use, images, missing


def run_usb_storage(args, report):
    persistent, future, in_use, images, missing = usb_storage_check(report if args.mode == "check" else None)
    pending = not (persistent and future) or (args.usb_rebuild_initramfs and missing)
    if args.mode == "check":
        if not in_use and pending:
            usb_storage_preview(persistent, args.usb_rebuild_initramfs, report)
        return
    if pending:
        if in_use:
            report(False, "No changes made while USB-backed filesystems or swap are active: " + ", ".join(in_use))
            return
        if not args.approve:
            report(False, "USB storage changes require --approve after reviewing boot, recovery and iLO or other virtual media.")
            return
        for driver in ("usb-storage", "uas"):
            module = storage.run("modinfo", "-F", "filename", driver)
            if module.returncode == 0 and "builtin" in module.stdout.lower():
                report(False, "The running kernel builds in {}. Review kernel selection before making changes.".format(driver))
                return
        if args.usb_rebuild_initramfs and not any("/initramfs-0-rescue-" not in path for path in images):
            report(False, "Cannot verify a normal boot image before a requested initramfs rebuild.")
            return
        policy = {"backup": True, "dry_run": False, "usb_rebuild": bool(args.usb_rebuild_initramfs)}
        if persistent:
            _, backups, remaining, _, errors = storage.usb_images(policy)
            review = ["Review existing boot image " + path for path in remaining] + errors
        else:
            outcome = storage.disable_usb(policy)
            detail = outcome.get("detail", {})
            backups, review = detail.get("backups", []), detail.get("review", [])
        announce_backups(backups, report)
        for message in review:
            report(False, message)
    usb_storage_check(report)


def usb_storage_preview(persistent, rebuild, report):
    policy = {"backup": True, "dry_run": True, "usb_rebuild": bool(rebuild)}
    if persistent:
        _, _, remaining, images, errors = storage.usb_images(policy)
        review = errors + ["Existing image would remain for review: " + path for path in remaining]
    else:
        outcome = storage.disable_usb(policy)
        detail = outcome.get("detail", {})
        images, review = detail.get("rebuilt_images", []), detail.get("review", [])
        if outcome.get("changed"):
            path = "/etc/modprobe.d/blacklist.conf"
            if not os.path.lexists(path):
                path = "/etc/modprobe.d/90-rhel8-stig-usb-storage.conf"
            report(True, "An approved fix would stage the USB block in {} and configure future initramfs omission in {}."
                   .format(path, USB_DRACUT_CONFIG))
    if images:
        report(True, "An approved fix with --usb-rebuild-initramfs would attempt to rebuild: " + ", ".join(images))
    elif rebuild:
        report(False, "No initramfs image was identified as eligible for the requested rebuild.")
    for message in review:
        report(False, message)


def usbguard_check(report):
    module = LocalModule(True)
    if not desktop.installed(module, "usbguard"):
        if report:
            report(False, "USBGuard is absent. Document approved alternate protection or VM applicability, or install it from an approved source.")
        return False
    fragments = desktop.usbguard_sources()
    paths = [desktop.USB_POLICY] + fragments
    persistent = [line for path in paths if os.path.lexists(path)
                  for line in desktop.rule_lines(desktop.local_usbguard_config(path))]
    enabled = desktop.command(module, ["systemctl", "is-enabled", desktop.USB_SERVICE])[1].strip() == "enabled"
    active = desktop.command(module, ["systemctl", "is-active", "--quiet", desktop.USB_SERVICE])[0] == 0
    unit_rc, invocation, _ = desktop.command(module, ["systemctl", "show", "--property=ExecStart",
                                                        "--value", desktop.USB_SERVICE])
    standard = unit_rc == 0 and bool(re.search(r"\bargv\[\]=/usr/sbin/usbguard-daemon\s+[^;]*?\s-c\s+" +
                                                re.escape(desktop.USB_CONF) + r"(?=\s|;)", invocation))
    live = desktop.live_usbguard_rules(module) if active else None
    persistent_ok = desktop.restricted_usbguard_rules(persistent)
    if report:
        report(enabled and active, "USBGuard is active and persistently enabled."
               if enabled and active else "USBGuard is not both active and persistently enabled.")
        report(persistent_ok, "Persistent USBGuard policy is nonempty and configured to block unmatched devices."
               if persistent_ok else "Review the missing or overly broad persistent USBGuard policy.")
        report(standard, "The USBGuard service points at the checked daemon configuration."
               if standard else "Review the custom USBGuard service invocation before treating the persistent policy as effective.")
        report(bool(live), "USBGuard lists a live blocking policy; compare its exceptions with the site approval."
               if live else "USBGuard did not return a live blocking policy.")
    return bool(enabled and active and standard and persistent_ok and live)


def read_usbguard_policy(path):
    source = os.path.abspath(os.path.expanduser(path))
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
            raise ValueError("Supply a regular USBGuard policy file that is not writable by group or others.")
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("The reviewed USBGuard policy exceeds the 1 MiB input limit.")
    contents = raw.decode("utf-8")
    rules = desktop.rule_lines(contents)
    approvals = [line for line in rules if re.match(r"^allow(?:\s|$)", line)]
    specific = re.compile(r'^allow\s+(?:(?:id\s+)?[0-9a-fA-F]{4}:[0-9a-fA-F]{4}|hash\s+"[A-Za-z0-9+/=_-]+")(?=\s|$)')
    if (not desktop.restricted_usbguard_rules(rules) or not approvals
            or any(not specific.match(line) for line in approvals)):
        raise ValueError("Supply explicit USBGuard allow rules headed by a concrete device ID or device hash.")
    return contents


def run_usbguard(args, report):
    if args.mode == "check":
        usbguard_check(report)
        if args.usbguard_policy_file:
            policy = read_usbguard_policy(args.usbguard_policy_file)
            with tempfile.TemporaryDirectory(prefix="rhel8-stig-usbguard-") as directory:
                desktop.validate_usbguard_rules(LocalModule(True, directory), desktop.rule_lines(policy))
            report(True, "The supplied policy passed the vendor rule parser without being activated. An approved fix would "
                   "use it as {} for {}.".format(desktop.USB_POLICY, desktop.USB_SERVICE))
            fragments = desktop.usbguard_sources()
            if any(desktop.rule_lines(desktop.local_usbguard_config(path)) for path in fragments):
                report(False, "Existing USBGuard rule fragments must be reconciled at their source before replacing the main policy.")
        return
    if not args.usbguard_policy_file:
        if not usbguard_check(report):
            report(False, "USBGuard changes require an explicit --usbguard-policy-file; attached devices are never automatically approved.")
        return
    if not args.approve:
        report(False, "USBGuard changes require --approve after testing non-USB recovery and reviewing the host's allowed devices.")
        return
    policy = read_usbguard_policy(args.usbguard_policy_file)
    backups = []
    with tempfile.TemporaryDirectory(prefix="rhel8-stig-usbguard-") as directory:
        module = LocalModule(False, directory, usbguard_policy=policy, usbguard_activation_approved=True)
        try:
            outcome = desktop.usbguard(module, backups)
        finally:
            announce_backups(backups, report)
    if not outcome["result"].startswith("USBGuard is active and enabled with the approved policy."):
        report(False, outcome["result"])
        return
    usbguard_check(report)


def announce_backups(backups, report):
    for path in backups:
        report(True, "Created backup: {}".format(path))


HANDLERS = {
    "V-230279": run_kernel,
    "V-244528": run_gssapi,
    "V-230503": run_usb_storage,
    "V-230524": run_usbguard,
}


def run(rule, args, report):
    try:
        HANDLERS[rule](args, report)
    except (OSError, ValueError, subprocess.SubprocessError, network.ReviewRequired) as error:
        report(False, str(error))
