#!/usr/bin/python
# SPDX-License-Identifier: MIT
"""Persistent edits for the platform and audit controls in this playbook."""

import glob
import hashlib
import hmac
import ipaddress
import os
import re
import shlex
import stat
import subprocess
import tempfile

from ansible.module_utils.basic import AnsibleModule


def read(path, missing=False):
    if not os.path.lexists(path) and missing:
        return ""
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("Expected a regular file: " + path)
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as handle:
        return handle.read()


def command(module, argv):
    code, output, error = module.run_command(argv, environ_update={"LC_ALL": "C"})
    if code:
        raise ValueError("{} returned {}: {}".format(argv[0], code, error.strip() or output.strip()))
    return output


def active(module, name):
    return module.run_command(["systemctl", "is-active", "--quiet", name])[0] == 0


def write(module, path, content, mode, backups):
    existed = os.path.lexists(path)
    if existed and read(path) == content:
        return False
    if not module.check_mode:
        fd, temp = tempfile.mkstemp(prefix=".stig-", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as handle:
                handle.write(content)
                if not existed:
                    os.fchmod(handle.fileno(), mode)
            if existed and module.params["backup"]:
                backups.append(module.backup_local(path))
            module.atomic_move(temp, path)
            if not existed:
                os.chmod(path, mode)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)
    return True


def restore(module, path, old, existed):
    if existed:
        write_without_backup(module, path, old)
    else:
        os.unlink(path)


GRUB_USER_DIRS = ("/boot/grub2", "/boot/efi/EFI/redhat")
GRUB_HASH = re.compile(r"grub\.pbkdf2\.sha512\.([1-9][0-9]*)\.([0-9a-fA-F]+)\.([0-9a-fA-F]{128})")


def grub_password_hash(text):
    assignments = re.findall(r"(?m)^[ \t]*GRUB2_PASSWORD[ \t]*=[ \t]*([^\r\n]*?)[ \t]*\r?$", text)
    if len(assignments) != 1:
        return None
    match = GRUB_HASH.fullmatch(assignments[0])
    if match and len(match.group(2)) % 2 == 0:
        return match
    return None


def grub_user_config():
    # RHEL 8 uses either the unified configuration or a legacy EFI config.
    allowed = {os.path.join(directory, "grub.cfg") for directory in GRUB_USER_DIRS}
    active_config = os.path.realpath("/etc/grub2-efi.cfg")
    if active_config not in allowed or not os.path.isfile(active_config):
        return None
    content = read(active_config)
    if active_config.startswith(GRUB_USER_DIRS[1] + "/") and re.search(
            r"(?m)^\s*configfile\s+(?:\$prefix|\$\{prefix\})/grub\.cfg\s*$", content):
        if not re.search(r"(?m)^\s*set\s+prefix=\S*/grub2\s*$", content):
            return None
        active_config = os.path.join(GRUB_USER_DIRS[0], "grub.cfg")
        content = read(active_config, missing=True)
    if not re.search(r"(?m)^\s*source\s+['\"]?(?:\$prefix|\$\{prefix\})/user\.cfg['\"]?\s*$", content):
        return None
    return os.path.join(os.path.dirname(active_config), "user.cfg")


def generate_grub_password(tool, directory, password):
    # The RHEL wrapper uses stty. A private PTY works with non-interactive Ansible and disables echo.
    import termios

    master, slave = os.openpty()
    try:
        settings = termios.tcgetattr(slave)
        settings[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, settings)
        with subprocess.Popen([tool, "-o", directory], stdin=slave, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, env=dict(os.environ, LC_ALL="C")) as process:
            try:
                with os.fdopen(os.dup(master), "wb") as terminal:
                    terminal.write(password + b"\n" + password + b"\n")
                return process.wait(timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait()
                return 1
    finally:
        os.close(master)
        os.close(slave)


def grub_uefi_password(module, backups):
    if not os.path.isdir("/sys/firmware/efi"):
        return False, ("Not applicable to the detected BIOS boot.", False)
    path = grub_user_config()
    if not path:
        return False, ("Review the active UEFI GRUB configuration and confirm it sources user.cfg.", False)
    if os.path.lexists(path):
        metadata = os.lstat(path)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_uid != 0:
            return False, ("Review the linked or non-root-owned GRUB user.cfg before managing it.", False)
        if stat.S_IMODE(metadata.st_mode) & 0o177:
            return False, ("Review permissions on GRUB user.cfg before deploying or validating its password.", False)
        if grub_password_hash(read(path)):
            return False, ("Verified the active UEFI GRUB configuration loads a valid PBKDF2 password entry.", False)
    password = module.params["grub_password"]
    if not module.params["grub_password_reviewed"] or not password:
        return False, ("Review: approve boot-console recovery and supply the GRUB password through Ansible Vault.", False)
    password_bytes = password.encode("utf-8")
    if not password.isprintable() or len(password_bytes) > 4095:
        return False, ("Review: grub2-setpassword requires a printable password that fits on one terminal line.", False)
    tool = module.get_bin_path("grub2-setpassword")
    if not tool:
        return False, ("Review: the vendor grub2-setpassword utility is unavailable.", False)
    if module.check_mode:
        return True, ("Would generate a UEFI GRUB password entry with grub2-setpassword.", False)
    with tempfile.TemporaryDirectory(prefix="rhel8-stig-grub-") as directory:
        try:
            result = generate_grub_password(tool, directory, password_bytes)
        except OSError:
            return False, ("Review: could not open a private terminal for grub2-setpassword.", False)
        generated = read(os.path.join(directory, "user.cfg"), missing=True)
        match = grub_password_hash(generated)
        if result or not match or generated.strip() != "GRUB2_PASSWORD=" + match.group(0) or int(match.group(1)) > 10000000:
            return False, ("Review: grub2-setpassword did not produce a usable staged password file.", False)
        # Check the vendor utility consumed the supplied password unchanged before writing to /boot.
        digest = hashlib.pbkdf2_hmac("sha512", password_bytes, bytes.fromhex(match.group(2)),
                                    int(match.group(1)))
        if not hmac.compare_digest(digest, bytes.fromhex(match.group(3))):
            return False, ("Review: the vendor utility did not preserve the supplied password exactly.", False)
        changed = write(module, path, generated, 0o600, backups)
    return changed, ("UEFI GRUB password entry installed. Verify boot edit and maintenance access at the console.", False)


def write_without_backup(module, path, old):
    backup = module.params["backup"]
    try:
        module.params["backup"] = False
        write(module, path, old, 0o640, [])
    finally:
        module.params["backup"] = backup


def update_setting(text, setting, replacement, section=None, accept=None):
    """Put one effective setting beneath the original line and retain commented history."""
    lines = text.splitlines()
    pattern = re.compile(r"^\s*" + setting)
    section_pattern = re.compile(r"^\s*\[([^\]]+)\]\s*(?:[#;].*)?$")
    if section is None:
        start, end = 0, len(lines)
    else:
        sections = [(i, section_pattern.match(line)) for i, line in enumerate(lines)]
        sections = [(i, match.group(1)) for i, match in sections if match]
        matching = [(pos, i) for pos, (i, name) in enumerate(sections) if name == section]
        if len(matching) > 1:
            raise ValueError("Duplicate section [{}]; review by hand".format(section))
        if not matching:
            return text.rstrip("\r\n") + ("\n\n" if text else "") + "[{}]\n{}\n".format(section, replacement)
        pos, header = matching[0]
        start = header + 1
        end = sections[pos + 1][0] if pos + 1 < len(sections) else len(lines)
    matches = [i for i in range(start, end) if pattern.match(lines[i])]
    acceptable = [i for i in matches if (accept or (lambda line: line.strip() == replacement))(lines[i])]
    if len(matches) == 1 and acceptable:
        return text
    keep = acceptable[-1] if acceptable else None
    for index in matches:
        if index != keep:
            lines[index] = "# " + lines[index]
    if keep is None:
        insertion = matches[0] + 1 if matches else start
        lines.insert(insertion, replacement)
    newline = "\r\n" if "\r\n" in text else "\n"
    return newline.join(lines) + newline


def shadow(module, backups):
    path = "/etc/login.defs"
    old = read(path)
    rounds_expression = r"SHA_CRYPT_MIN_ROUNDS\s+(\d+)\s*(?:#.*)?$"
    parsed = re.findall(r"^\s*" + rounds_expression, old, re.M)

    def acceptable(line):
        value = re.match(r"\s*" + rounds_expression, line)
        return bool(value and int(value.group(1)) >= 100000)

    rounds = max([100000] + [int(value) for value in parsed])
    content = update_setting(old, r"SHA_CRYPT_MIN_ROUNDS\b", "SHA_CRYPT_MIN_ROUNDS " + str(rounds),
                             accept=lambda line: acceptable(line) and int(re.match(r"\s*" + rounds_expression, line).group(1)) == rounds)
    maximum = re.findall(r"^[ \t]*SHA_CRYPT_MAX_ROUNDS[ \t]+(\d+)", content, re.M)
    if maximum and min(int(value) for value in maximum) < rounds:
        ceiling = max([rounds] + [int(value) for value in maximum])
        content = update_setting(content, r"SHA_CRYPT_MAX_ROUNDS\b", "SHA_CRYPT_MAX_ROUNDS " + str(ceiling))
    return write(module, path, content, 0o644, backups), (
        "Shadow hash minimum configured. Existing password hashes are unchanged.", False)


def repositories(module, backups):
    paths = module.params["repo_files"]
    if not paths:
        return False, ("Needs reviewed stig_repo_files. Set gpgcheck at the source for RHSM/Satellite-generated repos.", False)
    for path in paths:
        if (os.path.dirname(path) != "/etc/yum.repos.d" or not path.endswith(".repo")
                or os.path.basename(path) == "redhat.repo"):
            raise ValueError("Use reviewed local /etc/yum.repos.d/*.repo files and manage redhat.repo at its source")
    prepared = {}
    for path in sorted(set(paths)):
        old = read(path)
        sections = re.findall(r"^\s*\[([^\]]+)\][ \t]*(?:[#;].*)?$", old, re.M)
        if not sections or "main" in sections:
            raise ValueError("Expected one or more repository sections in " + path)
        content = old
        for section in sections:
            content = update_setting(content, r"gpgcheck\s*=", "gpgcheck=1", section,
                                     lambda line: re.fullmatch(r"\s*gpgcheck\s*=\s*1\s*", line) is not None)
        prepared[path] = content
    changed = [write(module, path, content, 0o644, backups) for path, content in prepared.items()]
    other = sorted(set(glob.glob("/etc/yum.repos.d/*.repo")) - set(paths))
    return any(changed), ("Signature checks configured for reviewed repository files. Verify approved signing keys and any remaining source-managed or unselected repositories: "
                          + ", ".join(other or ["none in the standard directory"]), False)


def gdm(module, backups):
    path = "/etc/gdm/custom.conf"
    if module.run_command(["rpm", "-q", "gdm"])[0]:
        return False, ("GDM absent. Confirm applicability if another graphical display manager is in use.", False)
    old = read(path, missing=True)
    content = update_setting(old, r"AutomaticLoginEnable\s*=", "AutomaticLoginEnable=false", "daemon")
    if re.search(r"^\s*TimedLoginEnable\s*=", content, re.M):
        content = update_setting(content, r"TimedLoginEnable\s*=", "TimedLoginEnable=false", "daemon")
    return write(module, path, content, 0o644, backups), (
        "GDM automatic login disabled in persistent configuration. Apply at the next GDM start if already running.", False)


def cad(module, backups):
    if module.run_command(["rpm", "-q", "gnome-shell"])[0] or module.params["architecture"] != "x86_64":
        return False, ("Not applicable to the detected headless or non-x86 host. Review any non-GNOME desktop separately.", False)
    if not module.get_bin_path("dconf"):
        return False, ("Needs dconf and a site profile that loads system-db:local.", False)
    profile_path = "/etc/dconf/profile/user"
    profile = (read(os.path.realpath(profile_path), missing=True)
               or read(os.path.realpath("/usr/share/dconf/profile/user"), missing=True))
    if os.path.lexists(profile_path) and not profile:
        return False, ("An existing dconf user profile is empty or its link is broken. Review its source.", False)
    profile_databases = [line.strip() for line in profile.splitlines()
                         if line.strip() and not line.lstrip().startswith("#")]
    if profile and profile_databases[:2] != ["user-db:user", "system-db:local"]:
        return False, ("Existing dconf profile does not load system-db:local. Review its database precedence.", False)
    base = "/etc/dconf/db/local.d"
    key_section = "org/gnome/settings-daemon/plugins/media-keys"
    target = base + "/00-disable-CAD"
    lock_dir = base + "/locks"
    lock_file = lock_dir + "/00-stig-disable-cad"
    key = "/" + key_section + "/logout"
    for path in glob.glob(base + "/*"):
        if path <= target or not os.path.isfile(path):
            continue
        current = re.search(r"^\[" + re.escape(key_section) + r"\][^\n]*\n([^\[]*)", read(path), re.M)
        if current and any(value.strip() != "''" for value in re.findall(
                r"^[ \t]*logout[ \t]*=(.*)$", current.group(1), re.M)):
            return False, ("Later dconf source may override logout: " + path, False)
    changed = False
    if not profile:
        if not module.check_mode:
            os.makedirs(os.path.dirname(profile_path), mode=0o755, exist_ok=True)
        changed = write(module, profile_path, "user-db:user\nsystem-db:local\n", 0o644, backups)
    if not module.check_mode:
        os.makedirs(lock_dir, mode=0o755, exist_ok=True)
    old = read(target, missing=True)
    changed = write(module, target, update_setting(old, r"logout\s*=", "logout=''", key_section), 0o644, backups) or changed
    old_lock = read(lock_file, missing=True)
    if key not in old_lock.splitlines():
        changed = write(module, lock_file, old_lock.rstrip("\n") + ("\n" if old_lock else "") + key + "\n",
                        0o644, backups) or changed
    if not os.path.isfile("/etc/dconf/db/local"):
        changed = True
    return changed, ("GNOME logout binding disabled and locked. Verify on a new desktop login after dconf update.", False)


def logind(module, backups):
    if module.params["cloud_exception"]:
        return False, ("Documented cloud exception selected. Retain SSH ClientAliveInterval evidence.", False)
    if tuple(int(p) for p in module.params["version"].split(".")[:2]) < (8, 7):
        return False, ("Not applicable below RHEL 8.7.", False)
    # systemd resolves same-named drop-ins by directory priority, then sorts by basename.
    dropins = {}
    for base in ("/usr/lib", "/usr/local/lib", "/run", "/etc"):
        for path in glob.glob(base + "/systemd/logind.conf.d/*.conf"):
            dropins[os.path.basename(path)] = path
    for path in dropins.values():
        resolved = os.path.realpath(path)
        if resolved == "/dev/null":
            continue
        settings = re.findall(r"^[ \t]*StopIdleSessionSec[ \t]*=(.*)$", read(resolved), re.M)
        if any(value.strip() != "600" for value in settings):
            return False, ("A logind drop-in may override 600 seconds: " + path, False)
    path = "/etc/systemd/logind.conf"
    old = read(path, missing=True)
    changed = write(module, path, update_setting(old, r"StopIdleSessionSec\s*=", "StopIdleSessionSec=600", "Login"),
                    0o644, backups)
    return changed, ("logind configured for 600 seconds. Service restart applies it.", False)


def tmout(module, backups):
    path = "/etc/profile.d/tmout.sh"
    # Shell initialization is code, so flag possible conflicts rather than rewriting other scripts.
    for other in ["/etc/profile", "/etc/bashrc"] + sorted(glob.glob("/etc/profile.d/*.sh")):
        if other != path and os.path.exists(other):
            shell_text = read(os.path.realpath(other))
            if any(re.search(r"(?i)\b(?:TMOUT\s*=|unset\s+TMOUT\b)", line)
                   for line in shell_text.splitlines() if not line.lstrip().startswith("#")):
                return False, ("Existing TMOUT logic needs reconciliation: " + other, False)
    old = read(path, missing=True)
    managed = """# Interactive Bash sessions only.
if [ -n "${BASH_VERSION:-}" ]; then
    case $- in
        *i*) declare -xr TMOUT=600 ;;
    esac
fi
"""
    if old.endswith(managed) and all(not line.strip() or line.lstrip().startswith("#")
                                     for line in old[:-len(managed)].splitlines()):
        return False, ("Interactive Bash timeout already configured. New sessions inherit it.", False)
    settings = r"(?:(?:declare|typeset)(?:\s+-\w+)*\s+|(?:export|readonly)\s+)?TMOUT\s*="
    assignments = [line for line in old.splitlines() if re.match(r"^\s*" + settings, line)]
    if len(assignments) > 1 or (assignments and not re.fullmatch(r"\s*" + settings + r"\s*\d+\s*(?:#.*)?",
                                                               assignments[0])):
        return False, ("Review compound or repeated TMOUT logic in " + path, False)
    if assignments and assignments[0] != assignments[0].lstrip():
        return False, ("Review scoped TMOUT logic in " + path, False)
    if any(line.strip() and not line.lstrip().startswith("#") and line not in assignments
           for line in old.splitlines()):
        return False, ("Review additional shell logic in " + path, False)
    current = re.search(r"TMOUT\s*=\s*(\d+)", assignments[0]) if assignments else None
    seconds = min(int(current.group(1)), 600) if current and int(current.group(1)) > 0 else 600
    value = "declare -xr TMOUT=" + str(seconds)
    if assignments and assignments[0].strip() != value:
        content = re.sub(r"^" + re.escape(assignments[0]) + r"$", lambda match: "# " + match.group() + "\n" + value,
                         old, count=1, flags=re.M)
    elif not assignments:
        content = (old.rstrip("\n") + "\n\n" if old else "#!/bin/bash\n\n") + managed
    else:
        content = old
    return write(module, path, content, 0o644, backups), (
        "Interactive Bash timeout configured. Existing sessions and other shells need separate verification.", False)


def kernel(module, backups):
    path = "/etc/default/grub"
    old = read(path)
    if not re.search(r"^\s*GRUB_ENABLE_BLSCFG\s*=\s*[\"']?true[\"']?\s*$", old, re.M):
        return False, ("Needs review of the site's non-BLS boot configuration and recovery path.", False)
    matches = re.findall(r"^[ \t]*GRUB_CMDLINE_LINUX[ \t]*=[ \t]*([^\r\n]+)", old, re.M)
    if len(matches) != 1 or not re.fullmatch(r'''(["'])([^"'\\$\x60]*)\1\s*''', matches[0]):
        return False, ("GRUB command line is not a single literal quoted assignment; review it manually.", False)
    args = re.fullmatch(r'''(["'])([^"'\\$\x60]*)\1\s*''', matches[0]).group(2)
    entries = command(module, ["grubby", "--info=ALL"])
    boot_args = re.findall(r'^args="(.*)"$', entries, re.M)
    if not boot_args:
        raise ValueError("Cannot identify boot entry arguments with grubby")
    configured = lambda line: [a for a in shlex.split(line) if a.split("=")[0] == "init_on_free"] == ["init_on_free=1"]
    if not configured(args):
        updated = re.sub(r"(?<!\S)init_on_free(?:=\S*)?(?:[ \t]+|$)", "", args).strip()
        replacement = 'GRUB_CMDLINE_LINUX="' + (updated + " " if updated else "") + 'init_on_free=1"'
        new = update_setting(old, r"GRUB_CMDLINE_LINUX\s*=", replacement)
    else:
        new = old
    update_entries = not all(configured(line) for line in boot_args)
    if update_entries and not module.check_mode:
        if module.params["backup"]:
            paths = glob.glob("/boot/loader/entries/*.conf") + glob.glob("/boot/grub2/grubenv")
            for boot_path in sorted({os.path.realpath(path) for path in paths if os.path.exists(path)}):
                if stat.S_ISREG(os.lstat(boot_path).st_mode):
                    # Keep copies outside the BLS entry directory.
                    safe_dir = "/var/backups/rhel8-stig/boot"
                    os.makedirs(safe_dir, mode=0o700, exist_ok=True)
                    fd, name = tempfile.mkstemp(prefix=os.path.basename(boot_path) + ".", dir=safe_dir)
                    with os.fdopen(fd, "wb") as target, open(boot_path, "rb") as source:
                        target.write(source.read())
                    backups.append(name)
        command(module, ["grubby", "--update-kernel=ALL", "--args=init_on_free=1"])
        verified = re.findall(r'^args="(.*)"$', command(module, ["grubby", "--info=ALL"]), re.M)
        if len(verified) != len(boot_args) or not all(configured(line) for line in verified):
            raise ValueError("Unable to verify init_on_free=1 across boot entries. Check grubby output and boot backups.")
    changed = write(module, path, new, 0o644, backups) or update_entries
    pending = not configured(read("/proc/cmdline").strip())
    return changed, ("Boot defaults and BLS entries configured. " + ("Reboot pending." if pending else "Running kernel verified."), pending)


CRON_WATCHES = ("/etc/cron.d", "/var/spool/cron")
USERADD_RULE = "-a always,exit -F path=/usr/sbin/useradd -F perm=x -F auid>=1000 -F auid!=unset -k privileged-useradd"


def cron_match(line, path):
    rule = line.split()
    if len(rule) != 6 or rule[0] != "-w" or rule[1].rstrip("/") != path:
        return False
    fields = dict(zip(rule[2::2], rule[3::2]))
    return set(fields.get("-p", "")) == {"w", "a"} and fields.get("-k") == "cronjobs"


def useradd_match(line):
    rule = line.replace("auid!=-1", "auid!=unset").replace("auid!=4294967295", "auid!=unset")
    fields = rule.split()
    if len(fields) != 12:
        return False
    rule_fields = set(zip(fields[::2], fields[1::2]))
    expected = USERADD_RULE.split()
    return rule_fields == set(zip(expected[::2], expected[1::2]))


def audit(module, backups, changed_rules=None):
    cron = module.params["audit_cron"]
    useradd = module.params["audit_useradd"]
    target = "/etc/audit/rules.d/58-stig-execution.rules"
    expected = []
    statuses = {}
    if cron:
        if all(os.path.isdir(path) for path in CRON_WATCHES):
            for path in CRON_WATCHES:
                expected.append(("V-274877", "-w {}/ -p wa -k cronjobs".format(path),
                                 lambda line, watch=path: cron_match(line, watch)))
        else:
            statuses["V-274877"] = "One or both cron directories are absent; verify the cron service and applicability."
    if useradd:
        if os.path.isfile("/usr/sbin/useradd"):
            expected.append(("V-288831", USERADD_RULE, useradd_match))
        else:
            statuses["V-288831"] = "The useradd executable is absent; verify shadow-utils and applicability."
    auditctl = module.get_bin_path("auditctl")
    augenrules = module.get_bin_path("augenrules")
    if expected and (not auditctl or not augenrules or not active(module, "auditd.service")):
        for control, _, _ in expected:
            statuses[control] = "Needs an installed, running auditd and augenrules-managed policy."
        expected = []
    if not expected:
        return False, (statuses, False)
    unit = command(module, ["systemctl", "cat", "auditd.service"])
    if not re.search(r"^ExecStartPost\s*=.*\baugenrules\s+--load\b", unit, re.M):
        for control, _, _ in expected:
            statuses[control] = "auditd does not advertise augenrules on startup; configure the authoritative audit rules source."
        return False, (statuses, False)
    files = sorted(glob.glob("/etc/audit/rules.d/*.rules"))
    persistent = [line for path in files for line in read(path).splitlines()]
    missing = [(rule, line) for rule, line, match in expected if not any(match(config) for config in persistent)]
    runtime = command(module, [auditctl, "-l"]).splitlines()
    missing_live = [(rule, match) for rule, _, match in expected if not any(match(line) for line in runtime)]
    kernel_status = command(module, [auditctl, "-s"])
    if re.search(r"^enabled\s+0\s*$", kernel_status, re.M):
        for control, _, _ in expected:
            statuses[control] = "Kernel auditing is disabled. Review the boot and audit policy before applying rules."
        return False, (statuses, False)
    immutable = bool(re.search(r"^enabled\s+2\s*$", kernel_status, re.M))

    staged_rules = set()
    if missing:
        old = read(target, missing=True)
        new_lines = [line for _, line in missing]
        content = old.rstrip("\r\n") + ("\n" if old else "") + "\n".join(new_lines) + "\n"
        if write(module, target, content, 0o600, backups):
            staged_rules = {rule for rule, _ in missing}
            if not module.check_mode:
                persistent.extend(new_lines)
    activated_rules = set()
    if not immutable and (staged_rules or missing_live):
        if not module.check_mode:
            command(module, [augenrules, "--load"])
            runtime = command(module, [auditctl, "-l"]).splitlines()
        # Attribute runtime changes only to directives missing before the reload.
        activated_rules = {rule for rule, match in missing_live
                           if module.check_mode or any(match(line) for line in runtime)}

    pending = False
    for control in {rule for rule, _, _ in expected}:
        checks = [match for rule, _, match in expected if rule == control]
        live = all(any(match(line) for line in runtime) for match in checks)
        staged = all(any(match(line) for line in persistent) for match in checks)
        if live and staged:
            statuses[control] = "Persistent and loaded audit rules verified."
        elif immutable:
            pending = pending or not live
            if module.check_mode and control in staged_rules:
                statuses[control] = "Would stage missing persistent audit rules."
            else:
                statuses[control] = "Persistent audit rules are staged."
            if not live:
                statuses[control] += " Immutable audit policy requires a reboot."
        elif module.check_mode:
            if control in staged_rules and control in activated_rules:
                statuses[control] = "Would stage persistent audit rules and load the missing live rules."
            elif control in staged_rules:
                statuses[control] = "Would stage missing persistent audit rules. Running rules are already verified."
            else:
                statuses[control] = "Would load missing live audit rules from persistent policy."
        else:
            statuses[control] = "Persistent rule exists but kernel output did not verify it. Review audit rule ordering and exclusions."
    changes = staged_rules | activated_rules
    if changed_rules is not None:
        changed_rules.extend(sorted(changes))
    return bool(changes), (statuses, pending)


def audit_modes(module, backups):
    paths = ["/etc/audit/audit.rules", "/etc/audit/auditd.conf"]
    paths += sorted(glob.glob("/etc/audit/rules.d/*.rules"))
    missing = []
    changed = False
    for path in paths:
        if not os.path.lexists(path) or not stat.S_ISREG(os.lstat(path).st_mode):
            missing.append(path)
            continue
        current = stat.S_IMODE(os.lstat(path).st_mode)
        target = current & 0o600
        if target != current:
            if not module.check_mode:
                os.chmod(path, target)
            changed = True
    summary = "Existing regular audit configuration files restricted to mode 0600 or less."
    if missing:
        summary += " Missing or non-regular paths require review: " + ", ".join(missing)
    return changed, (summary, False)


def audit_forwarding(module, backups):
    host = module.params["collector"]
    port = module.params["collector_port"]
    source = module.params["audit_log_path"]
    target = "/etc/rsyslog.d/61-stig-audit-forward.conf"
    if not host or not module.params["plain_tcp_approved"]:
        return False, ("Needs an approved remote collector and transport. Use an existing TLS audit pipeline or explicitly approve protected plaintext TCP.", False)
    try:
        host_ip = ipaddress.ip_address(host)
        if "%" in host or host_ip.is_loopback or host_ip.is_unspecified or host_ip.is_multicast:
            raise ValueError("collector must be a remote unicast IP or DNS name")
    except ValueError:
        labels = host.rstrip(".").split(".")
        if (len(host) > 253 or re.fullmatch(r"[\d.]+", host)
                or host.rstrip(".").lower() in {"localhost", "localhost.localdomain"}
                or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) for label in labels)):
            raise ValueError("Use a remote unicast IP address or DNS name for the collector")
    if not 1 <= port <= 65535:
        raise ValueError("collector_port must be between 1 and 65535")
    if not re.fullmatch(r"/(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*/)*[a-zA-Z0-9_][a-zA-Z0-9_.-]*", source):
        raise ValueError("Use a literal absolute audit log path")
    if not os.path.isfile(source):
        return False, ("Audit log file is missing; verify auditd log_file and your approved path.", False)
    for path in ("/etc/audit/plugins.d/au-remote.conf", "/etc/audisp/plugins.d/au-remote.conf"):
        if os.path.isfile(path) and re.search(r"^[ \t]*active[ \t]*=[ \t]*yes\b", read(path), re.I | re.M):
            return False, ("An active remote audit plugin was found. Verify the existing collector and avoid duplicate forwarding.", False)
    main = "/etc/rsyslog.conf"
    executable = module.get_bin_path("rsyslogd")
    if not executable or not os.path.isfile(main) or not active(module, "rsyslog.service"):
        return False, ("Needs installed and active rsyslog. Existing audit forwarding should be validated first.", False)
    main_text = read(main)
    includes = [line for line in main_text.splitlines() if not line.lstrip().startswith("#")]
    if not any("/etc/rsyslog.d/*.conf" in line for line in includes):
        return False, ("The standard rsyslog drop-in path is not referenced; check the active rsyslog include layout.", False)
    other = "\n".join(read(path) for path in [main] + sorted(glob.glob("/etc/rsyslog.d/*.conf"))
                      if path != target)
    existing = "\n".join(line for line in other.splitlines() if not line.lstrip().startswith("#"))
    if source in existing:
        return False, ("An existing rsyslog input references the audit log. Verify its remote destination and delivery.", False)
    if not re.search(r"(?:\bworkDirectory\s*=|\$WorkDirectory\s+)", existing, re.I):
        return False, ("Configure a writable rsyslog work directory for state and retry queues.", False)
    have_imfile = re.search(r"(?:load\s*=\s*[\"']imfile[\"']|\$ModLoad\s+imfile\b)", existing, re.I)
    content = "# Managed by the RHEL 8 STIG remediation playbook.\n"
    if not have_imfile:
        content += 'module(load="imfile")\n'
    content += '''ruleset(name="stig_audit_forward") {{
    action(type="omfwd" target="{host}" port="{port}" protocol="tcp"
           queue.type="LinkedList" queue.filename="stig-audit-forward"
           queue.maxDiskSpace="512m" queue.saveOnShutdown="on"
           action.resumeRetryCount="-1")
}}
input(type="imfile" File="{source}" Tag="stig-audit:"
      PersistStateInterval="100" ruleset="stig_audit_forward")
'''.format(host=host, port=port, source=source)
    existed = os.path.lexists(target)
    old = read(target, missing=True)
    if existed and not old.startswith("# Managed by the RHEL 8 STIG remediation playbook."):
        return False, ("The intended rsyslog drop-in is already used by site configuration.", False)
    changed = write(module, target, content, 0o640, backups)
    if changed and not module.check_mode:
        restart_attempted = False
        try:
            command(module, [executable, "-N1", "-f", main])
            restart_attempted = True
            command(module, ["systemctl", "restart", "rsyslog.service"])
            if not active(module, "rsyslog.service"):
                raise ValueError("rsyslog did not remain active")
        except ValueError:
            restore(module, target, old, existed)
            if restart_attempted:
                command(module, ["systemctl", "restart", "rsyslog.service"])
            raise
    return changed, ("Audit file forwarding configured. Verify SELinux access, network delivery, rotation and a matching event at the collector.", False)


def fapolicyd_boot_state(module, service):
    _, state, _ = module.run_command(["systemctl", "is-enabled", service], environ_update={"LC_ALL": "C"})
    return state.strip()


def fapolicyd_activation_detail(module, service, failure):
    """Keep the initiating failure and its journal lines before attempting recovery."""
    detail = [str(failure)]
    _, output, error = module.run_command(
        ["systemctl", "status", "--no-pager", "--full", "--lines=0", service],
        environ_update={"LC_ALL": "C"},
    )
    status = (output or error).strip()
    if status:
        detail.append("Unit status:\n" + status[:1600])
    journal = module.get_bin_path("journalctl")
    if journal:
        code, output, _ = module.run_command(
            [journal, "--boot", "--unit", service, "--lines=20", "--no-pager", "--output=cat"],
            environ_update={"LC_ALL": "C"},
        )
        if not code and output.strip():
            detail.append("Recent service journal:\n" + output.strip()[-3600:])
    return "\n".join(detail)


def fapolicyd_enable_service(module, cli, service, running, boot_state, permissive):
    if running and boot_state == "enabled":
        return False, "fapolicyd is enabled and active."
    if boot_state not in ("enabled", "enabled-runtime", "disabled"):
        return False, "Review fapolicyd unit enablement before activation: {}.".format(boot_state or "unknown")
    if not running and not permissive:
        return False, "Stage permissive = 1 before starting an inactive daemon, then exercise representative workloads."
    try:
        command(module, [cli, "--check-config"])
    except ValueError as failure:
        return False, "Review required. fapolicyd configuration preflight failed: {}".format(failure)
    if module.check_mode:
        return True, "Would ensure fapolicyd is running and enabled at boot."

    enable_attempted = False
    try:
        if not running:
            command(module, ["systemctl", "start", service])
            if not active(module, service):
                raise ValueError("fapolicyd did not remain active after startup")
        if boot_state != "enabled":
            enable_attempted = True
            command(module, ["systemctl", "enable", service])
            if fapolicyd_boot_state(module, service) != "enabled":
                raise ValueError("Persistent fapolicyd enablement could not be verified")
    except (ValueError, OSError) as failure:
        detail = fapolicyd_activation_detail(module, service, failure)
        recovery_errors = []
        if enable_attempted:
            try:
                if fapolicyd_boot_state(module, service) != boot_state:
                    command(module, ["systemctl", "disable", service])
                    if boot_state == "enabled-runtime":
                        command(module, ["systemctl", "--runtime", "enable", service])
                    if fapolicyd_boot_state(module, service) != boot_state:
                        raise ValueError("Original fapolicyd boot enablement could not be restored")
            except (ValueError, OSError) as recovery:
                recovery_errors.append(str(recovery))
        if not running and active(module, service):
            try:
                command(module, ["systemctl", "stop", service])
                if active(module, service):
                    raise ValueError("fapolicyd is still active after rollback")
            except (ValueError, OSError) as recovery:
                recovery_errors.append(str(recovery))
        if recovery_errors:
            raise ValueError("{}\nfapolicyd rollback failed: {}".format(detail, "; ".join(recovery_errors))) from failure
        return False, "Review required. fapolicyd service activation failed.\n" + detail
    return True, "fapolicyd is active and persistently enabled."


def fapolicyd_enforce_policy(module, cli, service, config, old, backups):
    content = update_setting(old, r"permissive\s*=", "permissive = 0")
    changed = write(module, config, content, 0o640, backups)
    if module.check_mode:
        return changed, "Would ensure the persistent enforcing configuration. Verify approved workload executions."
    if not changed:
        return False, "fapolicyd is active with an enforcing configuration on disk. Verify live policy and approved workloads."

    restart_attempted = False
    try:
        command(module, [cli, "--check-config"])
        restart_attempted = True
        command(module, ["systemctl", "restart", service])
        if not active(module, service):
            raise ValueError("fapolicyd did not remain active after restarting with the enforcing configuration")
    except (OSError, ValueError) as failure:
        detail = fapolicyd_activation_detail(module, service, failure) if restart_attempted else str(failure)
        try:
            restore(module, config, old, True)
            if restart_attempted:
                command(module, ["systemctl", "restart", service])
                if not active(module, service):
                    raise ValueError("fapolicyd did not stay active after restoring the previous policy")
        except (OSError, ValueError) as recovery:
            raise ValueError("{}\nfapolicyd rollback failed: {}".format(detail, recovery)) from failure
        return False, "Review required. The enforcing change was rolled back.\n" + detail
    return True, "fapolicyd restarted with the enforcing configuration. Verify approved workload executions."


def fapolicyd(module, backups, changed_rules=None):
    enable = module.params["enable_fapolicyd"]
    enforce = module.params["enforce_fapolicyd"]
    reviewed = module.params["fapolicyd_reviewed"]
    results = {}
    config = "/etc/fapolicyd/fapolicyd.conf"
    cli = module.get_bin_path("fapolicyd-cli")
    if not cli or not os.path.isfile(config):
        message = "Package absent. Install fapolicyd from an approved RHEL repository and stage the site policy."
        if enable:
            results["V-244545"] = message
        if enforce:
            results["V-244546"] = message
        return False, (results, False)
    old = read(config)
    values = re.findall(r"^[ \t]*permissive[ \t]*=[ \t]*([01])[ \t]*(?:#.*)?$", old, re.M)
    permissive = values == ["1"]
    service = "fapolicyd.service"
    running = active(module, service)
    boot_state = fapolicyd_boot_state(module, service)
    changes = []
    if enforce:
        compiled = "/etc/fapolicyd/compiled.rules"
        rules = [line.strip() for line in read(compiled, missing=True).splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        final_deny = bool(rules and re.fullmatch(r"deny(?:_audit|_log|_syslog)?\s+perm=any\s+all\s*:\s*all", rules[-1]))
        early_allow = any(re.fullmatch(r"allow(?:_audit|_log|_syslog)?\s+perm=any\s+all\s*:\s*all", rule)
                          for rule in rules[:-1])
        if not reviewed:
            results["V-244546"] = "Review and test the compiled application allowlist and Ansible in permissive mode first."
        elif not final_deny or early_allow:
            results["V-244546"] = "Requires a reviewed compiled policy with a final deny-all rule and no unconditional allow-all."
        elif not running:
            results["V-244546"] = "Start fapolicyd with its reviewed permissive configuration, test the host, then enable enforcement."
        elif boot_state in ("masked", "masked-runtime"):
            results["V-244546"] = "Review the masked fapolicyd unit before changing the running policy."
        else:
            # Read-only validation on versions with compiled.rules and fagenrules.
            fagenrules = module.get_bin_path("fagenrules")
            if not fagenrules:
                results["V-244546"] = "fagenrules is unavailable. Verify the authoritative fapolicyd policy."
            else:
                code, output, error = module.run_command([fagenrules, "--check"], environ_update={"LC_ALL": "C"})
                if code or not re.search(r"no change", output + error, re.I):
                    details = (error or output).strip()
                    results["V-244546"] = ("Compiled rules could not be confirmed current. Review the fapolicyd rule sources."
                                           + ("\n" + details[:1000] if details else ""))
                else:
                    enforcement_changed, results["V-244546"] = fapolicyd_enforce_policy(
                        module, cli, service, config, old, backups)
                    if enforcement_changed:
                        changes.append("V-244546")
    if enable:
        enablement_changed, results["V-244545"] = fapolicyd_enable_service(
            module, cli, service, running, boot_state, permissive)
        if enablement_changed:
            changes.append("V-244545")
    if changed_rules is not None:
        changed_rules.extend(sorted(changes))
    return bool(changes), (results, False)


def main():
    actions = {
        "shadow": shadow, "repositories": repositories, "gdm": gdm, "cad": cad,
        "logind": logind, "tmout": tmout, "kernel": kernel, "audit": audit,
        "audit_modes": audit_modes, "audit_forwarding": audit_forwarding, "fapolicyd": fapolicyd,
        "grub_uefi_password": grub_uefi_password,
    }
    module = AnsibleModule(
        argument_spec={
            "action": {"type": "str", "choices": list(actions), "required": True},
            "backup": {"type": "bool", "default": True},
            "version": {"type": "str", "default": "8.0"},
            "architecture": {"type": "str", "default": ""},
            "repo_files": {"type": "list", "elements": "str", "default": []},
            "cloud_exception": {"type": "bool", "default": False},
            "audit_cron": {"type": "bool", "default": False},
            "audit_useradd": {"type": "bool", "default": False},
            "collector": {"type": "str", "default": ""},
            "collector_port": {"type": "int", "default": 514},
            "plain_tcp_approved": {"type": "bool", "default": False},
            "audit_log_path": {"type": "path", "default": "/var/log/audit/audit.log"},
            "enable_fapolicyd": {"type": "bool", "default": False},
            "enforce_fapolicyd": {"type": "bool", "default": False},
            "fapolicyd_reviewed": {"type": "bool", "default": False},
            "grub_password_reviewed": {"type": "bool", "default": False},
            "grub_password": {"type": "str", "default": "", "no_log": True},
        },
        supports_check_mode=True,
    )
    backups = []
    action = module.params["action"]
    evidence = {"changed_rules": []} if action in ("audit", "fapolicyd") else {}
    try:
        changed, (result, pending) = actions[action](module, backups, **evidence)
    except (OSError, ValueError) as error:
        module.fail_json(msg=str(error), backup_files=backups)
    module.exit_json(changed=changed, result=result, reboot_required=pending, backup_files=backups, **evidence)


if __name__ == "__main__":
    main()
