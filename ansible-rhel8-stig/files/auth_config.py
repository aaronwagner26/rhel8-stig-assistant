#!/usr/libexec/platform-python
"""Apply selected authentication controls with RHEL's platform Python."""

import configparser
import contextlib
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path


PAM_FILES = {
    "system-auth": "-s",
    "password-auth": "-p",
    "smartcard-auth": "-c",
}
PAM_CONTROLS = {
    "V-244541": ("password-auth", "without-nullok"),
    "V-268322": ("system-auth", "without-nullok"),
    "V-244533": ("system-auth", "with-faillock"),
    "V-244534": ("password-auth", "with-faillock"),
    "V-251713": ("system-auth", "pwquality"),
}
PAM_LINE = re.compile(
    r"^\s*-?(auth|account|password|session)\s+(\[[^\]]+\]|\S+)\s+(\S+)(.*)$"
)
SSSD_MAIN = Path("/etc/sssd/sssd.conf")
SSSD_CA = Path("/etc/sssd/pki/sssd_auth_ca_db.pem")
SUDO_MAIN = Path("/etc/sudoers")
SUDO_ENTRY = re.compile(r"^/etc/sudoers(?:\.d/[A-Za-z0-9_-]+)?$")


def command(*args):
    environment = dict(os.environ, LC_ALL="C")
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, env=environment)


def require_command(*args):
    result = command(*args)
    if result.returncode:
        raise ValueError("{} {} failed (exit {})".format(
            os.path.basename(args[0]), args[1], result.returncode))
    return result.stdout


def active_pam(contents):
    return [line.partition("#")[0].split() for line in contents.splitlines()
            if PAM_LINE.match(line)]


def pam_has(contents, feature):
    entries = [match.groups() for match in map(PAM_LINE.match, contents.splitlines()) if match]
    if not entries:
        return False
    if feature == "without-nullok":
        return not any("nullok" in args.partition("#")[0].lower().split()
                       for _, _, _, args in entries)
    if feature == "with-faillock":
        unix = [i for i, (kind, _, mod, _) in enumerate(entries)
                if kind == "auth" and os.path.basename(mod) == "pam_unix.so"]
        faillock = [(i, kind, control, args.partition("#")[0].split())
                    for i, (kind, control, mod, args) in enumerate(entries)
                    if os.path.basename(mod) == "pam_faillock.so"]
        return bool(unix) and (
            any(kind == "auth" and control == "required" and "preauth" in args and i < unix[0]
                for i, kind, control, args in faillock)
            and any(kind == "auth" and control == "required" and "authfail" in args and i > unix[0]
                    for i, kind, control, args in faillock)
            and any(kind == "account" and control == "required" for _, kind, control, _ in faillock)
        )
    if feature == "with-smartcard":
        return any(kind == "auth" and os.path.basename(mod) == "pam_sss.so"
                   and {"try_cert_auth", "require_cert_auth"}.intersection(
                       args.partition("#")[0].split())
                   for kind, _, mod, args in entries)
    return any(kind == "password" and control == "required" and
               os.path.basename(mod) == "pam_pwquality.so" for kind, control, mod, _ in entries)


def read_pam():
    files = {name: Path("/etc/pam.d") / name for name in PAM_FILES}
    return {name: path.read_text() if path.is_file() else "" for name, path in files.items()}


def test_profile(profile, features, files):
    return {name: require_command("authselect", "test", profile, PAM_FILES[name], *features)
            for name in files}


def feature_plan(before, requested, smartcard):
    current = require_command("authselect", "current", "--raw").split()
    if not current:
        raise ValueError("authselect has no selected profile")
    require_command("authselect", "check")
    profile, features = current[0], current[1:]
    available = set(require_command("authselect", "list-features", profile).split())
    desired = [(feature, [rule for rule in requested if PAM_CONTROLS[rule][1] == feature])
               for feature in ("without-nullok", "with-faillock")]
    if smartcard:
        desired.append(("with-smartcard", ["V-230372"]))
    pending = {}
    planned = []
    for feature, rules in desired:
        if not rules:
            continue
        wanted = ("system-auth", "smartcard-auth") if feature == "with-smartcard" else tuple(
            PAM_CONTROLS[rule][0] for rule in rules)
        if all(pam_has(before[name], feature) for name in wanted):
            continue
        if feature not in available or feature in features:
            for rule in rules:
                pending[rule] = "Review: current profile needs an administrator-maintained PAM template"
            continue
        # The supported profile switches may affect both authentication stacks.
        files = tuple(PAM_FILES) if feature == "with-smartcard" else ("system-auth", "password-auth")
        previous = test_profile(profile, features + planned, files)
        candidate = test_profile(profile, features + planned + [feature], files)
        if feature != "with-smartcard" and any(active_pam(previous[name]) != active_pam(candidate[name])
                                               for name in files if name not in wanted):
            for rule in rules:
                pending[rule] = "Review: enable the paired STIG switch or edit a custom authselect profile"
            continue
        if not all(pam_has(candidate[name], feature) for name in wanted):
            for rule in rules:
                pending[rule] = "Review: proposed authselect feature did not produce the required PAM stack"
            continue
        planned.append(feature)
    return profile, features, planned, pending


def update_pam(options, statuses, smartcard, changed_rules=None):
    requested = [rule for rule in PAM_CONTROLS if options["enabled"].get(rule)]
    if options["version"].split(".")[:2] in (["8", "0"], ["8", "1"]) and "V-244534" in requested:
        requested.remove("V-244534")
        statuses["V-244534"] = "Not applicable on RHEL 8.0 and 8.1"
    if not requested and not smartcard:
        return False, False, ""
    before = read_pam()
    eligible = [rule for rule in requested if PAM_CONTROLS[rule][1] != "pwquality"]
    try:
        profile, features, planned, pending = feature_plan(before, eligible, smartcard)
    except (OSError, ValueError) as error:
        for rule in requested:
            name, feature = PAM_CONTROLS[rule]
            statuses[rule] = ("Active PAM directives verified; review ownership/persistence"
                              if pam_has(before[name], feature) else "Review: {}".format(error))
        if smartcard:
            statuses["V-230372"] = "Review: a valid authselect-managed smart-card profile is required"
        return False, False, ""

    backup = ""
    active = dict(before)
    if planned:
        affected = ["system-auth", "password-auth"]
        if "with-smartcard" in planned:
            affected.append("smartcard-auth")
        active.update(test_profile(profile, features + planned, affected))
        expected = [(PAM_CONTROLS[rule][0], PAM_CONTROLS[rule][1]) for rule in eligible
                    if rule not in pending]
        if smartcard and "V-230372" not in pending:
            expected += [(name, "with-smartcard") for name in ("system-auth", "smartcard-auth")]
        if not all(pam_has(active[name], feature) for name, feature in expected):
            raise ValueError("combined authselect feature preview failed PAM verification")
        if not options["check"]:
            backup = "rhel8-stig-" + uuid.uuid4().hex
            try:
                require_command("authselect", "select", profile, "--backup=" + backup,
                                *(features + planned))
                require_command("authselect", "check")
                active = read_pam()
                if not all(pam_has(active[name], feature) for name, feature in expected):
                    raise ValueError("generated PAM verification failed")
            except (OSError, ValueError):
                if (Path("/var/lib/authselect/backups") / backup).exists():
                    require_command("authselect", "backup-restore", backup)
                raise

    for rule in requested:
        name, feature = PAM_CONTROLS[rule]
        if pam_has(active[name], feature):
            changed_rule = bool(planned) and not pam_has(before[name], feature)
            if changed_rule and changed_rules is not None:
                changed_rules.add(rule)
            statuses[rule] = ("Would satisfy PAM directives" if options["check"] and changed_rule
                              else "Active PAM directives verified")
        elif rule in pending:
            statuses[rule] = pending[rule]
        elif rule == "V-251713":
            requisite = re.search(r"(?m)^\s*password\s+requisite\s+(?:/\S+/)?pam_pwquality\.so(?:\s|$)",
                                  active[name])
            statuses[rule] = ("Review: active requisite pam_pwquality enforces complexity; the V2R9 "
                              "example uses required." if requisite else
                              "Review: add password required pam_pwquality.so to the applicable authselect "
                              "template after reviewing the PAM control flow.")
        else:
            statuses[rule] = "Review: active PAM stack did not match the baseline"
    if smartcard and "V-230372" in pending:
        statuses["V-230372"] = pending["V-230372"]
    card_files = ("system-auth", "smartcard-auth")
    card_pam = all(pam_has(active[name], "with-smartcard") for name in card_files)
    if changed_rules is not None and smartcard and planned and card_pam and not all(
            pam_has(before[name], "with-smartcard") for name in card_files):
        changed_rules.add("V-230372")
    return bool(planned), card_pam, backup


def load_sssd(files):
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    for path in files:
        parser.read_string(path.read_text(), str(path))
    return parser


def sssd_snippets():
    return [path for path in sorted(SSSD_MAIN.parent.glob("conf.d/*.conf"))
            if not path.name.startswith(".") and path.is_file()]


def ocsp_policy(current):
    keys_to_remove = {"no_ocsp", "no_verification", "soft_ocsp", "ocsp_dgst"}
    options = [option.strip() for option in current.split(",") if option.strip()]
    return ", ".join(["ocsp_dgst=sha1"] + [option for option in options
                     if option.partition("=")[0].strip().lower() not in keys_to_remove])


def edit_ini(contents, section, name, value):
    lines = contents.splitlines()
    heading = re.compile(r"^\s*\[([^]]+)\]\s*$")
    setting = re.compile(r"^\s*" + re.escape(name) + r"\s*=\s*(.*?)\s*$", re.I)
    headers = [(i, match.group(1)) for i, match in enumerate(map(heading.match, lines)) if match]
    matching = [i for i, (_, label) in enumerate(headers) if label == section]
    wanted = "{} = {}".format(name, value)
    if len(matching) > 1:
        raise ValueError("duplicate [{}] sections in sssd.conf".format(section))
    if not matching:
        return contents.rstrip("\n") + "\n\n[{}]\n{}\n".format(section, wanted)
    offset = matching[0]
    start = headers[offset][0] + 1
    end = headers[offset + 1][0] if offset + 1 < len(headers) else len(lines)
    found = False
    edited = []
    for line in lines[start:end]:
        match = setting.match(line)
        if not match:
            edited.append(line)
            continue
        if not found and match.group(1) == value:
            edited.append(line)
        else:
            edited.append("# STIG previous: " + line)
            if not found:
                edited.append(wanted)
        found = True
    if not found:
        edited.insert(0, wanted)
    if lines[start:end] == edited:
        return contents
    return "\n".join(lines[:start] + edited + lines[end:]) + "\n"


def atomic_write(path, contents):
    file_stat = path.lstat()
    if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_uid != 0 or file_stat.st_nlink != 1:
        raise ValueError("{} must be a single-link root-owned regular file".format(path))
    with tempfile.NamedTemporaryFile(prefix=".stig-", dir=str(path.parent), delete=False) as temp:
        temporary = Path(temp.name)
        try:
            temp.write(contents.encode())
            temp.flush()
            os.fsync(temp.fileno())
            os.chown(str(temporary), file_stat.st_uid, file_stat.st_gid)
            shutil.copystat(str(path), str(temporary))
            os.utime(str(temporary), None)
            os.replace(str(temporary), str(path))
        finally:
            if temporary.exists():
                temporary.unlink()


def backup_files(files, keep):
    if not keep:
        return ""
    root = Path("/var/lib/rhel8-stig/auth-backups")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != 0 or (root.stat().st_mode & 0o077):
        raise ValueError("{} must be a private root-owned directory".format(root))
    destination = Path(tempfile.mkdtemp(dir=str(root)))
    for path in files:
        backup = destination / path.relative_to("/")
        backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copy2(str(path), str(backup))
    return str(destination)


def update_sssd(options, statuses, card_pam, changed_rules=None):
    rules = [rule for rule in ("V-230376", "V-230274", "V-230372")
             if options["enabled"].get(rule)]
    if not rules:
        return False
    if "V-230372" in rules and not (options["smartcard_ready"] and card_pam):
        statuses.setdefault("V-230372", "Review: provision and test the approved trust, card mapping "
                           "and recovery access before setting stig_sssd_smartcard_ready")
        rules.remove("V-230372")
    if not rules:
        return False
    if not SSSD_MAIN.is_file() or SSSD_MAIN.is_symlink():
        for rule in rules:
            statuses[rule] = "Review applicability: no regular SSSD configuration file"
        return False
    snippets = sssd_snippets()
    effective = load_sssd([SSSD_MAIN] + snippets)
    overrides = load_sssd(snippets)
    main = load_sssd([SSSD_MAIN])
    original = SSSD_MAIN.read_text()
    updated = original
    candidates = {}
    edited_rules = set()
    uses_card = effective.getboolean("pam", "pam_cert_auth", fallback=False) or "V-230372" in rules

    if "V-230376" in rules:
        raw_domains = effective.get("sssd", "domains", fallback="")
        domains = {domain.strip().lower() for domain in raw_domains.split(",") if domain.strip()}
        caching = any(effective.getboolean(name, "cache_credentials", fallback=False)
                      for name in effective.sections()
                      if name.startswith("domain/") and (not domains or name[7:].lower() in domains))
        if not uses_card:
            statuses["V-230376"] = "Review applicability: SSSD PAM certificate authentication is disabled"
        elif caching:
            candidates["V-230376"] = ("pam", "offline_credentials_expiration", "1")
        else:
            statuses["V-230376"] = "SSSD credential caching is disabled for configured domains"
    if "V-230274" in rules:
        if uses_card:
            current = effective.get("sssd", "certificate_verification", fallback="")
            candidates["V-230274"] = ("sssd", "certificate_verification", ocsp_policy(current))
        else:
            statuses["V-230274"] = "Review applicability: provision SSSD smart-card MFA or document alternate approved MFA"
    if "V-230372" in rules:
        candidates["V-230372"] = ("pam", "pam_cert_auth", "True")

    for rule, (section, key, value) in candidates.items():
        override = overrides.get(section, key, fallback=None)
        current = main.get(section, key, fallback=None)
        if override is not None and override.lower() != value.lower():
            statuses[rule] = "Review: an SSSD conf.d fragment overrides [{}] {}".format(section, key)
            continue
        if current is not None and current.lower() == value.lower():
            statuses[rule] = "SSSD [{}] {} already configured".format(section, key)
            continue
        edited = edit_ini(updated, section, key, value)
        if edited != updated:
            edited_rules.add(rule)
        updated = edited
        statuses[rule] = ("Would set" if options["check"] else "Configured") + \
            " SSSD [{}] {}".format(section, key)
    if updated == original:
        return False
    require_command("sssctl", "config-check")
    if options["check"]:
        if changed_rules is not None:
            changed_rules.update(edited_rules)
        return True

    backup = backup_files([SSSD_MAIN], options["keep_backups"])
    running = command("systemctl", "is-active", "--quiet", "sssd.service").returncode == 0
    atomic_write(SSSD_MAIN, updated)
    try:
        require_command("sssctl", "config-check")
        if running:
            require_command("systemctl", "restart", "sssd.service")
            require_command("systemctl", "is-active", "sssd.service")
    except (OSError, ValueError):
        atomic_write(SSSD_MAIN, original)
        if running:
            require_command("systemctl", "restart", "sssd.service")
        raise
    for rule in candidates:
        if statuses[rule].startswith("Configured"):
            statuses[rule] += (", running SSSD restarted" if running else ", SSSD service was inactive")
            if backup:
                statuses[rule] += ", backup " + backup
    if changed_rules is not None:
        changed_rules.update(edited_rules)
    return True


def sudo_without_nopasswd(contents):
    # Only edit sudoers tags outside quoted text, comments and escapes.
    token = re.compile(r'"(?:[^"\\]|\\.)*"|\\.|#(?!\d).*|'
                       r'(?P<tag>(?<=[=),:])[ \t]*NOPASSWD)(?=[ \t]*:)', re.I)

    def replace(match):
        return re.sub("NOPASSWD", "PASSWD", match.group(), flags=re.I) if match.group("tag") \
            else match.group()

    return token.sub(replace, contents)


def update_sudo(options, statuses):
    if options["enabled"].get("V-272484"):
        statuses["V-272484"] = ("Manual: validate designated sudo subjects and SELinux login mappings. "
                               "Use TYPE=sysadm_t ROLE=sysadm_r on their approved existing sudo grants.")
    if not options["enabled"].get("V-230271"):
        return False
    selected_paths = options["sudo_paths"]
    if not options["sudo_access_verified"] or not selected_paths:
        statuses["V-230271"] = ("Review: supply approved stig_sudo_rewrite_paths and confirm access "
                               "with stig_sudo_password_access_verified before rewriting sudo tags")
        return False
    if not isinstance(selected_paths, list) or any(not isinstance(path, str) or
                                                   not SUDO_ENTRY.fullmatch(path)
                                                   for path in selected_paths):
        raise ValueError("sudo rewrites require explicit paths to /etc/sudoers or active sudoers.d files")
    validation = require_command("visudo", "-c")
    parsed = {line.rsplit(":", 1)[0].strip() for line in validation.splitlines()
              if line.endswith(": parsed OK")}
    if parsed and any(path not in parsed for path in selected_paths):
        raise ValueError("a selected file is not included in the active sudoers configuration")
    files = {path: path.read_text() for path in map(Path, selected_paths)}
    edits = {path: sudo_without_nopasswd(contents) for path, contents in files.items()}
    edits = {path: contents for path, contents in edits.items() if contents != files[path]}
    if not edits:
        statuses["V-230271"] = ("No replaceable NOPASSWD tags found in the approved files. "
                               "Review other local rules, continuations and identity-provider sudo rules.")
        return False
    if options["check"]:
        statuses["V-230271"] = "Would replace NOPASSWD tags in {} approved file(s)".format(len(edits))
        return True
    backup = backup_files(edits, options["keep_backups"])
    written = []
    try:
        for path, contents in edits.items():
            atomic_write(path, contents)
            written.append(path)
        require_command("visudo", "-c")
    except (OSError, ValueError):
        for path in reversed(written):
            atomic_write(path, files[path])
        raise
    statuses["V-230271"] = ("Validated replacement of NOPASSWD tags in {} approved file(s). "
                           "Review any other local and identity-provider sudo rules.").format(len(edits))
    if backup:
        statuses["V-230271"] += " Backup " + backup
    return True


@contextlib.contextmanager
def rollout_lock(check):
    if check:
        yield
        return
    with open("/run/lock/rhel8-stig-auth.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def main(options):
    statuses = {}
    pam_changed = False
    pam_changed_rules = set()
    changed_rules = set()
    smartcard = bool(options["enabled"].get("V-230372") and options["smartcard_ready"])
    with rollout_lock(options["check"]):
        if smartcard:
            try:
                if not SSSD_MAIN.is_file() or SSSD_MAIN.is_symlink() or not SSSD_CA.is_file():
                    raise ValueError("existing SSSD configuration and approved CA bundle are required")
                require_command("sssctl", "config-check")
                require_command("openssl", "x509", "-in", str(SSSD_CA), "-noout", "-checkend", "0")
                overrides = load_sssd(sssd_snippets())
                if not overrides.getboolean("pam", "pam_cert_auth", fallback=True):
                    raise ValueError("an SSSD conf.d fragment disables PAM certificate authentication")
            except (OSError, ValueError, configparser.Error) as error:
                smartcard = False
                statuses["V-230372"] = "Review: " + str(error)
        backup = ""
        card_pam = False
        try:
            pam_changed, card_pam, backup = update_pam(options, statuses, smartcard, pam_changed_rules)
        except (OSError, ValueError) as error:
            for rule in tuple(PAM_CONTROLS) + ("V-230372",):
                if options["enabled"].get(rule):
                    statuses.setdefault(rule, "Review: {}".format(error))
        try:
            update_sssd(options, statuses, card_pam, changed_rules)
        except (OSError, ValueError, configparser.Error) as error:
            sssd_status = "Review: SSSD remediation failed: {}".format(error)
            for rule in ("V-230376", "V-230274", "V-230372"):
                if options["enabled"].get(rule):
                    statuses[rule] = sssd_status
            if smartcard and backup:
                try:
                    restored = command("authselect", "backup-restore", backup).returncode == 0
                except OSError:
                    restored = False
                pam_changed = not restored
                rollback_status = ("Review: authselect backup restored after SSSD failure" if restored else
                                   "Review: authselect rollback failed; check the PAM stack")
                for rule in pam_changed_rules.intersection(PAM_CONTROLS):
                    statuses[rule] = rollback_status
                if not restored:
                    statuses["V-230372"] += ". " + rollback_status
                pam_changed_rules.clear()
            elif smartcard and options["check"] and pam_changed:
                for rule in pam_changed_rules.intersection(PAM_CONTROLS):
                    statuses[rule] = sssd_status
                pam_changed = False
                pam_changed_rules.clear()
        try:
            if update_sudo(options, statuses):
                changed_rules.add("V-230271")
        except (OSError, ValueError) as error:
            statuses["V-230271"] = "Review: sudoers remediation failed: {}".format(error)
    changed_rules.update(pam_changed_rules)
    print(json.dumps({"changed": pam_changed or bool(changed_rules), "changed_rules": sorted(changed_rules),
                      "status": statuses}))


if __name__ == "__main__":
    main(json.loads(sys.argv[1]))
