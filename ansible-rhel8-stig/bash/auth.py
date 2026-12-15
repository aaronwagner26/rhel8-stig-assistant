"""Local RHEL 8 STIG CLI handlers for audit rules and PAM faillock."""

import glob
import os
import stat
import subprocess

import auth_config
import stig_rhel8_platform as platform
from platform_controls import LocalModule, checked_file


AUDIT_RULES = {"V-288831", "V-274877"}
AUDIT_RULES_DIR = "/etc/audit/rules.d"
COMPILED_AUDIT_RULES = "/etc/audit/audit.rules"
AUDIT_VERIFIED = "Persistent and loaded audit rules verified."
PAM_RULES = ("V-244533", "V-244534")
PAM_VERIFIED = "Active PAM directives verified"
PAM_PLANNED = "Would satisfy PAM directives"
PAM_PAIR_REVIEW = "Review: enable the paired STIG switch or edit a custom authselect profile"
PAM_NOT_APPLICABLE = "Not applicable on RHEL 8.0 and 8.1"
USERADD_PATH = "/usr/sbin/useradd"


class LocalAudit(LocalModule):
    """Preserve the compiled audit policy as well as edited source fragments."""

    def __init__(self, rule, check_mode):
        super().__init__(check_mode, audit_cron=rule == "V-274877", audit_useradd=rule == "V-288831")
        self.backups = []
        self.reload_attempted = False

    def run_command(self, argv, environ_update=None):
        if (not self.check_mode and os.path.basename(argv[0]) == "augenrules"
                and "--check" not in argv and os.path.lexists(COMPILED_AUDIT_RULES)):
            self.backup_local(COMPILED_AUDIT_RULES)
        if os.path.basename(argv[0]) == "augenrules" and "--load" in argv:
            self.reload_attempted = True
        code, output, error = super().run_command(argv, environ_update)
        if code == 0 and os.path.basename(argv[0]) == "auditctl" and argv[1:] == ["-l"]:
            output = "\n".join(normalize_listed_useradd(line) for line in output.splitlines())
        return code, output, error

    def backup_local(self, path):
        backup = super().backup_local(path)
        self.backups.append(backup)
        return backup


def verify_audit_directory():
    directory = os.lstat(AUDIT_RULES_DIR)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0
            or directory.st_mode & 0o022 or os.path.realpath(AUDIT_RULES_DIR) != AUDIT_RULES_DIR):
        raise ValueError("Audit rules directory must be root-owned and protected from other writers.")


def normalize_listed_useradd(line):
    fields = line.split()
    if len(fields) % 2 or "path=" + USERADD_PATH not in fields:
        return line
    result = []
    for option, value in zip(fields[::2], fields[1::2]):
        if option == "-S" and value == "all":
            continue
        if option == "-F" and value.startswith("key="):
            option, value = "-k", value[4:]
        result.extend((option, value))
    return " ".join(result)


def audit_snapshot(audit, rule):
    source = []
    for path in sorted(glob.glob(AUDIT_RULES_DIR + "/*.rules")):
        checked_file(path)
        source.extend(platform.read(path).splitlines())
    auditctl = audit.get_bin_path("auditctl")
    loaded = None
    diagnostic = "auditctl is unavailable"
    if auditctl:
        code, output, error = audit.run_command([auditctl, "-l"])
        if code:
            diagnostic = "auditctl -l returned {}: {}".format(code, error.strip() or output.strip())
        else:
            loaded = output.splitlines()
    compiled = (platform.read(COMPILED_AUDIT_RULES, missing=True).splitlines()
                if rule == "V-288831" else [])
    return source, loaded, compiled, diagnostic


def audit_conflict(lines, targets):
    for line in lines:
        fields = line.partition("#")[0].split()
        if len(fields) < 2 or fields[0] not in ("-a", "-A"):
            continue
        action = set(fields[1].split(","))
        if action == {"never", "task"} and len(fields) == 2:
            return line
        if action == {"never", "exit"}:
            for option, value in zip(fields[2::2], fields[3::2]):
                key, equals, path = value.partition("=")
                if option != "-F" or not equals or not path.startswith("/"):
                    continue
                path = path.rstrip("/") or "/"
                if key == "path" and path in targets:
                    return line
                if key == "dir" and any(target == path or target.startswith(path.rstrip("/") + "/")
                                        for target in targets):
                    return line
            if len(fields) == 2 or fields[2:] == ["-S", "all"]:
                return line
    return ""


def audit_evidence(report, rule, snapshot):
    source, loaded, compiled, diagnostic = snapshot
    paths = (USERADD_PATH,) if rule == "V-288831" else platform.CRON_WATCHES
    verified = True
    for path in paths:
        matches = (platform.useradd_match if rule == "V-288831" else
                   lambda line, watch=path: platform.cron_match(line, watch))
        checks = [("Persistent source", source), ("Running kernel", loaded)]
        if rule == "V-288831":
            checks.append(("Compiled policy " + COMPILED_AUDIT_RULES, compiled))
        for layer, lines in checks:
            found = lines is not None and any(matches(line) for line in lines)
            detail = ("rule verified." if found else "required rule is absent.") if lines is not None else diagnostic
            report(found, "{} for {}: {}".format(layer, path, detail))
            verified = verified and found
    return verified


def run_audit(rule, args, report):
    unapproved_fix = args.mode == "fix" and not args.approve
    audit = LocalAudit(rule, args.mode == "check" or unapproved_fix)
    snapshot = None
    ready = False
    try:
        verify_audit_directory()
        snapshot = audit_snapshot(audit, rule)
        paths = (USERADD_PATH,) if rule == "V-288831" else platform.CRON_WATCHES
        conflict = audit_conflict(snapshot[0] + (snapshot[1] or []) + snapshot[2], paths)
        if conflict:
            message = "Review an audit policy exclusion before changing this control: " + conflict
        else:
            _, (statuses, pending) = platform.audit(audit, [])
            message = statuses[rule]
            ready = message == AUDIT_VERIFIED and not pending
            if (ready and rule == "V-288831" and not audit.check_mode
                    and not any(platform.useradd_match(line) for line in snapshot[2])):
                # A no-op for runtime rules can still leave stale compiled output.
                # Recheck it first because a successful load may already have compiled it.
                snapshot = audit_snapshot(audit, rule)
                if not any(platform.useradd_match(line) for line in snapshot[2]):
                    platform.command(audit, [audit.get_bin_path("augenrules")])
            if not audit.check_mode:
                snapshot = audit_snapshot(audit, rule)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        ready = False
        message = "Audit verification or remediation failed. {}".format(error)
        if snapshot is not None and not audit.check_mode:
            try:
                snapshot = audit_snapshot(audit, rule)
            except (OSError, ValueError, subprocess.SubprocessError):
                snapshot = None
    evidence = audit_evidence(report, rule, snapshot) if snapshot is not None else False
    if ready and not evidence:
        message = "Review the missing audit rule evidence above."
    if unapproved_fix and (message.startswith("Would ") or (ready and not evidence)):
        message += " Use fix --approve after reviewing the complete audit rules policy."
    if audit.reload_attempted:
        message += " The reload applies the complete policy from /etc/audit/rules.d."
    if audit.backups:
        message += " Backups saved at {}.".format(", ".join(audit.backups))
    report(ready and evidence, message)


def pam_statuses(args, rules, check):
    options = {"enabled": {rule: True for rule in rules}, "version": args.version, "check": check}
    statuses = {}
    _, _, backup = auth_config.update_pam(options, statuses, False)
    return statuses, backup


def run_pam(rule, args, report):
    check = args.mode == "check"
    stack = "/etc/pam.d/" + auth_config.PAM_CONTROLS[rule][0]
    verified_stack = ("{} has required faillock preauth before pam_unix, followed by authfail, "
                      "with a required faillock account entry.").format(stack)
    try:
        # Share the playbook lock when modifying authselect. Standalone checks only read state.
        with auth_config.rollout_lock(check or not args.approve):
            rules = (rule,)
            preflight, _ = pam_statuses(args, rules, True)
            coupled = preflight[rule] == PAM_PAIR_REVIEW
            if coupled:
                rules = PAM_RULES
                preflight, _ = pam_statuses(args, rules, True)
            status = preflight[rule]
            if status == PAM_VERIFIED:
                report(True, verified_stack)
                return
            if status == PAM_NOT_APPLICABLE:
                report(True, status + ".")
                return
            if status != PAM_PLANNED:
                report(False, status.rstrip(".") + ".")
                return
            if check or not args.approve:
                plan = ("The authselect preview would enable faillock in both system-auth and password-auth."
                        if coupled else "The authselect preview would enable faillock in the requested PAM stack.")
                report(False, plan + " Verify recovery access before applying with fix --approve.")
                return

            applied, backup = pam_statuses(args, rules, False)
            verified = applied[rule] == PAM_VERIFIED and all(
                applied[ident] in (PAM_VERIFIED, PAM_NOT_APPLICABLE) for ident in rules)
            message = verified_stack if applied[rule] == PAM_VERIFIED else applied[rule].rstrip(".") + "."
            if coupled:
                message += " Paired profile result: " + " ".join(
                    "{}: {}.".format(ident, applied[ident].rstrip("."))
                    for ident in rules if ident != rule)
            if backup:
                message += " Authselect backup saved at /var/lib/authselect/backups/{}.".format(backup)
            report(verified, message)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report(False, "PAM verification or remediation failed. {}".format(error))


def run(rule, args, report):
    if rule in AUDIT_RULES:
        run_audit(rule, args, report)
    elif rule in PAM_RULES:
        run_pam(rule, args, report)
    else:
        report(False, "Unsupported audit or PAM rule: " + rule)
