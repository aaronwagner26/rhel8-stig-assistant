#!/usr/bin/env python3
"""Plan run-scoped approvals for eligible checklist findings on the controller."""

from collections import defaultdict, namedtuple
import json
from pathlib import Path, PurePosixPath
import re
import sys

from checklist_select import CATEGORY_TAGS, allowed_finding_ids, unique_json_keys


AUTOMATIC = {
    "cat1": {"V-230530"},
    "cat2": {"V-230233", "V-230471", "V-274877", "V-288831", "V-244536"},
    "cat3": set(),
}
READ_ONLY = {"V-230224", "V-230504", "V-251713", "V-272484"}
CHRONY_PORTS = {"V-230485", "V-230486"}

Family = namedtuple("Family", "rules title example approval keep required note")


def family(ids, title, example=None, approval=False, keep=(), required=(), note=""):
    return Family(set("V-" + value for value in ids.split()), title, example or {}, approval, keep, required, note)


FAMILIES = {
    "null_passwords": family("244541 268322", "Disable null passwords in the active authselect profile", approval=True,
                             note="Verify a nonblank local admin password and a recovery login. The existing task still checks the paired finding and supported profile."),
    "crypto_policy": family("230251 230252 272482 272483 288829 230223", "Review system crypto policy changes",
                            {"stig_system_crypto_change_reviewed": True}, approval=True,
                            keep=("stig_system_crypto_change_reviewed",),
                            required=("stig_system_crypto_change_reviewed",),
                            note="Check SSH, TLS, and IdM compatibility and verify independent console access."),
    "repositories": family("230264", "Verify package signatures in approved local repositories",
                            {"stig_repo_files": ["/etc/yum.repos.d/site.repo"]}, required=("stig_repo_files",)),
    "gdm_autologin": family("230329", "Turn off GDM automatic and timed logon", approval=True,
                            note="Confirm affected systems are not approved kiosks that rely on unattended logon."),
    "grub": family("230234", "Approve UEFI GRUB authentication after console recovery testing",
                   {"stig_grub_password_reviewed": True}, approval=True, keep=("stig_grub_password_reviewed",),
                   note="Provide the GRUB password through the existing Vault variable. This prompt never requests or displays it."),
    "kernel_memory": family("230279", "Stage init_on_free=1 for the next boot", approval=True,
                            note="Review the boot configuration and reserve a recovery console. Reboot is handled separately."),
    "nodev": family("230301", "Approved non-root local mounts for nodev", {"stig_nodev_mounts": ["/mountpoint"]},
                    required=("stig_nodev_mounts",), note="Check workloads that use special device files."),
    "audit_forwarding": family("230479", "Approved protected plaintext audit forwarding",
                               {"stig_audit_collector": "collector.example.org", "stig_audit_collector_port": 514,
                                "stig_audit_plain_tcp_approved": True, "stig_audit_log_path": "/var/log/audit/audit.log"},
                               approval=True, keep=("stig_audit_plain_tcp_approved", "stig_audit_collector"),
                               required=("stig_audit_plain_tcp_approved", "stig_audit_collector"),
                               note="Use this only when the site approves the protected plaintext transport."),
    "usb_storage": family("230503", "Block USB mass storage", {"stig_usb_rebuild_initramfs": False}, approval=True,
                          note="Check mounted devices and the recovery path. Rebuild initramfs only if separately approved."),
    "application_allowlist": family("244545 244546", "Activate or enforce the reviewed application allowlist",
                                    {"stig_fapolicyd_enforcement_reviewed": True}, approval=True,
                                    keep=("stig_fapolicyd_enforcement_reviewed",),
                                    note="First test the applied policy and automation in permissive mode."),
    "session_limits": family("257258 279929", "Apply systemd and interactive shell idle limits",
                             {"stig_logind_cloud_exception": False}, approval=True,
                             note="An active logind restart can affect sessions. Use the cloud exception only where documented."),
    "host_key_modes": family("230287", "Restrict SSH private host key permissions", approval=True,
                              note="Check nonstandard key ownership and independent management access."),
    "sssd_policy": family("230376 230274", "Apply SSSD cache and certificate revocation policy", approval=True,
                          note="Verify all affected domains and test real authentication and certificate revocation."),
    "gssapi": family("244528", "Disable SSH GSSAPI authentication", approval=True,
                     note="Exclude hosts with approved GSSAPI use. Test a different management login first."),
    "faillock": family("244533 244534", "Apply supported authselect lockout settings", approval=True,
                       note="Confirm paired findings, service identities, and recovery access."),
    "sudo": family("230271", "Require passwords for local sudo",
                   {"stig_sudo_password_access_verified": True, "stig_sudo_rewrite_paths": ["/etc/sudoers.d/approved"]},
                   approval=True, keep=("stig_sudo_password_access_verified", "stig_sudo_rewrite_paths"),
                   required=("stig_sudo_password_access_verified", "stig_sudo_rewrite_paths"),
                   note="Test a fresh password-capable become session and retain independent administration."),
    "sssd_trust": family("230229", "Approved SSSD CA bundle", {"stig_sssd_ca_source": "/secure/approved-ca.pem"},
                         required=("stig_sssd_ca_source",),
                         note="Use the controller path of the approved PEM and test the live trust chain."),
    "smartcard": family("230372", "Enable the tested smart-card authentication profile",
                        {"stig_sssd_smartcard_ready": True}, approval=True, keep=("stig_sssd_smartcard_ready",),
                        required=("stig_sssd_smartcard_ready",), note="Verify trust, card mappings, testing, and recovery before approving."),
    "chrony_sources": family("230484", "Approved NTP sources", {"stig_ntp_servers": ["time.example.org"]},
                             required=("stig_ntp_servers",), note="Confirm the selected hosts should use these sources."),
    "ownership": family("230319 230326 230327 244532 230318 230322", "Review exact paths and intended owners or groups", {
        "stig_owner_repairs": {"/path/to/file": "approved-user"},
        "stig_group_repairs": {"/path/to/file": "approved-group"},
        "stig_public_directory_owner_repairs": {"/path/to/public-dir": "approved-user"},
        "stig_public_directory_group_repairs": {"/path/to/public-dir": "approved-group"},
        "stig_home_root_group_repairs": {"/home/user": "approved-group"},
        "stig_home_content_group_repairs": {"/home/user/path": "approved-group"},
    }, note="Verify NSS lookups first, and supply only the paths and identities approved on the selected hosts."),
    "firewall": family("244544", "Approve firewalld activation or persistence",
                       {"stig_firewalld_start_reviewed": True}, approval=True, keep=("stig_firewalld_start_reviewed",),
                       required=("stig_firewalld_start_reviewed",),
                       note="Verify permanent rules and independent SSH or console access."),
    "forwarding": family("250317", "Disable IPv4 forwarding on reviewed non-routers",
                          {"stig_ipv4_router": False}, approval=True, note="Record only approved routers with the exception."),
    "sticky_dirs": family("230243", "Set sticky bit on eligible world-writable directories", approval=True,
                           note="Review applications that rely on one user deleting or renaming another user's files."),
    "file_modes": family("244531 230257", "Review file and command permission changes", approval=True,
                         note="Check home-directory workflows and package-managed command permissions."),
    "home_noexec": family("230302", "Approved noexec home mounts", {"stig_noexec_home_mounts": ["/mountpoint"]},
                          required=("stig_noexec_home_mounts",), note="Confirm applications can run without executing binaries from these mounts."),
    "dns": family("230316", "Approved redundant DNS configuration",
                  {"stig_dns_servers": ["192.0.2.53", "192.0.2.54"], "stig_dns_nm_connection_uuid": "",
                   "stig_dns_static_resolv_conf": False, "stig_dns_cloud_ha_exception": False}, approval=True,
                  note="Verify resolver ownership, NetworkManager profile, and DNS needed for IdM or management."),
    "gdm_sessions": family("230351 230352", "Apply GNOME session locking", approval=True,
                           note="Check smart-card removal and idle behavior in a supported graphical session."),
    "epel": family("230492", "Disable reviewed local EPEL repositories",
                   {"stig_epel_repo_files": ["/etc/yum.repos.d/epel.repo"]}, required=("stig_epel_repo_files",)),
    "packages": family("230560 230561", "Review mission-essential packages and approved removals",
                       {"stig_mission_packages": ["tuned"], "stig_remove_unneeded_packages": []}, approval=True,
                       note="Confirm the specific retained package or removal on each host."),
    "gdm_banner": family("244519 230226", "Approved graphical logon banner",
                         {"stig_gnome_login_banner": "Paste the approved site banner"},
                         note="V-244519 can retain approved existing text when explicitly approved. V-230226 needs supplied text."),
    "boot_target": family("251718", "Approve default text-mode boot or retain an approved GUI",
                          {"stig_boot_text_approved": True, "stig_graphical_target_exception": False}, approval=True,
                          keep=("stig_boot_text_approved",),
                          note="Exclude GUI-dependent systems or use a documented graphical boot exception."),
    "nfs_mounts": family("230306 230307 230308", "Reviewed NFS mountpoints for selected mount restrictions",
                         {"stig_nfs_mounts": ["/mountpoint"]}, required=("stig_nfs_mounts",),
                         note="Review device, execution, and setuid dependencies, then plan a remount or reboot."),
    "usbguard": family("230524", "Apply reviewed USBGuard policy",
                       {"stig_usbguard_activation_approved": True, "stig_usbguard_policy_file": "/secure/usbguard.rules"},
                       approval=True, keep=("stig_usbguard_activation_approved",), required=("stig_usbguard_activation_approved",),
                       note="Verify required peripherals and a non-USB recovery path. Keep can use the existing approved policy."),
    "sshd_restart": family("244525 288830", "Approve SSH configuration and an active service restart",
                           {"stig_sshd_restart_reviewed": True}, approval=True, keep=("stig_sshd_restart_reviewed",),
                           required=("stig_sshd_restart_reviewed",), note="Test independent management access before approving."),
    "ipv4_redirects": family("244553", "Disable IPv4 redirects persistently and optionally live",
                             {"stig_ipv4_redirects_live_reviewed": True}, approval=True,
                             keep=("stig_ipv4_redirects_live_reviewed",),
                             note="Review dependencies on redirects. Approve selects live activation, JSON false stages only."),
    "reverse_path": family("284947", "Enable strict default IPv4 reverse path filtering",
                           {"stig_ipv4_rp_filter_reviewed": True}, approval=True, keep=("stig_ipv4_rp_filter_reviewed",),
                           required=("stig_ipv4_rp_filter_reviewed",), note="Review asymmetric routing and test management access."),
    "chrony_ports": family("230485 230486", "Disable Chrony network serving and management ports", approval=True,
                           note="Verify approved NTP server exceptions are in inventory. An active Chrony service can restart on eligible hosts."),
    "kernel_modules": family("230494 230495 230496 230497 230498 230499", "Stage selected kernel module restrictions",
                             {"stig_loaded_module_block_reviewed": False}, approval=True,
                             note="Review workload, device, and boot dependencies. Set the flag true only after reviewing loaded modules."),
}

OWNERSHIP_INPUT = {
    "V-230319": "stig_public_directory_group_repairs", "V-230326": "stig_owner_repairs",
    "V-230327": "stig_group_repairs", "V-244532": "stig_home_content_group_repairs",
    "V-230318": "stig_public_directory_owner_repairs", "V-230322": "stig_home_root_group_repairs",
}
REVIEW_FLAGS = {
    "stig_system_crypto_change_reviewed", "stig_grub_password_reviewed", "stig_fapolicyd_enforcement_reviewed",
    "stig_sssd_smartcard_ready", "stig_sudo_password_access_verified", "stig_firewalld_start_reviewed",
    "stig_usbguard_activation_approved", "stig_sshd_restart_reviewed", "stig_ipv4_redirects_live_reviewed",
    "stig_ipv4_rp_filter_reviewed", "stig_boot_text_approved",
}


def endpoint_label(host, targets):
    return "{} ({})".format(targets[host], host) if host != targets[host] else host


def describe_hosts(hosts, targets):
    return ", ".join(endpoint_label(host, targets) for host in sorted(hosts))


def summarize_value(key, value):
    if key in {"stig_gnome_login_banner", "stig_usbguard_policy"} and value:
        return "{} characters configured".format(len(value))
    return value


def prompt_for(key, record, hosts, targets, configured):
    examples = dict(record.example)
    if record.approval:
        examples = dict({"approve": True}, **examples)
    keys = set(record.example)
    current = {name: summarize_value(name, configured[name]) for name in sorted(keys & set(configured))}
    selected = sorted({rule for rules in hosts.values() for rule in rules})
    instructions = "Enter = skip" if record.approval else "Enter = keep if usable"
    return {"key": key, "text": "\n".join(part for part in (
        "{} — {}".format(record.title, ", ".join(selected)),
        "Eligible hosts ({}): [{}]".format(len(hosts), describe_hosts(hosts, targets)),
        record.note,
        "Configured: " + (json.dumps(current, sort_keys=True) if current else "none"),
        instructions + " | keep | skip | approve | JSON",
        "JSON format example (replace site values): " + json.dumps(examples or {"approve": True}),
    ) if part)}


def plan(options):
    modes = options["modes"]
    if set(modes).difference(AUTOMATIC) or any(mode not in {"off", "safe", "guided"} for mode in modes.values()):
        raise ValueError("Use off, safe, or guided for each CAT mode")
    targets = options["targets"]
    configured = options.get("configured", {})
    configured_hosts = options.get("configured_hosts", {})
    findings = options["preview"]["findings"]
    allowed = allowed_finding_ids(options["preview"])
    positive_tags = dict(options["preview"], skip_tags=[], skip_network=False)
    scope = sorted(rule for rule in allowed_finding_ids(positive_tags)
                   if modes.get(CATEGORY_TAGS.get(findings[rule]["category"]), "off") != "off")
    entries = {host: {"automatic": [], "review_only": [], "guided": [], "deferred": {}} for host in targets}
    pending = defaultdict(dict)
    rule_family = {rule: key for key, record in FAMILIES.items() for rule in record.rules}
    matched = 0
    for host, result in options["selection"].items():
        if not result.get("matched", True):
            continue
        matched += 1
        entry = entries[host]
        host_configured = dict(configured, **configured_hosts.get(host, {}))
        for rule in sorted(allowed.intersection(result["selected"])):
            tag = CATEGORY_TAGS.get(findings[rule]["category"])
            mode = modes.get(tag, "off")
            if mode == "off":
                continue
            if rule in AUTOMATIC[tag]:
                entry["automatic"].append(rule)
            elif rule in READ_ONLY or (rule in CHRONY_PORTS and host_configured.get("stig_ntp_server_approved") is True):
                entry["review_only"].append(rule)
            elif rule in rule_family and mode == "guided":
                entry["guided"].append(rule)
                pending[rule_family[rule]].setdefault(host, []).append(rule)
            else:
                entry["deferred"][rule] = ("Review required. Automatic mode defers this finding."
                                           if mode == "safe" and rule in rule_family else
                                           "Review required. No guided action is defined for this finding.")
    missing = defaultdict(dict)
    for key, hosts in pending.items():
        for host, rules in hosts.items():
            host_configured = dict(configured, **configured_hosts.get(host, {}))
            enabled, _, _ = evaluate(key, rules, host_configured, {}, "keep")
            remaining = [rule for rule in rules if rule not in enabled]
            if remaining:
                missing[key][host] = remaining
    return {
        "targets": targets, "groups": options.get("groups", {}), "entries": entries, "scope": scope,
        "configured": configured, "configured_hosts": configured_hosts,
        "pending": pending, "missing": missing,
        "prompts": [prompt_for(key, record, pending[key], targets, configured)
                    for key, record in FAMILIES.items() if key in pending],
        "missing_prompts": [prompt_for(key, record, missing[key], targets, configured)
                            for key, record in FAMILIES.items() if key in missing],
        "lines": ["Matched checklists: {} of {} target(s). {} input group(s) need review.".format(
            matched, len(targets), len(pending))],
    }


def valid_text(value, maximum=8192):
    return (isinstance(value, str) and len(value) <= maximum and not any(
        marker in value for marker in ("{{", "{%", "{#", "\x00", "\r")))


def absolute_path(value):
    return (valid_text(value) and "\n" not in value and value != "/" and value.startswith("/") and
            ".." not in PurePosixPath(value).parts)


def checked_values(values, record):
    if not isinstance(values, dict):
        raise ValueError("Each scoped answer must be a JSON object")
    result = {}
    for key, value in values.items():
        if key == "approve":
            example = False
        elif key in record.example:
            example = record.example[key]
        else:
            raise ValueError("An input key is not supported for this question")
        if type(value) is not type(example):
            raise ValueError("Use the value type shown in the example for " + key)
        if key.endswith("_repairs") and not all(absolute_path(path) and isinstance(name, str)
                                                 and re.fullmatch(r"[\w.@-]+", name)
                                                 for path, name in value.items()):
            raise ValueError("Enter absolute paths mapped to account or group names for " + key)
        if isinstance(value, list):
            test = absolute_path if key.endswith(("_mounts", "_files", "_paths")) else valid_text
            if not all(test(item) and item.strip() and "\n" not in item for item in value):
                raise ValueError("Check each list entry for " + key)
        if isinstance(value, str) and not valid_text(value):
            raise ValueError("Invalid or oversized text for " + key)
        if key in {"stig_sssd_ca_source", "stig_usbguard_policy_file", "stig_audit_log_path"} and not absolute_path(value):
            raise ValueError("Enter an absolute file path for " + key)
        if key == "stig_audit_collector_port" and not 1 <= value <= 65535:
            raise ValueError("Enter a TCP port from 1 through 65535")
        if key == "stig_usbguard_policy_file":
            path = Path(value)
            if not path.is_file() or path.stat().st_size > 65536:
                raise ValueError("Use an approved regular USBGuard policy file up to 64 KiB")
            with path.open(encoding="utf-8") as stream:
                value = stream.read(65537)
            if not value.strip() or not valid_text(value, maximum=65536):
                raise ValueError("The USBGuard policy file is empty, invalid or too large")
            key = "stig_usbguard_policy"
        result[key] = value
    return result


def scoped_values(document, record, eligible, targets, groups):
    if not isinstance(document, dict):
        raise ValueError("Enter keep, skip, approve, or a JSON object")
    if not {"default", "groups", "hosts"}.intersection(document):
        values = checked_values(document, record)
        return {host: dict(values) for host in eligible}
    if set(document).difference({"default", "groups", "hosts"}):
        raise ValueError("Use default, groups, and hosts together for a scoped answer")
    has_default = "default" in document
    defaults = checked_values(document.get("default", {}), record)
    if not all(isinstance(document.get(section, {}), dict) for section in ("groups", "hosts")):
        raise ValueError("The groups and hosts entries must be JSON objects")
    scoped = defaultdict(dict)
    for group, settings in document.get("groups", {}).items():
        members = set(groups.get(group, ())).intersection(eligible)
        if not members:
            raise ValueError("An inventory group has no eligible hosts for this question: " + group)
        settings = checked_values(settings, record)
        for host in members:
            for key, value in settings.items():
                if key in scoped[host] and scoped[host][key] != value:
                    raise ValueError("Overlapping groups disagree on " + key + " for " + host)
                scoped[host][key] = value
    seen = set()
    for ident, settings in document.get("hosts", {}).items():
        matches = [host for host in eligible if ident in {host, targets[host]}]
        if len(matches) != 1 or matches[0] in seen:
            raise ValueError("An answer targets an ambiguous, repeated or ineligible host: " + ident)
        host = matches[0]
        seen.add(host)
        scoped[host].update(checked_values(settings, record))
    if has_default:
        return {host: dict(defaults, **scoped[host]) for host in eligible}
    return dict(scoped)


def rule_input_ok(rule, record, values, approved):
    if not all(values.get(key) for key in record.required):
        return False
    if rule in OWNERSHIP_INPUT:
        return bool(values.get(OWNERSHIP_INPUT[rule]))
    if rule == "V-230226":
        return bool(values.get("stig_gnome_login_banner"))
    if rule == "V-244519":
        return approved or bool(values.get("stig_gnome_login_banner"))
    if rule == "V-251718":
        return bool(values.get("stig_boot_text_approved") or values.get("stig_graphical_target_exception"))
    return True


def evaluate(key, rules, configured, submitted, keyword):
    record = FAMILIES[key]
    settings = dict(submitted)
    approval_answer = settings.pop("approve", None)
    if keyword == "approve":
        settings.update({name: True for name in record.example if name in REVIEW_FLAGS})
    values = dict(configured, **settings)
    keeps_approval = bool(record.keep) and all(values.get(flag) for flag in record.keep)
    exception = (key == "boot_target" and values.get("stig_graphical_target_exception") or
                 key == "forwarding" and values.get("stig_ipv4_router") or
                 key == "dns" and values.get("stig_dns_cloud_ha_exception"))
    supplied_approval = any(settings.get(flag) is True for flag in REVIEW_FLAGS)
    approved = approval_answer if approval_answer is not None else (
        (keyword == "keep" and keeps_approval) or bool(exception) or supplied_approval)
    ready = approval_answer is not False and (not record.approval or approved)
    enabled = [rule for rule in rules if ready and rule_input_ok(rule, record, values, approved)]
    return enabled, settings, values


def resolve(options):
    proposal = options["plan"]
    choice = options["choice"]
    if choice not in {"safe", "keep", "review"}:
        raise ValueError("Choose safe, keep, or review")
    targets = proposal["targets"]
    results = {host: {"enabled": item["automatic"] + item["review_only"], "deferred": dict(item["deferred"]), "inputs": {}}
               for host, item in proposal["entries"].items()}
    guided = defaultdict(set)
    automatic = defaultdict(set)
    reviewed_inputs = defaultdict(set)
    for host, item in proposal["entries"].items():
        for rule in item["automatic"]:
            automatic[rule].add(host)
    answers = options.get("answers", {})
    for key, family_hosts in proposal["pending"].items():
        record = FAMILIES[key]
        if choice == "keep":
            attempts = [(family_hosts, "keep")]
            missing = proposal["missing"].get(key, {})
            if missing and answers.get(key, "").strip():
                attempts.append((missing, answers[key].strip()))
        else:
            answer = answers.get(key, "").strip() if choice == "review" else choice
            attempts = [(family_hosts, answer or ("skip" if record.approval else "keep"))]
        for attempt, (eligible, answer) in enumerate(attempts):
            keyword = answer.lower()
            if keyword in {"safe", "skip"}:
                chosen = {}
            elif keyword in {"keep", "approve"}:
                chosen = {host: {"approve": True} if keyword == "approve" else {} for host in eligible}
            else:
                chosen = scoped_values(json.loads(answer, object_pairs_hook=unique_json_keys), record,
                                       eligible, targets, proposal["groups"])
            for host, rules in eligible.items():
                target = results[host]
                configured = dict(proposal["configured"], **proposal["configured_hosts"].get(host, {}))
                enabled, settings, values = evaluate(key, rules if host in chosen else [], configured,
                                                     chosen.get(host, {}), keyword)
                if choice == "keep" and attempt and enabled and any(
                    configured.get(name) and configured[name] != value for name, value in settings.items()
                ):
                    raise ValueError("Choose review to replace an existing configured value for " + host)
                for rule in rules:
                    if rule in enabled:
                        guided[rule].add(host)
                        target["deferred"].pop(rule, None)
                    else:
                        reason = "guidance was skipped" if host not in chosen else "required inputs or approval were not supplied"
                        target["deferred"][rule] = "Review required. {} — {}.".format(record.title, reason)
                if enabled:
                    report_keys = set(record.example).union(settings).difference({"stig_usbguard_policy_file"})
                    for name in sorted(report_keys.intersection(values)):
                        display = json.dumps(summarize_value(name, values[name]), sort_keys=True)
                        reviewed_inputs[(name, display)].add(host)
                    for name, value in settings.items():
                        if name in target["inputs"] and target["inputs"][name] != value:
                            raise ValueError("Two answers disagree on " + name + " for " + host)
                        target["inputs"][name] = value
                    target["enabled"].extend(enabled)
    lines = []
    for mode, rows in (("Automatic", automatic), ("Guided", guided)):
        for rule, hosts in sorted(rows.items()):
            lines.append("{} {} — [{}]".format(mode, rule, describe_hosts(hosts, targets)))
    for (name, display), hosts in sorted(reviewed_inputs.items()):
        lines.append("  {} = {} — [{}]".format(name, display, describe_hosts(hosts, targets)))
    if not lines:
        lines.append("No automatic or guided changes are selected.")
    return {"hosts": results, "lines": lines, "scope": proposal["scope"], "requires_confirmation": bool(guided)}


if __name__ == "__main__":
    try:
        operation = {"plan": plan, "resolve": resolve}[sys.argv[1]]
        payload = json.load(sys.stdin, object_pairs_hook=unique_json_keys)
        print(json.dumps(operation(payload)))
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, RecursionError) as error:
        sys.exit("Guided remediation failed: {}".format(error))
