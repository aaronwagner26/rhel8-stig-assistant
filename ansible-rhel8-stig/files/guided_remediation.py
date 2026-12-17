#!/usr/bin/env python3
"""Plan run-scoped approvals for eligible checklist findings on the controller."""

from collections import defaultdict, namedtuple
import json
from pathlib import Path, PurePosixPath
import re
import sys
from textwrap import fill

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
    "chrony_sources": family("230484", "Set the servers Chrony uses to synchronize time",
                             {"stig_ntp_servers": ["ntp-a.example.org", "ntp-b.example.org"]},
                             required=("stig_ntp_servers",),
                             note="Use only approved time sources. Chrony may restart to load them."),
    "ownership": family("230319 230326 230327 244532 230318 230322", "Review exact paths and intended owners or groups", {
        "stig_owner_repairs": {"/path/to/file": "approved-user"},
        "stig_group_repairs": {"/path/to/file": "approved-group"},
        "stig_public_directory_owner_repairs": {"/path/to/public-dir": "approved-user"},
        "stig_public_directory_group_repairs": {"/path/to/public-dir": "approved-group"},
        "stig_home_root_group_repairs": {"/home/user": "approved-group"},
        "stig_home_content_group_repairs": {"/home/user/path": "approved-group"},
    }, note="Verify NSS lookups first, and supply only the paths and identities approved on the selected hosts."),
    "firewall": family("244544", "Start firewalld and enable it at boot if needed",
                       {"stig_firewalld_start_reviewed": True}, approval=True, keep=("stig_firewalld_start_reviewed",),
                       required=("stig_firewalld_start_reviewed",),
                       note="The firewall can block management SSH. Verify permanent rules and independent console or SSH access first."),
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
    "sshd_restart": family("244525 288830", "Update SSH configuration and restart the active SSH daemon if needed",
                           {"stig_sshd_restart_reviewed": True}, approval=True, keep=("stig_sshd_restart_reviewed",),
                           required=("stig_sshd_restart_reviewed",),
                           note="The SSH restart can interrupt access. Test an independent management connection first."),
    "ipv4_redirects": family("244553", "Disable IPv4 redirects persistently and optionally live",
                             {"stig_ipv4_redirects_live_reviewed": True}, approval=True,
                             keep=("stig_ipv4_redirects_live_reviewed",),
                             note="Review dependencies on redirects. Applying the setting live can change routing. Otherwise it is staged for later activation."),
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

INPUT_LABELS = {
    "stig_system_crypto_change_reviewed": "Have you checked crypto compatibility and tested console access?",
    "stig_repo_files": "Local repository files approved for changes",
    "stig_grub_password_reviewed": "Have you tested GRUB console recovery and supplied the password through Vault?",
    "stig_nodev_mounts": "Approved mounts where device files should be disabled",
    "stig_audit_collector": "Approved audit collector host name or IP address",
    "stig_audit_collector_port": "Audit collector TCP port",
    "stig_audit_plain_tcp_approved": "Has the site approved sending audit logs unencrypted on this protected network?",
    "stig_audit_log_path": "Local audit log file to forward",
    "stig_usb_rebuild_initramfs": "Rebuild the early boot image now?",
    "stig_fapolicyd_enforcement_reviewed": "Have you tested the allowlist and automation in permissive mode?",
    "stig_logind_cloud_exception": "Does the selected host have a documented cloud idle-timeout exception?",
    "stig_sudo_password_access_verified": "Have you tested password-based administrative access?",
    "stig_sudo_rewrite_paths": "Approved local sudoers files where the password requirement may change",
    "stig_sssd_ca_source": "Approved certificate bundle file on the Ansible server",
    "stig_sssd_smartcard_ready": "Have you verified card logon and recovery access?",
    "stig_ntp_servers": "Approved NTP servers to synchronize the system clock",
    "stig_owner_repairs": "File or directory paths and their approved owners",
    "stig_group_repairs": "File or directory paths and their approved groups",
    "stig_public_directory_owner_repairs": "Public directory paths and their approved owners",
    "stig_public_directory_group_repairs": "Public directory paths and their approved groups",
    "stig_home_root_group_repairs": "Home directory paths and their approved groups",
    "stig_home_content_group_repairs": "Paths inside home directories and their approved groups",
    "stig_firewalld_start_reviewed": "Allow firewalld to start or be enabled after testing management access?",
    "stig_ipv4_router": "Is this host an approved IPv4 router that must keep forwarding?",
    "stig_noexec_home_mounts": "Approved home directory mounts where programs must not run",
    "stig_dns_servers": "Approved DNS server IP addresses",
    "stig_dns_nm_connection_uuid": "NetworkManager connection UUID to receive the DNS settings",
    "stig_dns_static_resolv_conf": "Is the DNS resolver file managed directly instead of by NetworkManager?",
    "stig_dns_cloud_ha_exception": "Does this host have a documented cloud DNS exception?",
    "stig_epel_repo_files": "Local EPEL repository files approved for disabling",
    "stig_mission_packages": "Packages approved to remain installed for the workload",
    "stig_remove_unneeded_packages": "Packages approved for removal",
    "stig_gnome_login_banner": "Approved graphical login banner text",
    "stig_boot_text_approved": "Approve changing the default boot target to text mode?",
    "stig_graphical_target_exception": "Does this host have a documented exception to keep graphical boot?",
    "stig_nfs_mounts": "Approved NFS mount paths for the displayed restrictions",
    "stig_usbguard_activation_approved": "Have you verified the USB rules and tested recovery without USB?",
    "stig_usbguard_policy_file": "Approved USBGuard rules file on the Ansible server",
    "stig_usbguard_policy": "USBGuard rules",
    "stig_sshd_restart_reviewed": "Allow an SSH restart after testing independent management access?",
    "stig_ipv4_redirects_live_reviewed": "Apply the IPv4 redirect change to the running system now?",
    "stig_ipv4_rp_filter_reviewed": "Have you confirmed strict filtering will preserve routing and management access?",
    "stig_loaded_module_block_reviewed": "Allow staging blocks for modules currently in use after reviewing dependencies?",
}

INPUT_HELP = {
    "stig_ipv4_redirects_live_reviewed": "Yes applies this change to the running kernel now. No writes the persistent setting for later activation.",
    "stig_boot_text_approved": "Yes changes the default boot target, which takes effect on the next boot.",
    "stig_graphical_target_exception": "Yes retains the existing graphical boot target for an approved exception.",
    "stig_firewalld_start_reviewed": "Yes permits starting firewalld and enabling it at boot after access has been tested.",
    "stig_sshd_restart_reviewed": "Yes permits restarting the active SSH daemon when the configuration changes.",
    "stig_usbguard_policy_file": "Enter an approved policy file on the Ansible server. If left unset, the task can use a configured inline policy or the approved policy already on the host.",
    "stig_gnome_login_banner": "Type the approved banner on one line, or enter file followed by the path to an approved text file on the Ansible server.",
}

SCOPED_INPUTS = {"stig_logind_cloud_exception": {"V-257258"}}
SCOPED_INPUTS.update({name: {rule} for rule, name in OWNERSHIP_INPUT.items()})


def endpoint_label(host, targets):
    return "{} ({})".format(targets[host], host) if host != targets[host] else host


def describe_hosts(hosts, targets):
    return ", ".join(endpoint_label(host, targets) for host in sorted(hosts))


def summarize_value(key, value):
    if key in {"stig_gnome_login_banner", "stig_usbguard_policy"} and value:
        return "{} characters configured".format(len(value))
    return value


def display_value(key, value):
    value = summarize_value(key, value)
    if key == "stig_ipv4_redirects_live_reviewed" and isinstance(value, bool):
        return "Yes (change the running kernel)" if value else "No (keep the runtime setting)"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, list) and value:
        return ", ".join(map(str, value))
    if isinstance(value, dict) and value:
        return ", ".join("{} = {}".format(path, account) for path, account in value.items())
    return "Not set" if value in (None, "", [], {}) else str(value)


def fields_for(record, selected):
    return [key for key in record.example if key not in SCOPED_INPUTS or SCOPED_INPUTS[key].intersection(selected)]


def configured_values(values, record):
    return {
        key: (value.strip().lower() in {"yes", "true", "on", "1"}
              if isinstance(record.example.get(key), bool) and isinstance(value, str) else value)
        for key, value in values.items()
    }


def input_prompt(key, example, current):
    if isinstance(example, bool):
        hint = "Type yes or no."
    elif isinstance(example, dict):
        hint = "Type path=account, separated by commas for multiple paths. Example — " + ", ".join(
            "{}={}".format(path, account) for path, account in example.items())
    elif isinstance(example, list):
        hint = "Separate entries with commas. Example — " + ", ".join(example or ["iprutils", "tuned"])
    elif isinstance(example, int):
        hint = "Type the port number. Example — " + str(example)
    elif key == "stig_gnome_login_banner":
        hint = "File example — file /secure/login-banner.txt"
    else:
        hint = "Example — " + (example or "12345678-1234-1234-1234-123456789abc")
    return {"key": key, "text": "\n\n".join(fill(part, width=84) for part in (
        INPUT_LABELS[key], INPUT_HELP.get(key, ""), "Playbook value for this run — " + display_value(key, current),
        hint,
    ) if part)}


def prompt_for(key, record, hosts, targets, groups, configured):
    configured = configured_values(configured, record)
    selected = {rule for rules in hosts.values() for rule in rules}
    ids = sorted(selected)
    names = fields_for(record, selected)
    fields = [dict(input_prompt(name, record.example[name], configured.get(name)),
                   ids=sorted(SCOPED_INPUTS.get(name, selected).intersection(selected)))
              for name in names]
    current = ["  {} — {}".format(INPUT_LABELS[name], display_value(name, configured.get(name)))
               for name in names]
    host_labels = [endpoint_label(host, targets) for host in sorted(hosts)]
    eligible_groups = [name for name, members in sorted(groups.items())
                       if name not in {"all", "ungrouped"} and set(members).intersection(hosts)]
    return {"key": key, "title": record.title, "ids": ids, "fields": fields, "hosts": host_labels, "groups": eligible_groups,
            "text": "\n\n".join(part for part in (
        "What changes\n" + fill("{} — {}".format(record.title, ", ".join(ids)), width=84),
        "Before you approve\n" + fill(record.note, width=84) if record.note else "",
        "Affected IPs ({})\n{}".format(len(hosts), fill(", ".join(host_labels), width=84)),
        ("Playbook inputs for this run\n"
         "Values come from the playbook and any extra-var overrides.\n"
         + "\n".join(fill(line, width=84, subsequent_indent="    ") for line in current))
        if current else "Playbook inputs for this run\n  This item has no value to keep. Option 3 prepares the change for review.",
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
        "pending": pending, "missing": missing, "finding_titles": {key: row.get("title", key) for key, row in findings.items()},
        "prompts": [prompt_for(key, record, pending[key], targets, options.get("groups", {}), configured)
                    for key, record in FAMILIES.items() if key in pending],
        "missing_prompts": [prompt_for(key, record, missing[key], targets, options.get("groups", {}), configured)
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


def plain_value(key, raw, example):
    if not valid_text(raw) or "\n" in raw:
        raise ValueError("Enter the value on one line for " + INPUT_LABELS[key])
    if isinstance(example, bool):
        if raw.lower() not in {"yes", "no"}:
            raise ValueError("Answer yes or no for — " + INPUT_LABELS[key])
        return raw.lower() == "yes"
    if isinstance(example, int):
        if not re.fullmatch(r"[0-9]+", raw) or len(raw) > 5:
            raise ValueError("Enter a TCP port from 1 through 65535")
        return int(raw)
    if isinstance(example, list):
        return [part.strip() for part in raw.split(",")]
    if isinstance(example, dict):
        assignments = {}
        for part in raw.split(","):
            path, separator, identity = part.rpartition("=")
            path, identity = path.strip(), identity.strip()
            if not separator or not absolute_path(path) or not identity or path in assignments:
                raise ValueError("Enter each absolute path once, using path=account for — " + INPUT_LABELS[key])
            assignments[path] = identity
        return assignments
    if key == "stig_gnome_login_banner" and raw.startswith("file "):
        location = raw[5:].strip()
        if not absolute_path(location):
            raise ValueError("Enter file followed by an absolute path on the Ansible server")
        path = Path(location)
        try:
            if not path.is_file():
                raise ValueError("The banner path must be a regular file on the Ansible server")
            with path.open(encoding="utf-8") as stream:
                banner = stream.read(8193)
        except (OSError, UnicodeError):
            raise ValueError("Could not read the banner file as UTF-8 on the Ansible server") from None
        if not banner.strip() or not valid_text(banner):
            raise ValueError("Use a nonempty plain-text banner file up to 8192 characters")
        return banner
    return raw


def plain_scope(scope, eligible, targets, groups):
    if not valid_text(scope) or "\n" in scope:
        raise ValueError("Enter all, group NAME, or ips followed by a comma-separated list")
    words = scope.strip().split(None, 1)
    operation = words[0].lower() if words else ""
    if words and len(words) == 1 and operation == "all":
        return set(eligible)
    if len(words) == 2 and operation == "group":
        members = set(groups.get(words[1], ())).intersection(eligible)
        if not members:
            raise ValueError("Enter one of the inventory groups listed for this change")
        return members
    if len(words) == 2 and operation == "ips":
        members = set()
        for endpoint in words[1].split(","):
            matches = [host for host in eligible if endpoint.strip() in {host, targets[host]}]
            if len(matches) != 1 or matches[0] in members:
                raise ValueError("Use only listed IPs or host names, once each")
            members.add(matches[0])
        return members
    raise ValueError("Enter all, group NAME, or ips followed by a comma-separated list")


def plain_answer(answer, record, eligible, targets, groups):
    action = answer.get("action")
    if action == "skip":
        return "skip", {}
    if action not in {"keep", "prepare"}:
        raise ValueError("Choose one of the displayed options")
    scope = plain_scope(answer.get("scope"), eligible, targets, groups)
    values = answer.get("values", {})
    permitted = set(fields_for(record, {rule for rules in eligible.values() for rule in rules}))
    if not isinstance(values, dict) or set(values).difference(permitted):
        raise ValueError("Enter only the settings asked for in this question")
    if any(not isinstance(value, str) for value in values.values()):
        raise ValueError("Type the requested settings as text")
    if action == "keep":
        if any(value.strip() for value in values.values()):
            raise ValueError("Choose the option to enter new values before replacing a configured setting")
        return "keep", dict.fromkeys(scope, {})
    settings = {key: plain_value(key, raw.strip(), record.example[key])
                for key, raw in values.items() if raw.strip()}
    settings["approve"] = True
    try:
        validated = checked_values(settings, record)
    except (OSError, ValueError) as error:
        message = str(error)
        for key in settings:
            if key in INPUT_LABELS:
                message = message.replace(key, INPUT_LABELS[key])
        raise ValueError(message) from None
    return "prepare", {host: {name: value for name, value in validated.items()
                              if name not in SCOPED_INPUTS or SCOPED_INPUTS[name].intersection(eligible[host])}
                       for host in scope}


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
    values = dict(configured_values(configured, record), **settings)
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
    input_issues = []
    for host, item in proposal["entries"].items():
        for rule in item["automatic"]:
            automatic[rule].add(host)
    answers = options.get("answers", {})
    for key, family_hosts in proposal["pending"].items():
        record = FAMILIES[key]
        response = answers.get(key, "")
        response = response.strip() if isinstance(response, str) else response
        if choice == "keep":
            attempts = [(family_hosts, "keep")]
            missing = proposal["missing"].get(key, {})
            if missing and response:
                attempts.append((missing, response))
        else:
            answer = response if choice == "review" else choice
            attempts = [(family_hosts, answer or ("skip" if record.approval else "keep"))]
        for attempt, (eligible, answer) in enumerate(attempts):
            issue = ""
            if isinstance(answer, dict):
                try:
                    keyword, chosen = plain_answer(answer, record, eligible, targets, proposal["groups"])
                except ValueError as error:
                    keyword, chosen, issue = "skip", {}, str(error)
                    input_issues.append("Skipped {} — {}".format(record.title, issue))
            elif answer.lower() in {"safe", "skip"}:
                keyword = answer.lower()
                chosen = {}
            elif answer.lower() in {"keep", "approve"}:
                keyword = answer.lower()
                chosen = {host: {"approve": True} if keyword == "approve" else {} for host in eligible}
            else:
                keyword = "scoped"
                chosen = scoped_values(json.loads(answer, object_pairs_hook=unique_json_keys), record,
                                       eligible, targets, proposal["groups"])
            for host, rules in eligible.items():
                target = results[host]
                configured = configured_values(dict(proposal["configured"], **proposal["configured_hosts"].get(host, {})),
                                               record)
                enabled, settings, values = evaluate(key, rules if host in chosen else [], configured,
                                                     chosen.get(host, {}), keyword)
                host_issue = issue
                if choice == "keep" and attempt and enabled and any(
                    configured.get(name) and configured[name] != value for name, value in settings.items()
                ):
                    host_issue = "Choose the option to review every question before replacing a configured value"
                    if not isinstance(answer, dict):
                        raise ValueError(host_issue + " for " + host)
                    input_issues.append("Skipped {} on {} — {}".format(record.title, endpoint_label(host, targets), host_issue))
                    enabled = []
                for rule in rules:
                    if rule in enabled:
                        guided[rule].add(host)
                        target["deferred"].pop(rule, None)
                    else:
                        reason = host_issue or ("guidance was skipped" if host not in chosen else
                                           "required inputs or approval were not supplied")
                        target["deferred"][rule] = "Review required. {} — {}.".format(record.title, reason)
                if enabled:
                    report_keys = set(record.example).union(settings).difference({"stig_usbguard_policy_file"})
                    for name in sorted(report_keys.intersection(values)):
                        display = display_value(name, values[name])
                        reviewed_inputs[(name, display)].add(host)
                    for name, value in settings.items():
                        if name in target["inputs"] and target["inputs"][name] != value:
                            raise ValueError("Two answers disagree on " + name + " for " + host)
                        target["inputs"][name] = value
                    target["enabled"].extend(enabled)
    lines = []
    for mode, rows in (("Automatic", automatic), ("Guided", guided)):
        for rule, hosts in sorted(rows.items()):
            title = proposal.get("finding_titles", {}).get(rule, rule)
            lines.append("{} {} — {} — [{}]".format(mode, rule, title, describe_hosts(hosts, targets)))
    for (name, display), hosts in sorted(reviewed_inputs.items()):
        lines.append("  {} — {} — [{}]".format(INPUT_LABELS[name], display, describe_hosts(hosts, targets)))
    if not lines:
        lines.append("No automatic or guided changes are selected.")
    return {"hosts": results, "lines": lines, "scope": proposal["scope"], "input_issues": input_issues,
            "requires_confirmation": bool(guided)}


if __name__ == "__main__":
    try:
        operation = {"plan": plan, "resolve": resolve}[sys.argv[1]]
        payload = json.load(sys.stdin, object_pairs_hook=unique_json_keys)
        print(json.dumps(operation(payload)))
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, RecursionError) as error:
        sys.exit("Guided remediation failed: {}".format(error))
