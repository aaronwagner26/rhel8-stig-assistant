#!/usr/bin/python
# -*- coding: utf-8 -*-
"""RHEL 8 network settings that require validation across multiple files."""
from collections import Counter
import configparser
import glob
import ipaddress
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import traceback

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.parsing.convert_bool import boolean


SSH_IDS = {
    "V-230251": ("server", "macs"),
    "V-230252": ("server", "ciphers"),
    "V-272482": ("client", "macs"),
    "V-272483": ("client", "ciphers"),
}
SYSTEM_FIPS = "V-230223"
FIPS_POLICY_HASHES = {"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA3-256", "SHA3-384", "SHA3-512"}
SSH_ALGORITHMS = {
    "macs": {
        "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512", "hmac-sha2-256",
    },
    "ciphers": {
        "aes256-gcm@openssh.com", "aes256-ctr", "aes128-gcm@openssh.com", "aes128-ctr",
    },
}
SYSCTL_KEYS = {"net.ipv4.conf.all.forwarding", "net.ipv4.ip_forward"}
CHRONY_SOURCES = "V-230484"
CHRONY_PORTS = {"V-230485": "port", "V-230486": "cmdport"}
BLOCKED_MODULES = {
    "V-230494": "atm",
    "V-230495": "can",
    "V-230496": "sctp",
    "V-230497": "tipc",
    "V-230498": "cramfs",
    "V-230499": "firewire-core",
}


class ReviewRequired(Exception):
    pass


class NetworkModule(AnsibleModule):
    remediation = None

    def fail_json(self, msg, **details):
        current = self.remediation
        if current and current.active_rules:
            msg = "{} — {}".format(", ".join(current.active_rules), msg)
            details.setdefault("failed_rules", list(current.active_rules))
            details.setdefault("status", dict(current.status))
            details.setdefault("backups", list(current.backups))
            details.setdefault("changed", current.changed)
            details.setdefault("changed_rules", sorted(current.changed_rules))
            details.setdefault("reboot_required", current.reboot)
        super().fail_json(msg=msg, **details)


def read(path):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as stream:
        return stream.read()


def active(line):
    value = line.strip()
    return bool(value and not value.startswith(("#", ";")))


def config_text(lines):
    return "\n".join(lines) + "\n"


def annotated(line):
    return "# STIG previous: " + line.lstrip()


def chrony_port_config(lines, directive):
    assignments = [(index, fields[1:]) for index, fields in enumerate(line.split() for line in lines)
                   if fields and fields[0].lower() == directive]
    replacement = list(lines)
    for index, value in assignments:
        if value != ["0"]:
            replacement[index] = annotated(lines[index])
    if not any(value == ["0"] for _, value in assignments):
        index = assignments[0][0] + 1 if assignments else len(lines)
        replacement.insert(index, directive + " 0")
    return replacement


def resolver_addresses(content):
    addresses = []
    for address in re.findall(r"(?mi)^\s*nameserver\s+(\S+)", content):
        try:
            value = str(ipaddress.ip_address(address))
        except ValueError:
            continue
        if value not in addresses:
            addresses.append(value)
    return addresses


def resolver_config(content, approved):
    lines = content.splitlines()
    new = []
    remaining = list(approved)
    for line in lines:
        if not re.match(r"^\s*nameserver\b", line, re.I):
            new.append(line)
            continue
        if not remaining:
            new.append(annotated(line))
            continue
        expected = remaining.pop(0)
        if resolver_addresses(line) == [expected]:
            new.append(line)
        else:
            new.extend([annotated(line), "nameserver " + expected])
    new.extend("nameserver " + address for address in remaining)
    return config_text(new)


class Network:
    def __init__(self, module):
        self.module = module
        self.module.remediation = self
        self.active_rules = ()
        self.status = {}
        self.backups = []
        self.changed = False
        self.changed_rules = set()
        self.reboot = False
        self.initramfs_contents = None

    def note_change(self, rules=None):
        self.changed = True
        self.changed_rules.update(self.active_rules if rules is None else rules)

    def command(self, args, check=True, environment=None):
        env = dict(os.environ, LC_ALL="C")
        if environment:
            env.update(environment)
        call = subprocess.run(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            encoding="utf-8", errors="replace", timeout=45,
        )
        if check and call.returncode:
            raise ReviewRequired(
                "{} failed (rc={}): {}".format(
                    os.path.basename(args[0]), call.returncode,
                    (call.stderr or call.stdout).strip()[:400],
                )
            )
        return call

    def unit_state(self, unit):
        return self.command(["/usr/bin/systemctl", "is-active", unit], check=False).stdout.strip()

    def atomic_write(self, path, content):
        # mkstemp plus fdopen supports the native RHEL 8 Python 3.6 runtime.
        descriptor, temp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".stig-")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", errors="surrogateescape", newline="") as stream:
                stream.write(content)
            if not os.path.exists(path):
                os.chmod(temp_path, 0o644)
            # Ansible core versions without keep_dest_attrs already preserve the existing attributes.
            self.module.atomic_move(temp_path, path)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)

    def deploy(self, edits, validate=None, activate=None, recover=None, rules=None):
        originals = {}
        written = []
        activated = False
        try:
            for path, new in edits.items():
                path = os.path.realpath(path)
                old = read(path) if os.path.exists(path) else None
                if old == new:
                    continue
                originals[path] = old
                if old is not None and self.module.params["backup"]:
                    self.backups.append(self.module.backup_local(path))
                self.atomic_write(path, new)
                written.append(path)
            if validate:
                validate()
            if activate:
                activated = True
                activate()
        except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as initial:
            try:
                for path in reversed(written):
                    if originals[path] is None:
                        os.unlink(path)
                    else:
                        self.atomic_write(path, originals[path])
            except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as recovery:
                self.rollback_failure("Network configuration could not be fully restored", initial, recovery)
            if activated and (recover or activate):
                try:
                    (recover or activate)()
                except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as recovery:
                    self.rollback_failure("Network configuration was restored but runtime recovery failed", initial, recovery)
            raise
        if written:
            self.note_change(rules)
        return bool(written)

    def rollback_failure(self, explanation, initial, recovery):
        self.module.fail_json(
            msg="{}: {}".format(explanation, recovery),
            initial_error=str(initial),
            exception=traceback.format_exc(),
            changed=True,
        )

    def run(self):
        enabled = self.module.params["enabled"]
        if boolean(enabled.get("V-288830", False), strict=False):
            self.record(["V-288830"], self.sshd_inherit_policy)
        if boolean(enabled.get("V-244525", False), strict=False):
            self.record(["V-244525"], self.sshd_client_alive)
        ssh = [rule for rule in SSH_IDS if boolean(enabled.get(rule, False), strict=False)]
        system_fips = boolean(enabled.get(SYSTEM_FIPS, False), strict=False)
        if ssh or system_fips:
            self.record(ssh + ([SYSTEM_FIPS] if system_fips else []), lambda: self.crypto_policy(ssh, system_fips))
        chrony_ports = [rule for rule in CHRONY_PORTS if boolean(enabled.get(rule, False), strict=False)]
        if chrony_ports and self.module.params.get("ntp_server_approved", False):
            self.record(chrony_ports, lambda: "Not applicable. Approved and documented NTP time server.")
            chrony_ports = []
        chrony = ([CHRONY_SOURCES] if boolean(enabled.get(CHRONY_SOURCES, False), strict=False) else []) + chrony_ports
        if chrony:
            self.record(chrony, lambda: self.chrony(chrony))
        for rule, operation in (
            ("V-288829", self.openssl),
            ("V-244528", self.gssapi),
            ("V-230316", self.dns),
            ("V-244544", self.firewall_active),
            ("V-230504", self.firewall_zones),
            ("V-250317", self.forwarding),
            ("V-284947", self.rp_filter),
            ("V-244553", self.accept_redirects),
        ):
            if boolean(enabled.get(rule, False), strict=False):
                self.record([rule], operation)
        for rule, module in BLOCKED_MODULES.items():
            if boolean(enabled.get(rule, False), strict=False):
                self.record([rule], lambda: self.disable_module(module))

    def record(self, rules, operation):
        self.active_rules = tuple(rules)
        try:
            result = operation()
        except (ReviewRequired, ValueError, OSError, subprocess.SubprocessError) as error:
            result = "Review required. {}".format(error)
        except Exception as error:
            self.module.fail_json(msg=str(error) or type(error).__name__, exception=traceback.format_exc())
        finally:
            self.active_rules = ()
        if isinstance(result, dict):
            self.status.update(result)
        else:
            self.status.update({rule: result for rule in rules})

    def ssh_server_args(self, allow_crypto_override=False, require_stock=False):
        backend = "/etc/crypto-policies/back-ends/opensshserver.config"
        sysconfig = "/etc/sysconfig/sshd"
        exec_start = self.command([
            "/usr/bin/systemctl", "show", "--property=ExecStart", "--value", "sshd.service",
        ]).stdout
        env_files = self.command([
            "/usr/bin/systemctl", "show", "--property=EnvironmentFiles", "--value", "sshd.service",
        ]).stdout
        if "$CRYPTO_POLICY" not in exec_start or backend not in env_files:
            raise ReviewRequired("The sshd unit does not use the standard RHEL 8 crypto policy backend.")
        if require_stock:
            sources = re.findall(r"(?:^|\s)(/\S+)(?=\s|$)", env_files)
            stock_launch = re.search(r"/usr/sbin/sshd\s+-D\s+\$OPTIONS\s+\$CRYPTO_POLICY(?:\s*[;}]|\s*$)", exec_start)
            if sources != [backend, sysconfig] or not stock_launch:
                raise ReviewRequired("Review sshd launch arguments or environment files outside the standard RHEL 8 configuration.")
            unset = self.command([
                "/usr/bin/systemctl", "show", "--property=UnsetEnvironment", "--value", "sshd.service",
            ]).stdout.split()
            if any(value.partition("=")[0] == "CRYPTO_POLICY" for value in unset):
                raise ReviewRequired("The sshd unit explicitly unsets CRYPTO_POLICY.")
        if sysconfig in env_files and os.path.isfile(sysconfig):
            for line in read(sysconfig).splitlines():
                if active(line) and re.match(r"\s*(?:export\s+)?(?:CRYPTO_POLICY|OPTIONS)\s*=", line):
                    name, value = line.split("=", 1)
                    if name.strip().endswith("CRYPTO_POLICY") and allow_crypto_override:
                        continue
                    tokens = shlex.split(value, comments=True)
                    if name.strip().endswith("CRYPTO_POLICY") or any(tokens):
                        raise ReviewRequired(
                            "Review active {} in /etc/sysconfig/sshd before applying the vendor policy.".format(
                                name.strip()
                            )
                        )
        policy = read(backend)
        assignment = re.search(r"(?m)^\s*CRYPTO_POLICY=(.+)$", policy)
        if not assignment:
            raise ReviewRequired("The opensshserver.config backend has no active CRYPTO_POLICY assignment.")
        values = shlex.split(assignment.group(1))
        if len(values) != 1:
            raise ReviewRequired("The opensshserver.config backend uses an unsupported assignment format.")
        return shlex.split(values[0])

    def crypto_results(self, rules):
        sides = {SSH_IDS[rule][0] for rule in rules}
        backend = {}
        effective = {}
        if "server" in sides:
            arguments = self.ssh_server_args()
            backend["server"] = {
                key.lower(): value for key, value in
                (argument[2:].split("=", 1) for argument in arguments if argument.startswith("-o") and "=" in argument)
            }
            effective["server"] = self.command(["/usr/sbin/sshd", "-T"] + arguments).stdout
        if "client" in sides:
            policy = read("/etc/crypto-policies/back-ends/openssh.config")
            backend["client"] = {
                key.lower(): value for key, value in re.findall(r"(?mi)^\s*(MACs|Ciphers)\s+(\S+)", policy)
            }
            # ssh -G evaluates the system configuration without opening an SSH connection.
            effective["client"] = self.command(
                ["/usr/bin/ssh", "-G", "-F", "/etc/ssh/ssh_config", "--", self.module.params["ssh_probe_target"]]
            ).stdout
        results = {}
        for rule in rules:
            side, keyword = SSH_IDS[rule]
            output = re.search(r"(?mi)^" + keyword + r"\s+(\S+)", effective[side])
            allowed = SSH_ALGORITHMS[keyword]
            configured = set(backend[side].get(keyword, "").lower().split(",")) - {""}
            selected = set(output.group(1).lower().split(",")) if output else set()
            results[rule] = bool(configured and selected and configured <= allowed and selected <= allowed)
        return results

    def verified_fips_policy(self, current):
        path = "/etc/crypto-policies/state/CURRENT.pol"
        if current != "FIPS" or not os.path.isfile(path):
            return False
        policy = read(path)
        hashes = re.findall(r"(?m)^[ \t]*hash[ \t]*=[ \t]*([^\r\n#]+)", policy)
        sizes = re.findall(r"(?m)^[ \t]*min_rsa_size[ \t]*=[ \t]*([0-9]+)[ \t]*(?:#.*)?$", policy)
        if len(hashes) != 1 or len(sizes) != 1 or int(sizes[0]) < 2048:
            return False
        observed = set(hashes[0].split())
        allowed = FIPS_POLICY_HASHES | {"SHA2-512-224", "SHA2-512-256"}
        return FIPS_POLICY_HASHES <= observed <= allowed

    def crypto_policy(self, rules, system_fips=False):
        update = "/usr/bin/update-crypto-policies"
        current = self.command([update, "--show"]).stdout.strip() if system_fips else None
        initial = self.crypto_results(rules) if rules else {}
        if system_fips:
            initial[SYSTEM_FIPS] = self.verified_fips_policy(current)
        needing_change = [rule for rule, passed in initial.items() if not passed]
        already_satisfied = "Configured backend and effective system SSH defaults contain only STIG-listed algorithms."
        fips_satisfied = "Verified the systemwide FIPS policy, required hashes, and minimum RSA key size."

        def outcome(message, fips_message=None):
            if not system_fips and (not needing_change or len(needing_change) == len(initial)):
                return message
            return {
                rule: ((fips_satisfied if passed else fips_message or message) if rule == SYSTEM_FIPS
                       else (already_satisfied if passed else message))
                for rule, passed in initial.items()
            }

        if not needing_change:
            return outcome(already_satisfied)
        if current is None:
            current = self.command([update, "--show"]).stdout.strip()
        if current not in ("DEFAULT", "LEGACY", "FUTURE", "FIPS"):
            return outcome("Review required. Preserve the existing custom crypto policy and review its SSH backend.",
                           "Review required. The existing custom crypto policy needs a site migration plan.")
        if system_fips and not self.module.params["system_crypto_change_reviewed"]:
            return outcome("Review required. Approve the shared policy change with stig_system_crypto_change_reviewed "
                           "after reviewing SSH, TLS, and Kerberos compatibility.")
        if system_fips and os.path.lexists("/etc/crypto-policies/policies/FIPS.pol"):
            return outcome("Review required. A local FIPS policy definition supersedes the vendor policy.")
        if self.module.check_mode:
            self.note_change(needing_change)
            return outcome("Would apply the vendor FIPS crypto policy and verify enabled SSH backends and effective defaults.",
                           "Would apply the vendor FIPS policy and verify the required hashes and minimum RSA key size.")
        # Rerunning with FIPS selected can restore supported generated backend files.
        # Retain the old policy and backends to recover local overrides if validation fails.
        saved = {}
        paths = ["/etc/crypto-policies/config"] + glob.glob("/etc/crypto-policies/back-ends/*.config")
        for path in paths:
            if os.path.islink(path):
                saved[path] = (True, os.readlink(path))
            else:
                saved[path] = (False, read(path))
                if self.module.params["backup"]:
                    self.backups.append(self.module.backup_local(path))
        try:
            self.command([update, "--set", "FIPS"])
            if rules and not all(self.crypto_results(rules).values()):
                raise ReviewRequired(
                    "The available vendor FIPS policy did not satisfy the enabled SSH checks. Review package "
                    "integrity, RHEL errata, and site-specific SSH overrides."
                )
            if system_fips and not self.verified_fips_policy(self.command([update, "--show"]).stdout.strip()):
                raise ReviewRequired("The installed vendor FIPS policy did not verify the required hashes and RSA size. "
                                     "Review crypto-policies package updates for the target's RHEL release.")
        except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as change_error:
            try:
                self.command([update, "--set", current])
                for path, (symbolic, previous) in saved.items():
                    if symbolic:
                        if not os.path.islink(path) or os.readlink(path) != previous:
                            if os.path.lexists(path):
                                os.unlink(path)
                            os.symlink(previous, path)
                    elif not os.path.isfile(path) or os.path.islink(path) or read(path) != previous:
                        if os.path.islink(path):
                            os.unlink(path)
                        if self.module.params["backup"]:
                            recover = next(
                                (backup for backup in reversed(self.backups) if backup.startswith(path + ".")),
                                None,
                            )
                            if recover:
                                shutil.copy2(recover, path)
                            else:
                                self.atomic_write(path, previous)
                        else:
                            self.atomic_write(path, previous)
            except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as recovery:
                self.rollback_failure("Could not restore the previous crypto policy after validation failure", change_error, recovery)
            if len(needing_change) == len(initial):
                raise
            return outcome("Review required. {}".format(change_error))
        self.note_change(needing_change)
        self.reboot = True
        return outcome("Vendor FIPS crypto policy configured and SSH settings verified. Restart affected applications or reboot to activate.",
                       "Vendor FIPS policy configured and required cryptography verified. Restart affected applications or reboot to activate.")

    def openssl(self):
        path = "/etc/pki/tls/openssl.cnf"
        policy_file = "/etc/crypto-policies/back-ends/opensslcnf.config"
        if not os.path.isfile(policy_file):
            raise ReviewRequired("The vendor OpenSSL crypto policy backend is missing.")
        lines = read(path).splitlines()
        section = ""
        sections = {"": {}}
        section_ranges = {}
        for i, line in enumerate(lines):
            match = re.match(r"^\s*\[\s*([^\]]+?)\s*\]\s*(?:#.*)?$", line)
            if match:
                section = match.group(1)
                if section in sections:
                    raise ReviewRequired("Repeated OpenSSL section [{}] requires review.".format(section))
                sections[section] = {}
                section_ranges[section] = [i + 1, len(lines)]
                for bounds in section_ranges.values():
                    if bounds[0] != i + 1 and bounds[1] == len(lines):
                        bounds[1] = i
            elif active(line) and "=" in line:
                key, value = line.split("=", 1)
                sections[section][key.strip()] = value.split("#", 1)[0].strip()
        init = sections[""].get("openssl_conf")
        ssl = sections.get(init, {}).get("ssl_conf")
        if sections.get(ssl, {}).get("system_default") != "crypto_policy" or "crypto_policy" not in section_ranges:
            raise ReviewRequired("The stock OpenSSL initialization chain to [crypto_policy] is absent. Merge into the site OpenSSL configuration.")
        start, end = section_ranges["crypto_policy"]
        include_re = re.compile(r"^\s*\.include(?:\s*=\s*|\s+)(\S+)\s*(?:#.*)?$")
        new = lines[:start]
        seen = False
        shown = False
        has_correct = any(
            entry and entry.group(1) == policy_file
            for entry in (include_re.match(line) for line in lines[start:end])
        )
        for line in lines[start:end]:
            include = include_re.match(line)
            if not include:
                new.append(line)
                old = include_re.match(re.sub(r"^\s*#\s*", "", line))
                if old and old.group(1) == policy_file and not has_correct and not shown:
                    new.append(".include = " + policy_file)
                    shown = True
                continue
            if include.group(1) == policy_file and not seen:
                new.append(line)
                seen = True
            elif include.group(1) in (policy_file, "/etc/crypto-policies/back-ends/openssl.config"):
                new.append(annotated(line))
                if not has_correct and not shown:
                    new.append(".include = " + policy_file)
                    shown = True
            else:
                raise ReviewRequired("The OpenSSL [crypto_policy] section references a different include. Review the site crypto configuration.")
        if not seen and not shown:
            new.append(".include = " + policy_file)
        new += lines[end:]
        if new == lines:
            return "OpenSSL initialization references the vendor crypto policy backend."
        if self.module.check_mode:
            self.note_change()
            return "Would add the persistent system crypto policy include and validate OpenSSL initialization."

        def validate():
            result = self.command(["/usr/bin/openssl", "ciphers", "DEFAULT"], environment={"OPENSSL_CONF": path})
            if result.stderr.strip():
                raise ReviewRequired("OpenSSL emitted configuration diagnostics: " + result.stderr.strip()[:300])

        self.deploy({path: config_text(new)}, validate=validate)
        self.reboot = True
        return "Persistent OpenSSL policy include installed and validated. Restart OpenSSL consumers or reboot to activate."

    def ssh_config_files(self, path, seen=None):
        seen = set() if seen is None else seen
        path = os.path.realpath(path)
        if path in seen:
            return
        seen.add(path)
        lines = read(path).splitlines()
        if any(active(line) and line.rstrip().endswith("\\") for line in lines):
            raise ReviewRequired("Review continued SSH configuration directives in " + path)
        yield path, lines
        for line in lines:
            include = re.match(r"^\s*Include(?:\s+|\s*=\s*)(.+)$", line, re.I)
            if include:
                for pattern in shlex.split(include.group(1), comments=True):
                    for child in sorted(glob.glob(os.path.join("/etc/ssh", pattern))):
                        if not os.path.realpath(child).startswith("/etc/ssh/"):
                            raise ReviewRequired("Review the externally managed SSH include " + child)
                        yield from self.ssh_config_files(child, seen)

    def apply_reviewed_sshd(self, edits, verify):
        if not edits:
            verify()
            return "Verified persistent configuration."
        running = self.unit_state("sshd.service") == "active"
        if running and not self.module.params["sshd_restart_reviewed"]:
            raise ReviewRequired(
                "Verify a console or independent management login and set stig_sshd_restart_reviewed "
                "to change and restart the active sshd service."
            )
        if self.module.check_mode:
            self.note_change()
            return "Would restart active sshd after validation." if running else "Would stage settings for the next sshd start."

        def restart():
            # A full restart re-reads systemd EnvironmentFile values, unlike reload.
            self.command(["/usr/bin/systemctl", "restart", "sshd.service"])
            if self.unit_state("sshd.service") != "active":
                raise ReviewRequired("sshd did not stay active after restart.")

        self.deploy(edits, validate=verify, activate=restart if running else None)
        return "Restarted and validated sshd." if running else "Activation pending until the next sshd start."

    def sshd_inherit_policy(self):
        path = "/etc/sysconfig/sshd"
        if os.path.lexists(path) and (os.path.islink(path) or not os.path.isfile(path)):
            raise ReviewRequired("The sshd environment file is a symlink or special file. Update its authoritative source.")
        before = read(path).splitlines() if os.path.isfile(path) else []
        policy = re.compile(r"^\s*(?:export\s+)?CRYPTO_POLICY\s*(?:=|$)")
        canonical = "# CRYPTO_POLICY="
        active_policy = any(policy.match(line) for line in before)
        if active_policy:
            for line in before:
                if active(line) and (line.rstrip().endswith("\\") or not shlex.split(line, comments=True)):
                    raise ReviewRequired("Review nonstandard or continued sshd environment settings before editing.")
        arguments = self.ssh_server_args(allow_crypto_override=True, require_stock=True)
        if not arguments:
            raise ReviewRequired("The generated SSH policy backend has no arguments to inherit.")
        self.command(["/usr/sbin/sshd", "-t"] + arguments)
        after = []
        placed = False
        for line in before:
            if policy.match(line):
                after.append(annotated(line))
                if not placed:
                    after.append(canonical)
                    placed = True
            elif not active_policy or line.strip() != canonical:
                after.append(line)
        if canonical not in (line.strip() for line in after):
            after.append(canonical)

        def verify():
            effective = self.ssh_server_args(require_stock=True)
            self.command(["/usr/sbin/sshd", "-t"] + effective)

        edits = {path: config_text(after)} if after != before else {}
        result = self.apply_reviewed_sshd(edits, verify)
        if self.module.check_mode and edits:
            return "Would configure sshd to inherit the existing system-wide crypto policy. " + result
        return "sshd inherits the existing system-wide crypto policy. " + result

    def sshd_client_alive(self):
        path = "/etc/ssh/sshd_config"
        if os.path.islink(path) or not os.path.isfile(path):
            raise ReviewRequired("The main sshd configuration is missing or a symlink or special file. Update its authoritative source.")
        launch = self.command([
            "/usr/bin/systemctl", "show", "--property=ExecStart", "--value", "sshd.service",
        ]).stdout
        if re.search(r"\s(?:-f|-[oO])", launch):
            raise ReviewRequired("Review direct sshd launch arguments before changing ClientAliveInterval.")
        sysconfig = "/etc/sysconfig/sshd"
        if os.path.isfile(sysconfig):
            for line in read(sysconfig).splitlines():
                options = re.match(r"^\s*(?:export\s+)?OPTIONS\s*=\s*(.*)$", line)
                if options and any(shlex.split(options.group(1), comments=True)):
                    raise ReviewRequired("Review nonempty sshd command-line OPTIONS before changing ClientAliveInterval.")
        self.command(["/usr/sbin/sshd", "-t"])
        files = list(self.ssh_config_files(path))
        directive = re.compile(r"^\s*(ClientAliveInterval|ClientAliveCountMax)(?:\s*=\s*|\s+)(\S+)", re.I)
        intervals = []
        unit_seconds = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
        for _, lines in files:
            for line in lines:
                found = directive.match(line)
                if found and found.group(1).lower() == "clientaliveinterval" and re.fullmatch(
                    r"(?:[0-9]+[smhdw])*[0-9]+[smhdw]?", found.group(2), re.I
                ):
                    units = re.findall(r"([0-9]+)([smhdw]?)", found.group(2).lower())
                    seconds = sum(int(number) * unit_seconds[unit] for number, unit in units)
                    if 0 < seconds <= 600:
                        intervals.append(seconds)
        target = min(intervals) if intervals else 600
        settings = {
            "clientaliveinterval": ("ClientAliveInterval", str(target)),
            "clientalivecountmax": ("ClientAliveCountMax", "1"),
        }
        edits = {}
        for source, lines in files:
            after = []
            global_settings = set()
            in_match = False
            for line in lines:
                if re.match(r"^\s*Match\b", line, re.I):
                    in_match = True
                found = directive.match(line)
                if not found:
                    after.append(line)
                    continue
                key = found.group(1).lower()
                option, value = settings[key]
                if found.group(2) == value:
                    after.append(line)
                else:
                    after.extend([annotated(line), option + " " + value])
                if not in_match:
                    global_settings.add(key)
            if source == os.path.realpath(path):
                first = next((i for i, line in enumerate(after)
                              if re.match(r"^\s*(?:Match|Include)\b", line, re.I)), len(after))
                after[first:first] = [option + " " + value for key, (option, value) in settings.items()
                                      if key not in global_settings]
            if after != lines:
                edits[source] = config_text(after)

        def verify():
            self.command(["/usr/sbin/sshd", "-t"])
            effective = self.command(["/usr/sbin/sshd", "-T"]).stdout
            values = dict(re.findall(r"(?m)^(clientaliveinterval|clientalivecountmax)\s+([0-9]+)$", effective))
            if any(values.get(key) != value for key, (_, value) in settings.items()):
                raise ReviewRequired("Effective sshd settings do not match the selected ClientAliveInterval and ClientAliveCountMax 1.")

        applied = self.apply_reviewed_sshd(edits, verify)
        prefix = "Would set " if self.module.check_mode and edits else ""
        return prefix + "ClientAliveInterval {} and ClientAliveCountMax 1 in persistent sshd configuration. ".format(target) + applied

    def gssapi(self):
        path = "/etc/ssh/sshd_config"
        if os.path.isfile("/etc/sysconfig/sshd"):
            for line in read("/etc/sysconfig/sshd").splitlines():
                options = re.match(r"^\s*(?:export\s+)?OPTIONS\s*=\s*(.*)$", line)
                if options and any(shlex.split(options.group(1), comments=True)):
                    raise ReviewRequired("Review nonempty sshd command-line OPTIONS before editing its configuration.")
        self.command(["/usr/sbin/sshd", "-t"])
        edits = {}
        precedence = re.compile(r"^\s*(?:Match|Include)\b", re.I)
        match_section = re.compile(r"^\s*Match\b", re.I)
        directive = re.compile(r"^\s*GSSAPIAuthentication(?:\s*=\s*|\s+)(\S+)", re.I)
        for entry, old in self.ssh_config_files(path):
            new = []
            global_seen = False
            still_global = True
            for line in old:
                if match_section.match(line):
                    still_global = False
                setting = directive.match(line)
                if not setting:
                    new.append(line)
                    continue
                if setting.group(1).lower() == "no":
                    new.append(line)
                else:
                    new.extend([annotated(line), "GSSAPIAuthentication no"])
                if still_global:
                    global_seen = True
            if entry == os.path.realpath(path) and not global_seen:
                # Place a missing global directive before any Include or Match.
                first = next((index for index, line in enumerate(new) if precedence.match(line)), len(new))
                new.insert(first, "GSSAPIAuthentication no")
            if new != old:
                edits[entry] = config_text(new)

        def verify():
            self.command(["/usr/sbin/sshd", "-t"])
            result = self.command(["/usr/sbin/sshd", "-T"]).stdout
            if not re.search(r"(?m)^gssapiauthentication no$", result):
                raise ReviewRequired("Effective global sshd GSSAPIAuthentication did not evaluate to no.")

        if not edits:
            verify()
            return "Verified GSSAPIAuthentication no in scoped SSH configuration and effective global defaults."
        if self.module.check_mode:
            self.note_change()
            return "Would disable SSH GSSAPI authentication and reload the active daemon."
        running = self.unit_state("sshd.service") == "active"

        def activate():
            self.command(["/usr/bin/systemctl", "reload", "sshd.service"])
            if self.unit_state("sshd.service") != "active":
                raise ReviewRequired("sshd did not stay active after reload.")

        self.deploy(edits, validate=verify, activate=activate if running else None)
        return "Configured and validated GSSAPIAuthentication no." + (" Reloaded sshd." if running else "")

    def chrony_source_config(self, lines, path):
        approved = {}
        for source in self.module.params["ntp_servers"]:
            if not re.fullmatch(r"[A-Za-z0-9_.:-]+(?: +[A-Za-z0-9_.:-]+)*", source.strip()):
                raise ReviewRequired("NTP sources must use a hostname or IP followed by optional Chrony server options.")
            host, *options = source.split()
            if any(token.lower() == "maxpoll" for token in options):
                raise ReviewRequired("Omit maxpoll from stig_ntp_servers. The playbook supplies maxpoll 16.")
            if host.lower() in approved:
                raise ReviewRequired("Remove duplicate hostnames or IPs from stig_ntp_servers.")
            approved[host.lower()] = (host, options)
        if not approved:
            raise ReviewRequired("Supply site-approved NTP sources in stig_ntp_servers.")
        source_type = re.compile(r"^\s*(server|pool|peer)\s+(\S+)", re.I)
        candidates = {}
        for line in lines:
            source = source_type.match(line)
            if source and source.group(1).lower() == "server":
                candidates.setdefault(source.group(2).lower(), line)
        remaining = {}
        for name, (host, options) in approved.items():
            if not options and name in candidates:
                # Keep existing authentication and other options for a bare, approved host.
                settings = shlex.split(candidates[name], comments=True)[2:]
                options = [token for index, token in enumerate(settings)
                           if token.lower() != "maxpoll" and (index == 0 or settings[index - 1].lower() != "maxpoll")]
            if "iburst" not in options:
                options = ["iburst"] + options
            remaining[name] = " ".join(["server", host] + options + ["maxpoll", "16"])
        new = []
        for line in lines:
            supplemental = re.match(r"^\s*(include|confdir|sourcedir|refclock)\s+(\S+)", line, re.I)
            if supplemental:
                if (supplemental.group(1).lower(), supplemental.group(2)) == ("sourcedir", "/run/chrony-dhcp"):
                    new.append(annotated(line))
                    continue
                raise ReviewRequired("Review alternate Chrony sources or includes in " + path)
            setting = source_type.match(line)
            if not setting:
                new.append(line)
                continue
            kind, host = setting.group(1).lower(), setting.group(2).lower()
            replacement = remaining.pop(host, None) if kind == "server" else None
            if not replacement:
                available = next((name for name in remaining if name not in candidates), None)
                if available:
                    replacement = remaining.pop(available)
            if replacement and line.strip() == replacement:
                new.append(line)
            else:
                new.append(annotated(line))
                if replacement:
                    new.append(replacement)
        new.extend(remaining.values())
        return new

    def chrony(self, rules=(CHRONY_SOURCES,)):
        path = "/etc/chrony.conf"
        chronyd = "/usr/sbin/chronyd"
        unit = "chronyd.service"
        ports = {rule: CHRONY_PORTS[rule] for rule in rules if rule in CHRONY_PORTS}
        sysconfig = "/etc/sysconfig/chronyd"
        if os.path.isfile(sysconfig):
            for line in read(sysconfig).splitlines():
                if active(line) and re.search(r"(?:^|[=\s'\"])-f", line):
                    raise ReviewRequired("Review chronyd command-line configuration file overrides.")

        original = read(path)
        lines = original.splitlines()
        results = {}
        if ports:
            unit_settings = self.command([
                "/usr/bin/systemctl", "show", "--property=ExecStart,EnvironmentFiles,Environment", unit,
            ]).stdout
            settings = dict(line.split("=", 1) for line in unit_settings.splitlines() if "=" in line)
            stock_command = re.search(r"argv\[\]=/usr/sbin/chronyd(?: \$OPTIONS)?\s*;", settings.get("ExecStart", ""))
            environment_files = settings.get("EnvironmentFiles") or settings.get("EnvironmentFile", "")
            stock_environment = not environment_files or re.fullmatch(
                r"-?" + re.escape(sysconfig) + r"(?:\s+\(ignore_errors=(?:yes|no)\))?", environment_files.strip())
            if not stock_command or not stock_environment or re.search(r'(?:^|\s|")OPTIONS=', settings.get("Environment", "")):
                results.update({rule: "Review required. The chronyd service uses nonstandard launch arguments."
                                for rule in ports})
                ports.clear()
            elif any(re.match(r"^\s*(include|confdir)\b", line, re.I) for line in lines):
                results.update({rule: "Review required. Inspect included Chrony configuration before changing ports."
                                for rule in ports})
                ports.clear()

        new = lines
        changed = set()
        manage_sources = CHRONY_SOURCES in rules
        if manage_sources:
            try:
                new = self.chrony_source_config(lines, path)
            except (ReviewRequired, ValueError) as error:
                results[CHRONY_SOURCES] = "Review required. {}".format(error)
                manage_sources = False
            if new != lines:
                changed.add(CHRONY_SOURCES)

        for rule, directive in ports.items():
            replacement = chrony_port_config(new, directive)
            if replacement != new:
                changed.add(rule)
            new = replacement

        if not ports and not manage_sources:
            return results

        running = self.unit_state(unit) == "active"
        enabled = (self.command(["/usr/bin/systemctl", "is-enabled", unit], check=False).stdout.strip()
                   if manage_sources else "")
        if not os.path.isfile(chronyd) or (manage_sources and enabled not in ("enabled", "disabled", "enabled-runtime")):
            raise ReviewRequired("Install Chrony and review its systemd unit state before remediation.")
        config_changed = new != lines
        service_changed = manage_sources and (not running or enabled != "enabled")
        if service_changed:
            changed.add(CHRONY_SOURCES)
        for rule, directive in ports.items():
            results[rule] = ("Would set {} 0 in {}." if self.module.check_mode and rule in changed else
                             "Checked. {} 0 is configured in {}.").format(directive, path)
        if self.module.check_mode:
            if changed:
                self.note_change(changed)
            if manage_sources:
                results[CHRONY_SOURCES] = (
                    "Would set approved Chrony sources with maxpoll 16 and ensure the service is running persistently."
                    if CHRONY_SOURCES in changed else self.chrony_status())
            return results

        activation_attempted = False

        def validate():
            effective = self.command([chronyd, "-p", "-f", path]).stdout
            for directive in ports.values():
                settings = [fields[1:] for fields in (line.split() for line in effective.splitlines())
                            if fields and fields[0].lower() == directive]
                if not settings or any(value != ["0"] for value in settings):
                    raise ReviewRequired("The effective Chrony configuration did not confirm {} 0.".format(directive))

        def activate():
            nonlocal activation_attempted
            if manage_sources and enabled != "enabled":
                self.command(["/usr/bin/systemctl", "enable", unit])
            if running and config_changed or manage_sources and not running:
                activation_attempted = True
                self.command(["/usr/bin/systemctl", "restart" if running else "start", unit])
                if self.unit_state(unit) != "active":
                    raise ReviewRequired("Chrony did not start successfully.")

        def recover():
            if activation_attempted:
                self.command(["/usr/bin/systemctl", "restart" if running else "stop", unit])
            if manage_sources and enabled != "enabled":
                self.command(["/usr/bin/systemctl", "disable", unit])
                if enabled == "enabled-runtime":
                    self.command(["/usr/bin/systemctl", "--runtime", "enable", unit])

        if changed:
            newline = "\r\n" if "\r\n" in original and original.count("\r\n") == original.count("\n") else "\n"
            edits = {path: newline.join(new) + newline} if config_changed else {}
            activate_service = activate if running or service_changed else None
            self.deploy(edits, validate=validate, activate=activate_service, recover=recover, rules=changed)
            if service_changed:
                self.note_change([CHRONY_SOURCES])
        if manage_sources:
            results[CHRONY_SOURCES] = self.chrony_status()
        return results

    def chrony_status(self):
        sources = self.command(["/usr/bin/chronyc", "-n", "sources"], check=False)
        synchronized = sources.returncode == 0 and bool(re.search(r"(?m)^\^\*", sources.stdout))
        return (
            "Approved Chrony sources are configured with maxpoll 16 and a time source is selected."
            if synchronized else
            "Approved Chrony sources are configured with maxpoll 16. Verify source reachability and synchronization after convergence."
        )

    def firewall_active(self):
        unit = "firewalld.service"
        running = self.unit_state(unit) == "active"
        alternate = [
            name for name in ("nftables.service", "iptables.service", "ip6tables.service")
            if self.unit_state(name) == "active"
        ]
        if alternate:
            raise ReviewRequired(
                "Verify coverage and boot persistence for the active alternative firewall service(s): "
                + ", ".join(alternate)
            )
        enabled = self.command(["/usr/bin/systemctl", "is-enabled", unit], check=False).stdout.strip()
        if enabled not in ("enabled", "disabled", "enabled-runtime"):
            raise ReviewRequired("No standard enableable firewalld unit detected. Determine whether another firewall protects the system.")
        if running and enabled == "enabled":
            return "firewalld is active and enabled."
        if not self.module.params["firewalld_start_reviewed"]:
            raise ReviewRequired("Review permanent firewalld rules and the management SSH path before setting stig_firewalld_start_reviewed.")
        if self.module.check_mode:
            self.note_change()
            return "Would enable firewalld at boot." + (" Would start it now." if not running else "")
        if not running or enabled != "enabled":
            self.command(["/usr/bin/firewall-offline-cmd", "--check-config"])
        if enabled != "enabled":
            self.command(["/usr/bin/systemctl", "enable", unit])
        try:
            if not running:
                self.command(["/usr/bin/systemctl", "start", unit])
            if self.unit_state(unit) != "active":
                raise ReviewRequired("firewalld did not stay active.")
        except (ReviewRequired, OSError, subprocess.SubprocessError):
            if enabled != "enabled":
                self.command(["/usr/bin/systemctl", "disable", unit])
                if enabled == "enabled-runtime":
                    self.command(["/usr/bin/systemctl", "--runtime", "enable", unit])
            raise
        self.note_change()
        return "firewalld is active and enabled. Verify a fresh management connection after starting."

    def firewall_zones(self):
        if self.unit_state("firewalld.service") != "active":
            raise ReviewRequired("If an alternate firewall is in use, verify its deny-by-default policy and approved exceptions.")
        cmd = "/usr/bin/firewall-cmd"
        result = self.command([cmd, "--get-active-zones"]).stdout
        zones = [line.strip() for line in result.splitlines() if line and not line[0].isspace()]
        if not zones:
            raise ReviewRequired("No active firewalld zones. Have the firewall owner review interface bindings and exceptions.")
        for zone in zones:
            detail = self.command([cmd, "--info-zone=" + zone]).stdout
            target = re.search(r"(?m)^\s*target:\s*(\S+)", detail)
            runtime = target.group(1) if target else "unknown"
            permanent = self.command([cmd, "--permanent", "--zone=" + zone, "--get-target"]).stdout.strip()
            if runtime != "DROP" or permanent != "DROP":
                raise ReviewRequired(
                    "Define and test mission and management allowlists before migrating active zones to DROP. "
                    "Zone '{}' has runtime target {} and permanent target {}.".format(zone, runtime, permanent)
                )
        return "Active zones have runtime and permanent DROP targets. Review approved exceptions and any separate egress requirements."

    def forwarding(self):
        if self.module.params["ipv4_router"]:
            return "Exception designated for this router. Confirm ISSO documentation and validate routing requirements."
        drop_in = "/etc/sysctl.d/99-stig-ipv4-forwarding.conf"
        paths = ["/etc/sysctl.conf", drop_in]
        for directory in ("/run", "/usr/local/lib", "/usr/lib", "/lib", "/etc"):
            paths.extend(sorted(glob.glob(directory + "/sysctl.d/*.conf")))
        edits = {}
        has_local = False
        seen = set()
        setting = re.compile(r"^\s*-?\s*([\w./]+)\s*=\s*([^\s#;]+)")
        for original in paths:
            path = os.path.realpath(original)
            if path in seen or not os.path.isfile(path):
                continue
            seen.add(path)
            local = path.startswith("/etc/")
            prior = read(path).splitlines()
            new = []
            for line in prior:
                parsed = setting.match(line)
                key = parsed.group(1).replace("/", ".") if parsed else ""
                if key not in SYSCTL_KEYS:
                    new.append(line)
                    continue
                has_local |= local and key == "net.ipv4.conf.all.forwarding"
                if parsed.group(2) == "0":
                    new.append(line)
                elif not local:
                    raise ReviewRequired("Fix the conflicting forwarding setting at its source: " + original)
                else:
                    new.extend([annotated(line), key + " = 0"])
            if new != prior:
                edits[path] = config_text(new)
        if not has_local:
            existing = edits.get(drop_in, read(drop_in) if os.path.exists(drop_in) else "")
            edits[drop_in] = existing.rstrip("\n") + ("\n" if existing else "") + "net.ipv4.conf.all.forwarding = 0\n"
        sysctl = "/usr/sbin/sysctl"
        previous = {key: self.command([sysctl, "-n", key]).stdout.strip() for key in sorted(SYSCTL_KEYS)}
        if not edits and all(value == "0" for value in previous.values()):
            return "IPv4 forwarding disabled in persistent configuration and running kernel."
        if self.module.check_mode:
            self.note_change()
            return "Would disable IPv4 forwarding persistently and in the running kernel."

        def activate():
            for key, value in previous.items():
                if value != "0":
                    self.command([sysctl, "-w", key + "=0"])
            if any(self.command([sysctl, "-n", key]).stdout.strip() != "0" for key in SYSCTL_KEYS):
                raise ReviewRequired("IPv4 forwarding still enabled after the targeted runtime update.")

        def recover():
            for key, value in previous.items():
                if value in ("0", "1"):
                    self.command([sysctl, "-w", key + "=" + value])

        self.deploy(edits, activate=activate, recover=recover)
        self.note_change()
        return "IPv4 forwarding disabled in persistent configuration and running kernel."

    def ipv4_setting_edits(self, key, value, drop_in, allow_vendor_default=False):
        candidates = ["/etc/sysctl.conf", drop_in]
        for directory in ("/run", "/usr/local/lib", "/usr/lib", "/lib", "/etc"):
            candidates.extend(sorted(glob.glob(directory + "/sysctl.d/*.conf")))
        edits = {}
        local_assignments = set()
        locally_configured = set()
        vendor_conflicts = set()
        seen = set()
        assignment = re.compile(r"^\s*-?\s*([\w./]+)\s*=\s*([^\s#;]*)")
        canonical = key + " = " + value
        for candidate in candidates:
            # Inspect the effective symlink target once, and leave generated and vendor files untouched.
            path = os.path.realpath(candidate)
            if path in seen:
                if path in locally_configured and candidate.startswith("/etc/sysctl.d/"):
                    local_assignments.add(os.path.basename(candidate))
                continue
            if not os.path.isfile(path):
                continue
            seen.add(path)
            editable = candidate.startswith("/etc/") and path.startswith("/etc/")
            before = read(path).splitlines()
            after = []
            for line in before:
                parsed = assignment.match(line)
                if not parsed or parsed.group(1).replace("/", ".") != key:
                    after.append(line)
                    continue
                if editable:
                    locally_configured.add(path)
                    local_assignments.add(os.path.basename(candidate) if candidate != "/etc/sysctl.conf" else "")
                    if parsed.group(2) != value:
                        after.extend([annotated(line), canonical])
                        continue
                elif parsed.group(2) != value:
                    if allow_vendor_default and path.startswith(("/usr/lib/sysctl.d/", "/lib/sysctl.d/")):
                        vendor_conflicts.add(os.path.basename(candidate))
                    else:
                        raise ReviewRequired("Fix the conflicting " + key + " setting at its source: " + candidate)
                after.append(line)
            if after != before:
                edits[path] = config_text(after)
        if vendor_conflicts and max(vendor_conflicts) >= os.path.basename(drop_in):
            if not local_assignments or max(local_assignments) <= max(vendor_conflicts):
                raise ReviewRequired(
                    "A late vendor setting for " + key + " would override the local drop-in. "
                    "Set the value at the authoritative configuration source."
                )
        if not any(local_assignments) or (vendor_conflicts and max(local_assignments) <= max(vendor_conflicts)):
            if os.path.lexists(drop_in) and (os.path.islink(drop_in) or not os.path.isfile(drop_in)):
                raise ReviewRequired("The sysctl drop-in path is a symlink or special file: " + drop_in)
            previous = read(drop_in).splitlines() if os.path.isfile(drop_in) else []
            edits[drop_in] = config_text(previous + [canonical])
        return edits

    def apply_ipv4_setting(self, key, value, edits, previous, live):
        sysctl = "/usr/sbin/sysctl"

        def verify_and_apply():
            self.command([sysctl, "-w", key + "=" + value])
            if self.command([sysctl, "-n", key]).stdout.strip() != value:
                raise ReviewRequired("The effective value for " + key + " did not match the persistent setting.")

        def recover():
            self.command([sysctl, "-w", key + "=" + previous])
            if self.command([sysctl, "-n", key]).stdout.strip() != previous:
                raise ReviewRequired("Could not verify the restored runtime value for " + key + ".")

        activating = live and previous != value
        if not edits and not activating:
            return
        if self.module.check_mode:
            self.note_change()
            return
        self.deploy(edits, activate=verify_and_apply if activating else None, recover=recover)
        if activating:
            self.note_change()

    def rp_filter(self):
        key = "net.ipv4.conf.default.rp_filter"
        previous = self.command(["/usr/sbin/sysctl", "-n", key]).stdout.strip()
        edits = self.ipv4_setting_edits(
            key, "1", "/etc/sysctl.d/99-z-rhel8-stig-ipv4-rp-filter.conf", allow_vendor_default=True,
        )
        if not edits and previous == "1":
            return "Strict IPv4 reverse-path filtering is verified for the default setting."
        if self.module.params["ipv4_router"]:
            raise ReviewRequired("This host is designated as a router. Document the routing requirements before changing rp_filter.")
        if not self.module.params["ipv4_rp_filter_reviewed"]:
            raise ReviewRequired(
                "Review asymmetric routes, multi-homing, policy routing, and management connectivity before setting "
                "stig_ipv4_rp_filter_reviewed to change the kernel default."
            )
        if previous not in ("0", "1", "2"):
            raise ReviewRequired("The existing rp_filter value could not be parsed for safe runtime restoration.")
        self.apply_ipv4_setting(key, "1", edits, previous, live=True)
        if self.module.check_mode:
            return "Would set strict IPv4 reverse-path filtering for the default setting only."
        return "Strict IPv4 reverse-path filtering is configured and verified for the default setting."

    def accept_redirects(self):
        key = "net.ipv4.conf.all.accept_redirects"
        previous = self.command(["/usr/sbin/sysctl", "-n", key]).stdout.strip()
        edits = self.ipv4_setting_edits(key, "0", "/etc/sysctl.d/99-z-rhel8-stig-ipv4-redirects.conf")
        live = self.module.params["ipv4_redirects_live_reviewed"]
        if previous not in ("0", "1"):
            raise ReviewRequired("The existing accept_redirects value could not be parsed for safe runtime restoration.")
        self.apply_ipv4_setting(key, "0", edits, previous, live)
        if self.module.check_mode and (edits or live and previous != "0"):
            return "Would set persistent IPv4 all.accept_redirects=0." + (
                " Would activate the reviewed runtime setting." if live and previous != "0" else ""
            )
        if not live and previous != "0":
            return "IPv4 all.accept_redirects=0 is configured persistently. Runtime activation pending review."
        return "IPv4 all.accept_redirects=0 is verified in persistent configuration and the running kernel."


    def dns(self):
        if self.module.params["dns_cloud_ha_exception"]:
            return "Cloud high-availability DNS exception selected. Confirm provider and ISSO documentation."
        opts = self.module.params
        config = "/etc/resolv.conf"
        if not os.path.isfile(config):
            raise ReviewRequired("/etc/resolv.conf is missing or its symlink is broken. Identify the resolver owner.")
        contents = read(config)
        current = resolver_addresses(contents)
        nss = re.findall(r"(?mi)^\s*hosts\s*:\s*([^#\r\n]+)", read("/etc/nsswitch.conf"))
        if len(nss) != 1:
            raise ReviewRequired("Identify the effective NSS hosts database before changing DNS.")
        methods = re.sub(r"\[[^\]]*\]", "", nss[0]).split()
        wants_dns = "dns" in methods
        if "resolve" in methods:
            raise ReviewRequired("Review systemd-resolved upstream configuration and redundancy at its managed source.")
        approved = [str(ipaddress.ip_address(value)) for value in opts["dns_servers"]]
        if approved and (len(set(approved)) != len(approved) or not 2 <= len(approved) <= 3):
            raise ReviewRequired("Provide two or three distinct authoritative DNS IPs in stig_dns_servers.")
        uuid = opts["dns_nm_connection_uuid"]
        manual = opts["dns_static_resolv_conf"]
        if uuid and manual:
            raise ReviewRequired("Choose NetworkManager profile management or manual resolv.conf for this host.")
        if not wants_dns and not contents:
            return "NSS uses local host resolution and resolv.conf is empty."
        if wants_dns and not approved:
            if len(current) >= 2:
                return "Resolver has at least two distinct active server IPs. Verify their site approval and source persistence."
            raise ReviewRequired("Fewer than two DNS servers. Supply approved IPs and identify the persistent resolver owner.")
        if uuid and wants_dns:
            return self.dns_nm(uuid, approved, current)
        if not manual:
            if not wants_dns:
                raise ReviewRequired("NSS omits DNS but resolv.conf is nonempty. Empty it through the authoritative configuration source.")
            if approved == current:
                return "Approved server IPs are active. Verify their persistence with the resolver configuration owner."
            raise ReviewRequired("Select an approved NetworkManager profile UUID or confirm manual ownership of resolv.conf.")
        if os.path.islink(config) or os.path.ismount(config):
            raise ReviewRequired("resolv.conf is a symlink or separate mount. Change its upstream source.")
        if re.search(r"(?mi)^\s*#.*(?:generated by|managed by|do not edit)", contents):
            raise ReviewRequired("resolv.conf identifies a generator. Change the generator configuration.")
        if self.unit_state("NetworkManager.service") == "active":
            effective = self.command(["/usr/sbin/NetworkManager", "--print-config"]).stdout
            parsed = configparser.ConfigParser(interpolation=None, strict=False)
            try:
                parsed.read_string(effective)
            except configparser.Error:
                raise ReviewRequired("Could not verify the effective NetworkManager DNS management settings.")
            if (parsed.get("main", "dns", fallback="") != "none"
                    and parsed.get("main", "rc-manager", fallback="") != "unmanaged"):
                raise ReviewRequired("NetworkManager manages the resolver. Use the reviewed connection profile instead.")
        desired = resolver_config(contents, approved) if wants_dns else ""
        if desired == contents:
            return "Verified the approved manual resolver configuration."
        if self.module.check_mode:
            self.note_change()
            return "Would update the backed-up, manually owned resolver file."
        self.deploy({config: desired})
        return "Updated the manually owned resolver file. Verify resolution against an approved internal zone."

    def dns_nm(self, uuid, approved, current):
        nm = "/usr/bin/nmcli"
        if not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", uuid):
            raise ReviewRequired("stig_dns_nm_connection_uuid must be the UUID of a managed profile.")
        uuid = uuid.lower()
        if self.unit_state("NetworkManager.service") != "active":
            raise ReviewRequired("NetworkManager is inactive. Identify the resolver owner.")
        query = [nm, "-e", "no", "-g"]
        active_uuids = self.command(query + ["UUID", "connection", "show", "--active"]).stdout.split()
        if uuid not in active_uuids:
            raise ReviewRequired("The approved NetworkManager connection profile is not active.")
        profiles = self.command([nm, "-t", "-e", "no", "-f", "UUID,FILENAME", "connection", "show"]).stdout
        match = next((line.partition(":")[2] for line in profiles.splitlines() if line.startswith(uuid + ":")), "")
        if (not match or os.path.islink(match) or not os.path.isfile(match)
                or not os.path.realpath(match).startswith(
                    ("/etc/NetworkManager/system-connections/", "/etc/sysconfig/network-scripts/")
                )):
            raise ReviewRequired("The NetworkManager profile is not a local persistent file. Update its upstream source.")
        prior = {}
        desired = {}

        def read_property(key):
            result = self.command(query + [key, "connection", "show", "uuid", uuid]).stdout.strip()
            if result == "--":
                return ""
            if key.endswith(".dns"):
                return re.sub(r"[\s,]+", ",", result).strip(",")
            return result

        for family in ("ipv4", "ipv6"):
            addresses = [value for value in approved if ipaddress.ip_address(value).version == int(family[-1])]
            method = read_property(family + ".method")
            if method in ("disabled", "ignore", "link-local"):
                if addresses:
                    raise ReviewRequired("The selected profile cannot use the supplied {} DNS servers.".format(family))
                continue
            prior[family + ".dns"] = read_property(family + ".dns")
            prior[family + ".ignore-auto-dns"] = read_property(family + ".ignore-auto-dns")
            desired[family + ".dns"] = ",".join(addresses)
            desired[family + ".ignore-auto-dns"] = "yes"
        normal = all(value in current for value in approved)
        if desired == prior:
            return (
                "Approved DNS servers are saved in the selected profile and active in resolv.conf."
                if normal else
                "Approved DNS servers are staged in the profile. Verify after a reviewed profile reactivation."
            )
        if self.module.check_mode:
            self.note_change()
            return "Would save approved DNS servers to the NetworkManager profile without reactivating it."
        if self.module.params["backup"]:
            # Backups must stay out of directories NetworkManager scans for connection profiles.
            directory = "/var/lib/rhel8-stig-network-backups"
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                pass
            metadata = os.lstat(directory)
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o077:
                raise ReviewRequired("The NetworkManager backup directory must be root owned and private.")
            descriptor, backup = tempfile.mkstemp(prefix="nm-profile-", dir=directory)
            os.close(descriptor)
            shutil.copyfile(match, backup)
            self.backups.append(backup)

        def modify(settings):
            arguments = [nm, "connection", "modify", "uuid", uuid]
            for key, value in settings.items():
                arguments.extend((key, value))
            self.command(arguments)

        try:
            modify(desired)
            for key, expected in desired.items():
                if read_property(key) != expected:
                    raise ReviewRequired("NetworkManager did not retain the approved " + key + " settings.")
        except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as initial:
            try:
                modify(prior)
            except (ReviewRequired, OSError, ValueError, subprocess.SubprocessError) as recovery:
                self.rollback_failure("Could not restore the NetworkManager profile DNS settings", initial, recovery)
            raise
        self.note_change()
        return "Approved DNS servers saved in the NetworkManager profile. Reactivate it in a maintenance window and verify resolution."

    def check_module_use(self, name):
        linux_name = name.replace("-", "_")
        builtin = re.compile(r"(?:^|/)" + re.escape(linux_name).replace("_", "[-_]") + r"\.ko(?:\.\w+)?$")
        for manifest in glob.glob("/lib/modules/*/modules.builtin"):
            if any(builtin.search(entry) for entry in read(manifest).splitlines()):
                raise ReviewRequired("An installed kernel builds in {}. Select a suitable kernel with the site owner.".format(name))
        if name == "cramfs":
            mounted = re.search(r"(?m) - cramfs ", read("/proc/self/mountinfo"))
            persistent = re.search(r"(?m)^[ \t]*[^# \t\n]+[ \t]+\S+[ \t]+cramfs(?:\s|$)", read("/etc/fstab"))
            if mounted or persistent:
                raise ReviewRequired("A mounted or fstab-declared cramfs filesystem is present.")
        modinfo = self.command(["/usr/sbin/modinfo", "-F", "filename", name], check=False)
        if modinfo.returncode == 0 and "builtin" in modinfo.stdout.lower():
            raise ReviewRequired("The running kernel builds in {}.".format(name))
        if glob.glob("/sys/module/" + linux_name + "/holders/*"):
            raise ReviewRequired("Other loaded kernel modules depend on {}.".format(name))
        for line in read("/proc/modules").splitlines():
            fields = line.split()
            if not fields or fields[0] != linux_name:
                continue
            if len(fields) < 5 or fields[2] != "0" or fields[3] != "-" or fields[4] != "Live":
                raise ReviewRequired("{} is loaded with reported users/dependencies or changing state.".format(name))
            if not self.module.params["loaded_module_block_reviewed"]:
                raise ReviewRequired("{} is loaded. Confirm workload and hardware dependencies before setting stig_loaded_module_block_reviewed.".format(name))
            return True
        if os.path.isdir("/sys/module/" + linux_name):
            raise ReviewRequired("{} is present in sysfs without a normal unloadable module record.".format(name))
        return False

    def module_images(self, name):
        if self.initramfs_contents is None:
            reader = shutil.which("lsinitrd")
            images = sorted(path for path in glob.glob("/boot/initramfs-*.img") if not path.endswith("kdump.img"))
            self.initramfs_contents = dict.fromkeys(images)
            for image in images:
                if not reader or not os.path.isfile(image):
                    continue
                try:
                    result = self.command([reader, image], check=False)
                except (OSError, subprocess.SubprocessError):
                    continue
                if result.returncode == 0:
                    self.initramfs_contents[image] = result.stdout
        if not any(not os.path.basename(file).startswith("initramfs-0-rescue-") for file in self.initramfs_contents):
            return "The normal boot initramfs layout was not found. Verify the boot images before rebooting."
        pattern = re.escape(name.replace("-", "_")).replace("_", "[-_]")
        present = []
        unreadable = []
        for file, listing in self.initramfs_contents.items():
            if listing is None:
                unreadable.append(os.path.basename(file))
            elif re.search(r"(?:^|/)" + pattern + r"\.ko(?:\.[a-z0-9]+)?(?:\s|$)", listing):
                present.append(os.path.basename(file))
        notes = []
        if present:
            notes.append("Existing boot images contain {}: {}. Rebuild or document approved recovery images before rebooting.".format(
                name, ", ".join(present)))
        if unreadable:
            notes.append("Could not inspect these boot images: {}.".format(", ".join(unreadable)))
        return " ".join(notes)

    def disable_module(self, name):
        loaded = self.check_module_use(name)
        pattern = re.escape(name.replace("-", "_")).replace("_", "[-_]")
        directive = re.compile(r"^\s*(install|blacklist)\s+" + pattern + r"(?:\s+(.*))?$")
        canonical = {"install": "install " + name + " /bin/false", "blacklist": "blacklist " + name}

        def parse(line):
            match = directive.fullmatch(line.partition("#")[0].strip())
            return (match.group(1), (match.group(2) or "").strip()) if match else ("", "")

        def is_correct(parsed):
            return parsed in (("install", "/bin/false"), ("blacklist", ""))

        modprobe = ["/usr/sbin/modprobe", "--showconfig"]
        initial = [parse(line) for line in self.command(modprobe).stdout.splitlines()]
        conflicts = Counter(value for value in initial if value[0] and not is_correct(value))
        local = {}
        local_conflicts = Counter()
        good = set()
        for path in sorted(glob.glob("/etc/modprobe.d/*.conf")):
            if os.path.islink(path) or not os.path.isfile(path) or not os.path.realpath(path).startswith("/etc/modprobe.d/"):
                continue
            lines = read(path).splitlines()
            for line in lines:
                item = parse(line)
                if item[0]:
                    if line.rstrip().endswith("\\"):
                        raise ReviewRequired("A continued {} modprobe setting must be reviewed: {}.".format(name, path))
                    if is_correct(item):
                        good.add(item[0])
                    else:
                        local_conflicts[item] += 1
                        local[path] = lines
        if conflicts - local_conflicts:
            raise ReviewRequired("The effective modprobe policy contains a competing {} directive outside editable local files.".format(name))
        edits = {}
        for path, lines in local.items():
            replacement = []
            for line in lines:
                item = parse(line)
                if not item[0] or is_correct(item):
                    replacement.append(line)
                    continue
                replacement.append(annotated(line))
                if item[0] not in good:
                    replacement.append(canonical[item[0]])
                    good.add(item[0])
            edits[path] = config_text(replacement)
        path = "/etc/modprobe.d/90-rhel8-stig-" + name + ".conf"
        if any(kind not in good for kind in canonical):
            if os.path.islink(path) or os.path.lexists(path) and not os.path.isfile(path):
                raise ReviewRequired("The managed modprobe path is a link or special file: " + path)
            previous = edits.get(path, read(path) if os.path.isfile(path) else "")
            if previous and not previous.endswith("\n"):
                previous += "\n"
            edits[path] = previous + "".join(canonical[key] + "\n" for key in canonical if key not in good)
        dracut = "/etc/dracut.conf.d/90-rhel8-stig-" + name + ".conf"
        if (not os.path.isdir("/etc/dracut.conf.d") or os.path.islink(dracut)
                or os.path.lexists(dracut) and not os.path.isfile(dracut)):
            raise ReviewRequired("Review the authoritative dracut configuration for future initramfs builds.")
        before = read(dracut) if os.path.isfile(dracut) else ""
        omission = 'omit_drivers+=" ' + name + ' "'
        if omission not in (line.strip() for line in before.splitlines()):
            edits[dracut] = config_text(before.splitlines() + [omission])

        def validate():
            effective = [parse(line) for line in self.command(modprobe).stdout.splitlines()]
            selected = {item for item in effective if item[0]}
            if selected != {("install", "/bin/false"), ("blacklist", "")}:
                raise ReviewRequired("Effective modprobe settings did not confirm both restrictions for " + name)

        boot_note = self.module_images(name)
        if self.module.check_mode and edits:
            self.note_change()
            return "Would block {} and omit it from future initramfs images. {}".format(name, boot_note).strip()
        changed = self.deploy(edits, validate=validate)
        if not boot_note and (changed or loaded):
            self.reboot = True
        return (
            "Verified modprobe install/blacklist and future initramfs omission for {}. {}".format(name, boot_note).strip()
            + (" Reboot pending." if not boot_note and (changed or loaded) else "")
        )


def main():
    module = NetworkModule(
        argument_spec={
            "enabled": {"type": "dict", "required": True},
            "backup": {"type": "bool", "default": True},
            "ssh_probe_target": {"type": "str", "required": True},
            "ntp_servers": {"type": "list", "elements": "str", "default": []},
            "ntp_server_approved": {"type": "bool", "default": False},
            "ipv4_router": {"type": "bool", "default": False},
            "firewalld_start_reviewed": {"type": "bool", "default": False},
            "sshd_restart_reviewed": {"type": "bool", "default": False},
            "ipv4_rp_filter_reviewed": {"type": "bool", "default": False},
            "ipv4_redirects_live_reviewed": {"type": "bool", "default": False},
            "system_crypto_change_reviewed": {"type": "bool", "default": False},
            "dns_servers": {"type": "list", "elements": "str", "default": []},
            "dns_nm_connection_uuid": {"type": "str", "default": ""},
            "dns_static_resolv_conf": {"type": "bool", "default": False},
            "dns_cloud_ha_exception": {"type": "bool", "default": False},
            "loaded_module_block_reviewed": {"type": "bool", "default": False},
        },
        supports_check_mode=True,
    )
    remediation = Network(module)
    remediation.run()
    module.exit_json(
        changed=remediation.changed, status=remediation.status,
        reboot_required=remediation.reboot, backups=remediation.backups,
        changed_rules=sorted(remediation.changed_rules),
    )


if __name__ == "__main__":
    main()
