#!/usr/bin/python
# SPDX-License-Identifier: MIT
"""Remediate reviewed desktop, repository, and package settings."""

import glob
import json
import os
import re
import shutil
import stat
import tempfile

from ansible.module_utils.basic import AnsibleModule


DCONF_ROOT = "/etc/dconf"
GREETER_DEFAULTS = "/usr/share/gdm/greeter-dconf-defaults"
REPO_ROOT = "/etc/yum.repos.d"
BACKUP_ROOT = "/var/backups/rhel8-stig/desktop-packages"
SMARTCARD = "org/gnome/settings-daemon/peripherals/smartcard"
LOGIN = "org/gnome/login-screen"
SESSION = "org/gnome/desktop/session"
SCREENSAVER = "org/gnome/desktop/screensaver"
LOCKDOWN = "org/gnome/desktop/lockdown"
USB_CONF = "/etc/usbguard/usbguard-daemon.conf"
USB_POLICY = "/etc/usbguard/rules.conf"
USB_RULES_DIR = "/etc/usbguard/rules.d"
USB_SERVICE = "usbguard.service"
PACKAGES = ("iprutils", "tuned")
SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*(?:[#;].*)?$")
EPEL = re.compile(r"epel|extra packages for enterprise linux", re.I)


def command(module, args):
    return module.run_command(args, environ_update={"LC_ALL": "C"})


def output(module, args):
    rc, stdout, stderr = command(module, args)
    if rc:
        raise ValueError("{} returned {}: {}".format(args[0], rc,
                                                     stderr.strip() or stdout.strip()))
    return stdout


def installed(module, package):
    rc, stdout, stderr = command(module, ["rpm", "-q", package])
    if rc == 0:
        return True
    if rc == 1 and "package {} is not installed".format(package) in stdout:
        return False
    raise ValueError("rpm could not verify {}: {}".format(package, stderr.strip() or stdout.strip()))


def result(message, changed=False, reboot=False, compile_dconf=False):
    return dict(result=message, changed=changed, reboot_required=reboot,
                compile_dconf=compile_dconf)


def read(path):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as handle:
        return handle.read()


def existing(path):
    return read(path) if os.path.isfile(path) else ""


def section_range(lines, section):
    headers = [(i, match.group(1)) for i, match in enumerate(map(SECTION.match, lines)) if match]
    found = [i for i, (_, name) in enumerate(headers) if name == section]
    if len(found) > 1:
        raise ValueError("Review duplicate [{}] keyfile sections".format(section))
    if not found:
        return None
    section_index = found[0]
    stop = headers[section_index + 1][0] if section_index + 1 < len(headers) else len(lines)
    return headers[section_index][0] + 1, stop


def settings(lines, section, key):
    limits = section_range(lines, section)
    expression = re.compile(r"^[ \t]*" + re.escape(key) + r"[ \t]*=[ \t]*(.*)$")
    if limits is None:
        return []
    start, stop = limits
    return [(index, expression.match(lines[index]).group(1).strip())
            for index in range(start, stop) if expression.match(lines[index])]


def value_in(contents, section, key):
    values = settings(contents.splitlines(), section, key)
    return values[-1][1] if values else None


def set_value(contents, section, key, value):
    lines = contents.splitlines()
    limits = section_range(lines, section)
    newline = "\r\n" if "\r\n" in contents else "\n"
    replacement = "{}={}".format(key, value)
    if limits is None:
        return contents.rstrip("\r\n") + (newline * 2 if contents else "") + newline.join(
            ("[{}]".format(section), replacement, ""))
    matches = settings(lines, section, key)
    if len(matches) == 1 and matches[0][1] == value:
        return contents
    for index, _ in matches[:-1]:
        lines[index] = "# " + lines[index]
    if matches:
        index, old = matches[-1]
        if old != value:
            lines[index:index + 1] = ["# " + lines[index], replacement]
    else:
        lines.insert(limits[0], replacement)
    return newline.join(lines) + newline


def make_backup_dir(prefix):
    os.makedirs(BACKUP_ROOT, mode=0o700, exist_ok=True)
    if os.path.realpath(BACKUP_ROOT) != BACKUP_ROOT:
        raise ValueError("Expected a backup directory without linked path components")
    metadata = os.stat(BACKUP_ROOT)
    if metadata.st_uid != 0 or metadata.st_mode & 0o077:
        raise ValueError("Expected a private root-owned backup directory")
    return tempfile.mkdtemp(prefix=prefix + ".", dir=BACKUP_ROOT)


def write_config(module, path, current, updated, backup_files, new_mode=0o644, keep_backup=True):
    if current == updated:
        return False
    directory = os.path.dirname(path)
    if os.path.realpath(directory) != directory:
        raise ValueError("Refusing to write through a linked configuration directory {}".format(directory))
    original_exists = os.path.lexists(path)
    if not original_exists and current:
        raise ValueError("Configuration disappeared during review: {}".format(path))
    if original_exists:
        metadata = os.lstat(path)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_nlink != 1:
            raise ValueError("Review the source of the managed or linked file {}".format(path))
        if read(path) != current:
            raise ValueError("Configuration changed during review: {}".format(path))
    if module.check_mode:
        return True
    os.makedirs(directory, mode=0o755, exist_ok=True)
    if original_exists and keep_backup and module.params["backup"]:
        backup_dir = make_backup_dir(os.path.basename(path))
        backup_path = os.path.join(backup_dir, os.path.basename(path))
        shutil.copy2(path, backup_path)
        backup_files.append(backup_path)
    fd, temporary = tempfile.mkstemp(prefix=".stig-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as handle:
            handle.write(updated)
            if not original_exists:
                os.fchmod(handle.fileno(), new_mode)
        module.atomic_move(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return True


def restore_config(module, path, updated, original, had_original):
    if had_original:
        write_config(module, path, updated, original, [], keep_backup=False)
    else:
        if os.path.realpath(path) != path or not os.path.isfile(path) or read(path) != updated:
            raise ValueError("Configuration changed before rollback: {}".format(path))
        os.unlink(path)


def enabled_epel(module):
    listing = output(module, ["dnf", "--cacheonly", "-q", "repolist", "--enabled"])
    repos = set()
    for line in listing.splitlines():
        fields = line.split(None, 1)
        if fields and not re.match(r"^\s*repo\s+id\s+repo\s+name", line, re.I) and EPEL.search(line):
            repos.add(fields[0])
    return repos


def epel(module, backups):
    active = enabled_epel(module)
    if not active:
        return result("No enabled EPEL repository detected. Keep its upstream provisioning source disabled.")
    paths = sorted(set(module.params["epel_repo_files"]))
    if not paths:
        return result("Review enabled EPEL repository IDs: {}. Supply reviewed local stig_epel_repo_files "
                      "or disable at the repository source.".format(", ".join(sorted(active))))
    prepared = {}
    sources = {}
    for path in paths:
        if (os.path.dirname(path) != REPO_ROOT or not path.endswith(".repo")
                or os.path.basename(path) == "redhat.repo" or os.path.islink(path)
                or not os.path.isfile(path)):
            return result("Review the invalid or source-managed repository path: " + path)
        old = read(path)
        contents = old
        sections = [match.group(1) for match in filter(None, map(SECTION.match, old.splitlines()))]
        repeated = {repo_id for repo_id in active if sections.count(repo_id) > 1}
        if repeated:
            return result("Review duplicate repository definitions in " + path)
        for repo_id in sections:
            if repo_id in active:
                if repo_id in sources:
                    return result("Review duplicate repository ID [{}] across approved sources.".format(repo_id))
                sources[repo_id] = path
                contents = set_value(contents, repo_id, "enabled", "0")
        prepared[path] = (old, contents)
    changed = False
    for path, (old, contents) in prepared.items():
        changed = write_config(module, path, old, contents, backups) or changed
    remaining = active - set(sources) if module.check_mode else enabled_epel(module)
    if remaining:
        return result("Review remaining enabled EPEL IDs: {}. Update their authoritative source."
                      .format(", ".join(sorted(remaining))), changed)
    return result("Reviewed EPEL repositories would be disabled." if module.check_mode
                  else "No EPEL repository remains enabled. Existing packages and repository-release RPMs are retained.",
                  changed)


def remove_package(module, name, backups):
    if not installed(module, name):
        return result("{} is absent.".format(name))
    if name in module.params["mission_packages"]:
        return result("Retained {} as a declared mission exception. Attach the ISSO approval.".format(name))
    if name not in module.params["remove_packages"]:
        return result("Review installed {}. Add it to stig_remove_unneeded_packages after dependency and mission "
                      "review, or record the ISSO exception.".format(name))
    if name == "iprutils" and os.path.isdir("/sys/module/ipr"):
        return result("Review iprutils manually. The kernel ipr storage driver is loaded.")
    argv = ["rpm", "-e", name]
    rc, stdout, stderr = command(module, argv[:2] + ["--test", name])
    if rc:
        return result("Review the {} removal transaction. {}".format(name, stderr.strip() or stdout.strip()))
    if module.check_mode:
        return result("Would remove the reviewed {} RPM. The RPM dependency test passed.".format(name), True)
    if module.params["backup"]:
        config = output(module, ["rpm", "-qc", name]).splitlines()
        local_configs = [path for path in config if path.startswith("/etc/")
                         and os.path.normpath(path) == path and os.path.isfile(path)]
        destination = make_backup_dir(name)
        with open(os.path.join(destination, "installed-package.txt"), "w", encoding="utf-8") as handle:
            handle.write(output(module, ["rpm", "-q", name]))
        for path in local_configs:
            copy = os.path.join(destination, path.lstrip("/"))
            os.makedirs(os.path.dirname(copy), mode=0o700, exist_ok=True)
            shutil.copy2(path, copy, follow_symlinks=False)
        backups.append(destination)
    # RPM checks the exact removal transaction again and cannot erase unrelated dependent packages.
    output(module, argv)
    if installed(module, name):
        raise ValueError("Package remains installed after removal: " + name)
    return result("Removed the reviewed {} RPM. Keep the package absent in the provisioning source.".format(name), True)


def boot_target(module):
    target = output(module, ["systemctl", "get-default"]).strip()
    if target == "multi-user.target":
        pending = (module.params["boot_text_approved"] and not module.params["graphical_target_exception"]
                   and command(module, ["systemctl", "is-active", "--quiet", "graphical.target"])[0] == 0)
        return result("multi-user.target is the default. " + (
            "The running graphical session remains active until a coordinated reboot." if pending else
            "No change needed."), reboot=pending)
    if module.params["graphical_target_exception"]:
        return result("Retained {} as a declared exception. Attach the ISSO approval.".format(target))
    if not module.params["boot_text_approved"]:
        return result("Review default target {}. Approve the next boot's text target or record the ISSO "
                      "graphical exception.".format(target))
    if target != "graphical.target":
        return result("Review custom default target {} before replacing its boot behavior.".format(target))
    if module.check_mode:
        return result("Would set multi-user.target as the next boot's default.", True, True)
    output(module, ["systemctl", "set-default", "multi-user.target"])
    if output(module, ["systemctl", "get-default"]).strip() != "multi-user.target":
        raise ValueError("Systemd did not select multi-user.target")
    return result("Default target changed to multi-user.target. The running GDM session is untouched.", True, True)


def profile_databases(name):
    target = os.path.join(DCONF_ROOT, "profile", name)
    fallback = os.path.join("/usr/share/dconf/profile", name)
    profile = next((path for path in (target, fallback) if os.path.lexists(path)), None)
    if profile:
        if not os.path.isfile(profile):
            raise ValueError("Review the missing or linked dconf profile " + profile)
        entries = [line.strip() for line in read(profile).splitlines()
                   if line.strip() and not line.lstrip().startswith("#")]
        if not entries or not entries[0].startswith(("user-db:", "service-db:")):
            raise ValueError("Review nonstandard dconf profile " + profile)
        dbs = [entry.split(":", 1)[1] for entry in entries[1:] if entry.startswith("system-db:")]
        if not dbs or any(not re.fullmatch(r"[A-Za-z0-9_-]+", db) for db in dbs):
            raise ValueError("Review system database precedence in dconf profile " + profile)
        return dbs, target, ""
    if name == "gdm":
        if not os.path.isfile(GREETER_DEFAULTS):
            raise ValueError("Review GDM profile creation. The packaged greeter defaults are missing.")
        return ["gdm"], target, "user-db:user\nsystem-db:gdm\nfile-db:" + GREETER_DEFAULTS + "\n"
    return ["local"], target, "user-db:user\nsystem-db:local\n"


def db_paths(db):
    return os.path.join(DCONF_ROOT, "db", db), os.path.join(DCONF_ROOT, "db", db + ".d")


def key_sources(directory, section, key):
    paths = [path for path in sorted(glob.glob(os.path.join(directory, "*"))) if os.path.isfile(path)]
    matched = [(path, value_in(read(path), section, key)) for path in paths]
    return [(path, value) for path, value in matched if value is not None]


def lock_sources(directory, key):
    for path in glob.glob(os.path.join(directory, "locks", "*")):
        if os.path.isfile(path):
            for entry in map(str.strip, read(path).splitlines()):
                if entry == key or (entry.startswith("/") and entry.endswith("/") and key.startswith(entry)):
                    yield path


def configured_gnome_value(databases, section, key):
    full_key = "/" + section + "/" + key
    for index in range(len(databases) - 1, -1, -1):
        if list(lock_sources(db_paths(databases[index])[1], full_key)):
            databases = databases[index:]
            break
    for db in databases:
        sources = key_sources(db_paths(db)[1], section, key)
        if sources:
            return sources[-1][1]
    return ""


def uint32(value, default):
    match = re.fullmatch(r"uint32\s+([0-9]{1,10})", value)
    return int(match.group(1)) if match else default


def configure_gnome(module, action, backups):
    desktop = action in ("smartcard_lock", "idle_lock")
    if not installed(module, "gnome-shell" if desktop else "gdm"):
        return result("Review applicability. The expected GNOME graphical login or desktop package is absent.")
    if not module.get_bin_path("dconf"):
        return result("Review the missing dconf tool and GNOME provisioning.")
    profile = "user" if desktop else "gdm"
    try:
        databases, profile_path, new_profile = profile_databases(profile)
    except ValueError as error:
        return result(str(error))
    primary = databases[0]
    database, directory = db_paths(primary)
    managed = os.path.join(directory, "90-rhel8-stig-" + action.replace("_", "-"))
    verify = "Verify on the GDM greeter at its next normal start."
    if action == "idle_lock":
        screen_lock = configured_gnome_value(databases, LOCKDOWN, "disable-lock-screen")
        if screen_lock == "true":
            return result("Review the GNOME lockdown policy. It disables screen locking.")
        idle_value = configured_gnome_value(databases, SESSION, "idle-delay")
        idle = uint32(idle_value, 600)
        if not 1 <= idle <= 600:
            idle = 600
        lock_value = configured_gnome_value(databases, SCREENSAVER, "lock-delay")
        delay = uint32(lock_value, 0)
        if idle + delay > 600:
            delay = 0
        wanted = {(SESSION, "idle-delay"): "uint32 {}".format(idle),
                  (SCREENSAVER, "lock-enabled"): "true",
                  (SCREENSAVER, "lock-delay"): "uint32 {}".format(delay)}
        verify = "Verify automatic locking in a normal GNOME session."
    elif action == "smartcard_lock":
        wanted = {(SMARTCARD, "removal-action"): "'lock-screen'"}
        verify = "Confirm by removing a test card in an active GNOME session."
    elif action == "user_list":
        wanted = {(LOGIN, "disable-user-list"): "true"}
    else:
        wanted = {(LOGIN, "banner-message-enable"): "true"} if action == "banner" else {}
        text = module.params["login_banner"]
        if action == "banner_text" and not text.strip():
            return result("Review: supply the approved banner text in stig_gnome_login_banner.")
        if text.strip() and (len(text) > 16384 or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]", text)):
            return result("Review the banner text length or unsupported control characters.")
        if text.strip() and (action == "banner_text" or not module.params.get("separate_banner_text", False)):
            wanted[(LOGIN, "banner-message-text")] = json.dumps(text, ensure_ascii=False)
        elif not module.params.get("separate_banner_text", False) or not text.strip():
            current_text = configured_gnome_value(databases, LOGIN, "banner-message-text")
            existing_text = re.sub(r"^@s\s+", "", current_text).strip("\"'").strip()
            if not existing_text:
                return result("Review the missing GDM banner text. Supply the approved stig_gnome_login_banner.")
    if primary == "distro":
        return result("Review the authselect-owned dconf database. Use an appropriate supported authselect "
                      "feature or a site-owned database loaded by the active profile.")

    prepared = {}
    new_locks = []
    for (section, key), value in wanted.items():
        full_key = "/" + section + "/" + key
        for lower in reversed(databases[1:]):
            _, lower_directory = db_paths(lower)
            conflicts = list(lock_sources(lower_directory, full_key))
            if conflicts:
                old_values = key_sources(lower_directory, section, key)
                if not old_values or old_values[-1][1] != value:
                    return result("Review a lower-priority dconf database lock that controls this value: " +
                                  conflicts[0])
                break
        else:
            sources = key_sources(directory, section, key)
            path = sources[-1][0] if sources else managed
            if sources and action == "smartcard_lock" and sources[-1][1].strip("\"'") == "force-logout":
                return result("Review the existing smart-card removal policy. It forces logout and was retained.")
            if sources and (os.path.islink(path) or os.path.basename(path) == "20-authselect"):
                if sources[-1][1] != value:
                    return result("Review the upstream dconf setting in " + path)
            else:
                old, updated = prepared.get(path, (existing(path), existing(path)))
                prepared[path] = (old, set_value(updated, section, key, value))
            if not list(lock_sources(directory, full_key)):
                new_locks.append(full_key)

    if new_profile:
        prepared[profile_path] = ("", new_profile)
    if new_locks:
        lock_path = os.path.join(directory, "locks", "90-rhel8-stig-" + action.replace("_", "-"))
        old = existing(lock_path)
        updated = old.rstrip("\r\n") + ("\n" if old else "") + "\n".join(new_locks) + "\n"
        prepared[lock_path] = (old, updated)
    changed = False
    applied = []
    lock_directory = os.path.join(directory, "locks")
    try:
        for path, (old, updated) in prepared.items():
            existed = os.path.lexists(path)
            if write_config(module, path, old, updated, backups):
                changed = True
                if not module.check_mode:
                    applied.append((path, updated, old, existed))
        if os.path.isdir(directory) and not module.check_mode and changed:
            # dconf update compares the keyfile directory mtime, even for changes under locks/.
            os.utime(directory, None)
    except (OSError, ValueError) as error:
        failures = []
        for item in reversed(applied):
            try:
                restore_config(module, *item)
            except (OSError, ValueError) as recovery:
                failures.append(str(recovery))
        if failures:
            raise ValueError("GNOME policy edit failed: {}. Recovery failed: {}".format(error, "; ".join(failures)))
        raise
    sources_mtime = max([os.stat(path).st_mtime for path in (directory, lock_directory)
                         if os.path.isdir(path)] or [0])
    stale = bool(sources_mtime and (not os.path.isfile(database) or sources_mtime > os.stat(database).st_mtime))
    if stale and not module.check_mode and not changed and os.path.isdir(lock_directory):
        os.utime(directory, None)
    return result("Persistent {} dconf sources {}. {}".format(profile, "prepared" if changed else "already configured",
                                                               verify),
                  changed, compile_dconf=changed or stale)


def local_usbguard_config(path):
    if os.path.realpath(path) != path:
        raise ValueError("Review the linked USBGuard configuration path " + path)
    metadata = os.stat(path)
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_nlink != 1
            or metadata.st_mode & 0o022):
        raise ValueError("Review the ownership or mode of " + path)
    return read(path)


def usbguard_sources():
    watched = {"RuleFile", "RuleFolder", "ImplicitPolicyTarget", "PresentDevicePolicy",
               "InsertedDevicePolicy", "AuthorizedDefault"}
    settings = {}
    for line in local_usbguard_config(USB_CONF).splitlines():
        key, _, value = line.partition("=")
        key = key.strip()
        if key in watched:
            if key in settings:
                raise ValueError("Review duplicate USBGuard settings for " + key)
            settings[key] = value.strip()
    if settings.get("ImplicitPolicyTarget", "block") not in ("block", "reject") or \
            settings.get("PresentDevicePolicy", "apply-policy") != "apply-policy" or \
            settings.get("InsertedDevicePolicy", "apply-policy") not in ("apply-policy", "block", "reject") or \
            settings.get("AuthorizedDefault", "none") != "none":
        raise ValueError("Review USBGuard settings that do not block unapproved peripherals before use.")
    folder = settings.get("RuleFolder", "").rstrip("/")
    if settings.get("RuleFile", "") != USB_POLICY or folder not in ("", USB_RULES_DIR):
        raise ValueError("Review the site-managed USBGuard rule source and service configuration.")
    if folder and os.path.realpath(folder) != folder:
        raise ValueError("Review the linked USBGuard rule directory.")
    fragments = sorted(glob.glob(os.path.join(folder, "*.conf"))) if folder else []
    return fragments


def rule_lines(contents):
    return [line.strip() for line in contents.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def restricted_usbguard_rules(rules):
    permitted = re.compile(r"^(?:allow|block|reject)(?:\s|$)")
    catch_all = re.compile(r"^allow(?:\s+(?:id\s+)?\*:\*|\s+with-interface\s+\*:\*:\*|\s+if\s+true)?\s*(?:#.*)?$")
    return bool(rules) and all(permitted.match(line) and not catch_all.fullmatch(line) for line in rules)


def live_usbguard_rules(module):
    rc, rules, _ = command(module, ["usbguard", "list-rules"])
    live = [item for item in (re.sub(r"^\s*\d+:\s*", "", line).strip()
                              for line in rules.splitlines()) if item]
    target_rc, target, _ = command(module, ["usbguard", "get-parameter", "ImplicitPolicyTarget"])
    if rc or target_rc or target.strip() not in ("block", "reject") or not restricted_usbguard_rules(live):
        return None
    return live


def validate_usbguard_rules(module, rules):
    parser = module.get_bin_path("usbguard-rule-parser")
    if not parser:
        raise ValueError("Review: install usbguard-tools to validate USBGuard rules before activation.")
    if not restricted_usbguard_rules(rules):
        raise ValueError("Review: supply a nonempty USBGuard policy without a blanket allow rule.")
    fd, temporary = tempfile.mkstemp(prefix="usbguard-stig-", dir=module.tmpdir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("\n".join(rules) + "\n")
        rc, parsed, _ = command(module, [parser, "-f", temporary])
    finally:
        os.unlink(temporary)
    canonical = [line[8:] for line in parsed.splitlines() if line.startswith("OUTPUT: ")]
    if rc or len(canonical) != len(rules) or not restricted_usbguard_rules(canonical):
        raise ValueError("Review: the offline USBGuard rule parser rejected the proposed policy.")
    return canonical


def usbguard(module, backups):
    if not installed(module, "usbguard"):
        return result("Review applicability. USBGuard is absent. Document an approved alternate control or a VM "
                      "without USB peripherals, or install USBGuard and stage its host-approved policy.")
    try:
        fragments = usbguard_sources()
        had_policy = os.path.lexists(USB_POLICY)
        original = local_usbguard_config(USB_POLICY) if had_policy else ""
        fragment_rules = [entry for path in fragments for entry in rule_lines(local_usbguard_config(path))]
    except (OSError, ValueError) as error:
        return result("Review: {}".format(error))
    service_rc, exec_start, _ = command(module, ["systemctl", "show", "--property=ExecStart", "--value", USB_SERVICE])
    if service_rc or not re.search(r"\bargv\[\]=/usr/sbin/usbguard-daemon\s+[^;]*?\s-c\s+" +
                                   re.escape(USB_CONF) + r"(?=\s|;)", exec_start):
        return result("Review: USBGuard has a custom service executable or configuration path.")
    active = command(module, ["systemctl", "is-active", "--quiet", USB_SERVICE])[0] == 0
    boot = command(module, ["systemctl", "is-enabled", USB_SERVICE])[1].strip()
    live = live_usbguard_rules(module) if active else None
    supplied = module.params["usbguard_policy"].strip()
    proposed = supplied + "\n" if supplied else original
    persistent = rule_lines(proposed) + fragment_rules
    if active and boot == "enabled" and live and not supplied and restricted_usbguard_rules(persistent):
        return result("USBGuard is active and enabled with a nonempty blocking policy. Confirm that allow rules "
                      "match approved devices.")
    if not module.params["usbguard_activation_approved"]:
        return result("Review: approve host-specific USBGuard rules and verified non-USB recovery before "
                      "setting stig_usbguard_activation_approved.")
    if boot not in ("enabled", "disabled"):
        return result("Review: USBGuard has a nonstandard or masked boot enablement state.")
    if supplied and fragment_rules:
        return result("Review: retain the existing USBGuard rule fragments and update the policy at its source.")
    try:
        expected = validate_usbguard_rules(module, persistent)
    except ValueError as error:
        return result(str(error))
    policy_changed = original != proposed
    start = policy_changed or not active or live != expected
    enable = boot != "enabled"
    if not start and not enable:
        return result("USBGuard is active and enabled with the approved policy.")
    if module.check_mode:
        if policy_changed:
            write_config(module, USB_POLICY, original, proposed, backups, new_mode=0o600)
        return result("Would activate the reviewed USBGuard policy. Offline rule validation passed.", True)

    if policy_changed:
        write_config(module, USB_POLICY, original, proposed, backups, new_mode=0o600)
    enabling = False
    try:
        if start:
            output(module, ["systemctl", "restart" if active else "start", USB_SERVICE])
            if live_usbguard_rules(module) != expected:
                raise ValueError("USBGuard did not load the validated policy")
        if enable:
            enabling = True
            output(module, ["systemctl", "enable", USB_SERVICE])
            if output(module, ["systemctl", "is-enabled", USB_SERVICE]).strip() != "enabled":
                raise ValueError("USBGuard was not persistently enabled")
    except (OSError, ValueError) as error:
        failures = []
        if policy_changed:
            try:
                restore_config(module, USB_POLICY, proposed, original, had_policy)
            except (OSError, ValueError) as recovery:
                failures.append("restore rules: " + str(recovery))
        recovery_actions = (["disable"] if enabling else []) + (["restart" if active else "stop"] if start else [])
        for action in recovery_actions:
            try:
                output(module, ["systemctl", action, USB_SERVICE])
            except (OSError, ValueError) as recovery:
                failures.append("{}: {}".format(action, recovery))
        if failures:
            raise ValueError("USBGuard activation failed: {}. Recovery failed: {}".format(error, "; ".join(failures)))
        return result("Review: USBGuard activation failed and the prior rule file and service state were restored. {}"
                      .format(error))
    return result("USBGuard is active and enabled with the approved policy. Verify expected peripherals locally.", True)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            action=dict(type="str", required=True, choices=[
                "smartcard_lock", "idle_lock", "epel", "iprutils", "tuned", "banner", "banner_text",
                "user_list", "boot_target", "usbguard"]),
            backup=dict(type="bool", default=True),
            epel_repo_files=dict(type="list", elements="path", default=[]),
            remove_packages=dict(type="list", elements="str", default=[]),
            mission_packages=dict(type="list", elements="str", default=[]),
            boot_text_approved=dict(type="bool", default=False),
            graphical_target_exception=dict(type="bool", default=False),
            login_banner=dict(type="str", default="", no_log=True),
            separate_banner_text=dict(type="bool", default=False),
            usbguard_activation_approved=dict(type="bool", default=False),
            usbguard_policy=dict(type="str", default="", no_log=True),
        ),
        supports_check_mode=True,
    )
    action = module.params["action"]
    backups = []
    try:
        if action in PACKAGES:
            status = remove_package(module, action, backups)
        elif action == "epel":
            status = epel(module, backups)
        elif action == "boot_target":
            status = boot_target(module)
        elif action == "usbguard":
            status = usbguard(module, backups)
        else:
            status = configure_gnome(module, action, backups)
    except (OSError, ValueError) as error:
        module.fail_json(msg=str(error), backup_files=backups)
    module.exit_json(backup_files=backups, **status)


if __name__ == "__main__":
    main()
