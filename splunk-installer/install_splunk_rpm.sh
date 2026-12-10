#!/usr/bin/env bash
# Splunk Enterprise 10.x, RHEL 8, /opt/splunk, native systemd, TCP 8000.
# Source this file, then call install_splunk_rpm /absolute/path/to/splunk.rpm.
# Or run: sudo bash install_splunk_rpm.sh /absolute/path/to/splunk.rpm
#
# Optional environment settings (no password in arguments/environment):
#   SPLUNK_OS_USER              Existing/intended service account; autodetected.
#   SPLUNK_OS_GROUP             Existing/intended service group; autodetected.
#   SPLUNK_FIREWALL_ZONE        Explicit firewalld zone; blank means no FW edits.
#   SPLUNK_ADMIN_USER           Initial Splunk administrator name (default admin).
#   SPLUNK_ADMIN_PASSWORD_FILE  Root-owned mode 0600/0400, one-line password file.
#   SPLUNK_ALLOW_REPOS          1 allows configured DNF repos; default 0 = offline.
#   SPLUNK_START_TIMEOUT        Startup verification timeout, seconds (default 180).
#
# Requires SELinux enforcing. Preserves existing SELinux policy/port labels.
# Existing custom policy denials are diagnosed, never blindly allowed.
# Accepts the Splunk license through enable boot-start, BEFORE first startup.
# Same-version retries supported; upgrades/downgrades are deliberately separate.

install_splunk_rpm() (
    # Subshell keeps options, traps, helper functions and directory local.
    set +aexC
    # Clear outer export attributes before local variables can shadow them.
    export -n password confirm password_hash
    trap - ERR DEBUG RETURN
    set -uo pipefail
    umask 077
    export LC_ALL=C
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin

    local splunk_home=/opt/splunk
    local splunk_bin=/opt/splunk/bin/splunk
    local rpm_file=${1:-} os_user=${SPLUNK_OS_USER:-} os_group=${SPLUNK_OS_GROUP:-}
    local firewall_zone=${SPLUNK_FIREWALL_ZONE:-} admin_user=${SPLUNK_ADMIN_USER:-admin}
    local password_file=${SPLUNK_ADMIN_PASSWORD_FILE:-}
    local allow_repos=${SPLUNK_ALLOW_REPOS:-0} wait_seconds=${SPLUNK_START_TIMEOUT:-180}
    local unit='' report_dir='' log_file='' seed_created=0 seed_digest=''
    local start_requested=0 service_verified=0 old_active=0 lock_fd
    local web_conf=$splunk_home/etc/system/local/web.conf
    local seed_file=$splunk_home/etc/system/local/user-seed.conf
    local passwd_file=$splunk_home/etc/passwd
    local command_name package_name package_version package_release package_arch
    local supplied_nevra installed_nevra='' os_version mount_options mode
    local units_text details candidate exec_start unit_user unit_group fragment
    local old_owner='' run_uid='' run_gid='' process_id exe sockets socket_pid cgroup
    local password='' confirm='' password_hash='' temporary='' deadline ready=0
    # Do not inherit export attributes from same-named caller variables.
    export -n password confirm password_hash
    local stable_checks=0 main_pid='' previous_main='' main_uid='' web_input=/dev/null
    local -a all_units=() matches=() dnf_options=(-y --setopt=localpkg_gpgcheck=1)

    _splunk_note() { builtin printf '[splunk-setup] %s\n' "$*"; }
    _splunk_die() { builtin printf '[splunk-setup] ERROR: %s\n' "$*" >&2; exit 1; }
    _splunk_run() {
        "$@" >>"$log_file" 2>&1 || _splunk_die "Failed: $1. See $log_file."
    }
    _splunk_diagnostics() {
        {
            builtin printf '\n=== Host and SELinux ===\n'
            getenforce
            id -Z
            rpm -q selinux-policy selinux-policy-targeted
            ls -ldZ "$splunk_home" "$splunk_home/bin"
            ls -lZ "$splunk_bin" "$splunk_home/bin/splunkd"
            matchpathcon "$splunk_bin" "$splunk_home/bin/splunkd"
            builtin printf '\n=== Service ===\n'
            if [[ -n $unit ]]; then
                systemctl status "$unit" --no-pager -l
                systemctl show "$unit" -p User -p Group -p ExecStart -p SELinuxContext -p FragmentPath
                journalctl -u "$unit" -n 60 --no-pager
            fi
            builtin printf '\n=== Processes and TCP 8000 ===\n'
            ps -eo label,user,pid,comm | grep -i splunk
            ss -H -ltnp 'sport = :8000'
            if command -v ausearch >/dev/null 2>&1; then
                builtin printf '\n=== Recent SELinux denials (may include other processes) ===\n'
                ausearch -m AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR -ts recent -i
                builtin printf '\n=== Recent fapolicyd denials ===\n'
                ausearch -m FANOTIFY -ts recent -i
            fi
            if systemctl is-active --quiet fapolicyd.service; then
                journalctl -u fapolicyd.service -n 30 --no-pager
            fi
        } >"$report_dir/diagnostics.txt" 2>&1
        _splunk_note "Diagnostics: $report_dir/diagnostics.txt"
        _splunk_note "If no AVC appears, use the documented temporary semodule -DB / -B diagnostic sequence."
    }
    _splunk_finish() {
        local result=$1
        trap - EXIT
        if [[ -n $report_dir && $result != 0 ]]; then
            _splunk_diagnostics || :
            # Do not leave a newly attempted service in a Restart=always loop.
            if (( start_requested && ! service_verified )) && [[ -n $unit ]]; then
                timeout 30 systemctl stop "$unit" >>"$log_file" 2>&1 || :
            fi
            (( old_active )) && _splunk_note "The previously active Splunk service may now be stopped; inspect the report."
            _splunk_note "Partial setup is retained for diagnosis/retry; no RPM uninstall or automatic rollback was attempted."
            _splunk_note "Operation log and any configuration backups: $report_dir"
        fi
        unset password confirm password_hash
        exit "$result"
    }
    trap '_splunk_finish "$?"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    [[ $# == 1 && -n $rpm_file ]] || _splunk_die 'Usage: install_splunk_rpm /absolute/path/to/splunk.rpm'
    (( EUID == 0 )) || _splunk_die 'Run from a root shell, or use sudo bash install_splunk_rpm.sh RPM_PATH.'
    [[ $allow_repos == 0 || $allow_repos == 1 ]] || _splunk_die 'SPLUNK_ALLOW_REPOS must be 0 or 1.'
    [[ $wait_seconds =~ ^[0-9]+$ ]] && (( wait_seconds >= 15 && wait_seconds <= 1800 )) ||
        _splunk_die 'SPLUNK_START_TIMEOUT must be between 15 and 1800 seconds.'
    [[ $admin_user =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ ]] || _splunk_die 'Invalid initial administrator name.'
    for command_name in rpm dnf systemctl journalctl getenforce restorecon matchpathcon \
        ss ps pgrep readlink findmnt flock getent groupadd useradd id stat find chown \
        chmod install mktemp cp mv rm awk grep sort sed date uname timeout sleep sha256sum openssl; do
        command -v "$command_name" >/dev/null 2>&1 || _splunk_die "Required command missing: $command_name"
    done
    [[ -d /run/systemd/system ]] || _splunk_die 'This host is not running systemd as its system service manager.'
    os_version=$(rpm -q --qf '%{VERSION}' redhat-release 2>/dev/null) || _splunk_die 'This function targets RHEL 8.'
    [[ $os_version == 8.* || $os_version == 8 ]] || _splunk_die "Expected RHEL 8; found $os_version."
    mode=$(getenforce) || _splunk_die 'Cannot determine SELinux enforcement mode.'
    [[ $mode == Enforcing ]] || _splunk_die "SELinux is $mode. This installer requires Enforcing and does not change the host's mode."
    [[ -f $rpm_file && -r $rpm_file ]] || _splunk_die 'The supplied RPM is not a readable local regular file.'
    rpm_file=$(readlink -f -- "$rpm_file") || _splunk_die 'Cannot resolve RPM path.'
    [[ ! -L $splunk_home ]] || _splunk_die '/opt/splunk is a symlink; review that installation layout first.'
    mount_options=$(findmnt -n -o OPTIONS -T "${splunk_home%/*}") || _splunk_die 'Cannot inspect /opt mount options.'
    if [[ -d $splunk_home ]]; then
        mount_options=$(findmnt -n -o OPTIONS -T "$splunk_home") || _splunk_die 'Cannot inspect Splunk mount options.'
    fi
    [[ ,$mount_options, != *,noexec,* && ,$mount_options, != *,ro,* ]] ||
        _splunk_die 'Splunk resides on a read-only or noexec mount; this installer does not remount filesystems.'

    [[ ! -L /run/lock/splunk-rpm-setup.lock ]] || _splunk_die 'Unexpected symlink at the installer lock path.'
    exec {lock_fd}>/run/lock/splunk-rpm-setup.lock || _splunk_die 'Cannot open installer lock.'
    flock -n "$lock_fd" || _splunk_die 'Another Splunk setup invocation is running.'
    report_dir=$(mktemp -d /var/tmp/splunk-rpm-setup.XXXXXXXX) || _splunk_die 'Cannot create private report directory.'
    log_file=$report_dir/install.log
    : >"$log_file" || _splunk_die 'Cannot create operation log.'
    _splunk_note "Private setup report: $report_dir"

    details=$(rpm -qp --qf '%{NAME}\n%{VERSION}\n%{RELEASE}\n%{ARCH}\n' "$rpm_file" 2>>"$log_file") ||
        _splunk_die 'Cannot read RPM metadata.'
    { IFS= read -r package_name; IFS= read -r package_version; IFS= read -r package_release; IFS= read -r package_arch; } <<<"$details"
    [[ $package_name == splunk ]] || _splunk_die "Expected Splunk Enterprise package name splunk; found $package_name."
    [[ $package_version == 10.* ]] || _splunk_die "Expected a Splunk 10.x RPM; found $package_version."
    [[ $package_arch == x86_64 && $(uname -m) == x86_64 ]] || _splunk_die 'This function targets the x86_64 RPM and host.'
    supplied_nevra=$(rpm -qp --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}' "$rpm_file" 2>>"$log_file") ||
        _splunk_die 'Cannot identify the supplied RPM build.'
    _splunk_note "Requested package: $supplied_nevra"
    if rpm -q splunk >/dev/null 2>&1; then
        installed_nevra=$(rpm -q --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}' splunk) ||
            _splunk_die 'Cannot identify installed Splunk RPM.'
        [[ $installed_nevra == "$supplied_nevra" ]] ||
            _splunk_die "A different Splunk build is installed ($installed_nevra). Use a reviewed upgrade/downgrade procedure."
    elif [[ -e $splunk_bin ]]; then
        _splunk_die '/opt/splunk already contains a non-RPM installation; migration requires review.'
    fi
    rpm --checksig --verbose "$rpm_file" >"$report_dir/rpm-signature.txt" 2>&1 ||
        _splunk_die 'RPM signature/digest verification failed. Check rpm-signature.txt and provision the trusted Splunk signing key.'
    grep -Eiq 'signature.*: OK' "$report_dir/rpm-signature.txt" ||
        _splunk_die 'No successfully verified RPM signature was found. This installer does not bypass package authenticity checks.'

    # Discover native services from their effective ExecStart, not just their name.
    units_text=$(systemctl list-unit-files --type=service --no-legend --no-pager) || _splunk_die 'Cannot enumerate systemd services.'
    mapfile -t all_units < <(awk '$1 ~ /\.service$/ && $1 !~ /@\.service$/ {print $1}' <<<"$units_text")
    if ((${#all_units[@]})); then
        details=$(systemctl show -p Id -p ExecStart -- "${all_units[@]}" 2>>"$log_file") ||
            _splunk_die 'Cannot inspect installed systemd service definitions.'
        mapfile -t matches < <(awk -v home="$splunk_home/bin/" '
            BEGIN {RS=""; FS="\n"}
            {name=""; command=""; for(i=1;i<=NF;i++){if($i~/^Id=/)name=substr($i,4); if($i~/^ExecStart=/)command=$i}
             if(name!="" && index(command,home)) print name}' <<<"$details" | sort -u)
    fi
    ((${#matches[@]} <= 1)) || _splunk_die "Multiple Splunk service definitions found: ${matches[*]}"
    if ((${#matches[@]} == 1)); then
        unit=${matches[0]}
        exec_start=$(systemctl show -p ExecStart --value "$unit") || _splunk_die 'Cannot inspect existing ExecStart.'
        fragment=$(systemctl show -p FragmentPath --value "$unit") || _splunk_die 'Cannot inspect unit path.'
        [[ $exec_start == *"$splunk_bin _internal_launch_under_systemd"* && $fragment != /run/systemd/generator* ]] ||
            _splunk_die "Existing $unit is not the expected native Splunk unit. Review/migrate that service without overwriting it."
        [[ $(systemctl show -p LoadState --value "$unit") != masked ]] || _splunk_die "$unit is masked."
        unit_user=$(systemctl show -p User --value "$unit") || _splunk_die 'Cannot inspect service user.'
        unit_group=$(systemctl show -p Group --value "$unit") || _splunk_die 'Cannot inspect service group.'
        [[ -n $unit_user && $unit_user != root ]] || _splunk_die 'Existing Splunk unit runs as root or has no explicit User=.'
        if [[ -z $unit_group ]] && getent passwd "$unit_user" >/dev/null; then
            unit_group=$(id -gn "$unit_user") || _splunk_die 'Cannot determine the existing service primary group.'
        fi
        [[ -z $os_user || $os_user == "$unit_user" ]] || _splunk_die 'Requested service user conflicts with the existing unit.'
        os_user=$unit_user
        [[ -z $os_group || -z $unit_group || $os_group == "$unit_group" ]] || _splunk_die 'Requested group conflicts with the existing unit.'
        [[ -n $os_group ]] || os_group=$unit_group
        systemctl is-active --quiet "$unit" && old_active=1
        systemctl cat "$unit" >"$report_dir/service.before.txt" || _splunk_die 'Cannot preserve the existing unit definition.'
    else
        [[ ! -e /etc/init.d/splunk ]] || _splunk_die 'Legacy /etc/init.d/splunk exists. Review/remove legacy boot-start before native setup.'
        [[ $(systemctl show -p LoadState --value Splunkd.service) == not-found ]] ||
            _splunk_die 'The name Splunkd.service is already occupied or masked by another definition.'
        unit=Splunkd.service
        if [[ -z $os_user && -f $splunk_home/etc/splunk-launch.conf ]]; then
            os_user=$(awk -F= '/^[ \t]*SPLUNK_OS_USER[ \t]*=/{v=$2;sub(/[ \t]*#.*/,"",v);gsub(/^[ \t]+|[ \t]+$/,"",v)}END{print v}' "$splunk_home/etc/splunk-launch.conf")
        fi
        if [[ -z $os_user && -e $splunk_bin ]]; then
            old_owner=$(stat -c %U "$splunk_bin") || _splunk_die 'Cannot inspect existing installation owner.'
            [[ $old_owner == root || $old_owner == UNKNOWN ]] || os_user=$old_owner
        fi
        os_user=${os_user:-splunk}
    fi
    [[ $os_user =~ ^[a-z_][a-z0-9_-]*\$?$ && $os_user != root ]] || _splunk_die 'Use a named, non-root Linux service account.'
    if getent passwd "$os_user" >/dev/null; then
        [[ $(id -u "$os_user") != 0 ]] || _splunk_die 'The selected service account has UID 0.'
        os_group=${os_group:-$(id -gn "$os_user")}
    else
        os_group=${os_group:-$os_user}
    fi
    [[ $os_group =~ ^[a-z_][a-z0-9_-]*\$?$ && $os_group != root ]] || _splunk_die 'Use a named, non-root service group.'
    if [[ -n $installed_nevra && -e $splunk_bin ]]; then
        old_owner=$(stat -c %U "$splunk_bin") || _splunk_die 'Cannot inspect existing installation ownership.'
        [[ $old_owner == root || $old_owner == "$os_user" ]] ||
            _splunk_die "Existing files belong to $old_owner; refusing an automatic account migration to $os_user."
    fi
    _splunk_note "Service: $unit; account: $os_user:$os_group"

    # Refuse other listeners; do not kill applications or select a different port.
    sockets=$(ss -H -ltnp 'sport = :8000') || _splunk_die 'Cannot inspect TCP 8000.'
    if [[ -n $sockets ]]; then
        [[ $sockets == *pid=* ]] || _splunk_die 'TCP 8000 is occupied and its owner cannot be identified.'
        while IFS= read -r socket_pid; do
            exe=$(readlink -f "/proc/$socket_pid/exe" 2>/dev/null) || _splunk_die 'Cannot verify TCP 8000 listener ownership.'
            [[ $exe == "$splunk_home/"* ]] || _splunk_die "TCP 8000 is owned by another application: PID $socket_pid ($exe)."
        done < <(grep -oE 'pid=[0-9]+' <<<"$sockets" | sed 's/pid=//' | sort -u)
    fi
    if (( ! old_active )); then
        while IFS= read -r process_id; do
            [[ -n $process_id ]] || continue
            exe=$(readlink -f "/proc/$process_id/exe" 2>/dev/null) || continue
            [[ $exe != "$splunk_home/"* ]] || _splunk_die 'An unmanaged Splunk instance is running. Stop it with /opt/splunk/bin/splunk stop, then retry.'
        done < <(pgrep -x splunkd || :)
    fi
    if [[ -n $firewall_zone ]]; then
        command -v firewall-cmd >/dev/null 2>&1 || _splunk_die 'A firewall zone was supplied but firewall-cmd is unavailable.'
        firewall-cmd --state >/dev/null 2>&1 || _splunk_die 'A firewall zone was supplied but firewalld is not running.'
        [[ $firewall_zone =~ ^[A-Za-z0-9_-]+$ ]] || _splunk_die 'Invalid firewalld zone name.'
        firewall-cmd --zone="$firewall_zone" --list-all >>"$log_file" 2>&1 || _splunk_die 'The supplied firewalld zone does not exist.'
    fi
    # Refuse symlinked configuration targets; preserve intentionally external layouts.
    for candidate in "$splunk_home/etc" "$splunk_home/etc/system" "$splunk_home/etc/system/local" "$web_conf" "$seed_file" "$passwd_file"; do
        [[ ! -L $candidate ]] || _splunk_die "Configuration path is a symlink and requires review: $candidate"
    done

    (( old_active )) && { _splunk_note "Stopping existing $unit for configuration."; _splunk_run systemctl stop "$unit"; }
    getent group "$os_group" >/dev/null || _splunk_run groupadd --system "$os_group"
    getent passwd "$os_user" >/dev/null ||
        _splunk_run useradd --system --gid "$os_group" --home-dir "$splunk_home" --no-create-home --shell /sbin/nologin "$os_user"
    run_uid=$(id -u "$os_user") || _splunk_die 'Cannot resolve service UID.'
    run_gid=$(getent group "$os_group" | awk -F: '{print $3}') || _splunk_die 'Cannot resolve service GID.'
    [[ $run_gid =~ ^[0-9]+$ && $run_gid != 0 ]] || _splunk_die 'Invalid or privileged service GID.'
    if [[ -z $installed_nevra ]]; then
        (( allow_repos )) || dnf_options+=(--disablerepo=\*)
        _splunk_note 'Installing the local RPM with dependency and signature checks.'
        _splunk_run dnf "${dnf_options[@]}" install "$rpm_file"
    else
        _splunk_note 'The exact RPM build is already installed; continuing setup without reinstalling it.'
    fi
    [[ -x $splunk_bin && -f $splunk_home/bin/splunkd ]] || _splunk_die 'The installed RPM did not provide the expected /opt/splunk binaries.'
    [[ ! -L $splunk_home ]] || _splunk_die 'Unexpected symlink installation layout after RPM install.'
    _splunk_run install -d -o "$os_user" -g "$os_group" -m 0750 "$splunk_home/etc/system/local"
    # Correct only root/new-account ownership. Do not reassign another account's files.
    if find "$splunk_home" -xdev ! -user root ! -user "$os_user" -print -quit | grep -q .; then
        _splunk_die 'The installation contains files owned by another account; inspect ownership before changing it.'
    fi
    _splunk_run find "$splunk_home" -xdev \( ! -user "$os_user" -o ! -group "$os_group" \) -exec chown -h -- "$os_user:$os_group" '{}' +
    _splunk_run restorecon -Rvx "$splunk_home"
    if systemctl is-active --quiet fapolicyd.service; then
        command -v fapolicyd-cli >/dev/null 2>&1 || _splunk_die 'fapolicyd is active but its CLI is unavailable.'
        _splunk_run fapolicyd-cli --update
    fi

    # Preserve all settings except the two explicitly required for Splunk Web.
    [[ ! -e $web_conf || -f $web_conf ]] || _splunk_die 'web.conf is not a regular file.'
    [[ ! -f $web_conf ]] || _splunk_run cp -a -- "$web_conf" "$report_dir/web.conf.before"
    [[ ! -f $web_conf ]] || web_input=$web_conf
    temporary=$(mktemp "$splunk_home/etc/system/local/.web.conf.XXXXXXXX") || _splunk_die 'Cannot stage web.conf.'
    awk '
        {sub(/\r$/, "")}
        /^[ \t]*\[/ {
            section=$0; sub(/[ \t]*[#;].*$/, "", section); gsub(/^[ \t]+|[ \t]+$/, "", section)
            insettings=(section=="[settings]")
            print
            if(insettings && !written){print "httpport = 8000"; print "startwebserver = 1"; written=1}
            next
        }
        insettings && /^[ \t]*(httpport|startwebserver)[ \t]*=/ {next}
        {print}
        END {if(!written){print ""; print "[settings]"; print "httpport = 8000"; print "startwebserver = 1"}}
    ' "$web_input" >"$temporary" 2>>"$log_file" || _splunk_die 'Could not update web.conf.'
    _splunk_run chmod 0640 "$temporary"
    _splunk_run chown "$os_user:$os_group" "$temporary"
    _splunk_run mv -fT -- "$temporary" "$web_conf"
    _splunk_run restorecon -v "$web_conf"

    if [[ -e $passwd_file ]]; then
        [[ -f $passwd_file && -s $passwd_file ]] || _splunk_die 'Existing etc/passwd is empty or not a regular file; credentials require review.'
        _splunk_note 'Existing Splunk credentials preserved.'
    elif [[ -e $seed_file ]]; then
        [[ -f $seed_file && -s $seed_file ]] || _splunk_die 'Existing user-seed.conf is empty or not a regular file.'
        _splunk_run chmod 0600 "$seed_file"
        _splunk_run chown "$os_user:$os_group" "$seed_file"
        _splunk_note 'Using the existing user-seed.conf without changing its contents.'
    else
        if [[ -n $password_file ]]; then
            [[ -f $password_file && ! -L $password_file ]] || _splunk_die 'Password input must be a regular, non-symlink file.'
            [[ $(stat -c %u "$password_file") == 0 ]] || _splunk_die 'Password input file must be owned by root.'
            mode=$(stat -c %a "$password_file") || _splunk_die 'Cannot inspect password-file permissions.'
            [[ $mode == 600 || $mode == 400 ]] || _splunk_die 'Password input file must have mode 0600 or 0400.'
            IFS= read -r password <"$password_file" || [[ -n $password ]] || _splunk_die 'Cannot read the password input file.'
            [[ $(awk 'END{print NR}' "$password_file") == 1 ]] || _splunk_die 'Password input file must contain exactly one line.'
        else
            [[ -r /dev/tty && -w /dev/tty ]] || _splunk_die 'No initial credentials: provide a protected user-seed.conf or SPLUNK_ADMIN_PASSWORD_FILE.'
            builtin printf 'Initial Splunk password for %s: ' "$admin_user" >/dev/tty
            IFS= read -r -s password </dev/tty || _splunk_die 'Could not read initial password.'
            builtin printf '\nConfirm password: ' >/dev/tty
            IFS= read -r -s confirm </dev/tty || _splunk_die 'Could not read password confirmation.'
            builtin printf '\n' >/dev/tty
            [[ $password == "$confirm" ]] || _splunk_die 'Passwords do not match.'
        fi
        [[ -n $password && $password != *$'\r'* ]] || _splunk_die 'Password must be nonempty and must not contain a carriage return.'
        # validate-passwd explicitly supports stdin; hash-passwd does not document it.
        builtin printf '%s\n' "$password" | "$splunk_bin" validate-passwd - >>"$log_file" 2>&1 ||
            _splunk_die 'The initial password did not pass Splunk validation; see the private operation log.'
        password_hash=$(builtin printf '%s\n' "$password" | openssl passwd -6 -stdin) || _splunk_die 'Cannot generate the initial password hash.'
        unset password confirm
        [[ $password_hash == \$6\$* ]] || _splunk_die 'Unexpected password hash format.'
        temporary=$(mktemp "$splunk_home/etc/system/local/.user-seed.conf.XXXXXXXX") || _splunk_die 'Cannot stage initial credentials.'
        builtin printf '[user_info]\nUSERNAME = %s\nHASHED_PASSWORD = %s\n' "$admin_user" "$password_hash" >"$temporary" ||
            _splunk_die 'Cannot write initial credentials.'
        unset password_hash
        _splunk_run chmod 0600 "$temporary"
        _splunk_run chown "$os_user:$os_group" "$temporary"
        _splunk_run mv -fT -- "$temporary" "$seed_file"
        _splunk_run restorecon -v "$seed_file"
        seed_digest=$(sha256sum "$seed_file") || _splunk_die 'Cannot record generated seed identity.'
        seed_created=1
    fi

    # CRITICAL: first startup is systemctl, never a preliminary CLI `splunk start`.
    if ((${#matches[@]} == 0)); then
        _splunk_note 'Generating the native unit and accepting the Splunk license before first startup.'
        _splunk_run "$splunk_bin" enable boot-start -systemd-managed 1 \
            -systemd-unit-file-name Splunkd -user "$os_user" -group "$os_group" \
            --accept-license --answer-yes --no-prompt
        _splunk_run restorecon -v /etc/systemd/system/Splunkd.service
    fi
    _splunk_run systemctl daemon-reload
    [[ $(systemctl show -p User --value "$unit") == "$os_user" ]] || _splunk_die 'Generated/effective service user differs from the selected account.'
    exec_start=$(systemctl show -p ExecStart --value "$unit") || _splunk_die 'Cannot inspect configured service command.'
    [[ $exec_start == *"$splunk_bin _internal_launch_under_systemd"* ]] || _splunk_die 'Effective unit has an unexpected ExecStart.'
    systemctl cat "$unit" >"$report_dir/service.after.txt" || _splunk_die 'Cannot record effective service definition.'

    _splunk_note 'Starting through systemd with SELinux enforcing and HTTP port 8000.'
    start_requested=1
    timeout "$wait_seconds" systemctl start "$unit" >>"$log_file" 2>&1 || _splunk_die 'systemd could not start Splunk.'
    deadline=$((SECONDS + wait_seconds))
    while (( SECONDS < deadline )); do
        sockets=$(ss -H -ltnp 'sport = :8000') || _splunk_die 'Cannot inspect the listener during startup.'
        cgroup=$(systemctl show -p ControlGroup --value "$unit") || _splunk_die 'Cannot inspect service cgroup.'
        main_pid=$(systemctl show -p MainPID --value "$unit") || _splunk_die 'Cannot inspect service MainPID.'
        ready=0
        if systemctl is-active --quiet "$unit" && [[ -n $sockets && -n $cgroup && $main_pid =~ ^[1-9][0-9]*$ ]]; then
            main_uid=$(awk '/^Uid:/{print $2}' "/proc/$main_pid/status" 2>/dev/null) || main_uid=''
            [[ -z $main_uid || $main_uid == "$run_uid" ]] || _splunk_die 'The main Splunk process is running under an unexpected UID.'
            while IFS= read -r socket_pid; do
                [[ -r /proc/$socket_pid/cgroup ]] || continue
                if awk -F: -v wanted="$cgroup" '$3==wanted || index($3,wanted "/")==1 {found=1} END{exit !found}' "/proc/$socket_pid/cgroup"; then
                    ready=1
                else
                    _splunk_die "A listener on TCP 8000 is outside $unit (PID $socket_pid)."
                fi
            done < <(grep -oE 'pid=[0-9]+' <<<"$sockets" | sed 's/pid=//' | sort -u)
        fi
        if (( ready )) && [[ -n $main_uid && $main_pid == "$previous_main" ]]; then
            stable_checks=$((stable_checks + 1))
        else
            stable_checks=0
        fi
        previous_main=$main_pid
        (( stable_checks >= 2 )) && break
        systemctl is-failed --quiet "$unit" && _splunk_die 'The Splunk service entered the failed state.'
        sleep 2
    done
    (( ready && stable_checks >= 2 )) || _splunk_die "Splunk did not maintain a stable TCP 8000 listener within $wait_seconds seconds."
    [[ -s $passwd_file ]] || _splunk_die 'Splunk started listening, but its local credential file was not initialized.'
    [[ $(getenforce) == Enforcing ]] || _splunk_die 'SELinux enforcement changed during installation; success cannot be verified.'
    service_verified=1
    _splunk_run systemctl enable "$unit"

    if [[ -n $firewall_zone ]]; then
        _splunk_run firewall-cmd --permanent --zone="$firewall_zone" --add-port=8000/tcp
        _splunk_run firewall-cmd --zone="$firewall_zone" --add-port=8000/tcp
        firewall-cmd --permanent --zone="$firewall_zone" --query-port=8000/tcp >/dev/null || _splunk_die 'Permanent firewalld verification failed.'
        firewall-cmd --zone="$firewall_zone" --query-port=8000/tcp >/dev/null || _splunk_die 'Runtime firewalld verification failed.'
    else
        _splunk_note 'Firewall configuration preserved. Local listening is verified; remote access still depends on the intended zone/network.'
    fi
    if (( seed_created )) && [[ -f $seed_file ]]; then
        if [[ $(sha256sum "$seed_file") == "$seed_digest" ]]; then
            _splunk_run rm -- "$seed_file"
        fi
    fi
    _splunk_note "SUCCESS: $unit is active, enabled, and owns a listener on TCP 8000; SELinux remains enforcing."
    ps -eo label,user,pid,comm | grep -i splunk || :
    ss -H -ltnp 'sport = :8000' || :
    _splunk_note 'Review the displayed process domain: unconfined_service_t is broad service access, not a dedicated Splunk confinement policy.'
    _splunk_note "Log and backups: $report_dir"
    exit 0
)

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    install_splunk_rpm "$@"
fi
