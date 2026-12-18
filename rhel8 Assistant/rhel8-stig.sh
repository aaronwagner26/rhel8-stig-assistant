#!/bin/bash
# rhel8-stig.sh 1.5 - local RHEL 8 assessment and selective remediation.
# DISA U_RHEL_8_V2R9_STIG, 30 Sep 2026 (sunset). Confirm site approval.
# https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_8_V2R9_STIG.zip
# Start with --list, then --only V-284948,V-284949 on a test VM.
# A successful run is not certification. MANUAL findings need administrator review.

# ===== CONFIGURATION =====
STIG_BENCHMARK_VERSION=V2R9
LOG_DIR=/var/log/rhel8-stig
BACKUP_DIR=/var/lib/rhel8-stig
SETTINGS_FILE=/etc/rhel8-stig/settings.conf  # Created only on an explicit persistent save.

MIN_HASH_ROUNDS=100000    # V-230233
SHELL_IDLE_SECONDS=600    # V-279929
# Set to yes only after confirming non-graphical login and ISSO approval.
ALLOW_TEXT_BOOT=no        # V-251718
# Set to yes only after ruling out asymmetric routing on new interfaces.
ALLOW_STRICT_RPF=no       # V-284947
# Set to yes only after testing the running policy and recovery access.
ALLOW_FAPOLICYD_BOOT=no   # V-244545
# Exact hostnames or IP addresses of authorized time sources.
APPROVED_NTP_SERVERS=()   # V-230484
# Set to yes only if this host is an authorized time server.
APPROVED_NTP_SERVER=no    # V-230485 V-230486
STIG_BANNER='You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.\nBy using this IS (which includes any device attached to this IS), you consent to the following conditions:\n-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.\n-At any time, the USG may inspect and seize data stored on this IS.\n-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.\n-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.\n-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details. '  # V-230226

# ===== REGISTRY =====
ORIGINAL_BANNER=$STIG_BANNER
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
set -o pipefail
shopt -s nullglob
declare -a IDS=() LABEL=('' 'I' 'II' 'III') SEVERITY=('' high medium low)
declare -A CAT=() TITLE=() RISK=() FIX=() SELECTED=()
register() {
    IDS+=("$1")
    CAT[$1]=$2
    FIX[$1]=$3
    RISK[$1]=$4
    TITLE[$1]=$5
}

# ID, CAT, handling (fix or review), potential impact, short title.
register V-230223 1 review reboot    'FIPS systemwide crypto policy'
register V-230224 1 review reboot    'Encryption of local data at rest'
register V-230234 1 review reboot    'UEFI maintenance authentication'
register V-230251 1 review ssh       'SSH server MACs'
register V-230252 1 review ssh       'SSH server ciphers'
register V-230264 1 fix    packages  'Repository signature verification'
register V-230329 1 fix    login     'Disable GDM automatic login'
register V-230530 1 fix    desktop   'Graphical Ctrl-Alt-Delete binding'
register V-244541 1 review login     'Reject null passwords in password-auth'
register V-268322 1 review login     'Reject null passwords in system-auth'
register V-272482 1 review ssh       'SSH client MACs'
register V-272483 1 review ssh       'SSH client ciphers'
register V-288829 1 review crypto    'OpenSSL crypto policy'
register V-288830 1 review ssh       'SSH daemon system crypto policy'
register V-230226 2 fix    desktop   'GDM consent banner text'
register V-230229 2 review login     'PKI trust anchors and certificate path'
register V-230233 2 fix    login     'SHA password hashing rounds'
register V-230243 2 fix    files     'Sticky bit on public directories'
register V-230257 2 review files     'System command permissions'
register V-230271 2 review login     'Passwords for privilege escalation'
register V-230274 2 review login     'Certificate status validation'
register V-230279 2 review reboot    'Clear memory on release'
register V-230287 2 fix    ssh       'SSH private host key permissions'
register V-230301 2 review mounts    'Local data mounts nodev'
register V-230302 2 review mounts    'Home filesystems noexec'
register V-230306 2 review mounts    'NFS noexec'
register V-230307 2 review mounts    'NFS nodev'
register V-230308 2 review mounts    'NFS nosuid'
register V-230316 2 review network   'DNS server redundancy'
register V-230318 2 review files     'Public directory owners'
register V-230319 2 review files     'Public directory groups'
register V-230322 2 fix    files     'Primary group on home directories'
register V-230326 2 review files     'Local files with no valid owner'
register V-230327 2 review files     'Local files with no valid group'
register V-230351 2 fix    desktop   'Lock on smart card removal'
register V-230352 2 fix    desktop   'Graphical session idle lock'
register V-230372 2 review login     'Smart card authentication'
register V-230376 2 review login     'Cached authentication expiry'
register V-230471 2 fix    audit     'Audit configuration permissions'
register V-230479 2 review audit     'Off-host audit storage'
register V-230484 2 fix    time      'Authorized clock synchronization'
register V-230492 2 fix    packages  'Enabled EPEL repositories'
register V-230503 2 fix    reboot    'Block USB storage'
register V-230504 2 review network   'Active firewall zones must drop by default'
register V-230524 2 review devices   'USBGuard peripheral policy'
register V-230560 2 review packages  'Justification for iprutils'
register V-230561 2 review packages  'Justification for tuned'
register V-244519 2 fix    desktop   'GDM login banner enablement'
register V-244525 2 fix    ssh       'SSH unresponsive session timeout'
register V-244528 2 fix    ssh       'GSSAPI authentication exception'
register V-244531 2 review files     'Permissions inside home directories'
register V-244532 2 review files     'Group membership for home contents'
register V-244533 2 review login     'Faillock in system-auth'
register V-244534 2 review login     'Faillock in password-auth'
register V-244536 2 fix    desktop   'Hide the GDM user list'
register V-244544 2 review network   'Active firewall'
register V-244545 2 fix    execution 'Enable and run fapolicyd'
register V-244546 2 review execution 'Enforce fapolicyd default denial'
register V-244553 2 fix    network   'Ignore IPv4 ICMP redirects'
register V-250317 2 fix    network   'Disable forwarding on non-routers'
register V-251713 2 review login     'Password quality in system-auth'
register V-251718 2 fix    reboot    'Default multi-user boot target'
register V-257258 2 review login     'Terminate idle logind sessions'
register V-272484 2 review login     'SELinux role transition for sudo'
register V-274877 2 fix    audit     'Active audit watches for cron'
register V-279929 2 fix    login     'Interactive shell inactivity limit'
register V-284947 2 fix    network   'Default IPv4 reverse-path filtering'
register V-284948 2 fix    network   'Log impossible IPv4 addresses on all interfaces'
register V-284949 2 fix    network   'Default IPv4 impossible-address logging'
register V-288831 2 fix    audit     'Audit useradd execution'
register V-230485 3 fix    time      'Disable chrony server'
register V-230486 3 fix    time      'Disable chrony network commands'
register V-230494 3 fix    reboot    'Block ATM'
register V-230495 3 fix    reboot    'Block CAN'
register V-230496 3 fix    reboot    'Block SCTP'
register V-230497 3 fix    reboot    'Block TIPC'
register V-230498 3 fix    reboot    'Block cramfs'
register V-230499 3 fix    reboot    'Block FireWire'

# ===== COMMON UTILITIES =====
error() { LAST_ERROR=$*; printf 'Error: %s\n' "$LAST_ERROR" >&2; return 1; }

result() {
    STATUS=$1
    REASON=$2
}

package_installed() {
    local msg
    msg=$(rpm -q -- "$1" 2>&1) && return 0
    [[ $msg == "package $1 is not installed" ]] && return 1
    return 2
}

# Refuse a symlink or an existing directory with loose permissions.
private_dir() {
    [[ $1 == /* && ! -L $1 ]] || return 1
    if [[ ! -d $1 ]]; then mkdir -m 700 -- "$1" || return 1; fi
    [[ $(stat -c '%u:%a' -- "$1") == 0:700 ]]
}

backup_file() {
    local file=$1 dest
    [[ -f $file && ! -L $file && $(stat -c '%u:%h' -- "$file") == 0:1 ]] || return 1
    private_dir "$BACKUP_DIR" || return 1
    dest=$BACKUP_DIR/${RUN_ID}-$CURRENT_ID-${file//\//_}
    [[ ! -e $dest && ! -L $dest ]] || return 1
    cp -a -- "$file" "$dest" || return 1
    printf 'Backup: %s\n' "$dest" >&3
}

# The order of the registry is also the execution and display order.
columns() {
    local width=80 n=0 id
    if [[ -t 1 ]] && command -v tput >/dev/null; then width=$(tput cols) || width=80; fi
    local cols=$((width / 12))
    (( cols >= 1 )) || cols=1
    (( cols <= 5 )) || cols=5
    for id in "$@"; do
        printf '%-12s' "$id"
        (( ++n % cols )) || printf '\n'
    done
    if (( n % cols )); then printf '\n'; fi
}

list_controls() {
    local c id fixes=0
    local -a group
    printf 'RHEL 8 STIG %s  |  AVAILABLE CONTROLS\n' "$STIG_BENCHMARK_VERSION"
    for c in 1 2 3; do
        group=()
        for id in "${IDS[@]}"; do
            [[ ${CAT[$id]} == "$c" ]] || continue
            if [[ ${FIX[$id]} == fix ]]; then
                group+=("$id+")
                (( ++fixes ))
            else
                group+=("$id")
            fi
        done
        printf '\nCAT %s - %s (%d)\n' "${LABEL[c]}" "${SEVERITY[c]^^}" "${#group[@]}"
        columns "${group[@]}"
    done
    printf '\nTotal: %d live checks, %d with conditional fixes (+).\n' "${#IDS[@]}" "$fixes"
    printf '+ = Apply can fix a finding if needed and safe. No + = check only.\n'
}

host_info() {
    local ip_info ip cidr
    HOST_NAME=$(hostname) || return 1
    OS_VERSION=$(awk -F= '$1=="VERSION_ID" {gsub(/"/,"",$2); print $2}' /etc/os-release) || return 1
    grep -Eq '^ID="?rhel"?$' /etc/os-release && [[ $OS_VERSION =~ ^8\.[0-9]+$ ]] ||
        { error "This utility requires Red Hat Enterprise Linux 8."; return 1; }
    HOST_IPS=()
    if command -v ip >/dev/null && ip_info=$(ip -o -4 addr show scope global); then
        while read -r _ _ ip cidr _; do
            [[ $ip == inet ]] && HOST_IPS+=("${cidr%/*}")
        done <<< "$ip_info"
    fi
}

# ===== SHARED REMEDIATION AND CHECK OPERATIONS =====

# Files generated by crypto-policies use different SSH client and server syntax.
check_ssh_policy() {
    local side=$1 key=$2 path=/etc/crypto-policies/back-ends/openssh.config allowed
    [[ $side == server ]] && path=/etc/crypto-policies/back-ends/opensshserver.config
    if [[ $key == MACs ]]; then
        allowed='hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com hmac-sha2-512 hmac-sha2-256'
    else
        allowed='aes256-gcm@openssh.com aes256-ctr aes128-gcm@openssh.com aes128-ctr'
    fi
    if [[ ! -s $path ]]; then
        result MANUAL "Restore the missing SSH $side crypto-policy backend"
    elif awk -v side="$side" -v key="$key" -v allowed="$allowed" '
        function check_list(list, a, i, n) {
            seen++
            n = split(list,a,",")
            if (!n) bad=1
            for (i=1; i<=n; i++)
                if (!length(a[i]) || !index(" " allowed " ", " " a[i] " ")) bad=1
        }
        { sub(/#.*/,"") }
        side=="client" && tolower($1)==tolower(key) { if (NF!=2) bad=1; check_list($2) }
        side=="server" && /^[[:space:]]*CRYPTO_POLICY=/ {
            sub(/^[[:space:]]*CRYPTO_POLICY=/,""); gsub(/[\047"]/,"")
            for (i=1; i<=NF; i++)
                if (index(tolower($i),"-o" tolower(key) "=")==1) check_list(substr($i,length(key)+4))
        }
        END { exit !(seen==1 && !bad) }' "$path"; then
        result PASS "SSH $side uses only approved $key"
    else
        result MANUAL "Review SSH $side $key and restore the approved FIPS policy during maintenance"
    fi
}

gnome_available() {
    local session
    package_installed "$1"
    case $? in
        0) return 0 ;;
        2) result FAILED "Could not query $1"; return 1 ;;
    esac
    for session in /etc/systemd/system/display-manager.service /usr/share/{xsessions,wayland-sessions}/*.desktop; do
        if [[ -e $session || -L $session ]]; then
            result MANUAL "Check graphical login policy for the installed desktop without $1"
            return 1
        fi
    done
    result N/A "No $1, display manager or graphical session files detected"
    return 1
}

gdm_login_setting() {
    awk '
        /^[[:space:]]*\[/ { daemon=($0 ~ /^[[:space:]]*\[daemon\][[:space:]]*$/); if (daemon) {sections++; start=NR} }
        /^[[:space:]]*AutomaticLoginEnable[[:space:]]*=/ {
            if (!daemon) bad=1
            keys++; line=NR; sub(/^[^=]*=[[:space:]]*/,""); sub(/[[:space:]]*$/,""); val=tolower($0)
        }
        END {
            if (sections!=1 || keys>1 || bad) print "review"
            else if (!keys) print start "a AutomaticLoginEnable=false"
            else if (val=="true") print line "c AutomaticLoginEnable=false"
            else if (val=="false") print "off"
            else print "review"
        }' /etc/gdm/custom.conf
}

check_pam_nullok() {
    local file=/etc/pam.d/$1
    if [[ ! -s $file ]] || ! grep -Eq '^[[:space:]]*auth[[:space:]]' "$file"; then
        result MANUAL "Inspect the missing or incomplete $1 PAM stack"
    elif grep -iq 'nullok' "$file"; then
        result MANUAL "Review nullok in $1 and remove it through the active authselect profile"
    elif (( $? == 1 )); then
        result PASS "$1 contains no nullok option"
    else
        result FAILED "Could not inspect $file"
    fi
}

# Read only the requested SSSD key. Multiple definitions stay visible for review.
sssd_values() {
    local file files=(/etc/sssd/sssd.conf)
    [[ -s ${files[0]} ]] || return 1
    for file in /etc/sssd/conf.d/*.conf; do
        [[ -e $file || -L $file ]] || continue
        [[ -f $file && -r $file ]] || return 1
        files+=("$file")
    done
    awk -v section="$1" -v key="$2" '
        FNR==1 { current="" }
        { gsub(/^[[:space:]]+|[[:space:]]+$/,"") }
        /^\[/ { current=tolower($0); next }
        (current=="[" section "]" || (section=="domain" && current~/^\[domain\/.+\]$/)) &&
        tolower($0) ~ ("^" key "[[:space:]]*=") {
            sub(/^[^=]*=[[:space:]]*/,""); print tolower($0)
        }' "${files[@]}"
}

check_pam_faillock() {
    local file=/etc/pam.d/$1
    if awk '
        { sub(/#.*/,"") }
        $1=="auth" && /pam_faillock[.]so[[:space:]]/ && /[[:space:]]preauth([[:space:]]|$)/ { pre=NR }
        $1=="auth" && /pam_unix[.]so([[:space:]]|$)/ && !unix { unix=NR }
        END { exit !(pre && pre < unix) }' "$file"; then
        result PASS "faillock preauth precedes pam_unix in $1"
    else
        result MANUAL "Check $1 and enable ordered preauth via the authselect with-faillock feature"
    fi
}

check_sshd_setting() {
    command -v systemctl >/dev/null || { result FAILED "Missing systemctl for SSH service checks"; return; }
    local key=$1 want=$2 effective value line state file=/etc/ssh/sshd_config
    if [[ ! -s $file || ! -f $file || ! -x /usr/sbin/sshd ]]; then
        result MANUAL "Verify the SSH server installation and $key"
        return
    fi
    effective=$(/usr/sbin/sshd -T) || { result FAILED "sshd -T could not validate configuration"; return; }
    value=$(awk -v key="${key,,}" '$1==key {print $2}' <<< "$effective")
    # Only a simple global setting is safe to edit. Never infer precedence across Match blocks.
    line=$(awk -v key="${key,,}" -v value="$value" '
        { sub(/#.*/,""); gsub(/=/," ") }
        tolower($1)=="include" || tolower($1)=="match" { complex=1 }
        tolower($1)==key { if (line || NF!=2 || tolower($2)!=value) complex=1; line=NR }
        key=="clientaliveinterval" && tolower($1)=="clientalivecountmax" {
            if (++count>1 || $2!="1") complex=1
        }
        END { if (complex) print "review"; else print line+0 }' "$file") ||
        { result FAILED "Cannot inspect $key"; return; }
    if [[ $line == review || ! $value || ! -f /etc/sysconfig/sshd ]] ||
       grep -Eq '^[[:space:]]*(OPTIONS|CRYPTO_POLICY)[[:space:]]*=' /etc/sysconfig/sshd; then
        result MANUAL "Review $key across SSH includes, Match blocks, duplicates and startup options"
        return
    fi
    if [[ $key == ClientAliveInterval ]]; then
        # V-230244 is a prerequisite, not an additional selected fix.
        if [[ ! $value =~ ^[0-9]+$ ]] || ! grep -Fxq 'clientalivecountmax 1' <<< "$effective" ||
           ! grep -Eiq '^[[:space:]]*ClientAliveCountMax[[:space:]=]+1([[:space:]]|$)' "$file"; then
            result MANUAL "Verify companion V-230244 (ClientAliveCountMax 1) before setting the interval"
            return
        fi
        if (( line && value > 0 && value <= want )); then result PASS "ClientAliveInterval is $value seconds"; return; fi
    elif [[ $value != no ]]; then
        result MANUAL "Confirm Kerberos dependencies and any approved GSSAPI exception before disabling it"
        return
    elif (( line )); then
        result PASS "GSSAPIAuthentication explicitly disabled"
        return
    fi
    if [[ -L $file || -L /etc/ssh || $(stat -c '%u:%h' "$file") != 0:1 ]] ||
       grep -Eiq '^[[:space:]]*#.*(managed|generated|do not edit)' "$file"; then
        result MANUAL "Inspect ownership, links or management of $file"
        return
    fi
    if [[ $MODE != APPLY ]]; then result WOULD_CHANGE "Set $key $want on disk. No sshd restart"; return; fi
    backup_file "$file" || { result FAILED "Cannot back up $file"; return; }
    if (( line )); then
        sed -i -E "${line}s/[0-9]+/$want/" "$file" || { result FAILED "Cannot update $key"; return; }
    else
        printf '\n%s %s\n' "$key" "$want" >> "$file" || { result FAILED "Cannot add $key"; return; }
    fi
    if ! /usr/sbin/sshd -t || ! effective=$(/usr/sbin/sshd -T) ||
       ! grep -Fxq "${key,,} $want" <<< "$effective" ||
       ! grep -Eiq "^[[:space:]]*${key}[[:space:]=]+$want([[:space:]]|$)" "$file"; then
        result FAILED "Cannot verify $key. Inspect the backup before restarting sshd"
    elif state=$(systemctl show -p ActiveState --value sshd.service) && [[ $state == inactive ]]; then
        result CHANGED "Verified $key $want on disk. sshd is inactive"
    else
        result MANUAL "Set and verified $key $want on disk. Arrange an sshd restart with console access"
    fi
}

repo_gpg_state() {
    awk '
        /^[[:space:]]*[#;]/ {
            if (tolower($0) ~ /managed|generated|do not edit|subscription-manager/) managed=1
            next
        }
        /\{\{|\{%|<%/ { bad=1 }
        /^[[:space:]]*\[/ {
            if ((sections && checks!=1) || $0 !~ /^\[[a-zA-Z0-9_.:-]+\][[:space:]]*$/ || seen[$1]++) bad=1
            sections++; checks=0
        }
        tolower($0) ~ /^[[:space:]]*gpgcheck[[:space:]]*=/ {
            if (!sections || $0 !~ /^gpgcheck[[:space:]]*=[[:space:]]*[01][[:space:]]*$/) bad=1
            checks++; if ($0 ~ /0[[:space:]]*$/) disabled=1
        }
        END {
            if (!sections || checks!=1 || bad || (managed && disabled)) print "review"
            else print disabled ? "enable" : "ok"
        }' "$1"
}

# Read the compiled system default, independent of root's personal settings.
desktop_default() {
    local profile=$1 section=$2 key=$3 wanted=$4
    local config=/etc/dconf/profile/$1 current db dir file existing range
    if [[ $profile == gdm ]]; then
        gnome_available gdm || return 0
    else
        gnome_available gnome-shell || return 0
    fi
    [[ -e $config || -L $config ]] || config=/usr/share/dconf/profile/$profile
    if [[ ! -f $config ]] || ! command -v dconf >/dev/null; then
        result MANUAL "Verify $key in the active $profile profile. Check dconf installation"
        return
    fi
    if [[ $key == logout || $key == removal-action ]]; then
        range=$(GSETTINGS_BACKEND=memory gsettings range "${section//\//.}" "$key") ||
            { result MANUAL "Verify the installed GNOME schema for $key"; return; }
        if [[ ( $key == logout && $range != 'type s' ) || ( $key == removal-action && $range != *"'lock-screen'"* ) ]]; then
            result MANUAL "Installed GNOME schema differs from the RHEL 8 $key setting"
            return
        fi
    fi
    current=$(DCONF_PROFILE="$profile" dconf read -d "/$section/$key") ||
        { result FAILED "Could not read the $profile default for $key"; return; }
    if [[ $key == idle-delay ]]; then
        # Preserve a stricter schema default when the system database has no override.
        if [[ -z $current ]]; then
            current=$(GSETTINGS_BACKEND=memory gsettings get org.gnome.desktop.session idle-delay) ||
                { result FAILED "Cannot read the GNOME idle-delay default"; return; }
        fi
        if [[ $current =~ ^uint32\ ([1-9][0-9]{0,2})$ ]] && (( BASH_REMATCH[1] <= 600 )); then
            result PASS "GNOME system idle delay is ${BASH_REMATCH[1]} seconds"
            return
        fi
    elif [[ $current == "$wanted" ]]; then
        result PASS "Verified $key in the $profile system defaults"
        return
    fi
    if [[ ( $key == removal-action || $key == logout ) && $current ]]; then
        result MANUAL "Review the existing GNOME $key policy before changing it"
        return
    fi

    # Only add a missing key to a standard database. Keep site and authselect files intact.
    db=$(awk -F: '/^system-db:/ {print $2; exit}' "$config") ||
        { result FAILED "Cannot read the $profile profile"; return; }
    if [[ $db != local && ! ( $db == gdm && $profile == gdm ) ]]; then
        result MANUAL "Configure $key in the site's $profile dconf database"
        return
    fi
    dir=/etc/dconf/db/$db.d
    file=$dir/99-stig-$key
    if [[ ! -d $dir || -L $dir || -L $file || -e $file || -L /etc/dconf/db/$db ]]; then
        result MANUAL "Review $dir and its existing $key configuration"
        return
    fi
    for existing in "$dir"/*; do
        [[ -f $existing ]] || continue
        grep -Eq "^[[:space:]]*${key}[[:space:]]*=" "$existing"
        case $? in
            0) result MANUAL "Correct the existing $key in $dir and run dconf update"; return ;;
            2) result FAILED "Cannot check $dir for conflicting $key settings"; return ;;
        esac
    done
    if [[ $MODE == CHECK ]]; then
        result WOULD_CHANGE "Add $file and refresh dconf databases"
    elif ! (umask 022; set -C; printf '[%s]\n%s=%s\n' "$section" "$key" "$wanted" > "$file"); then
        result FAILED "Could not create $file"
    elif ! (umask 022; dconf update); then
        result FAILED "Created $file but dconf update failed. Inspect database errors"
    elif current=$(DCONF_PROFILE="$profile" dconf read -d "/$section/$key") && [[ $current == "$wanted" ]]; then
        result CHANGED "Verified $file in compiled defaults. Confirm behavior at next login"
    else
        result FAILED "Created $file but $key did not verify. Check profile precedence"
    fi
}

# One traversal per run. Keep finding types only, never file names.
scan_local_files() {
    local mounts target
    local -a roots=() ownership=()
    [[ $LOCAL_SCAN_STATE == complete ]] && return 0
    if [[ -z $LOCAL_SCAN_STATE ]]; then
        LOCAL_SCAN_STATE=failed
        mounts=$(df --local --output=target) || { result FAILED "Cannot enumerate local mounts"; return 1; }
        while IFS= read -r target; do
            if [[ $target != /* || ! -d $target ]]; then
                result FAILED "Unusable local mount path. Inspect df --local"
                return 1
            fi
            roots+=("$target")
        done <<< "${mounts#*$'\n'}"
        if [[ ${SELECTED[V-230326]} ]]; then ownership+=(',' -nouser -printf 'nouser\n'); fi
        if [[ ${SELECTED[V-230327]} ]]; then ownership+=(',' -nogroup -printf 'nogroup\n'); fi
        if LOCAL_FLAGS=$(find "${roots[@]}" -xdev -ignore_readdir_race \
            \( -type d -perm -0002 \( \
                ! -perm -1000 ! -path /tmp ! -path /var/tmp -printf 'sticky\n' , \
                -uid +999 -printf 'owner\n' , -gid +999 -printf 'groupid\n' \) \) \
            "${ownership[@]}" | awk '!seen[$0]++'); then
            LOCAL_SCAN_STATE=complete
            return 0
        fi
    fi
    result FAILED "Local file scan incomplete. Resolve mount or access errors and rerun"
    return 1
}

# Compare active NFS mounts and every configured NFS entry, including unmounted ones.
nfs_option() {
    local option=$1 mounts state
    mounts=$(findmnt -rn -o SOURCE,TARGET,FSTYPE,OPTIONS) ||
        { result FAILED "Could not enumerate mounted filesystems"; return; }
    state=$(awk -v opt="$option" '
        $1 !~ /^#/ && ($3=="nfs" || $3=="nfs4") {
            seen=1; opts="," $4 ","
            if (!index(opts,"," opt ",") || index(opts,"," substr(opt,3) ",")) bad=1
        }
        END { print bad ? "review" : (seen ? "ok" : "none") }' /etc/fstab - <<< "$mounts") ||
        { result FAILED "Cannot inspect NFS options in /etc/fstab"; return; }
    case $state in
        none) result N/A "No NFS mounts in fstab or the active mount table" ;;
        ok) result PASS "NFS mounts and fstab entries specify $option" ;;
        *) result MANUAL "Review NFS $option in fstab and live mounts. Schedule any remounts" ;;
    esac
}

# Only one private 0700 home. No shared groups, ACLs, per-user mounts or recursive chgrp.
correct_private_home_group() {
    local name=$1 uid=$2 gid=$3 home=$4 old=$5 target fs opts
    read -r target fs opts <<< "$(findmnt -rn -o TARGET,FSTYPE,OPTIONS -T "$home")"
    if [[ ! $name =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ || $home != "/home/$name" ||
          ! $gid =~ ^[1-9][0-9]{3,}$ || -L /home || -L $home || ! -d $home ||
          ( $target != / && $target != /home ) || ( $fs != xfs && $fs != ext4 ) || ,$opts, != *,rw,* ||
          $(stat -c %u:%a /home) != 0:755 || $(stat -c %u:%g:%a -- "$home") != "$uid:$old:700" ]] ||
       ! command -v getfacl >/dev/null ||
       [[ $(getfacl -cp -- "$home") != $'user::rwx\ngroup::---\nother::---' ]] ||
       ! awk -F: -v n="$name" -v u="$uid" -v g="$gid" -v h="$home" '
           $1==n || $3==u || $4==g || $6==h {count++}
           END {exit count!=1}' /etc/passwd ||
       ! awk -F: -v n="$name" -v g="$gid" '
           $1==n || $3==g {count++; if ($1==n && $3==g && !$4) private=1}
           END {exit !(count==1 && private)}' /etc/group; then
        result MANUAL "Review home ownership, private group, local mount and ACLs before chgrp"
    elif [[ $MODE == CHECK ]]; then
        result WOULD_CHANGE "Correct one private home directory's primary group without touching its contents"
    elif chgrp -h -- "+$gid" "$home" && [[ $(stat -c %u:%g:%a -- "$home") == "$uid:$gid:700" ]]; then
        result CHANGED "Corrected one private home group. Verified UID, GID and mode 0700"
    else
        result FAILED "Could not change or verify private home group ownership"
    fi
}

# Follow the benchmark's local interactive account filter. Never recurse through user symlinks.
check_local_homes() {
    local check=$1 accounts name uid gid home current mount opts groups hit g count=0
    local -a test_group pending=()
    accounts=$(awk -F: '$3>=1000 && $7 !~ /nologin/ {print $1 ":" $3 ":" $4 ":" $6}' /etc/passwd) ||
        { result FAILED "Cannot read local accounts"; return; }
    [[ -n $accounts ]] || { result N/A "No interactive accounts matching the local UID filter"; return; }
    while IFS=: read -r name uid gid home; do
        if [[ $home != /* || $home == / || -L $home || ! -d $home ]]; then
            result MANUAL "Inspect missing, linked or unusual home paths in /etc/passwd"
            return
        fi
        case $check in
            noexec)
                current=$(findmnt -rn -o TARGET,OPTIONS -T "$home") ||
                    { result FAILED "Cannot identify a home filesystem"; return; }
                read -r mount opts <<< "$current"
                if [[ $mount == / || $mount == *\\* || ,$opts, != *,noexec,* ]] ||
                   ! awk -v path="$mount" '$2==path && $1 !~ /^#/ {
                       count++; opts="," $4 ","
                       if (opts ~ /,noexec,/ && opts !~ /,exec,/) ok=1
                   } END {exit !(count==1 && ok)}' /etc/fstab; then
                    result MANUAL "Require a separate noexec home filesystem in fstab and live mounts"
                    return
                fi ;;
            primary)
                current=$(stat -c %g -- "$home") || { result FAILED "Cannot stat a home directory"; return; }
                if [[ $current != "$gid" ]]; then
                    (( ! ${#pending[@]} )) || { result MANUAL "Review multiple mismatched home groups before chgrp"; return; }
                    pending=("$name" "$uid" "$gid" "$home" "$current")
                fi ;;
            modes)
                hit=$(find "$home" -xdev -mindepth 1 ! -name '.*' \
                    \( -type l -o -perm /0027 \) -printf x -quit) ||
                    { result FAILED "Could not check home file modes"; return; }
                [[ -z $hit ]] ||
                    { result MANUAL "Inspect non-dot home entries for symlinks or permissions beyond 0750"; return; } ;;
            groups)
                groups=$(id -G -- "$name") || { result FAILED "Cannot resolve user group membership"; return; }
                test_group=()
                for g in $groups; do test_group+=(! -gid "$g"); done
                hit=$(find "$home" -xdev -mindepth 1 \( -type l -o \( "${test_group[@]}" \) \) -printf x -quit) ||
                    { result FAILED "Could not check group ownership under homes"; return; }
                [[ -z $hit ]] ||
                    { result MANUAL "Review home symlinks and nonmember groups against ISSO exceptions"; return; } ;;
        esac
        (( ++count ))
    done <<< "$accounts"
    if (( ${#pending[@]} )); then
        correct_private_home_group "${pending[@]}"
    else
        result PASS "Verified $check for $count local interactive accounts"
    fi
}

# Quote a single GVariant string. Keep escaped newlines and the required trailing space.
banner_value() {
    local text=$1 rest
    rest=${text//\\\\/}
    rest=${rest//\\n/}
    [[ $text != *[![:print:]]* && $rest != *\\* && $rest == *[![:space:]]* ]] || return 1
    if [[ $text == *"'"* ]]; then
        text=${text//\"/\\\"}
        printf '"%s"' "$text"
    else
        printf "'%s'" "$text"
    fi
}

# The benchmark compares the highest configured SHA limit with 100000.
hash_rounds() {
    awk -v min="$MIN_HASH_ROUNDS" '
        { sub(/#.*/, "") }
        $1 ~ /^SHA_CRYPT_(MIN|MAX)_ROUNDS$/ {
            if (++seen[$1]>1 || NF!=2 || $2 !~ /^[0-9]+$/ || $2+0>999999999) bad=1
            if ($2+0 >= min) ok=1
            if ($1=="SHA_CRYPT_MIN_ROUNDS") low=$2
            else high=$2
        }
        END {
            if (bad || (length(high) && low+0>high+0)) print "review"
            else if (ok) print "ok"
            else if (length(high)) print "review"
            else if (length(low)) print "replace"
            else print "add"
        }' /etc/login.defs
}

mission_package() {
    package_installed "$1"
    case $? in
        0) result MANUAL "Document the need for $1 with the ISSO or review removal and dependencies" ;;
        1) result PASS "$1 is absent" ;;
        *) result FAILED "RPM query failed for $1" ;;
    esac
}

# Only install a new, self-contained rule file on a synchronized, mutable audit
# installation. Compile the disk policy, then load just this file, never a full -D replay.
add_audit_rules() {
    local dir=/etc/audit/rules.d compiled=/etc/audit/audit.rules
    local file=$dir/70-stig-$1.rules item check state
    shift
    if (( AUDIT_UPDATE_FAILED )) || [[ -e $file || -L $file || -L /etc/audit || -L $dir ||
        ! -d $dir || ! -f $compiled || -L $compiled || -L $compiled.prev ]]; then
        result MANUAL "Check the rules directory and existing policy before adding $file"
        return 1
    fi
    for item in /etc/audit "$dir"; do
        if [[ ! $(stat -c '%u:%a' "$item") =~ ^0:7[05][05]$ ]]; then
            result MANUAL "Review audit directory ownership or access before installing rules"
            return 1
        fi
    done
    for item in "$compiled" "$compiled.prev"; do
        [[ -e $item ]] || continue
        if [[ ! -f $item || $(stat -c '%u:%h:%a' "$item") != 0:1:600 ]]; then
            result MANUAL "Check the owner, link count and 0600 permissions of $item"
            return 1
        fi
    done
    if ! systemctl is-active --quiet auditd ||
       [[ $(systemctl show -p ExecStartPost --value auditd) != *'augenrules --load'* ]] ||
       ! state=$(auditctl -s) || ! grep -Eq '^enabled[[:space:]]+1$' <<< "$state" ||
       ! check=$(augenrules --check) || [[ $check != *': No change' ]] ||
       grep -Eq '^[[:space:]]*(-e[[:space:]]*[02]|-[aA][[:space:]]+(never,task|task,never))' "$compiled"; then
        result MANUAL "Require active, mutable auditd, standard augenrules and no pending policy changes"
        return 1
    fi
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Add and load only $# new rule(s) in $file"; return 1; fi
    backup_file "$compiled" || { result FAILED "Cannot back up $compiled"; return 1; }
    if [[ -e $compiled.prev ]]; then
        backup_file "$compiled.prev" || { result FAILED "Cannot back up $compiled.prev"; return 1; }
    fi
    AUDIT_UPDATE_FAILED=1
    if ! (set -C; printf '%s\n' "$@" > "$file") || ! chmod 0600 "$file"; then
        result FAILED "Cannot create private rules in $file"
        return 1
    fi
    # Some augenrules versions reset the compiled file to 0640.
    local rc=0
    augenrules || rc=$?
    if ! chmod 0600 "$compiled" || (( rc )) ||
       ! check=$(augenrules --check) || [[ $check != *': No change' ]]; then
        result FAILED "Inspect $file and compiled audit permissions. No live load attempted"
        return 1
    fi
    for item in "$@"; do
        grep -Fxq -- "$item" "$compiled" || { result FAILED "New rule missing from $compiled"; return 1; }
    done
    auditctl -R "$file" || { result FAILED "Saved $file, but live load failed or was partial"; return 1; }
    return 0
}

cron_watch_present() {
    awk -v path="$1" '
        $1=="-w" {sub(/\/$/,"",$2)}
        $1=="-w" && $2==path && $3=="-p" && ($4=="wa" || $4=="aw") &&
        (($5=="-k" && $6=="cronjobs") || ($5=="-F" && $6=="key=cronjobs")) {ok=1}
        END {exit !ok}' <<< "$2"
}

# auditctl prints the unset UID numerically on some RHEL 8 releases.
useradd_rule() {
    awk -v wanted="$1" '
        { $1=$1; sub(/ -S all /," "); sub(/ -F key=/," -k ")
          sub(/auid!=(-1|4294967295) /,"auid!=unset "); if ($0==wanted) found=1 }
        END {exit !found}'
}

# Check every DISA-listed location. Never override a conflicting site or vendor policy.
ipv4_policy() {
    local key=$1 file name
    local -a files=() masked=()
    local -A seen=()
    for file in /etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf \
                /usr/lib/sysctl.d/*.conf /lib/sysctl.d/*.conf /etc/sysctl.conf; do
        name=${file##*/}
        [[ -e $file || -L $file ]] || continue
        [[ $file -ef /dev/null ]] || [[ -f $file && -r $file ]] || return 1
        # A lower-priority file of the same name cannot establish persistence.
        if [[ $file != /etc/sysctl.conf && ${seen[$name]} ]]; then
            [[ $file -ef /dev/null ]] || masked+=("$file")
            continue
        fi
        seen[$name]=1
        [[ $file -ef /dev/null ]] || files+=("$file")
    done
    if (( ${#files[@]} + ${#masked[@]} == 0 )); then printf 'missing'; return; fi
    awk -v key="$key" -v want="$2" '
        { sub(/[;#].*/, ""); gsub(/[[:space:]]/, ""); sub(/^-/, ""); gsub("/", ".")
          split($0, a, "=")
          if (a[1] == key) {
              if ($0 != key "=" want) conflict=1
              else if (!masked) found=1
          }
          if (key == "net.ipv4.conf.all.forwarding" && a[1] == "net.ipv4.ip_forward" && a[2] != want) conflict=1
        }
        END { print conflict ? "conflict" : (found ? "present" : "missing") }
    ' "${files[@]}" masked=1 "${masked[@]}"
}

ipv4_setting() {
    local key=net.ipv4.conf.$1 want=$2 file=/etc/sysctl.d/$3 live policy
    if ! live=$(sysctl -n "$key") || ! policy=$(ipv4_policy "$key" "$want"); then
        result FAILED "Cannot read $key or its configuration"
        return
    fi
    if [[ $policy == conflict ]]; then
        result MANUAL "Resolve conflicting entries for $key in sysctl configuration"
        return
    fi
    if [[ $live == "$want" && $policy == present ]]; then
        result PASS "$key=$want at runtime and in persistent configuration"
        return
    fi
    # The V-28494x Check text requires the live value. Do not rewrite a compliant host.
    if [[ $live == "$want" && ( $key == *.log_martians || $key == *.rp_filter ) ]]; then
        result PASS "$key=$want at runtime. No explicit persistent entry found"
        return
    fi
    # Never change active routing or packet filtering on an unknown host.
    if [[ $live != "$want" && $key != *.log_martians && ! ( $key == *.rp_filter && $ALLOW_STRICT_RPF == yes ) ]]; then
        result MANUAL "Review routing, asymmetric paths and ISSO exceptions before setting $key=$want"
        return
    fi
    if [[ $policy == missing && ( ! -d /etc/sysctl.d || -L /etc/sysctl.d || -L $file || ( -e $file && ! -f $file ) ) ]]; then
        result MANUAL "Check the destination $file before adding $key"
        return
    fi
    if [[ $policy == missing && ! -e $file ]]; then
        local existing
        for existing in /{run,usr/local/lib,usr/lib,lib}/sysctl.d/"$3"; do
            if [[ -e $existing || -L $existing ]]; then result MANUAL "$file would mask $existing"; return; fi
        done
    fi
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Ensure $key=$want now and at boot"; return; fi
    if [[ $policy == missing ]]; then
        if [[ -e $file ]]; then backup_file "$file" || { result FAILED "Cannot back up $file"; return; }; fi
        printf '\n%s = %s\n' "$key" "$want" >> "$file" ||
            { result FAILED "Cannot append $key to $file"; return; }
    fi
    if [[ $live != "$want" ]]; then
        sysctl -q -w "$key=$want" || { result FAILED "$key saved but runtime update failed"; return; }
    fi
    if live=$(sysctl -n "$key") && policy=$(ipv4_policy "$key" "$want") &&
       [[ $live == "$want" && $policy == present ]]; then
        result CHANGED "Verified $key=$want at runtime and on disk"
    else
        result FAILED "Verify $key at runtime and on disk"
    fi
}

# Compare effective kmod policy with the local directives required by DISA.
module_directives() {
    awk -v module="$1" '
        { sub(/#.*/, ""); gsub(/-/, "_", $2) }
        $2 == module {
            if ($1 == "blacklist" && NF == 2) blocked=1
            if ($1 == "install" && NF == 3 && $3 == "/bin/false") denied=1
            else if ($1 == "install" || $1 == "softdep") conflict=1
        }
        END { print conflict ? "conflict" : (blocked ? "b" : "-") (denied ? "i" : "-") }
    ' "${@:2}"
}

deny_module() {
    [[ -x /bin/false ]] || { result FAILED "Missing /bin/false for module policy"; return; }
    local module=$1 name=${1//-/_} local_rules=-- effective lines='' file=/etc/modprobe.d/blacklist.conf config
    local -a configs=(/etc/modprobe.d/*.conf)
    if [[ ! -d /sys/module || -e /sys/module/$name ]]; then
        result MANUAL "Review active or built-in $module and its dependencies. No module unloaded"
        return
    fi
    for config in "${configs[@]}"; do
        [[ $config -ef /dev/null || ( -f $config && -r $config ) ]] ||
            { result MANUAL "Inspect unreadable modprobe configuration $config"; return; }
    done
    if (( ${#configs[@]} )); then
        local_rules=$(module_directives "$name" "${configs[@]}") ||
            { result FAILED "Cannot read local modprobe policy for $module"; return; }
    fi
    effective=$(modprobe -c | module_directives "$name") ||
        { result FAILED "Cannot inspect effective modprobe policy for $module"; return; }
    if [[ $local_rules == conflict || $local_rules != "$effective" ]]; then
        result MANUAL "Resolve custom, conflicting or external modprobe rules for $module"
        return
    fi
    if [[ $effective == bi ]]; then
        # A second run before reboot cannot verify the boot-time behavior yet.
        local boot modified
        if [[ -f $file && $(module_directives "$name" "$file") != -- ]]; then
            boot=$(awk '$1=="btime" {print $2}' /proc/stat)
            modified=$(stat -c %Y "$file")
            if [[ ! $boot || ! $modified ]] || (( modified >= boot )); then
                result MANUAL "$module is denied. Confirm the recent denylist change after reboot"
                return
            fi
        fi
        result PASS "$module disabled in modprobe and not loaded"
        return
    fi
    if [[ ! -d /etc/modprobe.d || -L /etc/modprobe.d || -L $file || ( -e $file && ! -f $file ) ]]; then
        result MANUAL "Inspect $file before disabling $module"
        return
    fi
    if [[ ! -e $file ]]; then
        for config in /{run,usr/local/lib,usr/lib,lib}/modprobe.d/blacklist.conf; do
            if [[ -e $config || -L $config ]]; then result MANUAL "$file would mask $config"; return; fi
        done
    fi
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Deny $module loading, review initramfs and reboot"; return; fi
    if [[ -e $file ]]; then backup_file "$file" || { result FAILED "Cannot back up $file"; return; }; fi
    [[ $effective == *i ]] || lines+="install $module /bin/false"$'\n'
    [[ $effective == b* ]] || lines+="blacklist $module"$'\n'
    if printf '\n%s' "$lines" >> "$file" &&
       effective=$(modprobe -c | module_directives "$name") &&
       [[ $effective == bi && ! -e /sys/module/$name ]]; then
        result REBOOT_REQUIRED "Denied $module in $file. Review initramfs before reboot and recheck"
    else
        result FAILED "Could not verify the $module denylist in $file and effective policy"
    fi
}

chrony_port() {
    local key=$1 file=/etc/chrony.conf state
    if [[ $APPROVED_NTP_SERVER == yes ]]; then result N/A "ISSO-approved time server"; return; fi
    if [[ ! -f $file || -L $file || ! -r $file ]]; then result MANUAL "Review missing or linked $file"; return; fi
    chronyd -p -f "$file" >/dev/null || { result FAILED "Cannot validate $file with chronyd"; return; }
    state=$(awk -v key="$key" '
        { field=tolower($1) }
        field == "include" || field == "confdir" { included=1 }
        field ~ /^(allow|cmdallow|peer|broadcast|local|bindcmdaddress)$/ { custom=1 }
        field == key { count++; if ($2 == "0" && NF == 2) disabled=1 }
        END {
            if (included || count > 1) print "review"
            else if (disabled) print "ok"
            else if (custom || count) print "review"
            else print "missing"
        }' "$file") || { result FAILED "Cannot inspect $key in $file"; return; }
    case $state in
        ok) result PASS "$key 0 in $file"; return ;;
        review) result MANUAL "Review chrony includes, ports and server role before setting $key 0"; return ;;
    esac
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Add $key 0 to $file. Restart chronyd separately"; return; fi
    backup_file "$file" || { result FAILED "Cannot back up $file"; return; }
    if printf '\n%s 0\n' "$key" >> "$file" &&
       chronyd -p -f "$file" | awk -v key="$key" 'tolower($1)==key {n++; ok=($2=="0")} END {exit !(n==1 && ok)}'; then
        result CHANGED "Verified $key 0 in chrony configuration. Restart chronyd during maintenance"
    else
        result FAILED "Cannot verify $key 0 in $file. Inspect the backup before restarting chronyd"
    fi
}

# Emit fixed edits by line number only. An omitted maxpoll defaults to 10 in chrony.
chrony_poll_edits() {
    awk -v approved="${APPROVED_NTP_SERVERS[*]}" '
        BEGIN { n=split(tolower(approved), names, " "); for(i=1;i<=n;i++) allowed[names[i]]=1 }
        tolower($1) ~ /^(include|confdir|sourcedir|pool|peer|refclock)$/ { review=1 }
        tolower($1) == "server" {
            servers++; low=6; high=10; mins=maxes=0
            if (!(tolower($2) in allowed) || seen[tolower($2)]++) review=1
            for(i=3;i<=NF;i++) {
                opt=tolower($i)
                if (opt ~ /^(iburst|prefer|nts)$/) continue
                if (opt == "key" && $(i+1) ~ /^[0-9]+$/) {i++; continue}
                if (opt ~ /^(offline|noselect)$/) review=1
                if (opt != "minpoll" && opt != "maxpoll") {custom=1; continue}
                i++
                if ($i !~ /^-?[0-9]+$/ || $i+0 < -7 || $i+0 > 24) review=1
                if (opt == "minpoll") {mins++; low=$i+0}
                else {maxes++; high=$i+0}
            }
            if (mins>1 || maxes>1 || low>high || low>16) review=1
            if (!maxes) edits=edits NR "s/$/ maxpoll 10/\n"
            else if (high>16) edits=edits NR "s/[[:space:]]maxpoll[[:space:]]+[0-9]+/ maxpoll 16/I\n"
        }
        END { if (!servers || review || (custom && edits)) print "review"; else printf "%s", edits }
    ' "$1"
}

# ===== CAT I - HIGH SEVERITY =====

stig_V_230223() {
    local policy file=/etc/crypto-policies/state/CURRENT.pol
    policy=$(update-crypto-policies --show) || { result FAILED "Cannot query system crypto policy"; return; }
    if [[ $policy != FIPS || ! -s $file ]]; then
        result MANUAL "Plan a FIPS crypto-policy transition and confirm CURRENT.pol after restart"
    elif awk '
        BEGIN { n=split("SHA2-256 SHA2-384 SHA2-512 SHA2-224 SHA3-256 SHA3-384 SHA3-512",required) }
        $1=="hash" && $2=="=" { hashes++; for (i=3;i<=NF;i++) seen[$i]=1 }
        $1=="min_rsa_size" && $2=="=" { rsa++; bits=$3 }
        END {
            for(i=1;i<=n;i++) if (!(required[i] in seen)) bad=1
            exit !(hashes==1 && !bad && length(seen)==n && rsa==1 && bits~/^[0-9]+$/ && bits>=2048)
        }' "$file"; then
        result PASS "FIPS policy, approved hashes and minimum RSA size verified"
    else
        result MANUAL "Review FIPS hash set and minimum 2048-bit RSA policy in CURRENT.pol"
    fi
}

stig_V_230224() {
    local devices
    devices=$(lsblk -P -o TYPE,FSTYPE,MOUNTPOINT) || { result FAILED "Cannot inventory block devices"; return; }
    if awk '
        /MOUNTPOINT="\/boot(\/efi)?"/ { next }
        /^TYPE="part"/ || (/^TYPE="disk"/ && !/FSTYPE=""/) {
            if (/FSTYPE="crypto_LUKS"/) encrypted++; else other++
        }
        END { exit !(encrypted && !other) }' <<< "$devices"; then
        result PASS "All identified nonboot data partitions use LUKS"
    else
        result MANUAL "Trace block devices with lsblk and blkid, then verify encryption or an approved storage exception"
    fi
}

stig_V_230234() {
    local file=/boot/grub2/user.cfg
    if [[ ! -d /sys/firmware ]]; then result MANUAL "Confirm firmware type and GRUB authentication"; return; fi
    if [[ ! -d /sys/firmware/efi ]]; then result N/A "Not booted via UEFI"; return; fi
    [[ -e $file || -L $file ]] || file=/boot/efi/EFI/redhat/user.cfg
    if [[ -s $file ]] && awk '
        /^[[:space:]]*GRUB2_PASSWORD=/ { count++; if (/=grub[.]pbkdf2[.]sha512[.][^[:space:]]+/) ok=1 }
        END { exit !(count==1 && ok) }' "$file"; then
        result PASS "UEFI GRUB PBKDF2-SHA512 password entry present"
    else
        result MANUAL "Set the UEFI GRUB password interactively with grub2-setpassword"
    fi
}

stig_V_230251() {
    check_ssh_policy server MACs
}

stig_V_230252() {
    check_ssh_policy server Ciphers
}

stig_V_230264() {
    local repos=(/etc/yum.repos.d/*.repo) fixes=() file state
    if (( ! ${#repos[@]} )); then result MANUAL "No repository definitions to validate"; return; fi
    # Check every file before writing any. Leave subscription-manager and ambiguous sections alone.
    for file in "${repos[@]}"; do
        if [[ ! -f $file || -L $file || -L /etc/yum.repos.d ]]; then result MANUAL "Inspect linked or irregular repository files"; return; fi
        state=$(repo_gpg_state "$file") || { result FAILED "Cannot read a repository definition"; return; }
        [[ $state == ok ]] && continue
        if [[ $state != enable || $file == */redhat.repo || $(stat -c '%u:%h' "$file") != 0:1 ]]; then
            result MANUAL "Review managed, ambiguous or missing repository gpgcheck settings and approved signing keys"
            return
        fi
        fixes+=("$file")
    done
    if (( ! ${#fixes[@]} )); then result PASS "All repository sections specify gpgcheck=1"; return; fi
    if [[ $MODE != APPLY ]]; then result WOULD_CHANGE "Enable package signature checks in ${#fixes[@]} repository file(s)"; return; fi
    for file in "${fixes[@]}"; do
        if ! backup_file "$file" || ! sed -i '/^gpgcheck[[:space:]]*=[[:space:]]*0[[:space:]]*$/s/0/1/' "$file" ||
           [[ $(repo_gpg_state "$file") != ok ]]; then
            result FAILED "GPG setting backup, edit or verification failed. Review partial changes"
            return
        fi
    done
    result CHANGED "Verified gpgcheck=1 in ${#fixes[@]} updated repository file(s)"
}

stig_V_230329() {
    local file=/etc/gdm/custom.conf edit
    gnome_available gdm || return 0
    if [[ ! -f $file || -L $file || -L /etc/gdm || $(stat -c '%u:%h' "$file") != 0:1 ]]; then
        result MANUAL "Inspect GDM custom.conf ownership, links or missing configuration"
        return
    fi
    edit=$(gdm_login_setting) || { result FAILED "Cannot inspect GDM settings"; return; }
    case $edit in
        off) result PASS "GDM automatic login disabled"; return ;;
        review|'') result MANUAL "Resolve ambiguous [daemon] or AutomaticLoginEnable in $file"; return ;;
    esac
    if [[ $MODE != APPLY ]]; then result WOULD_CHANGE "Disable GDM automatic login"; return; fi
    backup_file "$file" || { result FAILED "GDM configuration backup failed"; return; }
    if sed -i "$edit" "$file" && [[ $(gdm_login_setting) == off ]]; then
        result CHANGED "Verified AutomaticLoginEnable=false. Schedule GDM restart when sessions are clear"
    else
        result FAILED "GDM configuration update or verification failed"
    fi
}

stig_V_230530() {
    desktop_default user org/gnome/settings-daemon/plugins/media-keys logout "''"
}

stig_V_244541() {
    check_pam_nullok password-auth
}

stig_V_268322() {
    check_pam_nullok system-auth
}

stig_V_272482() {
    check_ssh_policy client MACs
}

stig_V_272483() {
    check_ssh_policy client Ciphers
}

stig_V_288829() {
    local policy=/etc/crypto-policies/back-ends/opensslcnf.config
    if [[ -s $policy ]] && grep -Eq '^[[:space:]]*\.include[[:space:]]+(=[[:space:]]*)?/etc/crypto-policies/back-ends/opensslcnf\.config[[:space:]]*$' /etc/pki/tls/openssl.cnf; then
        result PASS "OpenSSL includes the system crypto policy"
    else
        result MANUAL "Verify the OpenSSL policy backend and its .include in /etc/pki/tls/openssl.cnf"
    fi
}

stig_V_288830() {
    local file=/etc/sysconfig/sshd
    if [[ ! -f $file ]]; then
        result MANUAL "Check for a missing SSH sysconfig file"
    elif grep -Eq '^[^#]*\bCRYPTO_POLICY[[:space:]]*=' "$file"; then
        result MANUAL "Review SSH compatibility before removing the CRYPTO_POLICY override and restarting sshd"
    elif (( $? == 1 )); then
        result PASS "No active SSH daemon crypto-policy override"
    else
        result FAILED "Cannot read $file"
    fi
}

# ===== CAT II - MEDIUM SEVERITY =====

stig_V_230226() {
    local wanted
    wanted=$(banner_value "$STIG_BANNER") || { result MANUAL "Validate the banner text and escapes"; return; }
    desktop_default gdm org/gnome/login-screen banner-message-text "$wanted"
    if [[ $STIG_BANNER != "$ORIGINAL_BANNER" && ( $STATUS == PASS || $STATUS == CHANGED ) ]]; then
        result MANUAL "$REASON. Custom banner requires comparison with the exact V-230226 wording"
    fi
}

stig_V_230229() {
    local ca=/etc/sssd/pki/sssd_auth_ca_db.pem issuer
    if [[ ! -s $ca ]]; then
        result MANUAL "Install the approved SSSD CA bundle or document alternate MFA"
    elif ! command -v openssl >/dev/null; then
        result FAILED "OpenSSL is required to inspect the SSSD CA bundle"
    elif ! issuer=$(openssl x509 -in "$ca" -noout -issuer -nameopt RFC2253) ||
         ! openssl verify -check_ss_sig -CAfile "$ca" "$ca" >/dev/null; then
        result MANUAL "Verify the SSSD CA bundle dates and certificate chain, or document alternate MFA"
    elif [[ $issuer =~ CN=Do[DW]\ Root\ CA ]]; then
        result MANUAL "A DoD/DoW root candidate verified locally. Compare its fingerprint to the approved PKI source"
    else
        result MANUAL "Confirm the approved DoW root in the SSSD CA bundle or document alternate MFA"
    fi
}

stig_V_230233() {
    local file=/etc/login.defs state
    if [[ -L $file || ! -f $file || $(stat -c '%u:%h' "$file") != 0:1 ]]; then
        result MANUAL "Inspect missing, linked or non-root $file"
        return
    fi
    state=$(hash_rounds) || { result FAILED "Cannot read $file"; return; }
    case $state in
        ok) result PASS "SHA rounds meet the benchmark threshold"; return ;;
        review) result MANUAL "Reconcile SHA_CRYPT_MIN_ROUNDS and MAX_ROUNDS in $file"; return ;;
    esac
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Set SHA_CRYPT_MIN_ROUNDS to $MIN_HASH_ROUNDS"; return; fi
    backup_file "$file" || { result FAILED "Cannot back up $file"; return; }
    if [[ $state == replace ]]; then
        sed -i -E "s/^([[:space:]]*SHA_CRYPT_MIN_ROUNDS[[:space:]]+)[0-9]+/\1$MIN_HASH_ROUNDS/" "$file" ||
            { result FAILED "Cannot update $file"; return; }
    else
        printf '\nSHA_CRYPT_MIN_ROUNDS %s\n' "$MIN_HASH_ROUNDS" >> "$file" ||
            { result FAILED "Cannot append to $file"; return; }
    fi
    if [[ $(hash_rounds) == ok ]]; then
        result CHANGED "Verified SHA_CRYPT_MIN_ROUNDS=$MIN_HASH_ROUNDS in $file"
    else
        result FAILED "Check the SHA rounds update in $file"
    fi
}

stig_V_230243() {
    local dir perms types
    local -a pending=()
    scan_local_files || return 0
    if [[ $LOCAL_FLAGS == *sticky* ]]; then
        result MANUAL "Inspect local public directories missing sticky protection. Use chmod +t after review"
        return
    fi
    types=$(findmnt -rn -o FSTYPE) || { result FAILED "Cannot determine filesystem types"; return; }
    if [[ $types =~ (^|[[:space:]])(nfs4?|cifs|smb3|ceph|fuse\.sshfs)($|[[:space:]]) ]]; then
        result MANUAL "Check public directories on remote mounts separately before fixing sticky bits"
        return
    fi
    for dir in /tmp /var/tmp; do
        [[ -e $dir || -L $dir ]] || continue
        if [[ -L $dir || ! -d $dir || ! -O $dir ]]; then
            result MANUAL "Verify the type and owner of $dir before setting the sticky bit"
            return
        fi
        perms=$(stat -c %a -- "$dir") || { result FAILED "Cannot inspect $dir"; return; }
        if (( (8#$perms & 0002) && !(8#$perms & 01000) )); then pending+=("$dir"); fi
    done
    if (( ! ${#pending[@]} )); then
        result PASS "Local public directories have sticky protection"
    elif [[ $MODE == CHECK ]]; then
        result WOULD_CHANGE "Set only the sticky bit on ${pending[*]}"
    else
        for dir in "${pending[@]}"; do
            chmod +t -- "$dir" && [[ -k $dir ]] ||
                { result FAILED "Could not set or verify sticky protection on $dir"; return; }
        done
        result CHANGED "Set and verified sticky protection on ${pending[*]}"
    fi
}

stig_V_230257() {
    local hit
    hit=$(find -L /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin \
        \( -type l -o -perm /022 \) -printf x -quit) ||
        { result FAILED "Command path missing or inaccessible. Check bin and sbin directories"; return; }
    if [[ $hit ]]; then
        result MANUAL "Review broken links and group/other write bits in system and local bin/sbin paths"
    else
        result PASS "No group- or world-writable system commands"
    fi
}

stig_V_230271() {
    local paths=(/etc/sudoers)
    [[ -d /etc/sudoers.d ]] && paths+=(/etc/sudoers.d)
    if ! visudo -cq; then
        result FAILED "Validate sudoers and all included files with visudo -c"
    elif grep -riE '^[[:space:]]*[^#[:space:]].*\bNOPASSWD[[:space:]]*:' "${paths[@]}" >/dev/null; then
        result MANUAL "Review NOPASSWD grants with visudo and verify any documented ISSO-approved MFA exception"
    elif (( $? == 1 )); then
        result PASS "No NOPASSWD grants found in the local sudoers paths"
    else
        result FAILED "Could not inspect all local sudoers paths"
    fi
}

stig_V_230274() {
    local setting
    if setting=$(sssd_values sssd certificate_verification) && [[ $setting == ocsp_dgst=sha1 ]]; then
        result PASS "SSSD has explicit OCSP verification with the benchmark digest"
    else
        result MANUAL "Review [sssd] certificate_verification, OCSP and approved alternate MFA before restarting SSSD"
    fi
}

stig_V_230279() {
    if awk -F= '
        /^[[:space:]]*GRUB_CMDLINE_LINUX[[:space:]]*=/ {
            n++; sub(/#.*/, ""); gsub(/["\047]/," "); sub(/^[^=]*=/," ")
            if ($0 ~ /[[:space:]]init_on_free=1([[:space:]]|$)/ && $0 !~ /init_on_free=0/) ok=1
        }
        END { exit !(n==1 && ok) }' /etc/default/grub && grep -qw 'init_on_free=1' /proc/cmdline; then
        result PASS "init_on_free=1 is configured and active"
    else
        result MANUAL "Review GRUB defaults and boot entries for init_on_free=1, then schedule reboot and recheck"
    fi
}

stig_V_230287() {
    command -v systemctl >/dev/null || { result FAILED "Missing systemctl for SSH service checks"; return; }
    local keys=(/etc/ssh/ssh_host*key) fixes=() key mode meta state acl
    if (( ! ${#keys[@]} )); then result MANUAL "Locate the SSH private host keys"; return; fi
    for key in "${keys[@]}"; do
        if [[ ! -f $key || -L $key || -L /etc/ssh ]]; then result MANUAL "Inspect linked or irregular host keys"; return; fi
        meta=$(stat -c '%a %u:%h' "$key") || { result FAILED "Cannot stat SSH host keys"; return; }
        mode=${meta%% *}
        (( (8#$mode & ~0600) != 0 )) || continue
        if [[ ${meta#* } != 0:1 ]] || (( 8#$mode & 07000 || !(8#$mode & 0400) )); then
            result MANUAL "Review key ownership, hard links or unusual private key modes"
            return
        fi
        if ! acl=$(getfacl -cps -- "$key") || [[ $acl ]]; then
            result MANUAL "Check extended ACLs on SSH host keys before tightening permissions"
            return
        fi
        fixes+=("$key")
    done
    if (( ! ${#fixes[@]} )); then result PASS "SSH private host keys are 0600 or stricter"; return; fi
    if [[ $MODE != APPLY ]]; then
        result WOULD_CHANGE "Restrict ${#fixes[@]} SSH private key(s). Schedule sshd restart separately"
        return
    fi
    for key in "${fixes[@]}"; do
        if ! chmod u-x,go-rwx "$key" || ! mode=$(stat -c %a "$key") || (( 8#$mode & ~0600 )); then
            result FAILED "SSH key mode update or verification failed. Review any partial changes"
            return
        fi
    done
    if state=$(systemctl show -p ActiveState --value sshd.service) && [[ $state == inactive ]]; then
        result CHANGED "Restricted and verified ${#fixes[@]} private key(s). sshd is inactive"
    else
        result MANUAL "Restricted and verified ${#fixes[@]} private key(s). Test sshd -t and restart active sshd with console access"
    fi
}

stig_V_230301() {
    local mounts
    mounts=$(findmnt -rn -o SOURCE,TARGET,OPTIONS) ||
        { result FAILED "Cannot read current mount options"; return; }
    if awk '$1 ~ /^\/dev\// && $2!="/" && ("," $3 ",") !~ /,nodev,/ {exit 1}' <<< "$mounts"; then
        result PASS "All mounted non-root device partitions use nodev"
    else
        result MANUAL "Review non-root device mounts without nodev. Update fstab and schedule remounts"
    fi
}

stig_V_230302() {
    check_local_homes noexec
}

stig_V_230306() {
    nfs_option noexec
}

stig_V_230307() {
    nfs_option nodev
}

stig_V_230308() {
    nfs_option nosuid
}

stig_V_230316() {
    local dns servers
    if [[ ! -f /etc/resolv.conf || ! -r /etc/nsswitch.conf ]]; then
        result MANUAL "Inspect name resolution files and NetworkManager"
        return
    fi
    dns=$(awk '$1=="hosts:" {sub(/#.*/,""); print ($0 ~ /[[:space:]]dns([[:space:]]|$)/ ? "yes" : "no")}' /etc/nsswitch.conf) ||
        { result FAILED "Cannot inspect nsswitch.conf"; return; }
    servers=$(awk '$1=="nameserver" && $2 ~ /^[0-9a-fA-F:.]+$/ && !seen[$2]++ {n++} END {print n+0}' /etc/resolv.conf) ||
        { result FAILED "Cannot read resolv.conf"; return; }
    if [[ $dns == yes && $servers -ge 2 ]] || [[ $dns == no && ! -s /etc/resolv.conf ]]; then
        result PASS "Local resolver configuration matches the selected name service"
    else
        result MANUAL "Review DNS profiles, two distinct approved resolvers or a cloud HA exception"
    fi
}

stig_V_230318() {
    scan_local_files || return 0
    if [[ $LOCAL_FLAGS == *owner* ]]; then
        result MANUAL "Confirm approved application ownership of public directories with UID above 999"
    else
        result PASS "Public directories have system-range owners"
    fi
}

stig_V_230319() {
    scan_local_files || return 0
    if [[ $LOCAL_FLAGS == *groupid* ]]; then
        result MANUAL "Review public directories with GID above 999 and assign approved groups"
    else
        result PASS "Public directories have system-range groups"
    fi
}

stig_V_230322() {
    check_local_homes primary
}

stig_V_230326() {
    scan_local_files || return 0
    if [[ $LOCAL_FLAGS == *nouser* ]]; then
        result MANUAL "Review find -xdev -nouser on each local mount. Resolve identity issues before chown"
    else
        result PASS "Local files and directories have resolvable owners"
    fi
}

stig_V_230327() {
    scan_local_files || return 0
    if [[ $LOCAL_FLAGS == *nogroup* ]]; then
        result MANUAL "Review find -xdev -nogroup on each local mount before assigning groups"
    else
        result PASS "Local files and directories have resolvable groups"
    fi
}

stig_V_230351() {
    desktop_default user org/gnome/settings-daemon/peripherals/smartcard removal-action "'lock-screen'"
}

stig_V_230352() {
    desktop_default user org/gnome/desktop/session idle-delay 'uint32 600'
}

stig_V_230372() {
    local file enabled
    if ! enabled=$(sssd_values pam pam_cert_auth) || [[ $enabled != true ]]; then
        result MANUAL "Check SSSD [pam] pam_cert_auth=True or document alternate MFA"
        return
    fi
    for file in /etc/pam.d/{system-auth,smartcard-auth}; do
        if ! grep -Eq '^[[:space:]]*auth[[:space:]]+[^#]*[[:space:]]pam_sss\.so[[:space:]]+([^#]*[[:space:]])?(try|require)_cert_auth([[:space:]]|$)' "$file"; then
            result MANUAL "Review pam_sss.so certificate authentication in $file and the active authselect profile"
            return
        fi
    done
    result PASS "SSSD and both PAM stacks enable smart card authentication"
}

stig_V_230376() {
    local cache expiry
    if ! cache=$(sssd_values domain cache_credentials); then
        result MANUAL "Verify SSSD and confirm whether smart card authentication is used"
    elif [[ -z $cache ]] || ! grep -vxq false <<< "$cache"; then
        result PASS "No SSSD domain enables credential caching"
    elif expiry=$(sssd_values pam offline_credentials_expiration) && [[ $expiry == 1 ]]; then
        result PASS "Offline credentials expire after one day"
    else
        result MANUAL "If smart cards are in use, set SSSD [pam] offline_credentials_expiration=1 and validate"
    fi
}

stig_V_230471() {
    local file mode acl
    local -a changes=()
    if [[ ! -d /etc/audit/rules.d || -L /etc/audit/rules.d || -L /etc/audit ]]; then
        result MANUAL "Inspect the audit rules directory and symlinks"
        return
    fi
    shopt -s globstar dotglob
    local -a files=(/etc/audit/audit.rules /etc/audit/auditd.conf /etc/audit/rules.d/**/*.rules)
    shopt -u globstar dotglob
    for file in "${files[@]}"; do
        if [[ ! -f $file || -L $file || $(stat -c '%u:%h' "$file") != 0:1 ]]; then
            result MANUAL "Review missing, linked or non-root audit configuration files"
            return
        fi
        mode=$(stat -c %a "$file") || { result FAILED "Cannot inspect audit permissions"; return; }
        (( 8#$mode & ~0600 )) || continue
        if ! acl=$(getfacl -cps -- "$file") || [[ $acl ]] || (( 8#$mode & 07000 )); then
            result MANUAL "Check ACLs and special bits on audit configuration files before chmod"
            return
        fi
        changes+=("$file")
    done
    if (( ! ${#changes[@]} )); then result PASS "Audit files are 0600 or stricter"; return; fi
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Restrict ${#changes[@]} audit file(s) to at most 0600"; return; fi
    for file in "${changes[@]}"; do
        if ! backup_file "$file" || ! chmod u-x,go-rwx "$file" ||
           ! mode=$(stat -c %a "$file") || (( 8#$mode & ~0600 )); then
            result FAILED "Audit permission fix failed. Check partial changes and backups"
            return
        fi
    done
    result CHANGED "Verified restricted modes on ${#changes[@]} audit file(s)"
}

stig_V_230479() {
    local files=(/etc/rsyslog.conf /etc/rsyslog.d/*.conf)
    if [[ -f /etc/rsyslog.conf ]] && systemctl is-active --quiet rsyslog &&
       grep -Eh '^[[:space:]]*\*\.\*[[:space:]]+@@?[^#[:space:]]+' "${files[@]}" |
       grep -Ev '@(localhost|127\.|\[?::1)' >/dev/null; then
        result MANUAL "Forwarding directive present. Verify audit intake and receipt on the approved remote system"
    else
        result MANUAL "Configure and verify off-host audit delivery or document alternate storage"
    fi
}

stig_V_230484() {
    local file=/etc/chrony.conf edits
    if [[ ! -f $file || -L $file || ! -r $file ]]; then result MANUAL "Inspect $file and approved time sources"; return; fi
    chronyd -p -f "$file" >/dev/null || { result FAILED "Cannot validate $file with chronyd"; return; }
    if (( ${#APPROVED_NTP_SERVERS[@]} == 0 )); then
        result MANUAL "Chrony parses. Set APPROVED_NTP_SERVERS to verify time sources and maxpoll"
        return
    fi
    edits=$(chrony_poll_edits "$file") || { result FAILED "Cannot inspect $file"; return; }
    case $edits in
        '') result PASS "Approved chrony servers configured with maxpoll at most 16"; return ;;
        review) result MANUAL "Review chrony sources, custom options and polling limits"; return ;;
    esac
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Set missing maxpoll to 10 and cap larger values at 16"; return; fi
    backup_file "$file" || { result FAILED "Cannot back up $file"; return; }
    if sed -i -E "$edits" "$file" && chronyd -p -f "$file" >/dev/null &&
       edits=$(chrony_poll_edits "$file") && [[ ! $edits ]]; then
        result CHANGED "Verified approved sources and maxpoll in $file. Restart chronyd during maintenance"
    else
        result FAILED "Cannot verify $file. Review the backup before restarting chronyd"
    fi
}

stig_V_230492() {
    local repos file=/etc/yum.repos.d/epel.repo edit
    if ! repos=$(dnf -q --cacheonly repolist --enabled); then
        result FAILED "Cannot list enabled repositories from local DNF metadata"
        return
    fi
    if [[ ${repos,,} != *epel* ]]; then
        result PASS "No EPEL entry in the enabled repository list"
        return
    fi
    # Only the stock epel ID and its own source file. Never touch a Satellite mirror.
    if [[ $(awk 'tolower($0)~/epel/ {print $1}' <<< "$repos") != epel ||
          ! -f $file || -L $file || -L /etc/yum.repos.d || $(stat -c '%u:%h' "$file") != 0:1 ]] ||
       ! dnf -v --cacheonly repolist --enabled epel |
           awk -v f="$file" '$1=="Repo-filename" && $NF==f {ok=1} END {exit !ok}'; then
        result MANUAL "Disable custom, mirrored or multiple EPEL repositories in the approved repository manager"
        return
    fi
    edit=$(awk '
        tolower($0) ~ /managed|generated|do not edit|subscription-manager/ {bad=1}
        /^[[:space:]]*\[/ {epel=($0 ~ /^\[epel\][[:space:]]*$/); sections+=epel}
        epel && /^[[:space:]]*enabled[[:space:]]*=/ {n++; if ($0 ~ /=[[:space:]]*1[[:space:]]*$/) line=NR}
        END {if (!bad && sections==1 && n==1 && line) print line}' "$file") ||
        { result FAILED "Cannot inspect $file"; return; }
    if [[ ! $edit ]]; then result MANUAL "Inspect managed or ambiguous enabled settings in $file"; return; fi
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Disable only [epel] in $file"; return; fi
    backup_file "$file" || { result FAILED "Cannot back up $file"; return; }
    if sed -i "${edit}s/1/0/" "$file" && repos=$(dnf -q --cacheonly repolist --enabled) &&
       [[ ${repos,,} != *epel* ]]; then
        result CHANGED "Disabled [epel] and verified the DNF repository list"
    else
        result FAILED "Check $file and the enabled repository list after the EPEL edit"
    fi
}

stig_V_230503() {
    deny_module usb-storage
}

stig_V_230504() {
    local zones zone target info checked=0 interfaces=0
    if ! command -v firewall-cmd >/dev/null || ! firewall-cmd --state >/dev/null; then
        result MANUAL "Confirm the active firewall and its default-deny policy with console access"
        return
    fi
    zones=$(firewall-cmd --get-active-zones) || { result FAILED "Cannot read active zones"; return; }
    while read -r zone; do
        [[ $zone ]] || continue
        info=$(firewall-cmd --info-zone="$zone") || { result FAILED "Cannot inspect an active zone"; return; }
        target=$(awk '$1=="target:" {print $2}' <<< "$info")
        [[ $target == DROP ]] || { result MANUAL "Review exceptions and DROP targets for all active zones"; return; }
        grep -Eq '^[[:space:]]*interfaces:[[:space:]]+[^[:space:]]' <<< "$info" && interfaces=1
        (( ++checked ))
    done < <(awk '/^[^[:space:]]/ {print $1}' <<< "$zones")
    if (( checked && interfaces )); then result PASS "All $checked active zones use DROP"
    else result MANUAL "Verify firewall interface assignments and DROP policy"; fi
}

stig_V_230524() {
    local rules devices=(/sys/bus/usb/devices/*)
    if [[ -d /sys/bus/usb/devices && -r /sys/bus/usb/devices ]] && (( ! ${#devices[@]} )) &&
       systemd-detect-virt --vm --quiet; then
        result PASS "Virtual machine with no attached USB devices"
        return
    fi
    if command -v usbguard >/dev/null && rules=$(usbguard list-rules) && [[ $rules ]]; then
        if grep -Eq '^[0-9]+:[[:space:]]+allow[[:space:]]*$' <<< "$rules"; then
            result MANUAL "Review an unrestricted USB allow rule before relying on this policy"
        else
            result PASS "USBGuard reports active device rules"
        fi
    else
        result MANUAL "Review approved USB devices, alternate controls or VM with no USB peripherals"
    fi
}

stig_V_230560() {
    mission_package iprutils
}

stig_V_230561() {
    mission_package tuned
}

stig_V_244519() {
    desktop_default gdm org/gnome/login-screen banner-message-enable true
}

stig_V_244525() {
    check_sshd_setting ClientAliveInterval 600
}

stig_V_244528() {
    check_sshd_setting GSSAPIAuthentication no
}

stig_V_244531() {
    check_local_homes modes
}

stig_V_244532() {
    check_local_homes groups
}

stig_V_244533() {
    check_pam_faillock system-auth
}

stig_V_244534() {
    case $OS_VERSION in
        8.0|8.1) result N/A "password-auth rule starts with RHEL 8.2" ;;
        *) check_pam_faillock password-auth ;;
    esac
}

stig_V_244536() {
    desktop_default gdm org/gnome/login-screen disable-user-list true
}

stig_V_244544() {
    if systemctl is-active --quiet firewalld; then result PASS "firewalld is active"
    else result MANUAL "Verify an alternate firewall or prepare access exceptions before enabling firewalld"; fi
}

stig_V_244545() {
    local state
    if ! systemctl is-active --quiet fapolicyd; then
        result MANUAL "Test allowlisting and recovery before starting fapolicyd"
        return
    fi
    state=$(systemctl is-enabled fapolicyd)
    if [[ $state == enabled ]]; then
        result PASS "fapolicyd is enabled and running"
    elif [[ $state != disabled || $ALLOW_FAPOLICYD_BOOT != yes ]]; then
        result MANUAL "Confirm the running allowlist is safe at boot before setting ALLOW_FAPOLICYD_BOOT=yes"
    elif [[ $MODE == CHECK ]]; then
        result WOULD_CHANGE "Enable the already running fapolicyd service at boot"
    elif systemctl enable --no-reload fapolicyd && [[ $(systemctl is-enabled fapolicyd) == enabled ]] &&
         systemctl is-active --quiet fapolicyd; then
        result CHANGED "Verified boot enablement of running fapolicyd. Policy and process unchanged"
    else
        result FAILED "Cannot enable fapolicyd at boot or verify service state"
    fi
}

stig_V_244546() {
    local dir=/etc/fapolicyd
    if systemctl is-active --quiet fapolicyd &&
       awk '/^[[:space:]]*permissive[[:space:]]*=/ {n++; if ($0~/=[[:space:]]*0[[:space:]]*$/) ok=1}
            END {exit !(n==1 && ok)}' "$dir/fapolicyd.conf" &&
       awk 'NF && $1 !~ /^#/ {last=$0}
            END {exit !(last ~ /^[[:space:]]*deny(_audit|_log)?[[:space:]]+perm=any[[:space:]]+all[[:space:]]*:[[:space:]]*all[[:space:]]*$/)}' "$dir/compiled.rules"; then
        result PASS "Active fapolicyd, enforcing configuration and final deny-all rule"
    else
        result MANUAL "Validate trusted programs and the final deny-all rule before enforcing fapolicyd"
    fi
}

stig_V_244553() {
    ipv4_setting all.accept_redirects 0 ipv4_accept_redirects.conf
}

stig_V_250317() {
    ipv4_setting all.forwarding 0 ipv4_forwarding.conf
}

stig_V_251713() {
    if grep -Eq '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+pam_pwquality\.so([[:space:]]|$)' /etc/pam.d/system-auth; then
        result PASS "system-auth enforces pam_pwquality"
    else
        result MANUAL "Enable required pam_pwquality.so in the active authselect system-auth profile"
    fi
}

stig_V_251718() {
    local target
    target=$(systemctl get-default) || { result FAILED "Cannot determine boot target"; return; }
    if [[ $target == multi-user.target ]]; then result PASS "Default target is multi-user.target"; return; fi
    if [[ $target != graphical.target || $ALLOW_TEXT_BOOT != yes ]]; then
        result MANUAL "Check ISSO approval for GUI boot or authorize a text-only default after verifying access"
        return
    fi
    if [[ $MODE == CHECK ]]; then result WOULD_CHANGE "Set multi-user.target for the next boot"; return; fi
    if systemctl set-default multi-user.target && [[ $(systemctl get-default) == multi-user.target ]]; then
        result REBOOT_REQUIRED "Changed default from graphical to multi-user. Verify text login after reboot"
    else
        result FAILED "Cannot set or verify the multi-user default"
    fi
}

stig_V_257258() {
    local overrides=(/etc/systemd/logind.conf.d/*.conf /run/systemd/logind.conf.d/*.conf /usr/lib/systemd/logind.conf.d/*.conf)
    if [[ $OS_VERSION =~ ^8\.[0-6]$ ]]; then result N/A "Applies starting with RHEL 8.7"; return; fi
    if (( ! ${#overrides[@]} )) && awk '
        /^[[:space:]]*\[/ {login=($0 ~ /^[[:space:]]*\[Login\][[:space:]]*$/)}
        /^[[:space:]]*StopIdleSessionSec[[:space:]]*=/ {n++; if (login && $0~/=[[:space:]]*600[[:space:]]*$/) ok=1}
        END {exit !(n==1 && ok)}' /etc/systemd/logind.conf; then
        result PASS "StopIdleSessionSec=600 in logind.conf"
    else
        result MANUAL "Check cloud exception and logind overrides, set 600 seconds and schedule a safe restart"
    fi
}

stig_V_272484() {
    local paths=(/etc/sudoers)
    [[ -d /etc/sudoers.d ]] && paths+=(/etc/sudoers.d)
    if ! visudo -cq; then
        result FAILED "Validate the local sudoers configuration with visudo -c"
    elif grep -rE '^[^#]*(TYPE=sysadm_t[[:space:]]+ROLE=sysadm_r|ROLE=sysadm_r[[:space:]]+TYPE=sysadm_t)' "${paths[@]}" >/dev/null; then
        result MANUAL "SELinux sudo transition found. Confirm designated admins, conflicts and effective role with sudo id -Z"
    else
        result MANUAL "Use visudo to configure TYPE=sysadm_t ROLE=sysadm_r for designated admins after validating SELinux mapping"
    fi
}

stig_V_274877() {
    local rules path
    local -a missing=()
    rules=$(auditctl -l) || { result FAILED "Cannot list kernel audit rules"; return; }
    for path in /etc/cron.d /var/spool/cron; do
        cron_watch_present "$path" "$rules" && continue
        if [[ ! -d $path || -L $path || $rules == *"$path"* ]] ||
           grep -Fq -- "$path" /etc/audit/audit.rules; then
            result MANUAL "Reconcile missing paths or existing live and persistent watches for $path"
            return
        fi
        missing+=("-w $path -p wa -k cronjobs")
    done
    if (( ! ${#missing[@]} )); then result PASS "Active cronjobs watches cover both required directories"; return; fi
    add_audit_rules cron "${missing[@]}" || return 0
    rules=$(auditctl -l) || { result FAILED "Cannot recheck cron watches"; return; }
    for path in /etc/cron.d /var/spool/cron; do
        if ! cron_watch_present "$path" "$rules"; then
            result FAILED "Verify live cron watches after the policy change"
            return
        fi
    done
    AUDIT_UPDATE_FAILED=0
    result CHANGED "Added ${#missing[@]} cron watch(es). Verified compiled additions and both live watches"
}

stig_V_279929() {
    local file=/etc/profile.d/tmout.sh settings
    if [[ ! -f /etc/profile || ! -d /etc/profile.d || -L /etc/profile.d ]]; then
        result MANUAL "Inspect the system shell profile layout"
        return
    fi
    settings=$(awk '!/^[[:space:]]*#/ && /(^|[^a-zA-Z0-9_])TMOUT([^a-zA-Z0-9_]|$)/ {print FILENAME, $0}' /etc/profile /etc/profile.d/*.sh) ||
        { result FAILED "Cannot inspect shell profiles"; return; }
    if [[ $settings =~ ^/etc/profile.d/[^[:space:]]+\.sh[[:space:]]+declare[[:space:]]+-(xr|rx)[[:space:]]+TMOUT=([1-9][0-9]{0,2})[[:space:]]*$ ]] &&
       (( BASH_REMATCH[2] <= SHELL_IDLE_SECONDS )); then
        result PASS "Read-only exported TMOUT is within policy"
    elif [[ $settings || -e $file || -L $file ]]; then
        result MANUAL "Reconcile existing TMOUT declarations and shell compatibility in /etc/profile.d"
    elif [[ $MODE == CHECK ]]; then
        result WOULD_CHANGE "Create $file with read-only TMOUT=$SHELL_IDLE_SECONDS for new Bash sessions"
    elif (set -o noclobber; umask 022; cat > "$file" <<PROFILE
#!/bin/bash
[ -n "\${BASH_VERSION:-}" ] || return 0
case \$- in *i*) ;; *) return 0 ;; esac
declare -xr TMOUT=$SHELL_IDLE_SECONDS
PROFILE
        ) &&
         bash -n "$file" && grep -Fxq "declare -xr TMOUT=$SHELL_IDLE_SECONDS" "$file"; then
        result CHANGED "Verified exported read-only TMOUT=$SHELL_IDLE_SECONDS for new Bash sessions"
    else
        result FAILED "Profile creation or verification failed"
    fi
}

stig_V_284947() {
    ipv4_setting default.rp_filter 1 ipv4_rp_filter.conf
}

stig_V_284948() {
    ipv4_setting all.log_martians 1 ipv4_log_martians.conf
}

stig_V_284949() {
    ipv4_setting default.log_martians 1 ipv4_log_martians.conf
}

stig_V_288831() {
    local rule='-a always,exit -F path=/usr/sbin/useradd -F perm=x -F auid>=1000 -F auid!=unset -k privileged-useradd'
    local compiled=/etc/audit/audit.rules rules
    rules=$(auditctl -l) || { result FAILED "Cannot list kernel audit rules"; return; }
    if [[ ! -f $compiled || ! -r $compiled ]]; then result MANUAL "Verify the compiled audit policy"; return; fi
    if grep -Fq useradd "$compiled" || [[ $rules == *useradd* ]]; then
        if useradd_rule "$rule" < "$compiled" && useradd_rule "$rule" <<< "$rules"; then
            result PASS "Persistent and live useradd audit rule verified"
        else
            result MANUAL "Reconcile custom or incomplete useradd auditing before adding rules"
        fi
        return
    fi
    if [[ ! -x /usr/sbin/useradd || -L /usr/sbin/useradd ]]; then result MANUAL "Check the useradd path"; return; fi
    add_audit_rules useradd "$rule" || return 0
    if auditctl -l | useradd_rule "$rule"; then
        AUDIT_UPDATE_FAILED=0
        result CHANGED "Verified compiled and live useradd execution auditing"
    else
        result FAILED "Compiled rule saved. Verify the useradd rule in the kernel"
    fi
}

# ===== CAT III - LOW SEVERITY =====

stig_V_230485() {
    chrony_port port
}

stig_V_230486() {
    chrony_port cmdport
}

stig_V_230494() {
    deny_module atm
}

stig_V_230495() {
    deny_module can
}

stig_V_230496() {
    deny_module sctp
}

stig_V_230497() {
    deny_module tipc
}

stig_V_230498() {
    deny_module cramfs
}

stig_V_230499() {
    deny_module firewire-core
}

# ===== COMMAND LINE =====
usage() {
    local line
    while IFS= read -r line; do printf '%s\n' "$line"; done <<'HELP'
RHEL 8 STIG - check by default. Run as root on RHEL 8 for checks and changes.
  bash rhel8-stig.sh --help | --list
  bash rhel8-stig.sh (--only V-284948,V-284949 | --cat 1,2 | --all) [--apply]
  bash rhel8-stig.sh --ckl PATH [--cat 2 | --only V-284948] [--apply]
  bash rhel8-stig.sh --tui [--ckl PATH] [--cat 2 | --only V-284948 | --all]

--list             + means Apply can fix it if needed and safe. No + means check only.
--ckl PATH         Import Open findings from one legacy XML checklist (xmlstarlet).
--tui              Three CAT lists, CKL field, review, check and apply.
                   Uses Python 3 with curses. RHEL 8.10: dnf install python3.12
                   Import adds supported Open IDs once. Re-import to read edits.
                   Clear resets all selections and CKL warnings.
                   Arrows move, Space toggles, A toggles a CAT, F edits the path.
                   G opens Settings. By default, edits last for this session.
                   F in Settings toggles Save for future runs. Apply is separate.
                   Mouse support depends on the terminal. Apply defaults to No.
--apply            Allow eligible changes. Interactive runs require confirmation.
--ack-reboot-risk  Required for unattended apply with possible reboot impact.
                   Does not override CKL warnings. No automatic reboots.

Saved settings in /etc/rhel8-stig/settings.conf affect CLI and TUI runs on this
host, including unattended --apply. Selections and Apply approval are never saved.
An unattended --apply is authorization for all eligible changes in the selection.
Use a snapshot and check the results first. Some file checks scan local mounts.
Exit 0 = ran without errors (including WOULD_CHANGE or N/A), 1 = failed check/fix,
2 = invalid options/selection, 3 = prerequisite or input error, 4 = declined/blocked,
5 = manual review or reboot pending. A zero exit alone does not mean compliance.
HELP
}

parse_cli() {
    local opt value id c
    local -a values
    while (( $# )); do
        opt=$1
        shift
        case $opt in
            --tui) TUI=1 ;;
            --apply) MODE=APPLY ;;
            --ack-reboot-risk) ACK=1 ;;
            --only|--cat|--all|--ckl)
                value=all
                if [[ $opt != --all ]]; then
                    [[ $1 && $1 != --* ]] || { error "$opt requires a value."; return 2; }
                    value=$1
                    shift
                fi
                if [[ $opt == --ckl ]]; then
                    [[ ! $CKL ]] || { error "Provide one CKL."; return 2; }
                    CKL=$value
                    continue
                fi
                [[ ! $SOURCE ]] || { error "Choose just one of --only, --cat or --all."; return 2; }
                SOURCE=$opt
                FILTER=$value ;;
            *) error "Unknown or misplaced option. See --help."; return 2 ;;
        esac
    done
    if [[ $CKL && $SOURCE == --all ]] || (( TUI && ACK )) ||
       [[ $MODE == APPLY && $TUI == 1 ]] || [[ $MODE == CHECK && $ACK == 1 ]]; then
        error "Use --ckl without --all. Set apply mode in the TUI. Acknowledgment requires CLI --apply."
        return 2
    fi
    if [[ ! $SOURCE && ! $CKL && $TUI == 0 ]]; then
        error "Select --only, --cat, --all, --ckl or --tui. See --help."
        return 2
    fi
    if [[ $SOURCE == --only || $SOURCE == --cat ]]; then
        [[ $FILTER != ,* && $FILTER != *, && $FILTER != *,,* ]] || { error "Empty selection item."; return 2; }
        IFS=, read -ra values <<< "$FILTER"
        [[ $FILTER != *$'\n'* ]] || { error "Invalid selection."; return 2; }
        for value in "${values[@]}"; do
            if [[ $SOURCE == --cat ]]; then
                [[ $value =~ ^[123]$ ]] || { error "Expected CAT 1, 2 or 3."; return 2; }
            else
                [[ $value =~ ^V-[0-9]{6}$ ]] || { error "Expected V- followed by six digits."; return 2; }
                [[ ${CAT[$value]} ]] || { error "Unsupported V-ID $value."; return 2; }
            fi
        done
    fi
    for id in "${IDS[@]}"; do
        c=${CAT[$id]}
        case $SOURCE in
            --only) [[ ,$FILTER, == *",$id,"* ]] || continue ;;
            --cat) [[ ,$FILTER, == *",$c,"* ]] || continue ;;
            '') [[ $CKL ]] || continue ;;
        esac
        if [[ $CKL ]]; then ALLOWED[$id]=1; else SELECTED[$id]=1; fi
    done
    return 0
}

# ===== LEGACY CKL IMPORT =====
# Read one bounded snapshot. XMLStarlet can expand local DTDs even without --net.
# Only allow plain XML in a UTF-8 compatible encoding, with no entity declarations.
ckl_rows() {
    local xml prolog
    xml=$(head -c 33554433 -- "$1" | tr '\000' '\001') || return 1
    if [[ $xml == *$'\001'* ]] || (( ${#xml} >= 33554432 )); then
        error "CKL contains NUL bytes or reaches the 32 MiB size limit."
        return 1
    fi
    if [[ ${xml:0:3} == $'\xef\xbb\xbf' ]]; then xml=${xml:3}; fi
    if [[ ! $xml =~ ^[[:space:]]*\< || $xml == *'<!DOCTYPE'* || $xml == *'<!ENTITY'* ]]; then
        error "Use plain UTF-8 CKL XML without a DTD or entity declarations."
        return 1
    fi
    if [[ $xml == '<?xml '* || $xml == '<?xml'$'\n'* || $xml == '<?xml'$'\t'* || $xml == '<?xml'$'\r'* ]]; then
        prolog=${xml:0:1024}
        [[ $prolog == *'?>'* ]] || { error "Missing or excessively long XML declaration."; return 1; }
        prolog=${prolog%%'?>'*}
        prolog=${prolog,,}
        if [[ $prolog == *encoding* && ! $prolog =~ encoding[[:space:]]*=[[:space:]]*[\"\']utf-8[\"\'] ]]; then
            error "Export the XML as UTF-8."
            return 1
        fi
    fi

    # Each normalized field has no embedded newlines or column delimiters.
    local base=/CHECKLIST/STIGS/iSTIG info=STIG_INFO/SI_DATA
    local num="STIG_DATA[VULN_ATTRIBUTE='Vuln_Num']/ATTRIBUTE_DATA"
    local sev="STIG_DATA[VULN_ATTRIBUTE='Severity']/ATTRIBUTE_DATA"
    xmlstarlet sel -T -t \
        -m "${base}[count(/CHECKLIST/STIGS/iSTIG)=1 and count(/CHECKLIST/ASSET)<=1
            and count(/CHECKLIST/ASSET/HOST_NAME)<=1 and count(/CHECKLIST/ASSET/HOST_IP)<=1
            and count(/CHECKLIST/ASSET/HOST_FQDN)<=1
            and count(${info}[SID_NAME='stigid']/SID_DATA)<=1
            and count(${info}[SID_NAME='version']/SID_DATA)<=1
            and count(${info}[SID_NAME='releaseinfo']/SID_DATA)<=1]" \
        -o 'META|' -v "translate(normalize-space(/CHECKLIST/ASSET/HOST_NAME),'|','?')" \
        -o '|' -v "translate(normalize-space(/CHECKLIST/ASSET/HOST_FQDN),'|','?')" \
        -o '|' -v "translate(normalize-space(/CHECKLIST/ASSET/HOST_IP),'|','?')" \
        -o '|' -v "translate(normalize-space(${info}[SID_NAME='stigid']/SID_DATA),'|','?')" \
        -o '|' -v "translate(normalize-space(${info}[SID_NAME='version']/SID_DATA),'|','?')" \
        -o '|' -v "translate(normalize-space(${info}[SID_NAME='releaseinfo']/SID_DATA),'|','?')" -n \
        -m VULN -v "translate(normalize-space($num),'|','?')" \
        -o '|' -v "translate(normalize-space(STATUS),'|','?')" \
        -o '|' -v "translate(normalize-space($sev),'|','?')" \
        -o '|' -v "translate(normalize-space(SEVERITY_OVERRIDE),'|','?')" \
        -o '|' -v "count($num)=1 and count(STATUS)=1 and count($sev)<=1 and count(SEVERITY_OVERRIDE)<=1" -n \
        <<< "$xml" 2>/dev/null
}

import_ckl() {
    local file=$1 rows tag name fqdn addr bench version release rev id status severity override valid expected
    local open=0 supported=0 nr=0 closed=0 na=0
    local -A seen=()
    local -a matches=() unsupported=() warnings=() disagreements=()
    case ${file,,} in
        *.cklb) error "Export the checklist as legacy CKL XML, not CKLB."; return 1 ;;
        *.ckl) ;;
        *) error "Expected a legacy .ckl file."; return 1 ;;
    esac
    [[ -f $file && -r $file && ! -L $file ]] || { error "Use a readable, regular CKL file."; return 1; }
    ckl_ready || { error "$CKL_ERROR"; return 1; }
    rows=$(ckl_rows "$file") || { error "Invalid CKL. Export one STIG as UTF-8 legacy XML."; return 1; }
    {
        IFS='|' read -r tag name fqdn addr bench version release
        [[ $tag == META ]] || { error "Expected a single STIG and asset."; return 1; }
        while IFS='|' read -r id status severity override valid; do
            [[ $valid == true && $id =~ ^V-[0-9]{1,9}$ ]] || { error "Invalid or ambiguous CKL finding."; return 1; }
            [[ ! ${seen[$id]} ]] || { error "Duplicate finding $id."; return 1; }
            seen[$id]=1
            if [[ ${CAT[$id]} ]]; then
                expected=${SEVERITY[${CAT[$id]}]}
                if [[ ${severity,,} != "$expected" || ( $override && ${override,,} != "$expected" ) ]]; then
                    disagreements+=("$id")
                fi
            fi
            case $status in
                Open)
                    (( ++open ))
                    if [[ ! ${CAT[$id]} ]]; then unsupported+=("$id"); continue; fi
                    (( ++supported ))
                    if [[ $2 != filtered || ${ALLOWED[$id]} ]]; then matches+=("$id"); fi ;;
                Not_Reviewed) (( ++nr )) ;;
                NotAFinding) (( ++closed )) ;;
                Not_Applicable) (( ++na )) ;;
                *) error "Unrecognized CKL status for $id."; return 1 ;;
            esac
        done
    } <<< "$rows"
    (( ${#seen[@]} )) || { error "No vulnerabilities in this CKL."; return 1; }

    name=${name:-$fqdn}
    name=${name,,}
    local host=${HOST_NAME,,}
    if [[ ! $name || ( $name != "$host" && ( ${name%%.*} != "${host%%.*}" || ( $name == *.* && $host == *.* ) ) ) ]]; then
        warnings+=("CKL hostname is missing or differs.")
    fi
    if [[ ! $addr || " ${HOST_IPS[*]} " != *" $addr "* ]]; then warnings+=("CKL IP is missing or not local."); fi
    [[ $bench == RHEL_8_STIG ]] || warnings+=("CKL benchmark is missing or differs from RHEL_8_STIG.")
    if [[ $release =~ ^Release:[[:space:]]*([0-9]+)($|[[:space:]]) ]]; then rev=${BASH_REMATCH[1]}; fi
    [[ V${version}R${rev} == "$STIG_BENCHMARK_VERSION" ]] || warnings+=("CKL release is missing or differs from $STIG_BENCHMARK_VERSION.")
    (( ${#disagreements[@]} == 0 )) || warnings+=("Severity missing or different for ${disagreements[*]}. Using DISA CATs.")

    # Commit only after every record has passed validation. TUI imports are additive.
    local added=0 warning
    for id in "${matches[@]}"; do
        [[ ${SELECTED[$id]} ]] || (( ++added ))
        SELECTED[$id]=1
    done
    CKL_NAME=${file##*/}
    CKL_NAME=${CKL_NAME//[^a-zA-Z0-9._-]/_}
    for warning in "${warnings[@]}"; do
        warning="$CKL_NAME - $warning"
        if [[ $'\n'$(printf '%s\n' "${WARNINGS[@]}")$'\n' != *$'\n'"$warning"$'\n'* ]]; then
            WARNINGS+=("$warning")
        fi
    done
    IMPORT_NOTE="${#matches[@]} matched   $added added   ${#unsupported[@]} unsupported"
    IMPORT_SUMMARY=$(
        printf 'CKL IMPORT  %s\nOpen %d   Supported %d   Unsupported %d   Matched %d\n' \
            "$CKL_NAME" "$open" "$supported" "${#unsupported[@]}" "${#matches[@]}"
        printf 'Asset %.64s   IP %.40s   STIG %.32s V%.8sR%.8s\n' \
            "${name//[^a-z0-9._-]/?}" "${addr//[^0-9a-fA-F.:]/?}" "${bench//[^a-zA-Z0-9_.-]/?}" \
            "${version//[^0-9]/?}" "${rev:-?}"
        printf 'Not reviewed %d   Not a finding %d   Not applicable %d\n' "$nr" "$closed" "$na"
        if (( ${#unsupported[@]} )); then printf '\nUNSUPPORTED OPEN V-IDs\n'; columns "${unsupported[@]}"; fi
        for tag in "${warnings[@]}"; do printf 'WARNING: %s\n' "$tag"; done
    )
    return 0
}

# ===== OPTIONAL TERMINAL INTERFACE =====
# FD 4 holds UI source, FD 5 holds display text, FD 3 returns choices as plain data.
# Bash owns the registry, CKL parser, confirmation gate, execution and logs.
dashboard() {
    local id
    local -a records=()
    for id in "${IDS[@]}"; do
        records+=("${CAT[$id]}|$id|${FIX[$id]}|${RISK[$id]}|${TITLE[$id]}")
    done
    LC_ALL=C.UTF-8 ESCDELAY=100 "$DASHBOARD_PY" -ISB /dev/fd/4 \
        "$STIG_BENCHMARK_VERSION" "$HOST_NAME" "$OS_VERSION" "${HOST_IPS[*]:-IP unavailable}" \
        "$CKL_NAME" "${#WARNINGS[@]}" "$3" "$4" "$5" "${!SELECTED[*]}" \
        "$1" "$MODE" "$LOG_FILE" "$IMPORT_NOTE" "$CKL_ERROR" "$SETTINGS_CHANGED" \
        "${records[@]}" 3>&1 1>&2 5<<< "$2" 4<<'PY'
import curses as c
import os, sys, textwrap, ipaddress, re

version, host, release, ips, imported, warnings, path, loaded, position, selection = sys.argv[1:11]
groups = [[], [], []]
titles, fixes, risks = {}, set(), {}
view, run_mode, logfile, import_note, ckl_error, settings_changed = sys.argv[11:17]
with os.fdopen(5, encoding='utf-8', errors='replace') as data:
    payload = data.read().rstrip('\n')
for record in sys.argv[17:]:
    group, vid, handling, risk, title = record.split('|', 4)
    groups[int(group)-1].append(vid)
    titles[vid], risks[vid] = title, risk
    if handling == 'fix':
        fixes.add(vid)
selected = set(selection.split())
total = len(titles)

# The field order matches Bash settings_values. IDs are also shown on shared settings.
settings = [
    ('V-230233', 'Minimum hash rounds', 'MIN_HASH_ROUNDS', 'Use 100000 to 999999999 rounds. Higher values increase password hashing time.'),
    ('V-279929', 'Shell timeout (seconds)', 'SHELL_IDLE_SECONDS', 'Use 1 to 600 seconds for idle interactive Bash sessions.'),
    ('V-251718', 'Allow text-only boot', 'ALLOW_TEXT_BOOT', 'Confirm console login works and obtain ISSO approval before enabling.'),
    ('V-284947', 'Allow strict RPF', 'ALLOW_STRICT_RPF', 'Rule out asymmetric routing before enabling strict reverse-path filtering.'),
    ('V-244545', 'Allow fapolicyd at boot', 'ALLOW_FAPOLICYD_BOOT', 'Test the running allowlist and recovery access before enabling.'),
    ('V-230484', 'Approved time sources', 'APPROVED_NTP_SERVERS', 'Separate hostnames or IP addresses with commas or spaces. Leave empty for manual review.'),
    ('V-230485 V-230486', 'Authorized time server', 'APPROVED_NTP_SERVER', 'Check only for an approved time server. Both port findings then report N/A.'),
    ('V-230226', 'GDM consent banner', 'STIG_BANNER', r'Use \n for line breaks and \\ for a backslash. Custom text requires manual review.')]
switches = (2, 3, 4, 6)

def validate_setting(i, value):
    if i == 0 and not re.fullmatch('[1-9][0-9]{5,8}', value):
        return 'Enter 100000 to 999999999 hash rounds.'
    if i == 1 and not (re.fullmatch('[1-9][0-9]{0,2}', value) and int(value) <= 600):
        return 'Enter a shell timeout from 1 to 600 seconds.'
    if i == 5:
        for server in value.replace(',', ' ').split():
            try:
                ipaddress.ip_address(server)
            except ValueError:
                labels = server.rstrip('.').split('.')
                if (len(server)>254 or server.endswith('..') or re.fullmatch('[0-9.]+', server)
                        or any(not re.fullmatch('[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', p) for p in labels)):
                    return 'Invalid time source: ' + server[:44]
            if '%' in server:
                return 'Use an IPv6 address without a zone suffix.'
    if i == 7:
        rest = value.replace('\\\\','').replace('\\n','')
        if not rest.strip() or '\\' in rest:
            return r'Enter banner text. Only \n and \\ escapes are supported.'
    return ''

def screen(win):
    global path, payload
    # Preserve the active row and scroll offset of each list across Bash dialogs.
    col, *state = map(int, position.split()) if position else [0] * 7
    row, top = state[:3], state[3:]
    editing, caret = False, len(path)
    # Python before 3.10 omits BUTTON5 even when ncurses supports wheel down.
    wheel_down = getattr(c, 'BUTTON5_PRESSED', c.BUTTON4_PRESSED << 5)
    c.mousemask(c.BUTTON1_PRESSED | c.BUTTON4_PRESSED | wheel_down)
    c.mouseinterval(0)

    def style(n, fg, bg, basic=7, reverse=False):
        if not c.has_colors():
            return c.A_REVERSE if reverse else 0
        if c.COLORS < 256:
            fg, bg = basic, 0
        c.init_pair(n, fg, bg)
        return c.color_pair(n) | (c.A_REVERSE if reverse and c.COLORS < 256 else 0)

    bold = c.A_BOLD
    base, cell, muted = style(1, 253, 234), style(2, 253, 235), style(3, 248, 234)
    heading, active = style(4, 255, 237, 7, True), style(5, 231, 24, 6, True)
    accent, checked = style(6, 80, 234, 6), style(7, 85, 235, 2)
    primary, caution = style(8, 233, 80, 6, True), style(9, 222, 237, 3, True)
    field, quiet = style(10, 252, 236, 7, True), style(11, 248, 235)
    badges = [style(12+i, fg, 237, basic) for i, (fg, basic) in enumerate([(210,1),(222,3),(116,6)])]
    win.bkgd(' ', base)
    try:
        c.curs_set(0)
    except c.error:
        pass

    def put(y, x, text, attr=base, width=None):
        size = min(w-x-1, width if width is not None else len(text))
        if size > 0:
            win.addstr(y, x, text[:size].ljust(size), attr)

    scroll, yes = 0, False
    failed_import = payload.startswith('Import failed')
    if view == 'SETTINGS':
        values = payload.split('\n')
        draft, defaults = values[:8], values[8:]
        if len(defaults) != 8:
            return 'cancel', []
        focus, cursor, previous, problem, remember = 0, 0, '', '', False
    while True:
        h, w = win.getmaxyx()
        win.erase()
        if h < 20 or w < 72:
            put(0, 0, 'Resize to 72 x 20 or larger. Q exits.')
            if win.get_wch() in ('q', 'Q', '\x1b'):
                return 13, ''
            continue
        if view == 'SETTINGS':
            wide, hints = w >= 110, h >= 30
            name_x, value_x, var_x = 21, 49 if w >= 85 else 46, w-26
            size = (var_x-2 if wide else w-2) - value_x
            put(0, 1, 'RHEL 8 STIG', accent | bold)
            put(0, 15, version + '   /', muted)
            put(0, 24, 'Settings', base | bold)
            put(0, w-18, 'Future runs' if remember else 'Session only', accent | bold)
            put(1, 1, 'Save all eight settings for future CLI and TUI runs on this host.' if remember else
                'Save for this session only. Previously saved settings stay unchanged.', muted)
            y = 3 if h >= 22 else 2
            put(y, 2, 'STIG ID', muted)
            put(y, name_x, 'Setting', muted)
            put(y, value_x, 'Value', muted)
            if wide:
                put(y, var_x, 'Bash variable', muted)
            sections = {0:'Account policy', 2:'Boot and network permissions', 5:'Time synchronization', 7:'Login banner'}
            rows = []
            offset = max(0, cursor-size+1) if editing else 0
            for i, (ids, label, variable, hint) in enumerate(settings):
                if i in sections:
                    y += 1
                    put(y, 1, ' ' + sections[i], heading | bold, w-2)
                y += 1
                rows.append(y)
                selected_row = i == focus
                line_color = active if selected_row else cell
                put(y, 1, '', line_color, w-2)
                put(y, 2, ids, line_color | bold)
                put(y, name_x, label, line_color)
                if wide:
                    put(y, var_x, variable, line_color if selected_row else quiet)
                value, color = draft[i], field
                if i in switches:
                    value = '[x] Yes' if value == 'yes' else '[ ] No'
                    color = line_color if selected_row else checked if draft[i] == 'yes' else cell
                elif selected_row and editing:
                    value, color = value[offset:], primary
                elif not value:
                    value = '(none)'
                elif len(value) > size:
                    value = value[:size-1] + '…'
                put(y, value_x, value, color, size)
                if draft[i] != defaults[i]:
                    put(y, name_x-2, '*', caution | bold)
                if hints:
                    y += 1
                    put(y, 2, hint, muted)
            try:
                c.curs_set(int(editing))
            except c.error:
                pass
            if focus == 8 or remember:
                note = 'Saved settings also affect unattended runs. Saving never runs Apply.'
            elif hints:
                note = 'An asterisk marks a value different from the script defaults. Saving never runs Apply.'
            else:
                note = settings[focus][3]
            put(h-5, 1, 'Save preference' if focus == 8 else settings[focus][2] + ('   /   Editing' if editing else ''), accent | bold)
            save_x = w-30
            put(h-5, save_x, ('[x]' if remember else '[ ]') + ' Save for future runs [F]',
                active | bold if focus == 8 else (checked if remember else base) | bold)
            if focus == 7 and draft[7] != defaults[7]:
                note = 'Custom banner. V-230226 requires exact wording and will need manual review.'
            for n, part in enumerate(textwrap.wrap(problem or note, w-2)[:2]):
                put(h-4+n, 1, part, caution if problem else muted)
            actions = [('save',' S  Save on this host ' if remember else ' S  Save for session ',primary), ('reset',' R  Restore defaults ',heading),
                       ('cancel',' Esc  Cancel ',heading)]
            hits = []
            x = 1
            for action, text, color in actions:
                put(h-2, x, text, color | bold)
                hits.append((x, x+len(text), action))
                x += len(text)+1
            put(h-1, 1, 'Enter finish   Esc undo field   Ctrl-U clear   Home/End move' if editing else
                'Tab or arrows move   Enter edit   Space toggle   * changed', muted)
            if editing:
                win.move(rows[focus], value_x+cursor-offset)
            key = win.get_wch()
            target = None
            if key == c.KEY_MOUSE:
                try:
                    _, mx, my, _, flags = c.getmouse()
                except c.error:
                    continue
                if flags & (c.BUTTON4_PRESSED | wheel_down):
                    key = c.KEY_UP if flags & c.BUTTON4_PRESSED else c.KEY_DOWN
                elif flags & c.BUTTON1_PRESSED and my == h-2:
                    key = next((a for lo,hi,a in hits if lo <= mx < hi), None)
                elif flags & c.BUTTON1_PRESSED and my == h-5 and save_x <= mx < w-1:
                    key = 'remember'
                elif flags & c.BUTTON1_PRESSED and my in rows:
                    target = rows.index(my)
                    if editing and target == focus:
                        cursor = min(len(draft[focus]), max(0, mx-value_x+offset))
                        continue
                    key = 'row'
                else:
                    continue
            if key == 'cancel' or (not editing and key == '\x1b'):
                return 'cancel', []
            if key == 'reset' or (not editing and key in ('r','R')):
                draft, editing, problem = defaults[:], False, ''
                continue
            if editing:
                v = draft[focus]
                if key == '\x1b':
                    draft[focus], editing, problem = previous, False, ''
                    continue
                if key in ('\r','\n',c.KEY_ENTER,'\t',c.KEY_BTAB,c.KEY_UP,c.KEY_DOWN,'save','row','remember'):
                    problem = validate_setting(focus, v)
                    if problem:
                        continue
                    editing = False
                    if key in ('\r','\n',c.KEY_ENTER):
                        continue
                else:
                    problem = ''
                    if key == '\x15':
                        draft[focus], cursor = '', 0
                    elif key in (c.KEY_BACKSPACE,'\x7f','\b') and cursor:
                        draft[focus], cursor = v[:cursor-1]+v[cursor:], cursor-1
                    elif key == c.KEY_DC:
                        draft[focus] = v[:cursor]+v[cursor+1:]
                    elif key in (c.KEY_HOME,c.KEY_END,c.KEY_LEFT,c.KEY_RIGHT):
                        cursor = {c.KEY_HOME:0, c.KEY_END:len(v), c.KEY_LEFT:max(0,cursor-1),
                                  c.KEY_RIGHT:min(len(v),cursor+1)}[key]
                    elif isinstance(key,str) and ' ' <= key <= '~':
                        if len(v) >= 8192:
                            problem = 'Maximum length is 8192 characters.'
                        else:
                            draft[focus], cursor = v[:cursor]+key+v[cursor:], cursor+1
                    continue
            if key in ('f','F','remember'):
                remember = not remember
            elif key in ('s','S','save'):
                for i, v in enumerate(draft):
                    problem = validate_setting(i,v)
                    if problem:
                        focus, editing, previous, cursor = i, True, v, len(v)
                        break
                else:
                    draft[5] = ' '.join(draft[5].replace(',', ' ').split())
                    return ('persist\n' if remember else 'save\n') + '\n'.join(draft), []
            elif key in ('\t',c.KEY_DOWN,c.KEY_UP,c.KEY_BTAB):
                focus = (focus + (1 if key in ('\t',c.KEY_DOWN) else -1)) % (len(draft)+1)
            elif key in ('row','\r','\n',c.KEY_ENTER,' '):
                if target is not None:
                    focus = target
                if focus == 8:
                    remember = not remember
                elif focus in switches:
                    draft[focus] = 'no' if draft[focus] == 'yes' else 'yes'
                else:
                    editing, previous = True, draft[focus]
                    cursor = len(previous) if target is None else max(0,min(mx-value_x,len(previous)))
            continue
        if view != 'SELECT':
            # Scrollable review, confirmation and results use the same registry as the selector.
            results = view == 'RESULTS'
            applying = view == 'APPLY'
            title = {'REVIEW':'Review selection', 'CHECK':'Review checks',
                     'APPLY':'Apply fixes', 'RESULTS':'Run results'}[view]
            put(0, 1, 'RHEL 8 STIG', accent | bold)
            put(0, 15, version + '   /', muted)
            put(0, 24, title, base | bold)
            put(1, 1, host + '   |   ' + ips + '   |   RHEL ' + release, muted, w-2)
            context = ('Mode   ' + run_mode) if results else ('Last CKL   ' + (imported or 'none'))
            put(0, max(44, w-1-len(context)), context, accent)

            lines = []
            entries = {}
            if results:
                for line in payload.splitlines():
                    vid, status, reason = line.split('|', 2)
                    entries[vid] = (status, reason)
                counts = [s for s, _ in entries.values()]
                order = ['PASS','WOULD_CHANGE','CHANGED','MANUAL','REBOOT_REQUIRED','FAILED','N/A']
                stats = '    '.join('%d %s' % (counts.count(s), s) for s in order if s in counts)
            else:
                nfix = len(selected & fixes)
                stats = '%d selected    %d conditional %s    %d check only    %d with reboot risk' % (
                    len(selected), nfix, 'fix' if nfix == 1 else 'fixes', len(selected - fixes),
                    sum(risks[v] == 'reboot' for v in selected))
            for j, part in enumerate(textwrap.wrap(stats, w-5)):
                put(3+j, 1, ' ' + part, heading | bold, w-2)

            # Each line is a list of (column, text, style) entries. Wrap long notes and reasons.
            notes = []
            for note in payload.splitlines() if not results else []:
                if not note.strip():
                    continue
                color = badges[1] if note.startswith(('CKL WARNING','WARNING','REBOOT')) else cell
                for part in textwrap.wrap(note, w-6):
                    notes.append([(3, part, color)])
            if notes:
                notes.insert(0, [(2, 'Before applying' if applying else 'Impact and checklist notes', accent | bold)])
            if applying:
                lines.extend(notes + [[]] if notes else [])
            lines.append([(2,'CAT',muted), (9,'Finding',muted), (21,'Result' if results else 'On Apply',muted),
                          (39,'Finding and reason' if results else 'Requirement',muted)])
            if w >= 108 and not results:
                lines[-1].append((w-18, 'Impact', muted))
            for i, ids in enumerate(groups):
                for vid in ids:
                    if vid not in selected:
                        continue
                    if results:
                        status, reason = entries[vid]
                        color = {'CHANGED':checked, 'PASS':checked, 'FAILED':badges[0], 'MANUAL':badges[1],
                                 'REBOOT_REQUIRED':badges[1], 'WOULD_CHANGE':accent}.get(status,quiet)
                    else:
                        status, color = ('+ Fix if safe',checked) if vid in fixes else ('Check only',quiet)
                    end = w-20 if w >= 108 and not results else w-3
                    name = textwrap.wrap(titles[vid], end-39)
                    cells = [(2, 'I'*(i+1), badges[i]), (9, vid, cell | bold), (21, status, color),
                             (39, name[0], cell)]
                    if end == w-20:
                        impact = {'reboot':'Reboot risk', 'ssh':'SSH'}.get(risks[vid],risks[vid].capitalize())
                        cells.append((end+2, impact,
                                      badges[1] if risks[vid]=='reboot' else quiet))
                    lines.append(cells)
                    lines.extend([[(39, part, cell)] for part in name[1:]])
                    if results:
                        lines.extend([[(9, part, quiet)] for part in textwrap.wrap(reason, w-12)])
            if notes and not applying:
                lines.extend([[]] + notes)

            first = 5+j
            room = h-first-5
            last = max(0,len(lines)-room)
            scroll = min(last, max(0,scroll))
            for y, cells in enumerate(lines[scroll:scroll+room], first):
                if cells:
                    put(y, 1, '', cell, w-2)
                for x, text, attr in cells:
                    put(y, x, text, attr)
            if last:
                put(first+scroll*(room-1)//last, w-2, ' ', primary)
                put(h-1, w-19, ('%d-%d / %d' % (scroll+1,scroll+room,len(lines))).rjust(18), muted)

            if results:
                message = 'Log   ' + logfile
                buttons = [('back','Enter  Back to selection',primary)]
            elif applying:
                message = 'Apply eligible fixes on this host?'
                if int(warnings):
                    message += ' Yes accepts the CKL warnings.'
                message += ' No automatic reboot.'
                buttons = [('back','No, go back',heading if yes else primary),
                           ('RUN_APPLY','Yes, apply',caution if yes else heading)]
            elif view == 'CHECK':
                message = 'Check the selected findings and save a log. No fixes will run.'
                buttons = [('back','Esc  Back',heading),('RUN_CHECK','Enter  Run check',primary)]
            else:
                message = '+ = Apply can fix if needed and safe. Check only = no automatic changes.'
                buttons = [('back','B  Back',heading),('CHECK','C  Check only',primary),('APPLY','P  Apply...',caution)]
            for n, part in enumerate(textwrap.wrap(message, w-2)[:2]):
                put(h-4+n, 1, part, caution if applying else base)
            hits = []
            x = 1
            for action, label, color in buttons:
                text = '  ' + label + '  '
                put(h-2, x, text, color | bold)
                hits.append((x, x+len(text), action))
                x += len(text)+1
            helptext = 'Tab choose   Enter confirm   Esc cancel' if applying else 'Esc back'
            if last:
                helptext += '   PgUp/PgDn scroll' if w > 85 else '   PgUp/Dn'
            put(h-1, 1, helptext, muted)

            key = win.get_wch()
            if key in ('\x1b','b','B','q','Q'):
                return 'back', []
            if key == c.KEY_MOUSE:
                try:
                    _, mx, my, _, flags = c.getmouse()
                except c.error:
                    continue
                if flags & (c.BUTTON4_PRESSED | wheel_down):
                    scroll += -3 if flags & c.BUTTON4_PRESSED else 3
                elif flags & (c.BUTTON1_PRESSED | c.BUTTON1_CLICKED):
                    if my == h-2:
                        for lo, hi, action in hits:
                            if lo <= mx < hi:
                                return action, []
                    elif mx == w-2 and first <= my < first+room:
                        scroll = (my-first)*last//(room-1)
            elif key in ('\n','\r',c.KEY_ENTER):
                if applying and yes:
                    return 'RUN_APPLY', []
                return ('RUN_CHECK' if view == 'CHECK' else 'back'), []
            elif applying and key in ('\t', c.KEY_BTAB, c.KEY_RIGHT, c.KEY_LEFT):
                yes = not yes
            elif view == 'REVIEW' and key in ('c','C','p','P'):
                return ('CHECK' if key.lower() == 'c' else 'APPLY'), []
            else:
                scroll += {c.KEY_UP:-1, c.KEY_DOWN:1, c.KEY_PPAGE:-room, c.KEY_NPAGE:room,
                           c.KEY_HOME:-last, c.KEY_END:last}.get(key, 0)
            continue
        room = h - 11
        wide = w >= 106
        left = (w-4)//3
        right = max(left if w < 102 else 28, (w-4)*28//100)
        edges = [1, left+2, w-right-1, w]
        start = w*44//100
        field_x, field_n = start+8, w-start-19
        offset = max(0, caret-field_n+1)
        put(0, 1, 'RHEL 8 STIG', accent | bold)
        put(0, 15, version, muted)
        settings_x = 22 if start >= 40 else 20
        settings_label = '  [G] Settings  ' if start >= 40 else 'G Settings'
        put(0, settings_x, settings_label, (primary if settings_changed else heading) | bold)
        info = host + '  |  ' + ips
        if len(info)+len(release)+10 <= start-2:
            info += '  |  RHEL ' + release
        put(1, 1, info, muted, start-2)
        put(0, start, 'CKL [F]', accent if editing else base)
        put(0, field_x, path[offset:] if path or editing else ' /path/to/file.ckl',
            active if editing else field, field_n)
        put(0, w-10, ' Import  ', primary | bold)
        note = import_note or 'Import adds supported Open findings.'
        if int(warnings):
            note = warnings + ' warning(s)   ' + note
        pending = path != loaded or failed_import
        if pending and not failed_import:
            note = 'Pending edit - Import or Esc to undo'
        elif failed_import:
            note = 'Retry Import or Esc to discard the edit'
        put(1, start, note, caution if int(warnings) or pending else muted, w-start-1)
        if payload or ckl_error:
            put(2, 1, payload or ckl_error, caution, w-2)
        elif settings_changed:
            put(2, 1, 'Using saved host settings.' if settings_changed == 'saved' else
                'Using session settings. Saved settings are unchanged.', accent)

        for i, ids in enumerate(groups):
            x, size = edges[i], edges[i+1]-edges[i]-1
            count = len(selected.intersection(ids))
            top[i] = max(0, min(top[i], len(ids)-room, row[i]))
            top[i] = max(top[i], row[i]-room+1)
            current = i == col and not editing
            put(3, x, ' CAT ' + 'I'*(i+1), heading | bold, size)
            put(3, x+9, ['HIGH','MEDIUM','LOW'][i], badges[i] | bold)
            put(3, x+size-6, ('%d/%d' % (count,len(ids))).rjust(5), heading | bold)
            mark = 'x' if count == len(ids) else '-' if count else ' '
            put(4, x, ' [%s] Select all' % mark, checked if count else cell, size)
            if len(ids) > room:
                span = '%d-%d' % (top[i]+1, top[i]+room)
                if size >= 25:
                    span += '/%d' % len(ids)
                put(4, x+size-len(span)-1, span, quiet)
            for j in range(room):
                y, k = 5+j, top[i]+j
                focus = current and row[i] == k
                if k >= len(ids):
                    put(y, x, '', cell, size)
                    continue
                vid = ids[k]
                on = vid in selected
                name = titles[vid]
                pad = 1 if size >= 30 else 0
                limit = size-14-2*pad
                if len(name) > limit and name.startswith('Block '):
                    name = 'No ' + name[6:]
                if len(name) > limit and name.startswith('Disable chrony '):
                    if name.endswith('server'):
                        name = 'Chrony NTP'
                    else:
                        name = 'Chrony network cmds off' if limit >= 23 else 'Chrony cmds'
                if len(name) > limit:
                    name = name[:limit-1].rstrip() + '…'
                put(y, x, '', active if focus else cell, size)
                put(y, x+pad, '[x]' if on else '[ ]', active | bold if focus else checked if on else quiet)
                put(y, x+3+2*pad, vid, active | bold if focus else checked if on else cell)
                put(y, x+11+2*pad, '+' if vid in fixes else ' ', active if focus else checked)
                put(y, x+13+2*pad, name, active if focus else cell)
                if len(ids) > room and j == top[i]*(room-1)//(len(ids)-room):
                    put(y, x+size-1, ' ', primary if current else heading)

        vid = groups[col][row[col]]
        impact = 'Reboot possible' if risks[vid] == 'reboot' else risks[vid].upper()
        detail = 'Conditional fix' if vid in fixes else 'Manual review'
        put(h-5, 1, vid + '  ' + titles[vid], base | bold, w-36 if wide else w-2)
        if wide:
            put(h-5, w-35, (detail + '  |  ' + impact).rjust(34), accent)
        nfix = len(selected & fixes)
        put(h-4, 1, 'Selected %d/%d' % (len(selected), total), accent | bold)
        summary = '%d conditional %s (+)   %d manual review' % (
            nfix, 'fix' if nfix == 1 else 'fixes', len(selected)-nfix)
        reboots = sum(risks[v] == 'reboot' for v in selected)
        if reboots:
            summary += '   %d with reboot risk' % reboots
            if not wide:
                summary = '%d fixes (+)   %d manual   %d with reboot risk' % (nfix, len(selected)-nfix, reboots)
        put(h-4, 19, summary, muted)
        legend = '+ = Apply can fix if needed and safe    No + = check only'
        if wide:
            legend += '     [x] selected   [-] partially selected'
        put(h-3, 1, legend, accent)

        buttons = [('s','All %d' % total,heading), ('x','Clear',heading), ('r','Review',heading),
                   ('c','Check only',primary), ('p','Apply...',caution), ('q','Quit',heading)]
        hits = []
        x = 1
        for key, label, color in buttons:
            text = ('  [%s] %s  ' if wide else ' %s %s ') % (key.upper(), label)
            if key == 'r':
                x = w - sum(len(b[1]) + (9 if wide else 5) for b in buttons[2:])
            put(h-2, x, text, color | bold)
            hits.append((x, x+len(text), key))
            x += len(text)+1
        helptext = 'Arrows move   Space toggle   A toggle CAT   PgUp/PgDn scroll   F path'
        if editing:
            helptext = 'Enter import   Ctrl-U clear path   Esc undo edit   Tab return to list'
        elif wide:
            helptext += '   Tab next pane   Mouse click / wheel'
        put(h-1, 1, helptext, muted)
        try:
            c.curs_set(int(editing))
        except c.error:
            pass
        if editing:
            win.move(0, field_x+caret-offset)
        key = win.get_wch()

        if key == c.KEY_MOUSE:
            try:
                _, mx, my, _, flags = c.getmouse()
            except c.error:
                continue
            click = flags & (c.BUTTON1_PRESSED | c.BUTTON1_CLICKED)
            if click and my == 0 and settings_x <= mx < settings_x+len(settings_label):
                return 14, [col]+row+top
            if click and my == 0 and start <= mx < w-10:
                caret = max(0, min(len(path), mx-field_x+offset))
                editing = True
                continue
            if click and my == 0 and mx >= w-10:
                return 9, [col]+row+top
            if click and my == h-2:
                key = next((k for l,r,k in hits if l <= mx < r), None)
                editing = False
            elif 3 <= my < 5+room and 1 <= mx < w-1:
                i = 0 if mx < edges[1] else 1 if mx < edges[2] else 2
                if mx == edges[i+1]-1:
                    continue
                if flags & (c.BUTTON4_PRESSED | wheel_down):
                    shift = -3 if flags & c.BUTTON4_PRESSED else 3
                    top[i] = max(0, min(len(groups[i])-room, top[i]+shift))
                    row[i] = max(top[i], min(row[i], top[i]+room-1))
                    continue
                if not click:
                    continue
                editing, col = False, i
                if my >= 5 and mx == edges[i+1]-2 and len(groups[i]) > room:
                    top[i] = (my-5)*(len(groups[i])-room)//(room-1)
                    row[i] = top[i]
                    continue
                if my == 4:
                    key = 'a'
                elif my >= 5 and top[i]+my-5 < len(groups[i]):
                    row[i] = top[i]+my-5
                    key = ' '
                else:
                    continue
            else:
                continue

        if editing:
            if key in ('\r','\n',c.KEY_ENTER):
                return 9, [col]+row+top
            if key == '\x1b':
                path, caret, editing = loaded, len(loaded), False
                failed_import, payload = False, ''
            elif key in ('\t',c.KEY_BTAB):
                editing = False
            elif key == '\x15':
                path, caret = '', 0
            elif key in (c.KEY_BACKSPACE,'\b','\x7f') and caret:
                path, caret = path[:caret-1]+path[caret:], caret-1
            elif key == c.KEY_DC:
                path = path[:caret]+path[caret+1:]
            elif key in (c.KEY_LEFT,c.KEY_RIGHT,c.KEY_HOME,c.KEY_END):
                caret = {c.KEY_LEFT:max(0,caret-1), c.KEY_RIGHT:min(len(path),caret+1),
                         c.KEY_HOME:0, c.KEY_END:len(path)}[key]
            elif isinstance(key, str) and key.isprintable() and len(path) < 4095:
                path, caret = path[:caret]+key+path[caret:], caret+1
            continue

        key = key.lower() if isinstance(key, str) else key
        ids = groups[col]
        actions = {'x':8, 'r':10, 'c':11, 'p':12, 'q':13, '\x1b':13, 'g':14}
        if pending and key == '\x1b':
            path, caret = loaded, len(loaded)
            failed_import, payload = False, ''
        elif pending and key in ('p','c','r'):
            editing, caret = True, len(path)
        elif key in actions:
            return actions[key], [col]+row+top
        elif key == 'f':
            editing, caret = True, len(path)
        elif key == '/':
            path, caret, editing = '/', 1, True
        elif key in (c.KEY_RIGHT, c.KEY_LEFT, '\t', c.KEY_BTAB):
            col = (col + (1 if key in (c.KEY_RIGHT,'\t') else -1)) % 3
        elif key in (' ', '\r', '\n', c.KEY_ENTER):
            selected.symmetric_difference_update([ids[row[col]]])
        elif key == 'a':
            if selected.issuperset(ids):
                selected.difference_update(ids)
            else:
                selected.update(ids)
        elif key == 's':
            selected.update(titles)
        else:
            step = {c.KEY_UP:-1, c.KEY_DOWN:1, c.KEY_PPAGE:-room, c.KEY_NPAGE:room,
                    c.KEY_HOME:-total, c.KEY_END:total}.get(key, 0)
            row[col] = max(0, min(len(ids)-1, row[col]+step))

try:
    action, state = c.wrapper(screen)
except KeyboardInterrupt:
    action, state = 13, []
with os.fdopen(3, 'w', encoding='utf-8') as reply:
    if view == 'SELECT':
        print(action, ' '.join(selected), path, ' '.join(map(str,state)) or '-', sep='\n', file=reply)
    else:
        print(action, file=reply)
PY
}

# ===== PREREQUISITES =====
# Test the tools for each entry point. Service-specific tools stay local to their controls.
missing_commands() {
    local cmd
    for cmd in "$@"; do
        command -v "$cmd" >/dev/null || printf '%s ' "$cmd"
    done
}

ckl_ready() {
    local missing
    CKL_ERROR=''
    missing=$(missing_commands xmlstarlet head tr)
    [[ ! $missing ]] && return 0
    CKL_ERROR="CKL import unavailable. Missing ${missing% }."
    [[ $missing == *xmlstarlet* ]] && CKL_ERROR+=" Run dnf install xmlstarlet."
    return 1
}

preflight() {
    local missing cmd rc=0
    missing=$(missing_commands awk grep stat hostname mktemp mkdir cp sed rpm bash cat chmod chgrp)
    if [[ $missing ]]; then error "Missing required commands: ${missing% }."; rc=3; fi
    if [[ $CKL ]] || (( TUI )); then
        if ! ckl_ready && [[ $CKL ]]; then error "$CKL_ERROR"; rc=3; fi
    fi
    if (( TUI )); then
        for cmd in /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3 /usr/bin/python3.6; do
            if [[ -x $cmd ]] && LC_ALL=C.UTF-8 "$cmd" -ISB -c 'import curses, textwrap, ipaddress' 2>/dev/null; then
                DASHBOARD_PY=$cmd
                break
            fi
        done
        if [[ ! $DASHBOARD_PY ]]; then
            error "The TUI needs Python 3 with curses. On RHEL 8.10 run dnf install python3.12 or use the CLI."
            rc=3
        fi
        if [[ ! -t 0 || ! -t 1 || ! -t 2 || ! $TERM || $TERM == dumb ]]; then
            error "Use an interactive terminal for --tui."
            rc=3
        elif [[ $DASHBOARD_PY ]] && ! "$DASHBOARD_PY" -ISB -c 'import curses; curses.setupterm()' 2>/dev/null; then
            error "No terminal definition for TERM=$TERM. Check terminfo or use the CLI."
            rc=3
        fi
    fi
    return "$rc"
}

# ===== SESSION AND SAVED SETTINGS =====
settings_values() {
    printf '%s\n' "$MIN_HASH_ROUNDS" "$SHELL_IDLE_SECONDS" "$ALLOW_TEXT_BOOT" \
        "$ALLOW_STRICT_RPF" "$ALLOW_FAPOLICYD_BOOT" "${APPROVED_NTP_SERVERS[*]}" \
        "$APPROVED_NTP_SERVER" "$STIG_BANNER"
}

valid_limits() {
    [[ $1 =~ ^[1-9][0-9]{5,8}$ && $2 =~ ^[1-9][0-9]{0,2}$ ]] && (( $2 <= 600 ))
}

SETTINGS_DEFAULTS=$(settings_values)
SETTINGS_CHANGED=''
SETTINGS_KEYS=(MIN_HASH_ROUNDS SHELL_IDLE_SECONDS ALLOW_TEXT_BOOT ALLOW_STRICT_RPF
    ALLOW_FAPOLICYD_BOOT APPROVED_NTP_SERVERS APPROVED_NTP_SERVER STIG_BANNER)

settings_file_safe() {
    [[ -f $SETTINGS_FILE && ! -L $SETTINGS_FILE &&
        $(stat -c '%u:%a:%h' -- "$SETTINGS_FILE") == 0:600:1 ]]
}

write_settings() {
    local dir=${SETTINGS_FILE%/*} tmp i
    local -a values=("$@")
    command -v mv >/dev/null && command -v rm >/dev/null || return 1
    private_dir "$dir" || return 1
    if [[ -e $SETTINGS_FILE || -L $SETTINGS_FILE ]]; then settings_file_safe || return 1; fi
    # Write and verify a private file on the same filesystem before atomic replacement.
    tmp=$(mktemp -- "$dir/.settings.XXXXXXXX") || return 1
    if (
        for i in "${!SETTINGS_KEYS[@]}"; do
            printf '%s=%s\n' "${SETTINGS_KEYS[i]}" "${values[i]}" || exit 1
        done
    ) > "$tmp" && [[ $(stat -c '%u:%a:%h' -- "$tmp") == 0:600:1 ]] &&
        mv -fT -- "$tmp" "$SETTINGS_FILE"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

apply_settings() {
    local flag
    local -a value=("$@") servers
    # Validate the complete draft before changing either the saved file or this session.
    [[ ${#value[@]} == 9 ]] || return 1
    valid_limits "${value[1]}" "${value[2]}" || return 1
    for flag in "${value[3]}" "${value[4]}" "${value[5]}" "${value[7]}"; do
        [[ $flag == yes || $flag == no ]] || return 1
    done
    (( ${#value[6]} <= 8192 && ${#value[8]} <= 8192 )) || return 1
    [[ ${value[6]} =~ ^[a-zA-Z0-9.:[:blank:]-]*$ ]] || return 1
    read -r -a servers <<< "${value[6]}"
    banner_value "${value[8]}" >/dev/null || return 1
    case ${value[0]} in
        persist) write_settings "${value[@]:1}" || return 1 ;;
        save|load) ;;
        *) return 1 ;;
    esac
    MIN_HASH_ROUNDS=${value[1]} SHELL_IDLE_SECONDS=${value[2]}
    ALLOW_TEXT_BOOT=${value[3]} ALLOW_STRICT_RPF=${value[4]} ALLOW_FAPOLICYD_BOOT=${value[5]}
    APPROVED_NTP_SERVERS=("${servers[@]}")
    APPROVED_NTP_SERVER=${value[7]} STIG_BANNER=${value[8]}
    if [[ ${value[0]} == save ]]; then SETTINGS_CHANGED=session; else SETTINGS_CHANGED=saved; fi
}

load_settings() {
    local dir=${SETTINGS_FILE%/*} i bytes used=0
    local -a lines values
    [[ ! -L $dir ]] || return 1
    [[ -e $SETTINGS_FILE || -L $SETTINGS_FILE ]] || return 0
    private_dir "$dir" && settings_file_safe || return 1
    bytes=$(stat -c %s -- "$SETTINGS_FILE") || return 1
    (( bytes > 0 && bytes <= 32768 )) || return 1
    # The fixed schema preserves spaces and '=' in the banner. Never source the file.
    mapfile -t lines < "$SETTINGS_FILE" || return 1
    (( ${#lines[@]} == ${#SETTINGS_KEYS[@]} )) || return 1
    for i in "${!SETTINGS_KEYS[@]}"; do
        [[ ${lines[i]} == "${SETTINGS_KEYS[i]}="* ]] || return 1
        values+=("${lines[i]#*=}")
        (( used += ${#lines[i]} + 1 ))
    done
    (( used == bytes )) || return 1
    apply_settings load "${values[@]}"
}

edit_settings() {
    local reply
    local -a fields
    reply=$(dashboard SETTINGS "$(settings_values)"$'\n'"$SETTINGS_DEFAULTS") || return 1
    [[ $reply == cancel || $reply == 13 ]] && return 0
    mapfile -t fields <<< "$reply"
    [[ ${fields[0]} == save || ${fields[0]} == persist ]] || return 1
    apply_settings "${fields[@]}"
}

# ===== INTERACTIVE SESSION =====
tui_loop() {
    local choice path=$CKL loaded=$CKL id reply position='' rc=0 status filter='' notice=''
    local -a fields
    [[ $CKL && $SOURCE ]] && filter=filtered
    while :; do
        reply=$(dashboard SELECT "$notice" "$path" "$loaded" "$position") ||
            { error "Cannot open the terminal selector. Check TERM and Python curses."; return 3; }
        mapfile -t fields <<< "$reply"
        (( ${#fields[@]} == 4 )) || { error "Incomplete selection."; return 3; }
        choice=${fields[0]} path=${fields[2]} position=${fields[3]}
        [[ $choice == 13 ]] && return "$rc"
        if [[ $choice == 14 ]]; then
            if ! edit_settings; then
                [[ $notice == 'Import failed.'* ]] || notice="Could not save settings. Check $SETTINGS_FILE permissions and disk space."
            elif [[ $notice == 'Could not save settings.'* ]]; then
                notice=''
            fi
        fi
        SELECTED=()
        for id in "${IDS[@]}"; do
            if [[ " ${fields[1]} " == *" $id "* ]]; then SELECTED[$id]=1; fi
        done
        [[ $choice == 14 ]] && continue
        notice=''
        case $choice in
            8) SELECTED=(); WARNINGS=(); CKL_NAME=; IMPORT_NOTE=; IMPORT_SUMMARY=; path=; loaded= ;;
            9)
                if [[ $path != /* && ( ! $loaded || $path != "$loaded" ) ]]; then
                    notice="Enter an absolute path to a .ckl file."
                elif import_ckl "$path" "$filter" 2>/dev/null; then
                    loaded=$path
                else
                    notice=$LAST_ERROR
                fi
                [[ ! $notice ]] || notice="Import failed. $notice"
                ;;
            10|11|12)
                if (( ! ${#SELECTED[@]} )); then notice="Select at least one finding."; continue; fi
                case $choice in 10) MODE=REVIEW ;; 11) MODE=CHECK ;; 12) MODE=APPLY ;; esac
                run_selected
                status=$?
                [[ $MODE == REVIEW && $status == 4 ]] && continue
                rc=$status
                if (( rc == 0 || rc == 1 || rc == 5 )); then
                    dashboard RESULTS "$RESULT_ROWS" >/dev/null ||
                        { error "Cannot display results. See $LOG_FILE"; return 3; }
                elif (( rc != 4 )); then
                    notice="Run blocked. $LAST_ERROR"
                fi ;;
            *) error "Unrecognized selection."; return 3 ;;
        esac
    done
}

# ===== EXECUTION CONTROLLER AND SUMMARY =====
prepare_selection() {
    local id c
    ACTIVE=()
    REBOOTS=()
    COUNTS=(0 0 0 0)
    IMPACTS=()
    for id in "${IDS[@]}"; do
        [[ ${SELECTED[$id]} ]] || continue
        ACTIVE+=("$id")
        c=${CAT[$id]}
        (( ++COUNTS[c] ))
        if [[ ${RISK[$id]} == reboot ]]; then REBOOTS+=("$id"); fi
        if [[ ${FIX[$id]} == fix ]]; then IMPACTS[${RISK[$id]}]=1; fi
    done
}

selection_counts() {
    printf 'Selected %d   CAT I %d   CAT II %d   CAT III %d\n' "${#ACTIVE[@]}" "${COUNTS[1]}" "${COUNTS[2]}" "${COUNTS[3]}"
}

impact_notes() {
    local warning
    for warning in "${WARNINGS[@]}"; do printf 'CKL WARNING: %s\n' "$warning"; done
    if [[ $SETTINGS_CHANGED ]]; then
        [[ ${SELECTED[V-230233]} ]] && printf 'V-230233   Minimum hash rounds %s\n' "$MIN_HASH_ROUNDS"
        [[ ${SELECTED[V-279929]} ]] && printf 'V-279929   Shell timeout %s seconds\n' "$SHELL_IDLE_SECONDS"
        [[ ${SELECTED[V-251718]} ]] && printf 'V-251718   Allow text boot %s\n' "$ALLOW_TEXT_BOOT"
        [[ ${SELECTED[V-284947]} ]] && printf 'V-284947   Allow strict reverse-path filtering %s\n' "$ALLOW_STRICT_RPF"
        [[ ${SELECTED[V-244545]} ]] && printf 'V-244545   Allow fapolicyd at boot %s\n' "$ALLOW_FAPOLICYD_BOOT"
        [[ ${SELECTED[V-230484]} ]] && printf 'V-230484   Approved time sources %s\n' "${APPROVED_NTP_SERVERS[*]:-none}"
        if [[ ${SELECTED[V-230485]} || ${SELECTED[V-230486]} ]]; then
            printf 'V-230485 / V-230486   Authorized time server %s\n' "$APPROVED_NTP_SERVER"
        fi
        if [[ ${SELECTED[V-230226]} && $STIG_BANNER != "$ORIGINAL_BANNER" ]]; then
            printf 'WARNING: V-230226 requires exact wording. Custom banner requires manual review.\n'
        fi
    fi
    if (( ${#REBOOTS[@]} )); then
        printf '\nREBOOT MAY BE REQUIRED after remediation. No automatic reboot.\n'
        columns "${REBOOTS[@]}"
    fi
    [[ ${IMPACTS[reboot]} ]] && printf 'Review module dependencies, initramfs and console access before the next boot.\n'
    [[ ${IMPACTS[login]} ]] && printf 'Login settings may change automatic login, hashing or idle shell logout.\n'
    [[ ${IMPACTS[desktop]} ]] && printf 'dconf update can activate pending settings. Smart card removal may lock sessions.\n'
    [[ ${IMPACTS[network]} ]] && printf 'Review routing and filtering at boot. IPv4 logging can increase log volume.\n'
    [[ ${IMPACTS[time]} ]] && printf 'Chrony polling or port settings may change. Plan a separate restart.\n'
    [[ ${IMPACTS[ssh]} ]] && printf 'SSH settings or key modes may change. Plan a separate restart with recovery access.\n'
    [[ ${IMPACTS[audit]} ]] && printf 'Audit permissions may tighten. New selected watches take effect immediately and increase log volume.\n'
    [[ ${IMPACTS[files]} ]] && printf 'Private home groups or sticky bits on shared temporary directories may change.\n'
    [[ ${IMPACTS[packages]} ]] && printf 'Signature checks or disabling EPEL may prevent package updates. No packages will be removed.\n'
    [[ ${IMPACTS[execution]} ]] && printf 'Opted-in fapolicyd enablement affects the next boot. Verify recovery access.\n'
}

review() {
    local id
    selection_counts
    if (( TUI )); then
        printf 'Host %s   Last CKL import %s\n' "$HOST_NAME" "${CKL_NAME:-none}"
    fi
    impact_notes
    printf '\nfix = eligible if safe, review = check with manual follow-up\n'
    for id in "${ACTIVE[@]}"; do
        printf '%s  %-6s  %s\n' "$id" "${FIX[$id]}" "${TITLE[$id]}"
    done
}

confirm_run() {
    local answer prompt='Apply the eligible fixes on this host?'
    if (( TUI )); then
        local notes
        notes=$(impact_notes)
        [[ ! $IMPORT_SUMMARY ]] || notes+=$'\n'"$IMPORT_SUMMARY"
        if [[ $MODE == REVIEW ]]; then
            answer=$(dashboard REVIEW "$notes") || return 3
            case $answer in
                CHECK) MODE=CHECK; return 0 ;;
                APPLY) MODE=APPLY ;;
                *) return 4 ;;
            esac
        fi
        answer=$(dashboard "$MODE" "$notes") || return 3
        # Only a complete, explicit response for the requested mode can authorize a run.
        [[ $answer == "RUN_$MODE" ]] || return 4
    elif [[ $MODE == APPLY ]]; then
        printf '%s\n' "$REVIEW"
        if [[ -t 0 ]]; then
            [[ -t 1 ]] || printf '%s\n' "$REVIEW" >&2
            read -r -p "$prompt Type yes to continue [no]: " answer && [[ ${answer,,} == yes ]] || return 4
        elif (( ${#WARNINGS[@]} )); then
            error "CKL differences require interactive review."
            return 4
        elif (( ${#REBOOTS[@]} && ! ACK )); then
            error "Unattended apply requires --ack-reboot-risk for this selection."
            return 4
        fi
    fi
    return 0
}

record() {
    printf '%s\n' "$1" >&3 || return 1
    if (( ! TUI )); then printf '%s\n' "$1"; fi
}

summary() {
    local status
    printf '\nEXECUTION SUMMARY\n'
    selection_counts
    for status in PASS WOULD_CHANGE CHANGED FAILED MANUAL N/A REBOOT_REQUIRED; do
        printf '%-17s %3d' "$status" "${totals[$status]:-0}"
        case $status in
            FAILED|MANUAL|REBOOT_REQUIRED) printf '%s' "${details[$status]}" ;;
        esac
        printf '\n'
    done
    printf 'Log: %s\n' "$LOG_FILE"
}

run_selected() {
    local id fn line header
    local -A totals=() details=()
    prepare_selection
    if (( ! ${#ACTIVE[@]} )); then
        error "No matching controls. Check supported Open findings and selection filters."
        return 2
    fi
    for id in "${ACTIVE[@]}"; do
        declare -F "stig_${id/-/_}" >/dev/null || { error "Missing function for $id."; return 3; }
    done
    REVIEW=$(review)
    if (( TUI )); then
        confirm_run
        case $? in
            0) ;;
            4) return 4 ;;
            *) error "Cannot display confirmation. No controls ran."; return 3 ;;
        esac
    fi
    printf -v header 'RHEL 8 STIG  |  %s  |  RHEL %s  |  %s (sunset)  |  %s  |  %d selected' \
        "$HOST_NAME" "$OS_VERSION" "$STIG_BENCHMARK_VERSION" "$MODE" "${#ACTIVE[@]}"
    if (( ! TUI )); then
        printf '%s\n' "$header"
        confirm_run || { printf 'Cancelled. No remediation performed.\n' >&2; return 4; }
    fi
    RESULT_ROWS=''
    private_dir "$LOG_DIR" || { error "Require a root-owned mode 0700 log directory at $LOG_DIR."; return 3; }
    printf -v RUN_ID '%(%Y%m%d-%H%M%S)T' -1
    LOG_FILE=$(mktemp "$LOG_DIR/run-$RUN_ID-XXXXXX") || { error "Cannot create log."; return 3; }
    RUN_ID=${LOG_FILE##*/}
    exec 3>>"$LOG_FILE" || { error "Cannot open protected log."; return 3; }
    printf '%s\n%s\n\n' "$header" "$REVIEW" >&3 || { error "Cannot write log."; exec 3>&-; return 3; }

    LOCAL_SCAN_STATE=
    AUDIT_UPDATE_FAILED=0
    for id in "${ACTIVE[@]}"; do
        CURRENT_ID=$id
        STATUS=FAILED
        REASON="Control did not report an outcome"
        fn=stig_${id/-/_}
        "$fn"
        case $STATUS in
            PASS|WOULD_CHANGE|CHANGED|FAILED|MANUAL|N/A|REBOOT_REQUIRED) ;;
            *) result FAILED "Invalid control result" ;;
        esac
        printf -v line '[%s] %-15s %s' "$id" "$STATUS" "$REASON"
        if ! record "$line"; then
            error "Output failed after $id. Stopping. Inspect $LOG_FILE."
            exec 3>&-
            return 3
        fi
        if (( TUI )); then RESULT_ROWS+="$id|$STATUS|${REASON//$'\n'/ }"$'\n'; fi
        totals[$STATUS]=$(( ${totals[$STATUS]:-0} + 1 ))
        details[$STATUS]+=" $id"
    done
    record "$(summary)" || { error "Failed to write summary."; exec 3>&-; return 3; }
    exec 3>&-
    [[ ! ${totals[FAILED]} ]] || return 1
    [[ ! ${totals[MANUAL]} && ! ${totals[REBOOT_REQUIRED]} ]] || return 5
    return 0
}

main() {
    if (( $# == 1 )); then
        case $1 in
            --help) usage; return ;;
            --list) list_controls; return ;;
        esac
    fi
    SOURCE='' FILTER='' CKL='' CKL_NAME='' TUI=0 MODE=CHECK ACK=0 DASHBOARD_PY='' CKL_ERROR='' IMPORT_SUMMARY='' IMPORT_NOTE=''
    declare -gA ALLOWED=() IMPACTS=()
    WARNINGS=()
    parse_cli "$@" || return $?
    preflight || return 3
    if ! valid_limits "$MIN_HASH_ROUNDS" "$SHELL_IDLE_SECONDS"; then
        error "Check hash rounds and shell idle configuration."
        return 3
    fi
    (( EUID == 0 )) || { error "Run as root for full checks and protected logs."; return 3; }
    host_info || return 3
    load_settings || { error "Unsafe or invalid $SETTINGS_FILE. Check root ownership, directory 0700 and file 0600. No controls ran."; return 3; }
    if (( ! TUI )) && [[ $SETTINGS_CHANGED == saved ]]; then
        printf 'Loaded saved settings from %s\n' "$SETTINGS_FILE"
    fi
    if [[ $CKL ]]; then
        import_ckl "$CKL" filtered || return 3
        if (( ! TUI )); then printf '%s\n' "$IMPORT_SUMMARY"; fi
    fi
    if (( TUI )); then tui_loop; else run_selected; fi
}

main "$@"
