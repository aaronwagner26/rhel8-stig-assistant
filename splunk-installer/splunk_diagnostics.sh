#!/usr/bin/env bash
# Read-only Splunk/RHEL 8 diagnostic collector. No service starts, configuration
# changes, key imports, network requests, or raw log/configuration output.
# Usage: sudo bash splunk_diagnostics.sh [RPM_PATH [INSTALLER_REPORT_DIR]]
# No RPM argument: system-only preflight/diagnostics. Supplying the RPM is
# recommended; it enables package verification and exact-build comparison.
# Status tags are always present; ANSI color is terminal-only (NO_COLOR disables).
set +x
if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    printf '%s\n' 'Usage: sudo bash splunk_diagnostics.sh [RPM_PATH [REPORT_DIRECTORY]]'
    exit 0
fi
if [[ $EUID != 0 || $# -gt 2 ]]; then
    printf '%s\n' 'Usage (as root): bash splunk_diagnostics.sh [RPM_PATH [REPORT_DIRECTORY]]' >&2
    exit 2
fi
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
# Detect an inherited Bash function/wrapper without printing its body or path.
export SPLUNK_DIAG_RPM_KIND="$(type -t rpm || :)"
# RHEL 8 includes platform-python (3.6); no pip packages needed.
py=/usr/libexec/platform-python
[[ -x $py ]] || py=/usr/bin/python3
if [[ ! -x $py ]]; then printf '%s\n' 'System Python 3 is unavailable.' >&2; exit 2; fi
exec "$py" -I -B - "$@" <<'PY'
import collections
import glob
import os
import re
import stat
import shutil
import subprocess
import sys

HOME = '/opt/splunk'
RPM = '/usr/bin/rpm'
# Only fixed classifications, bounded numeric values and known public policy
# types leave this script. Unknown SELinux types receive consistent aliases.
KNOWN_TYPES = set('''sysadm_t staff_t user_t unconfined_t unconfined_service_t
init_t initrc_t splunk_t splunk_exec_t rpm_t rpm_exec_t rpm_var_lib_t
soundd_port_t http_port_t unreserved_port_t port_t reserved_port_t
usr_t bin_t etc_t var_t var_tmp_t tmp_t user_tmp_t var_log_t var_lib_t
user_home_t admin_home_t default_t unlabeled_t systemd_unit_file_t
mnt_t root_t auditd_t fapolicyd_t httpd_t node_t security_t'''.split())
aliases = {}

def run(*args, **opts):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=opts.get('timeout', 20), universal_newlines=False)
        return p.returncode, p.stdout.decode('utf-8', 'replace')
    except subprocess.TimeoutExpired:
        return 124, ''
    except OSError:
        return 127, ''

def val(*args):
    return run(*args)[1].strip()

def yn(x):
    return 'yes' if x else 'no'

def choose(value, allowed):
    return value if value in allowed.split() else 'other/unknown'

def number(value):
    return value if re.fullmatch(r'-?[0-9]{1,9}', value or '') else 'unknown'

def version(value):
    return value if re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,5}', value or '') else 'unknown'

def typ(name):
    if not name or not re.fullmatch(r'[A-Za-z0-9_]+_t', name):
        return 'unknown'
    if name in KNOWN_TYPES:
        return name
    if name not in aliases:
        aliases[name] = 'custom_type_' + str(len(aliases) + 1)
    return aliases[name]

def context(raw):
    m = re.search(r'[\w.-]+:[\w.-]+:([A-Za-z0-9_]+_t)(?=:|\s|$)', raw or '')
    return typ(m.group(1)) if m else 'unknown'

def owner(uid):
    if uid == 0:
        return 'root'
    return 'splunk' if splunk_uid is not None and uid == splunk_uid else 'other'

def metadata(path):
    try:
        s = os.lstat(path)
        kind = 'symlink' if stat.S_ISLNK(s.st_mode) else 'dir' if stat.S_ISDIR(s.st_mode) else 'file' if stat.S_ISREG(s.st_mode) else 'other'
        actual = context(val('ls', '-Zd', '--', path))
        expected = context(val('matchpathcon', '-n', path))
        return '{} {} mode={:04o} label={}/expected={}'.format(kind, owner(s.st_uid), stat.S_IMODE(s.st_mode), actual, expected)
    except OSError:
        return 'absent/unreadable'

def read_safe(path, limit=262144, root_only=False, tail=False):
    # Avoid following symlinks or opening special files as root. Never echo data.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            s = os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or (root_only and s.st_uid != 0):
                return 'skipped', ''
            if tail and s.st_size > limit:
                f.seek(-limit, os.SEEK_END)
            return 'present', f.read(limit).decode('utf-8', 'replace')
    except FileNotFoundError:
        return 'absent', ''
    except OSError:
        return 'unreadable/skipped', ''

# Public key IDs are intentionally not printed; only verification status counts.
def signature_summary(raw, rc=None):
    signatures = collections.Counter()
    digests = collections.Counter()
    for line in raw.splitlines():
        m = re.search(r':\s*(OK|NOKEY|NOTTRUSTED|NOT OK|BAD|FAILED)\s*$', line, re.I)
        if not m:
            continue
        status = m.group(1).upper().replace(' ', '_')
        prefix = line[:m.start()]
        if re.search(r'\bsignature\b', prefix, re.I): signatures[status] += 1
        elif re.search(r'\bdigest\b', prefix, re.I): digests[status] += 1
    flags = error_flags(raw)
    def counts(c):
        return ','.join('{}:{}'.format(k, v) for k, v in sorted(c.items())) or 'none'
    return 'rc={} sig={} digest={} installer-signature-match={} flags={}'.format(
        'not-recorded' if rc is None else rc, counts(signatures), counts(digests),
        yn(bool(re.search(r'signature.*: OK', raw, re.I))), flags)

ERRORS = [
    ('permission-denied', r'permission denied|operation not permitted|access denied'),
    ('rpm-key-missing', r'\bNOKEY\b|public key.*not installed'),
    ('rpm-key-untrusted', r'NOTTRUSTED|not trusted'),
    ('signature/digest-bad', r'\b(?:signature|digest)\b[^\n]*:\s*(?:BAD|NOT OK|FAILED)\b|\bBAD signature\b'),
    ('crypto-unsupported', r'unsupported.*(?:algorithm|signature|digest)|(?:signature|digest).*not supported|hash algorithm.*not available|SHA1.*not supported'),
    ('rpm-open/db-error', r'cannot open|failed to open|could not open|rpmdb|database.*(?:error|fail)'),
    ('rpm-option/command-error', r'unknown option|unrecognized option|invalid option|command not found|bad interpreter|cannot execute|cannot create'),
    ('missing-file', r'no such file|file not found'),
    ('disk-full/read-only', r'no space left|read-only file system'),
    ('port/bind-failure', r'address already in use|name_bind|(?:port|bind)[^\n]*(?:not available|permission denied|failed|in use)|no permission to use address'),
    ('fapolicyd', r'fapolicyd|FANOTIFY'),
    ('license', r'license[^\n]*(?:not accepted|must accept|expired|error)'),
    ('credential-init', r'password[^\n]*(?:invalid|failed|must|not meet)|user-seed[^\n]*(?:error|fail)'),
    ('unit/exec-failure', r'failed at step|status=203/EXEC|failed to execute|unit[^\n]*(?:not found|masked)|failed to start'),
    ('timeout', r'timed out|timeout'),
]
def error_flags(raw):
    found = [name for name, pattern in ERRORS if re.search(pattern, raw, re.I)]
    return ','.join(found) or 'none-classified'


def report_dir(explicit):
    candidates = [explicit] if explicit else glob.glob('/var/tmp/splunk-rpm-setup.*')
    valid = []
    for p in candidates:
        try:
            s = os.lstat(p)
            if stat.S_ISDIR(s.st_mode) and s.st_uid == 0:
                valid.append((s.st_mtime, p))
        except OSError:
            pass
    return max(valid)[1] if valid else None


def settings(path):
    status, data = read_safe(path)
    result = {}
    stanza = False
    for line in data.splitlines():
        line = line.strip()
        if line.startswith('['):
            stanza = bool(re.match(r'^\[settings\]\s*(?:[#;].*)?$', line))
        elif stanza:
            m = re.match(r'^(httpport|startwebserver|enableSplunkWebSSL)\s*=\s*(.*?)\s*$', line)
            if m:
                key, value = m.groups()
                value = re.split(r'\s+[#;]', value)[0].strip().lower()
                if key == 'httpport': value = choose(value, '8000 8001')
                else: value = choose(value, '0 1 true false yes no')
                result[key] = value
    return status, result


def properties(unit, names):
    rc, raw = run('systemctl', 'show', '--no-pager', '-p', ','.join(names), '--', unit)
    return dict(line.split('=', 1) for line in raw.splitlines() if '=' in line), rc


def audit_status(rc, raw):
    if rc == 0: return 'read'
    if rc == 1 and (not raw.strip() or 'no matches' in raw.lower()): return 'no-matches'
    return 'unavailable(rc={})'.format(rc)


# Classify only the sanitized report, never raw command output or secrets.
phase = 'unknown'
colors = {'PASS':'32', 'FAIL':'31', 'WARN':'33', 'INFO':'36', 'SKIP':'90'}
use_color = sys.stdout.isatty() and os.environ.get('TERM') != 'dumb' and 'NO_COLOR' not in os.environ

def status_for(line, state):
    fresh = state == 'pre-install/no-RPM-detected'
    installed = state == 'RPM-installed'
    def field(key):
        m = re.search(r'(?:^|[\s|])' + re.escape(key) + r'=([^\s|]+)', line)
        return m.group(1) if m else ''
    def flagged(): return field('flags') not in ('', 'none-classified')
    def nonzero(key): return field(key).isdigit() and field(key) != '0'
    if line.startswith('Host:'):
        if not re.match(r'8(?:\.|$)', field('RHEL')) or field('arch') != 'x86_64' or field('SELinux') != 'Enforcing':
            return 'WARN' if 'unknown' in (field('RHEL'), field('arch'), field('SELinux')) or field('SELinux') == 'other/unknown' else 'FAIL'
        return 'PASS'
    if line.startswith('RPM environment:'):
        return 'WARN' if field('command') != 'file' or field('RPM_CONFIGDIR-set') == 'yes' or field('root-macros') == 'yes' or field('verify-policy') in ('digest','none') or field('imported-keys') == '0' else 'INFO'
    if line.startswith('RPM file:'):
        return 'SKIP' if 'not supplied' in line else 'PASS' if field('readable') == 'yes' and 'file ' in line else 'FAIL'
    if line.startswith('Installation state:'):
        return 'PASS' if fresh or installed else 'WARN'
    if line.startswith('Package:'):
        if field('query-rc') == 'skipped': return 'SKIP' if fresh else 'INFO'
        if field('query-rc') != '0' or field('name') != 'splunk' or not field('version').startswith('10.') or field('arch') != 'x86_64' or field('exact-build-match') == 'no': return 'FAIL'
        return 'PASS' if field('installed-query-rc') == '0' or fresh else 'WARN'
    if line.startswith(('RPM long:', 'RPM -Kv:')):
        if field('rc') != '0' or field('installer-signature-match') != 'yes' or not re.search(r'(?:^|,)OK:[1-9]\d*', field('sig')): return 'FAIL'
        if re.search(r'NOKEY|NOTTRUSTED|NOT_OK|BAD|FAILED', field('sig')+','+field('digest')): return 'FAIL'
        return 'WARN' if flagged() or field('digest') == 'none' else 'PASS'
    if line.startswith('RPM verification:'): return 'SKIP'
    if line.startswith('Installer report:'): return 'SKIP'
    if line.startswith('Installer report ('): return 'WARN' if field('writable') == 'no' else 'INFO'
    if line.startswith('Saved signature:'):
        if 'absent' in line or 'skipped' in line or 'unreadable' in line: return 'SKIP' if fresh else 'WARN'
        return 'WARN' if field('empty') == 'yes' or flagged() or field('installer-signature-match') != 'yes' else 'INFO'
    if line.startswith(('Installer log:', 'Saved diagnostics:', 'Log ')):
        return 'WARN' if flagged() or (not fresh and ('unreadable' in line or 'skipped' in line)) else 'SKIP' if 'absent' in line else 'INFO'
    if line.startswith('SELinux policy version='):
        return 'WARN' if field('version') == 'unknown' or field('auditd') != 'active' or field('fapolicyd') == 'failed' else 'PASS'
    if line.startswith(('Port types:', 'Local port overrides:')): return 'WARN' if field('rc') != '0' else 'INFO'
    if line.startswith('Bind policy'): return 'WARN' if 'unavailable(' in line else 'INFO'
    if line.startswith('Permissive domains:'): return 'WARN' if field('rc') != '0' or field('count') != '0' else 'PASS'
    if line.startswith('Layout:'):
        options = field('mount-options').split(',')
        if 'ro' in options or 'noexec' in options or field('legacy-init') == 'yes': return 'FAIL'
        return 'WARN' if 'unknown' in options or 'nosuid' in options or (installed and field('splunk-account') == 'no') else 'PASS'
    if line.startswith('Preflight:'):
        disks = [field('free-install'), field('free-var-tmp')]
        if field('systemd') != 'yes' or field('missing-installer-tools') != 'none' or '<1GiB' in disks: return 'FAIL'
        return 'WARN' if any(d in ('unknown','1-4GiB') for d in disks) else 'PASS'
    if line.startswith('Files:'):
        if 'absent/unreadable' in line:
            if fresh: return 'SKIP'
            return 'FAIL' if installed and ('splunk=absent' in line or 'splunkd=absent' in line) else 'WARN'
        if 'symlink' in line or ' other ' in line or any(a != b or a == 'unknown' for a,b in re.findall(r'label=([^/\s]+)/expected=([^\s|]+)',line)): return 'WARN'
        return 'PASS' if installed else 'INFO'
    if line.startswith('Credential files'):
        if 'passwd=absent' in line and 'seed=absent' in line: return 'SKIP' if fresh else 'WARN'
        if 'symlink' in line or ' other ' in line or any(int(m,8)&0o007 for m in re.findall(r'mode=([0-7]{4})',line)): return 'WARN'
        return 'INFO'
    if line.startswith(('Web default:', 'Web local:')):
        if 'absent' in line: return 'SKIP' if fresh or line.startswith('Web local:') else 'WARN'
        if 'unreadable' in line or 'skipped' in line or field('port') == 'other/unknown': return 'WARN'
        if line.startswith('Web local:') and (field('port') == '8001' or field('enabled') in ('0','false','no')): return 'FAIL'
        return 'PASS' if field('port') == '8000' and field('enabled') not in ('0','false','no') else 'INFO'
    if line.startswith('Web app overrides:'): return 'WARN' if nonzero('relevant') else 'INFO'
    if line.startswith('Service discovery:'):
        if field('list-rc') != '0' or field('inspect-rc') != '0': return 'WARN'
        if field('candidates') == '0': return 'PASS' if fresh else 'WARN'
        return 'PASS' if field('candidates') == '1' else 'FAIL'
    if re.match(r'Service \d+ journal:',line): return 'WARN' if field('rc') != '0' or flagged() else 'INFO'
    if re.match(r'Service \d+:',line):
        if field('rc') != '0' or field('load') != 'loaded' or field('active') == 'failed' or field('native') != 'yes' or field('user') == 'root/default' or field('private-network') == 'yes' or nonzero('exit'): return 'FAIL'
        if field('active') != 'active' or field('enabled') != 'enabled' or field('domain') == 'unconfined_service_t' or field('families') != 'unset' or field('dropins') == 'yes': return 'WARN'
        return 'PASS'
    if line.startswith('Splunk processes:'):
        if 'none-visible' in line: return 'SKIP' if fresh else 'WARN'
        return 'WARN' if '/root:' in line or 'unconfined_service_t' in line or 'sysadm_t' in line else 'INFO'
    if line.startswith(('TCP 8000:', 'TCP 8001:')):
        if field('rc') != '0': return 'WARN'
        if line.startswith('TCP 8001:'): return 'WARN' if 'splunk:' in field('owners') else 'INFO'
        if 'other:' in field('owners'): return 'FAIL'
        if field('listeners') == '0': return 'PASS' if fresh else 'WARN'
        if 'unknown:' in field('owners') or 'splunk:' not in field('owners'): return 'WARN'
        return 'PASS'
    if line.startswith('Firewall:'): return 'INFO' if 'inactive/unavailable' in line else 'WARN' if field('query-errors') != '0' or field('runtime-explicit-8000') == '0' or field('permanent-explicit-8000') == '0' else 'PASS'
    if line.startswith('AVCs ('): return 'FAIL' if nonzero('related') else 'WARN' if 'unavailable(' in line else 'INFO'
    if line.startswith('  AVC '): return 'FAIL' if field('permissive') == '0' else 'WARN'
    if line.startswith('FANOTIFY:'): return 'WARN' if 'unavailable(' in line or nonzero('Splunk/RPM-related-lines') else 'INFO'
    if line.startswith('Collector stopped'): return 'FAIL'
    return 'INFO'

def emit(line):
    global phase
    if line.startswith('Installation state: '): phase = line.split(': ',1)[1]
    status = status_for(line, phase)
    text = '[{}] {}'.format(status, line)
    print('\033[' + colors[status] + 'm' + text + '\033[0m' if use_color else text)

def main():
    global splunk_uid
    rpm_path = os.path.realpath(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] else None
    uid = val('id', '-u', 'splunk')
    splunk_uid = int(uid) if uid.isdigit() else None
    print('SPLUNK DIAGNOSTIC v2 | sanitized | read-only | TCP 8000/8001')
    print('PASS=ready | FAIL=issue | WARN=review | INFO=context | SKIP=not checked/applicable')
    emit('Host: RHEL={} arch={} rpm={} SELinux={} caller-domain={} FIPS={} crypto={}'.format(
        version(val(RPM, '-q', '--qf', '%{VERSION}', 'redhat-release')),
        choose(val('uname', '-m'), 'x86_64 aarch64'), version(val(RPM, '-q', '--qf', '%{VERSION}', 'rpm')),
        choose(val('getenforce'), 'Enforcing Permissive Disabled'), context(val('id', '-Z')),
        choose(read_safe('/proc/sys/crypto/fips_enabled')[1].strip(), '0 1'),
        choose(val('update-crypto-policies', '--show'), 'DEFAULT FIPS FUTURE LEGACY DEFAULT:NO-SHA1 FIPS:OSPP')))
    db = val(RPM, '--eval', '%{_dbpath}')
    emit('RPM environment: db={} command={} RPM_CONFIGDIR-set={} root-macros={} verify-policy={} imported-keys={}'.format(
        choose(db, '/var/lib/rpm /usr/lib/sysimage/rpm'), choose(os.environ.get('SPLUNK_DIAG_RPM_KIND',''), 'file function alias builtin'),
        yn('RPM_CONFIGDIR' in os.environ),yn(os.path.isfile('/root/.rpmmacros')),
        choose(val(RPM, '--eval', '%{?_pkgverify_level}'), 'all signature digest none'),
        len(re.findall(r'^gpg-pubkey-[0-9a-f]+-', val(RPM, '-qa', 'gpg-pubkey*'), re.M|re.I))))
    emit('RPM file: ' + (metadata(rpm_path)+' readable='+yn(os.access(rpm_path,os.R_OK)) if rpm_path else 'not supplied'))
    qf = '%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}'
    rc, supplied = run(RPM, '-qp', '--qf', qf, rpm_path) if rpm_path else ('skipped','')
    irc, installed = run(RPM, '-q', '--qf', qf, 'splunk')
    state = 'RPM-installed' if irc == 0 else 'non-RPM/partial-files' if os.path.lexists(HOME) else 'pre-install/no-RPM-detected' if irc == 1 else 'RPM-query-unavailable'
    emit('Installation state: ' + state)
    parts = supplied.strip().split('|')
    package = 'splunk' if rc == 0 and len(parts) == 5 and parts[0] == 'splunk' else 'other/unreadable'
    installed_parts = installed.strip().split('|')
    emit('Package: query-rc={} name={} version={} arch={} installed-query-rc={} installed-version={} exact-build-match={}'.format(
        rc, package, version(parts[2]) if len(parts)==5 else 'unknown', choose(parts[4], 'x86_64 aarch64') if len(parts)==5 else 'unknown',
        irc, version(installed_parts[2]) if irc==0 and len(installed_parts)==5 else 'not-detected',
        yn(supplied==installed) if rc==0 and irc==0 else 'not-applicable'))
    # Reproduce the installer's exact invocation and the user's shorthand.
    if rpm_path and os.path.isfile(rpm_path) and os.access(rpm_path, os.R_OK):
        for label, args in [('RPM long', ('--checksig', '--verbose')), ('RPM -Kv', ('-Kv',))]:
            vrc, raw = run(RPM, *args, rpm_path, timeout=180)
            emit(label + ': ' + signature_summary(raw, vrc))
    else:
        emit('RPM verification: skipped (RPM not supplied or unreadable)')
    rd = report_dir(sys.argv[2] if len(sys.argv) > 2 else None)
    saved_diag = ''
    if rd:
        emit('Installer report (may be from an earlier run): ' + metadata(rd) + ' writable=' + yn(os.access(rd, os.W_OK)))
        status, sig = read_safe(os.path.join(rd, 'rpm-signature.txt'), root_only=True)
        emit('Saved signature: {} empty={} {} {}'.format(status, yn(not sig), signature_summary(sig), metadata(os.path.join(rd,'rpm-signature.txt'))))
        status, log = read_safe(os.path.join(rd, 'install.log'), root_only=True, tail=True)
        emit('Installer log: {} flags={} service-before={} service-after={}'.format(status, error_flags(log),
            yn(os.path.isfile(os.path.join(rd, 'service.before.txt'))), yn(os.path.isfile(os.path.join(rd, 'service.after.txt')))))
        status, saved_diag = read_safe(os.path.join(rd,'diagnostics.txt'), root_only=True, tail=True)
        emit('Saved diagnostics: {} flags={}'.format(status,error_flags(saved_diag)))
    else:
        emit('Installer report: not found/readable (optional explicit directory)')
    policy = val(RPM, '-q', '--qf', '%{VERSION}', 'selinux-policy-targeted')
    emit('SELinux policy version={} auditd={} fapolicyd={}'.format(version(policy),
          choose(val('systemctl','is-active','auditd.service'), 'active inactive failed activating deactivating unknown'),
          choose(val('systemctl','is-active','fapolicyd.service'), 'active inactive failed activating deactivating unknown')))
    for label, args in [('Port types', ('port','-l')), ('Local port overrides', ('port','-l','-C'))]:
        prc, ports = run('semanage', *args, timeout=30)
        mapped = {8000: [], 8001: []}
        for line in ports.splitlines():
            m = re.match(r'^(\w+_t)\s+tcp\s+([0-9,\s-]+)$', line)
            if not m: continue
            for lo, hi in re.findall(r'(\d+)(?:\s*-\s*(\d+))?', m.group(2)):
                a, b = int(lo), int(hi or lo)
                for port in mapped:
                    if a <= port <= b: mapped[port].append((b-a, typ(m.group(1))))
        emit('{}: rc={} 8000={} 8001={}'.format(label, prc, *[','.join(t for _,t in sorted(set(mapped[p]))[:4]) or 'none-reported' for p in (8000,8001)]))
    # Inspect allow rules; presence is not proof that a conditional rule is enabled.
    pairs = [('sysadm_t','soundd_port_t'),('sysadm_t','unreserved_port_t'),('unconfined_service_t','soundd_port_t')]
    rules=[]
    for domain, port_type in pairs:
        rr, rule = run('sesearch','-A','-s',domain,'-t',port_type,'-c','tcp_socket','-p','name_bind',timeout=15)
        rules.append(('{}->{}:{} rules'.format(domain,port_type,len(re.findall(r'^\s*allow\s',rule,re.M))) if rr==0 else '{}->{}:unavailable({})'.format(domain,port_type,rr)))
    emit('Bind policy (rule presence only): ' + '; '.join(rules))
    prc, permissive = run('semanage','permissive','-l', timeout=30)
    types = [typ(x) for x in re.findall(r'^\s*([\w]+_t)\s*$', permissive, re.M)]
    emit('Permissive domains: rc={} count={} types={}'.format(prc,len(types),','.join(types[:5]) or 'none-reported'))
    mount_rc, mount_raw = run('findmnt','-n','-o','OPTIONS','-T',HOME if os.path.isdir(HOME) else '/opt')
    mount = mount_raw.strip().split(',')
    emit('Layout: splunk-account={} mount-options={} legacy-init={}'.format(yn(splunk_uid is not None),
          (','.join(x for x in ('ro','noexec','nosuid','nodev') if x in mount) or 'none-of-interest') if mount_rc==0 else 'unknown',yn(os.path.lexists('/etc/init.d/splunk'))))
    tools = ('rpm','dnf','systemctl','journalctl','getenforce','restorecon','matchpathcon','ss','ps','pgrep','readlink','findmnt','flock','getent','groupadd','useradd','id','stat','find','chown','chmod','install','mktemp','cp','mv','rm','awk','grep','sort','sed','date','uname','timeout','sleep','sha256sum','openssl')
    missing = [tool for tool in tools if not shutil.which(tool)]
    def disk_band(path):
        try:
            b=shutil.disk_usage(path).free//(1024**3)
            return '<1GiB' if b<1 else '1-4GiB' if b<5 else '5-19GiB' if b<20 else '20+GiB'
        except OSError: return 'unknown'
    emit('Preflight: systemd={} missing-installer-tools={} free-install={} free-var-tmp={}'.format(yn(os.path.isdir('/run/systemd/system')),','.join(missing) or 'none',disk_band(HOME if os.path.isdir(HOME) else '/opt'),disk_band('/var/tmp')))
    for names in ((('home',HOME),('local',HOME+'/etc/system/local')),(('splunk',HOME+'/bin/splunk'),('splunkd',HOME+'/bin/splunkd'))):
        emit('Files: ' + ' | '.join('{}={}'.format(name,metadata(path)) for name,path in names))
    emit('Credential files (metadata only): passwd={} seed={}'.format(
        metadata(HOME+'/etc/passwd'),metadata(HOME+'/etc/system/local/user-seed.conf')))
    for layer in ('default','local'):
        status, config = settings(HOME+'/etc/system/'+layer+'/web.conf')
        emit('Web {}: {} port={} enabled={} TLS={}'.format(layer,status,*[config.get(k,'unset') for k in ('httpport','startwebserver','enableSplunkWebSSL')]))
    app_configs = glob.glob(HOME+'/etc/apps/*/local/web.conf')+glob.glob(HOME+'/etc/apps/*/default/web.conf')
    app_settings = [settings(p)[1] for p in app_configs[:500]]
    emit('Web app overrides: files={} relevant={} (no app names)'.format(len(app_configs),sum(bool(c) for c in app_settings)))
    # Find custom service names without ever displaying unit command lines or names.
    urc, unit_list = run('systemctl','list-unit-files','--type=service','--no-legend','--no-pager')
    units = [x.split()[0] for x in unit_list.splitlines() if x.split() and x.split()[0].endswith('.service') and '@.service' not in x.split()[0]]
    discovery = 0
    found = []
    if units:
        discovery, all_props = run('systemctl','show','-p','Id','-p','ExecStart','--',*units,timeout=30)
        for block in re.split(r'\n\s*\n', all_props):
            props = dict(l.split('=',1) for l in block.splitlines() if '=' in l)
            if HOME+'/bin/' in props.get('ExecStart','') and props.get('Id'): found.append(props['Id'])
    found = list(dict.fromkeys(found+[u for u in units if u.lower() in ('splunkd.service','splunk.service')]))
    emit('Service discovery: list-rc={} inspect-rc={} candidates={}'.format(urc,discovery,len(found)))
    for i, unit in enumerate(found[:3],1):
        p, rc = properties(unit, ['LoadState','ActiveState','SubState','UnitFileState','Result','ExecMainStatus','User','Group','ExecStart','SELinuxContext','MainPID','DropInPaths','PrivateNetwork','RestrictAddressFamilies'])
        identity = 'root/default' if p.get('User','') in ('','root','0') else 'splunk' if p.get('User')=='splunk' else 'other-nonroot'
        domain = context(val('ps','-p',p['MainPID'],'-o','label=')) if re.fullmatch(r'[1-9][0-9]*',p.get('MainPID','')) else 'not-running'
        families = p.get('RestrictAddressFamilies','')
        family = 'unset' if not families else 'INET-mentioned' if re.search(r'\bAF_INET6?\b',families) else 'INET-not-mentioned'
        emit('Service {}: rc={} load={} active={} enabled={} result={} exit={} user={} native={} domain={} explicit-context={} dropins={} private-network={} families={}'.format(
            i,rc,choose(p.get('LoadState',''),'loaded not-found masked error bad-setting'),choose(p.get('ActiveState',''),'active inactive failed activating deactivating reloading'),
            choose(p.get('UnitFileState',''),'enabled disabled static masked indirect generated enabled-runtime'),choose(p.get('Result',''),'success exit-code signal timeout core-dump resources start-limit-hit protocol watchdog'),number(p.get('ExecMainStatus','')),
            identity,yn(HOME+'/bin/splunk _internal_launch_under_systemd' in p.get('ExecStart','')),domain,context(p.get('SELinuxContext','')),yn(bool(p.get('DropInPaths'))),choose(p.get('PrivateNetwork',''),'yes no'),family))
        jrc,journal=run('journalctl','-u',unit,'-n','60','--no-pager','-o','cat')
        emit('Service {} journal: rc={} flags={}'.format(i,jrc,error_flags(journal)))
    ps = val('ps','-eo','label,uid,comm','--no-headers')
    proc = collections.Counter()
    for l in ps.splitlines():
        p=l.split()
        if len(p)==3 and p[2].lower().startswith('splunk') and p[1].isdigit(): proc[(context(p[0]),owner(int(p[1])))] += 1
    emit('Splunk processes: '+(','.join('{}/{}:{}'.format(a,b,n) for (a,b),n in proc.most_common(4)) or 'none-visible'))
    for port in (8000,8001):
        src,sockets=run('ss','-H','-ltnp','sport = :'+str(port))
        pids=set(re.findall(r'pid=([0-9]+)',sockets))
        owners=collections.Counter()
        for pid in pids:
            try: exe=os.readlink('/proc/'+pid+'/exe'); owners['splunk' if exe.startswith(HOME+'/') else 'other']+=1
            except OSError: owners['unknown']+=1
        emit('TCP {}: rc={} listeners={} owners={}'.format(port,src,len(sockets.splitlines()) if src==0 else 'unknown',','.join('{}:{}'.format(k,v) for k,v in sorted(owners.items())) or 'none-visible'))
    fwrc, fw = run('firewall-cmd','--state')
    if fwrc==0 and fw.strip()=='running':
        zrc,zones=run('firewall-cmd','--get-active-zones')
        zones=[x.strip() for x in zones.splitlines() if re.fullmatch(r'[A-Za-z0-9_-]+',x)] if zrc==0 else []
        if zrc==0 and not zones:
            default=val('firewall-cmd','--get-default-zone')
            if re.fullmatch(r'[A-Za-z0-9_-]+',default): zones=[default]
        runtime=permanent=unknown=0
        for zone in zones[:20]:
            a,_=run('firewall-cmd','--zone='+zone,'--query-port=8000/tcp')
            b,_=run('firewall-cmd','--permanent','--zone='+zone,'--query-port=8000/tcp')
            runtime+=a==0; permanent+=b==0; unknown+=a not in (0,1) or b not in (0,1)
        emit('Firewall: running zones={} runtime-explicit-8000={} permanent-explicit-8000={} query-errors={}'.format(len(zones),runtime,permanent,unknown))
    else: emit('Firewall: inactive/unavailable rc={}'.format(fwrc))
    # Parse raw AVC fields locally; do not emit audit event IDs, paths, names,
    # IP addresses, role/user fields, command lines or original message text.
    arc,audit=run('ausearch','-m','AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR','-ts','yesterday',timeout=35)
    avcs=collections.Counter()
    # Preserve captured evidence from an installer run older than the live
    # audit window, deduplicating identical lines when both sources contain it.
    for l in dict.fromkeys(audit.splitlines()+saved_diag.splitlines()):
        if 'avc:' not in l.lower() or 'denied' not in l.lower(): continue
        port=re.search(r'\b(?:src|dest|lport)=(8000|8001)\b',l)
        splunk=bool(re.search(r'\bcomm="?splunk\w*\b|/opt/splunk/',l,re.I))
        rpm_related=bool(re.search(r'\bcomm="?rpm(?:keys)?\b|/usr/bin/rpm\b|rpm-signature\.txt',l,re.I))
        if not (splunk or rpm_related or port): continue
        s=re.search(r'\bscontext=([^\s]+)',l); t=re.search(r'\btcontext=([^\s]+)',l)
        perm=re.search(r'denied\s*\{([^}]+)\}',l,re.I); cls=re.search(r'\btclass=(\w+)',l); mode=re.search(r'\bpermissive=([01])\b',l)
        allowed='name_bind name_connect bind listen accept connect open read write getattr execute execute_no_trans entrypoint search create add_name remove_name setattr map ioctl append lock use transition'.split()
        perms=','.join(p for p in (perm.group(1).split() if perm else []) if p in allowed) or 'other/unknown'
        avcs[('splunk' if splunk else 'rpm/report' if rpm_related else 'port-only',perms,context(s.group(1) if s else ''),context(t.group(1) if t else ''),choose(cls.group(1) if cls else '', 'tcp_socket udp_socket file dir process sock_file capability filesystem lnk_file fd'),port.group(1) if port else 'not-reported',mode.group(1) if mode else 'unknown')]+=1
    emit('AVCs (since yesterday + saved report): {} related={} distinct={} shown={}'.format(audit_status(arc,audit),sum(avcs.values()),len(avcs),min(len(avcs),5)))
    for (scope,perm,s,t,cls,port,mode),count in avcs.most_common(5):
        emit('  AVC {}: {} {} -> {} class={} port={} permissive={} count={}'.format(scope,perm,s,t,cls,port,mode,count))
    frc,fan=run('ausearch','-m','FANOTIFY','-ts','yesterday',timeout=35)
    emit('FANOTIFY: {} Splunk/RPM-related-lines={}'.format(audit_status(frc,fan),sum(bool(re.search(r'/opt/splunk/|\bcomm="?splunk|/usr/bin/rpm\b',l,re.I)) for l in fan.splitlines())))
    for name in ('splunkd.log','web_service.log'):
        status,log=read_safe(HOME+'/var/log/splunk/'+name,tail=True)
        emit('Log {}: {} flags={}'.format(name,status,error_flags(log)))
    print('END | No raw logs/configs, credentials, hostnames, addresses or personal account names emitted.')

if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt):
        # Do not print exception text/tracebacks: they can expose paths or data.
        emit('Collector stopped unexpectedly; partial sanitized output above.')
        sys.exit(1)
PY
