# Splunk Enterprise on RHEL 8: installation function

## Purpose

The accompanying `install_splunk_rpm.sh` defines one public Bash function,
`install_splunk_rpm`. It installs a local Splunk Enterprise 10.x RPM into
`/opt/splunk`, prepares initial credentials, configures Splunk Web on TCP 8000,
creates or reuses a native systemd service, and verifies the resulting listener.

It targets **RHEL 8 on x86_64 with SELinux already enforcing**, including the
RHEL 8.10 installation discussed here. It does not access or modify your server
until you run it there.

The supplied RPM's actual metadata controls the version installed. The function
reports that metadata and does not assume that a documentation version string
such as `10.6.0.5` exactly equals the RPM's VERSION field.

## The specific correction to the photographed function

The old function starts Splunk with `sudo -u splunk ... start` before generating
the native service. The captured denial showed that this prerequisite check
ran in `sysadm_t` and could not bind TCP 8000, labeled `soundd_port_t`.

The new order is:

1. Inspect the package, host, existing accounts, services, and listeners.
2. Install the verified RPM if that exact build is not already installed.
3. Correct scoped ownership and restore the configured SELinux file labels.
4. Prepare `web.conf` and initial credentials.
5. Generate the native service and accept the license using `enable boot-start`.
6. Perform the first daemon start with `systemctl start`.
7. Check the service account, service cgroup, listener ownership, and stability.

There is no preliminary `splunk start`. Creating the service does not by itself
create a dedicated SELinux policy for Splunk; the loaded policy determines the
resulting process domain.

## Run it

Copy the Bash file and the vendor RPM to the server using your normal approved
transfer process. Use the exact RPM path rather than a wildcard matching
multiple files.

### As a standalone installer

```bash
sudo bash ./install_splunk_rpm.sh /root/rpms/splunk-your-version-x86_64.rpm
```

### From your existing root-run installation script

```bash
source /path/to/install_splunk_rpm.sh
install_splunk_rpm "$rpm_path" || exit 1
```

Set `rpm_path` to the variable containing your RPM filename. Replace your old
RPM-install/start sequence with this call; do not keep the old preliminary
`sudo -u splunk ... start` invocation.

You may also paste the complete function definition into your existing script.
The function uses a subshell so its options, traps, and helper functions do not
alter the calling shell. Explicit failure checks work when it is called inside
`if`, `&&`, or `||` constructs. Inherited tracing, automatic variable exporting,
and noclobber are disabled only inside the function; credential variables have
their export attributes cleared as well.

## Initial credentials

The function uses the first applicable case:

- **`/opt/splunk/etc/passwd` exists:** preserves existing credentials. An empty
  or invalid file is reported for review rather than reset.
- **An existing `user-seed.conf` is present:** preserves its contents and makes
  it readable only by its intended owner. This supports the credential-setup
  step in your existing script.
- **Neither exists:** prompts twice for the initial administrator password, or
  reads a protected password file if explicitly supplied.

The default initial administrator username is `admin`. An existing account's
username/password is not changed by setting `SPLUNK_ADMIN_USER` on a retry.

For unattended setup, provide an existing seed file or set
`SPLUNK_ADMIN_PASSWORD_FILE` to an absolute path to a root-owned, non-symlink
file with mode `0600` or `0400`, containing exactly one password line. Provision
that file through your existing credential-management process. The installer
does not delete this caller-owned input file.

```bash
sudo env SPLUNK_ADMIN_USER=admin \
  SPLUNK_ADMIN_PASSWORD_FILE=/root/secure/splunk-admin-password \
  bash ./install_splunk_rpm.sh /root/rpms/splunk-your-version-x86_64.rpm
```

No plaintext password is passed as an argument or exported in the environment.
The new seed contains a SHA512-crypt hash produced through OpenSSL's stdin
interface. Splunk documents this hash format and supports `HASHED_PASSWORD`;
the use of OpenSSL for the standard format is an implementation choice, not a
claim of vendor certification. An existing vendor-generated seed bypasses this
hash-generation path.

Only a seed created by this invocation and still matching its recorded contents
is removed after successful initialization. A failed run retains its protected
seed for retry. Existing seed files are not explicitly removed by the function;
Splunk itself can consume/remove a seed during initialization.

## Configuration options

| Environment variable | Default and behavior |
| --- | --- |
| `SPLUNK_OS_USER` | Detect the existing native service's `User`, then the launch configuration or non-root binary owner; otherwise use `splunk`. |
| `SPLUNK_OS_GROUP` | Existing unit group or selected user's primary group; for a new account, use its name. |
| `SPLUNK_ADMIN_USER` | `admin`, only when creating the initial seed. |
| `SPLUNK_ADMIN_PASSWORD_FILE` | Unset; use an existing seed or secure terminal prompt. |
| `SPLUNK_FIREWALL_ZONE` | Unset; preserve the firewall. Supply the intended zone to open 8000/TCP there. |
| `SPLUNK_ALLOW_REPOS` | `0`; install from the local RPM with repositories disabled for that DNF invocation. Set `1` to allow the host's configured repositories. |
| `SPLUNK_START_TIMEOUT` | `180` seconds for each bounded start/readiness phase; allowed range 15–1800. |

Example with an explicitly selected account and firewall zone:

```bash
sudo env SPLUNK_OS_USER=splunk SPLUNK_OS_GROUP=splunk \
  SPLUNK_FIREWALL_ZONE=internal \
  bash ./install_splunk_rpm.sh /root/rpms/splunk-your-version-x86_64.rpm
```

Use the zone that actually governs the intended interface or source network.
`internal` is an example, not a recommendation to change your zone assignment.
You can inspect current assignments with:

```bash
sudo firewall-cmd --get-active-zones
```

The function adds both runtime and permanent rules to the supplied zone without
reloading unrelated firewall configuration. It does not start an inactive
firewall, open Splunk management/ingestion ports, or verify upstream network
firewalls. In your case, where 8000 is already allowed, omit the zone option.

## Package verification and offline operation

The RPM must have package name `splunk`, version `10.x`, and architecture
`x86_64`. The function verifies a trusted RPM signature and payload digests,
and also enables DNF's local-package signature check. Install your organization's
approved Splunk signing key before running it. A missing key or invalid
signature is reported, not bypassed.

Offline mode is the default. Dependencies must already be installed. If your
approved repositories are reachable, set `SPLUNK_ALLOW_REPOS=1` to let DNF resolve
dependencies normally. The function checks required commands and reports a
missing one; it does not silently download unrelated troubleshooting software.

It uses ordinary RHEL packages: rpm, dnf, systemd, policycoreutils, iproute,
procps-ng, util-linux, coreutils, shadow-utils, findutils, gawk, grep, sed,
glibc utilities, and openssl. Audit tools are optional for diagnostic collection.

## What is changed

- Install the supplied signed RPM when Enterprise is not already RPM-installed.
- Create a dedicated system account/group if missing. Existing account identity,
  login mappings, shell, and group memberships are preserved.
- Set installation ownership to the selected account when files currently belong
  to root or that same account. Files belonging to another account cause a stop.
  Recursive traversal does not follow symlinks or cross into mounted subtrees.
- Apply `restorecon` recursively using configured file-context rules, including
  existing local overrides, without crossing into mounted subtrees. Separate
  data mounts keep their current labels and may require their own reviewed setup.
- Back up an existing local `web.conf`, then atomically set `httpport = 8000` and
  `startwebserver = 1`. Preserve other settings, including TLS and bind addresses;
  normalize Windows CRLF line endings if encountered.
- Create or reuse an appropriate native systemd service and enable it after
  successful startup. A matching active service is stopped during setup.
- Refresh the RPM-backed fapolicyd trust database if that service is active.
- Optionally open 8000/TCP in the explicit firewalld zone.

## What requires an actual policy/configuration decision

An unknown server can contain intentional restrictions. The function reports
such conditions with a nonzero exit rather than guessing their intended policy.
Examples include a conflicting port owner, custom or duplicate startup units,
a masked unit, an account migration, symlinked configuration paths, a noexec
mount, a different installed Splunk version, missing offline dependencies,
custom SELinux denials, and fapolicyd rules that still reject execution after
the RPM trust refresh.

It does not disable SELinux/fapolicyd/firewalld, make domains permissive, change
administrator login mappings, relabel port 8000, label the whole installation
`bin_t`, generate `audit2allow` modules, remount filesystems, kill unrelated
listeners, or uninstall/reinstall an existing deployment to force success.

These boundaries matter for the reported AVC: granting `sysadm_t` access to
`soundd_port_t` would grant a permission to the administrator domain, rather
than correcting the service's startup path. A native start can still expose a
separate executable-label or application-policy problem; that needs its actual
denial and expected domain.

## Verification, retries, and failure reports

Success requires a stable active service, the configured non-root runtime UID,
a TCP 8000 listener belonging to that service's cgroup over repeated checks,
initialized local credentials, and SELinux still enforcing. The process context
is printed. `unconfined_service_t` indicates broad service access; it is not a
dedicated restrictive Splunk policy.

This confirms local service/listener startup. It does not prove browser login,
certificate trust, or connectivity from another computer. Existing HTTPS/bind
settings are deliberately preserved; use the configured scheme and address
when opening the browser.

Each run creates a private mode-0700 report directory similar to:

```text
/var/tmp/splunk-rpm-setup.ABCDEFGH/
```

It contains the operation log, signature-verification output, configuration
backups, and effective service definitions. Failure also produces a bounded
diagnostics file with service status, service journal, process/file contexts,
port ownership, and recent SELinux/fapolicyd audit messages where available.
These are operational logs; review them before sharing externally.

If a startup attempt fails, the function stops that attempted service to prevent
a restart loop. It retains package/configuration changes for diagnosis and
retry; it does not implement a transactional rollback. An already running
Splunk service can therefore be left stopped after a failed reconfiguration.
An unmanaged manually started instance must be stopped before retrying.

Re-running the exact same RPM build skips package installation and continues
configuration. Upgrades/downgrades, non-RPM migrations, and custom-service
migrations are separate operations. Each retry may restart the matching service.

### Finish the earlier SELinux logging diagnostic

The earlier `semodule -DB` diagnostic disabled `dontaudit` suppression so that
normally hidden denials became visible. After collecting any needed failure
report, restore normal audit suppression with:

```bash
sudo semodule -B
```

This restores normal policy logging behavior; it does not switch SELinux out
of enforcing. The installer does not change this system-wide diagnostic setting.

## Validation of the supplied code

The script passes Bash syntax validation and 18 isolated checks: 12 helper and
preflight tests, plus six complete mocked flows. These cover failure propagation,
package rejection, native-unit discovery, configuration preservation, fresh and
same-version setup, credential handling, and inherited shell options. Review and
mock event logs confirm service generation precedes the first systemd start,
with no preliminary CLI daemon start.

It has not been run against your server or a real Splunk 10.6 RPM on RHEL 8 here.
The mocks do not install RPMs or modify real accounts, services, or SELinux
settings. A first deployment should be treated as a real installation test,
with the generated diagnostics available if it stops.

## Primary references

- [Splunk 10.6: native systemd setup](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/start-splunk-enterprise-and-perform-initial-tasks/run-splunk-enterprise-as-a-systemd-service)
- [Splunk's Ansible service-generation command](https://github.com/splunk/splunk-ansible/blob/develop/roles/splunk_common/tasks/enable_service.yml)
- [Splunk 10.6: secure installation and package verification](https://help.splunk.com/en/splunk-enterprise/get-started/install-and-upgrade/10.6/secure-your-splunk-enterprise-installation/install-splunk-enterprise-securely)
- [Splunk: user-seed.conf specification](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.6/configuration-file-reference/10.6.0-configuration-file-reference/user-seed.conf)
- [Splunk: secure administrator credentials](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.6/install-splunk-enterprise-securely/create-secure-administrator-credentials)
- [restorecon manual](https://man7.org/linux/man-pages/man8/restorecon.8.html)
- [RHEL 8: SELinux troubleshooting](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/using_selinux/troubleshooting-problems-related-to-selinux_using-selinux)
- [RHEL 8: fapolicyd](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening)
- [firewall-cmd manual](https://firewalld.org/documentation/man-pages/firewall-cmd.html)
- [OpenSSL 1.1.1: passwd](https://docs.openssl.org/1.1.1/man1/passwd/)
- [DNF configuration and localpkg_gpgcheck](https://dnf.readthedocs.io/en/latest/conf_ref.html)
