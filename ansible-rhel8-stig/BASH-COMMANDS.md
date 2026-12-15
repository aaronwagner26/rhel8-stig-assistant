# RHEL 8 STIG Bash commands

Copy [rhel8-stig-bash.sh](rhel8-stig-bash.sh) to the RHEL 8 host and run the commands from that directory. The script uses Bash, the host's platform Python, and the system tools for the selected finding. It runs locally with `sudo` and uses the RHEL 8 STIG V2R9 checks. [RHEL 8 STIG V2R9](https://cyber.trackr.live/stig/Red_Hat_Enterprise_Linux_8/2/9)

Run **Check and preview** first and repeat it after applying a fix. Checks are read-only. `PASS` is green, `FAILED` is red, and piped or redirected output is plain text. `--color always` forces terminal color codes and `--color never` suppresses them. Exit status `0` means the reported conditions passed, `1` means a condition failed or still needs action, and `2` means the command could not start. A staged boot or audit change can still report `FAILED` until it takes effect. The commands leave reboot timing to the operator.

The `--approve` flag confirms that you reviewed the preview and have recovery access where the change affects login, boot, or devices. Changed configuration gets a backup where the operation supports one. The fix reports the path. Filesystem changes record the previous UID, GID, mode, device, and inode in a private JSON Lines file under `/var/lib/rhel8-stig` by default. Keep ownership and quarantine input files root-owned and protected from group or public writes.

## V-230327 · Valid group owner for local files and directories

The basic check shows paths whose numeric group no longer resolves. To repair ownership, use a JSON file mapping each reviewed absolute path to its correct group. For example, `{"/srv/example/data": "appgroup"}`. Use the same reviewed map in the preview and fix.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230327
```

```bash
sudo bash ./rhel8-stig-bash.sh check V-230327 --repairs /root/stig-group-repairs.json
```

**Fix by assigning the correct groups**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230327 --repairs /root/stig-group-repairs.json --approve
```

## V-230326 · Valid owner for local files and directories

The basic check shows paths whose numeric owner no longer resolves. The repair map uses the same JSON format with the correct user for each path, for example `{"/srv/example/data": "appuser"}`. Restore identity service access first if the displayed IDs belong to accounts you expect to resolve through FreeIPA or another identity source.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230326
```

```bash
sudo bash ./rhel8-stig-bash.sh check V-230326 --repairs /root/stig-owner-repairs.json
```

**Fix by assigning the correct owners**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230326 --repairs /root/stig-owner-repairs.json --approve
```

### Preview and quarantine reviewed paths for V-230326 or V-230327

Use a JSON array of exact absolute paths, for example `["/srv/example/old-file", "/srv/example/empty-old-directory"]`. Point `--quarantine-dir` to an existing root-owned mode `0700` directory on the same filesystem as the selected paths. Eligible items are regular single-link files and empty directories under root-controlled parent directories. The preview enumerates the paths eligible to move and flags paths that require review. Use the same list and destination for the fix. The command moves approved items and records the original path, destination, and metadata. Use an ownership map for directories that still contain files.

**V-230327 check exact moves and fix**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230327 --quarantine-list /root/stig-ungrouped.json --quarantine-dir /srv/stig-quarantine
```

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230327 --quarantine-list /root/stig-ungrouped.json --quarantine-dir /srv/stig-quarantine --approve
```

**V-230326 check exact moves and fix**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230326 --quarantine-list /root/stig-unowned.json --quarantine-dir /srv/stig-quarantine
```

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230326 --quarantine-list /root/stig-unowned.json --quarantine-dir /srv/stig-quarantine --approve
```

## V-230243 · Sticky bit on public directories

Lists world-writable directories that need the sticky bit. The fix adds that bit while preserving the remaining mode bits.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230243
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230243 --approve
```

## V-288831 · Audit execution of useradd

Checks the persistent source, compiled policy, and running kernel for the `useradd` execution rule. Loading audit policy through `augenrules` activates the assembled site policy. Review any pending audit edits before approval. If the policy is immutable, schedule a reboot and rerun the check.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-288831
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-288831 --approve
```

## V-274877 · Audit privileged cron changes

Checks persistent and active audit watches for `/var/spool/cron` and `/etc/cron.d`. The fix adds missing watches. If the audit policy is immutable, schedule a reboot and rerun the check. If your local policy requires execution evidence for scripts outside these directories, review those paths separately.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-274877
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-274877 --approve
```

## V-244533 · pam_faillock in system-auth

Appears in the live PAM stack when the active authselect profile supports `with-faillock`. Authselect can update both PAM stacks in one operation. Keep a recovery session available and test a fresh login after the change.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-244533
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-244533 --approve
```

## V-244534 · pam_faillock in password-auth

Uses the same authselect feature. Run the separate check to verify the password-auth stack. The benchmark treats this finding as inapplicable on RHEL 8.0 and 8.1.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-244534
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-244534 --approve
```

## V-230279 · Clear freed kernel memory

Checks startup parameters and the running kernel for `init_on_free=1`. The fix stages the setting in supported Boot Loader Specification configurations. Schedule a reboot if the running kernel still reports it missing.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230279
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230279 --approve
```

## V-244528 · Disable unapproved SSH GSSAPI authentication

Checks the explicit `GSSAPIAuthentication no` directive and the effective SSH server configuration. The fix validates SSH configuration before reloading the service. If FreeIPA or Kerberos users rely on SSH GSSAPI or the host has a documented exception, review the preview with the service owner before approving. Keep the existing session open and test a new connection.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-244528
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-244528 --approve
```

## V-244531 · Restrict permissions on interactive home directory contents

Shows visible files and directories with permissions beyond `0750`. The fix removes excess bits and keeps stricter modes. The preview calls out contents on unapproved or separately mounted storage that need review.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-244531
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-244531 --approve
```

## V-230503 · Disable USB mass storage

Checks the persistent module blacklist and install override, loaded USB storage modules, and boot images. Review USB boot, mounted storage, pass-through devices, and recovery access before approving. Use the optional rebuild flag in both commands when you want the preview and fix to include installed initramfs images.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230503
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230503 --approve
```

**Preview and fix with initramfs rebuild**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230503 --usb-rebuild-initramfs
```

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230503 --usb-rebuild-initramfs --approve
```

## V-230319 · Approved group ownership for world-writable directories

The benchmark's numeric check flags world-writable directories with a GID of 1000 or higher. Supply a JSON path-to-group map assigning a resolving system group below 1000. `--approved-group` annotates an existing site-approved group that still needs evidence under the numeric check. Use the same repair map in check and fix mode.

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230319
```

```bash
sudo bash ./rhel8-stig-bash.sh check V-230319 --repairs /root/stig-public-groups.json
```

**Fix**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230319 --repairs /root/stig-public-groups.json --approve
```

## V-230524 · Block unauthorized USB peripherals with USBGuard

Checks USBGuard service and policy state. The fix requires USBGuard and its offline rule parser to be installed from an approved repository. Put a reviewed allowlist in a local file and verify out-of-band access. Include required keyboards, consoles, and passed-through devices in the review. You can use `sudo usbguard generate-policy` to see a candidate policy for the devices currently attached. [Red Hat USBGuard documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/protecting-systems-against-intrusive-usb-devices_security-hardening)

**Check and preview**

```bash
sudo bash ./rhel8-stig-bash.sh check V-230524
```

```bash
sudo bash ./rhel8-stig-bash.sh check V-230524 --usbguard-policy-file /root/usbguard-approved.rules
```

**Fix with the approved policy**

```bash
sudo bash ./rhel8-stig-bash.sh fix V-230524 --usbguard-policy-file /root/usbguard-approved.rules --approve
```
