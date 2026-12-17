# Selected RHEL 8 STIG findings

76 selected findings, with 14 CAT I, 54 CAT II, and eight CAT III. The tables use short descriptions verified against RHEL 8 STIG V2R9. Defaults are the values in [switches.yml](switches.yml). A configured or staged result still needs the applicable check and scanner evidence. [DISA benchmark catalog entry](https://ncp.nist.gov/checklist/revision/4942) · [RHEL 8 STIG V2R9 controls](https://cyber.trackr.live/stig/Red_Hat_Enterprise_Linux_8/2/9)

## CAT I

| STIG ID | Finding | Default | What the playbook does or what you need |
| --- | --- | --- | --- |
| V-230224 | Disk Encryption for Data at Rest | Off | Reports a manual item. Document LUKS coverage and approved hypervisor, array, or data-level encryption. Schedule migration and test recovery for uncovered partitions. |
| V-244541 | Reject null passwords in password-auth | Off | Uses the active authselect profile's supported `without-nullok` feature. Enable together with V-268322 to permit changing both stacks. |
| V-268322 | Reject null passwords in system-auth | Off | Uses the same authselect feature. Review custom templates when the feature is absent or ineffective. |
| V-230251 | Restrict SSH server MACs | Off | Inspects the server policy and effective settings. May apply the vendor FIPS crypto policy after review. Check independent SSH access. |
| V-230252 | Restrict SSH server ciphers | Off | Same system-wide policy operation. Verify allowed server algorithms with the site's actual SSH paths. |
| V-230264 | Verify signatures of packages from repositories | Off | Sets `gpgcheck=1` in the reviewed local `stig_repo_files`. Verify the authorized signing keys and manage generated repos at their source. |
| V-272482 | Restrict SSH client MACs | Off | Checks the client policy and system defaults for the inventory target. May apply the vendor FIPS crypto policy. Verify host- and user-specific overrides. |
| V-272483 | Restrict SSH client ciphers | Off | Same system-wide policy operation. Check dependent outbound SSH connections and client overrides. |
| V-288829 | Use approved OpenSSL cryptography | Off | Checks the system crypto policy integration and restores its include when the vendor configuration structure supports it. Restart consumers or reboot as indicated. |
| V-230329 | Disable unattended graphical logon | Off | Turns off GDM automatic login and any configured timed login. If GDM is running, apply at the next start. Review alternate display managers separately. |
| V-230530 | Disable the graphical Ctrl-Alt-Delete binding | On | Applies a persistent, locked dconf binding for supported x86 GNOME hosts. Checks for a conflicting profile or later setting. Verify from a new desktop session. |
| V-230223 | Use the systemwide FIPS cryptographic policy | Off | Checks the active policy, hash algorithms, and minimum RSA key size. Requires `stig_system_crypto_change_reviewed` for a policy change when this control is selected. Review compatibility and verify after restart. |
| V-230234 | Require UEFI GRUB maintenance authentication | Off | Checks the active UEFI GRUB password file. With console recovery reviewed and a Vault-provided password, stages and validates the vendor-generated PBKDF2 file before installing it. Verify at the boot console. |
| V-288830 | Make sshd inherit the systemwide crypto policy | Off | Restores vendor inheritance when an editable SSH-only override is found. Checks the systemd unit and effective sshd settings. Review the restart and retain console access. |

Selecting any of the four SSH algorithm switches can change the host's **system-wide crypto policy** when the selected control fails. Review SSH, TLS and other affected consumers. The task preserves an existing custom policy for review and verifies the selected SSH defaults. Applying a vendor crypto policy is distinct from enabling kernel FIPS mode or establishing FIPS validation. [Red Hat security hardening guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html-single/security_hardening/index)

## CAT II

| STIG ID | Finding | Default | What the playbook does or what you need |
| --- | --- | --- | --- |
| V-230233 | Set sufficient shadow password hashing rounds | On | Sets the shadow minimum to at least 100,000 in `login.defs`, preserving a stronger valid minimum. Existing password hashes retain their original rounds until changed. |
| V-230279 | Clear freed memory | Off | Sets `init_on_free=1` for BLS kernel entries and in `/etc/default/grub`. Reboot and verify `/proc/cmdline`. Review non-BLS boot layouts manually. |
| V-230301 | Apply nodev to non-root local partitions | Off | Reviews mounted local filesystems and edits only the entries in `stig_nodev_mounts`. Verify required device access first. Apply during the next reboot or a reviewed remount. |
| V-230479 | Offload audit records | Off | With a collector, a TCP port, and explicit protected plaintext approval, forwards the audit file using rsyslog. An existing approved encrypted pipeline can satisfy the requirement. Verify a matching event at the collector and retain evidence. |
| V-230503 | Disable USB mass storage | Off | Blocks the module persistently and inspects active storage dependencies. Reviewed initramfs rebuild is separately gated. Verify boot and any rescue or custom images. |
| V-244546 | Enforce an application allowlist with final deny-all | Off | Requires an active daemon, current compiled rules, and `stig_fapolicyd_enforcement_reviewed`. Test approved software and remote automation in permissive mode first. |
| V-257258 | End idle user sessions on RHEL 8.7 or newer | Off | Sets logind to 600 seconds and restarts it after a change. Use the cloud exception switch only where the benchmark exception is documented. |
| V-272484 | Elevate sudo into the approved SELinux context | Off | Reports manual review. Validate designated sudo subjects, SELinux login mappings, and existing policy role/type transitions. |
| V-274877 | Audit privileged cron changes | Off | Adds and loads the two audit watches specified by the benchmark. Immutable audit rules require a reboot. Review additional policy if you also need execution evidence for scripts outside these directories. |
| V-279929 | Exit idle interactive command shells | Off | Configures Bash `TMOUT` at 600 seconds or less. Flags competing site shell logic. Verify new sessions and any supported alternate shells. |
| V-230287 | Restrict SSH private host key permissions | On | Removes permission bits outside 0600 and preserves narrower modes. If sshd previously skipped a key, schedule the benchmark's sshd restart and test a fresh connection. |
| V-230376 | Limit smart-card cached authentication to one day | Off | Checks applicable SSSD domains and sets `offline_credentials_expiration=1` where credentials are cached. Review effective `conf.d` overrides. |
| V-244528 | Disable unapproved SSH GSSAPI authentication | Off | Updates and validates the effective SSH server configuration and reloads the service. Keep disabled as a playbook action for hosts with an approved GSSAPI exception. |
| V-244533 | Enable pam_faillock in system-auth | Off | Uses the active authselect profile's `with-faillock` feature. Enable together with V-244534 where both apply and test service and break-glass access. |
| V-244534 | Enable pam_faillock in password-auth | Off | Uses the same authselect feature and checks the generated stack. |
| V-230271 | Require a password for privilege escalation | Off | With verified password-capable automation, replaces `NOPASSWD` tags only in `stig_sudo_rewrite_paths` and validates sudoers. Review external sudo policy and any other password bypass grants. |
| V-230229 | Validate PKI certificate chains | Off | Installs the approved controller-side PEM when supplied via `stig_sssd_ca_source` and the host already has its SSSD PKI directory. Verify a live chain to the approved trust anchor. |
| V-230274 | Check MFA certificate revocation status | Off | Adjusts SSSD certificate verification on applicable smart-card systems. Test valid and revoked credentials with your responder. |
| V-230372 | Use smart-card MFA for interactive accounts | Off | Requires site-provisioned card mapping, trust, and recovery access before setting `stig_sssd_smartcard_ready`. Applies supported authselect and SSSD configuration. Test actual console and remote login paths. |
| V-230471 | Restrict who can change audit policy | On | Removes file permission bits outside 0600 for persistent rules and core audit configuration. Validate role authorization separately. |
| V-230484 | Synchronize against approved time sources | Off | Requires approved sources in `stig_ntp_servers` and a Chrony version with `chronyd -p`. Use an approved `host` or `host` followed by reviewed Chrony options such as `nts` or `key`. Verifies source selection when available. |
| V-230504 | Use firewall deny-by-default with exceptions | Off | Checks active and permanent firewalld zone targets. Approve and implement an application and management allowlist before zone migration. For alternate firewalls, retain equivalent policy evidence. |
| V-251713 | Enable the password complexity module in system-auth | Off | Checks for the required active PAM entry and reports when the site needs to update its custom authselect template. |
| V-288831 | Audit successful and unsuccessful useradd usage | Off | Adds the benchmark's audit rule and checks the loaded policy. Immutable audit rules require a reboot. |
| V-230327 | Ensure local files have valid group owners | Off | Scans local persistent filesystems. Repairs only explicitly mapped paths in `stig_group_repairs`; reports unmapped results and unsafe paths. |
| V-244544 | Run a host firewall | On | Verifies firewalld is enabled and active. Review permanent rules and management access before allowing changes to firewalld activation or boot persistence. |
| V-230326 | Ensure local files have valid user owners | Off | Scans local persistent filesystems. Repairs only explicitly mapped paths in `stig_owner_repairs`. |
| V-250317 | Disable IPv4 forwarding unless a router | Off | Sets persistent and running forwarding to 0 on reviewed non-router hosts. Set `stig_ipv4_router` for the approved router exception. |
| V-230243 | Set the sticky bit on public directories | Off | Applies the sticky bit to eligible world-writable directories on local persistent filesystems and reports exclusions. |
| V-244531 | Restrict interactive home directory contents to 0750 or less | Off | Removes excessive bits from eligible local interactive home contents. Skips dot paths as specified by the benchmark and reports separate mounts or ownership concerns. |
| V-230257 | Prevent group or world writes to system commands | Off | Removes group and world write access in the benchmark's command directories while preserving required special bits. Review cross-tree links and package or provisioning source modes. |
| V-244545 | Enable fapolicyd | Off | Verifies or enables the installed service. An inactive daemon must first have a reviewed permissive configuration. Exercise remote Ansible and workloads before opting into enforcement. |
| V-230302 | Prevent execution on filesystems containing user homes | Off | Sets persistent `noexec` only on reviewed local mounts in `stig_noexec_home_mounts`. Verify workloads, mount activation, and any homes on the root filesystem. |
| V-230316 | Configure redundant DNS resolvers | Off | Uses the reviewed IPs in `stig_dns_servers` and the specified active NetworkManager connection, or a reviewed static resolver file. Validate runtime DNS after activating the profile. |
| V-230318 | Use approved owners for world-writable directories | Off | Reports directory owners and applies only explicit approved path-to-owner entries in `stig_public_directory_owner_repairs`. |
| V-230319 | Use approved groups for world-writable directories | Off | Reports directory groups and applies only explicit approved path-to-group entries in `stig_public_directory_group_repairs`. |
| V-230322 | Group-own each local interactive home by the owner's primary group | Off | Reconciles only paths listed in `stig_home_root_group_repairs` and validates against the account's primary group. |
| V-230351 | Lock the session when the smart card is removed | Off | Configures supported GNOME smart-card lock behavior. Test physical removal, supported connection types, and alternate session paths. |
| V-230492 | Prevent packages from being installed from EPEL | Off | Disables explicit, reviewed source-owned EPEL repositories. Review packages already installed and generated repository definitions. |
| V-230560 | Keep iprutils only where mission essential | Off | Reports the package and applies removal only with site approval. Record a mission exception where required. |
| V-230561 | Keep tuned only where mission essential | Off | Reports the package and applies removal only with site approval. Verify active performance profiles and record any mission exception. |
| V-244519 | Show the required graphical login banner | Off | Configures the approved GDM text. Provide the approved text in `stig_gnome_login_banner` or verify the existing banner. |
| V-244532 | Group-own local interactive home contents by groups the owner belongs to | Off | Reports mismatches and applies explicit `stig_home_content_group_repairs` only to a group the home owner belongs to. |
| V-244536 | Hide the user list at graphical login | Off | Configures the persistent GDM user-list setting. Verify on the graphical login screen. |
| V-251718 | Use a text default target unless graphical boot is approved | Off | Stages the default boot target with `stig_boot_text_approved`. Use `stig_graphical_target_exception` for an approved graphical boot requirement. |
| V-230226 | Set the approved graphical logon notice text | Off | Uses the approved notice in `stig_gnome_login_banner`. Updates the GDM dconf sources and compiles them with the existing handler. Verify the notice from the greeter. |
| V-230306 | Prevent execution on imported NFS filesystems | Off | Adds `noexec` to approved fstab NFS mountpoints in `stig_nfs_mounts`. Verify workloads and activate through a reviewed mount or restart. |
| V-230307 | Ignore special devices on imported NFS filesystems | Off | Adds `nodev` to approved fstab NFS mountpoints in `stig_nfs_mounts`. Verify the applicable mounts after activation. |
| V-230308 | Ignore setuid and setgid bits on imported NFS filesystems | Off | Adds `nosuid` to approved fstab NFS mountpoints in `stig_nfs_mounts`. Verify the applicable mounts after activation. |
| V-230352 | Lock idle GNOME sessions within 10 minutes | Off | Sets persistent GNOME idle and screen-lock policy and compiles the dconf databases. Test from a new graphical session. |
| V-230524 | Block unauthorized USB peripherals | Off | Checks live and persistent USBGuard policy. Applies a host-approved policy and activates the service only after recovery access and device allowlisting are reviewed. |
| V-244525 | Close unresponsive SSH sessions within 10 minutes | Off | Checks effective SSH keepalive settings and the companion count required by the benchmark. An active SSH restart needs `stig_sshd_restart_reviewed`. |
| V-244553 | Ignore IPv4 ICMP redirects | Off | Stages `net.ipv4.conf.all.accept_redirects=0`. Use `stig_ipv4_redirects_live_reviewed` for the live update. Review conflicting generated settings at their source. |
| V-284947 | Enable IPv4 reverse-path filtering on new interfaces | Off | Requires `stig_ipv4_rp_filter_reviewed` before changes. Review routers, multi-homed hosts, asymmetric paths, and upstream network configuration first. |

## CAT III

For the module-load restrictions below, review loaded modules and application dependencies before staging. Verify the default boot and any custom or rescue initramfs. A loaded module may require an approved reboot.

| STIG ID | Finding | Default | What the playbook does or what you need |
| --- | --- | --- | --- |
| V-230485 | Disable Chrony NTP serving | Off | Sets `port 0`. An ISSO-approved and documented NTP server is exempt when `stig_ntp_server_approved` is true for that host. |
| V-230486 | Disable Chrony network management | Off | Sets `cmdport 0`. The same approved NTP server exception applies. |
| V-230494 | Disable ATM | Off | Blocks the `atm` module. Review ATM dependencies if detected. |
| V-230495 | Disable CAN | Off | Blocks the `can` module. Review controller-area-network device dependencies if detected. |
| V-230496 | Disable SCTP | Off | Blocks the `sctp` module. Review SCTP services and sockets before applying. |
| V-230497 | Disable TIPC | Off | Blocks the `tipc` module. Review cluster or IPC dependencies before applying. |
| V-230498 | Disable cramfs mounts | Off | Blocks the `cramfs` module. Resolve any active mounts before applying. |
| V-230499 | Disable IEEE 1394 FireWire | Off | Blocks the designated FireWire module. Review storage and device dependencies before applying. |
