# RHEL 8 STIG remediation

This standalone playbook covers 43 selected RHEL 8 STIG V2R9 findings. [FINDINGS.md](FINDINGS.md) lists each finding, its default, and the evidence or site input it needs. The playbook targets RHEL 8 over SSH and processes one host at a time. It reports results per IP.

## Run from the Ansible server

Use a Linux Ansible controller, an account that can become root, and a managed Python supported by your installed ansible-core. Current ansible-core releases may require a newer managed Python than RHEL 8's original platform Python. For example, on RHEL 8.10 with Python 3.12 installed, set the inventory interpreter to `/usr/bin/python3.12`. The play uses ansible-core modules and the bundled helpers. [Ansible's version matrix](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html) · [Red Hat's Python availability guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_basic_system_settings/installing-and-using-dynamic-programming-languages_configuring-basic-system-settings)

Keep the extracted files together. Copy `inventory.example.yml` to `inventory.yml`, remove the empty `{}` under `hosts`, and add the target IPs under the `rhel8` group. Confirm the SSH host keys through your existing trust process. Set `ansible_user`, `ansible_port`, and the SSH credential through your inventory or normal Ansible options as needed. Run these commands from the extracted `rhel8-stig` directory.

```bash
ansible-playbook -i inventory.yml playbook.yml --syntax-check
ansible-playbook -i inventory.yml playbook.yml --limit "$TARGET_IP" --check
ansible-playbook -i inventory.yml playbook.yml --limit "$TARGET_IP"
```

Set `TARGET_IP` to a pilot host's inventory IP. Add `-u` for the SSH user and `-K` if sudo prompts for a password. Check mode runs read-only probes and predicts changes where possible. Some daemon validators can examine the new configuration only during an apply. Use a fresh SSH connection after modifying SSH, PAM, sudo, the firewall, or fapolicyd. Keep a console recovery path available for those controls.

## Choose controls and activate changes

Edit the `stig_enabled` booleans in [switches.yml](switches.yml). Review the inputs immediately below the switches and in the findings list. A false switch skips the control on that run. Undoing an earlier change requires restoring its configuration. Use separate limited runs for hosts with different approved values. The play-level variables file takes precedence over ordinary inventory variables for switches and site inputs. To supply a separate complete configuration file, pass `-e @site-switches.yml` with the same map and variable names.

Handlers update the dconf database and restart logind where its configuration changed. The SSH, time, application policy, and log forwarding tasks that need immediate validation and rollback activate their own changes. Permanent files or vendor configuration tools hold the settings across normal service restarts and reboots. Automated reboots default off. To allow the play to reboot a host with staged changes, pass `-e '{"stig_allow_reboot":true}'` during the maintenance window. The host's boot ID records pending activation across runs at `/var/lib/rhel8-stig/reboot-pending`. The reboot task waits for the host to return. Re-run the selected checks and rescan afterward.

Configuration edits keep prior active lines as comments immediately above their replacement where the file format and control allow it. A dedicated drop-in is used when the service has a suitable persistent include mechanism. Review timestamped backups on the target after an apply, then restore individual files using the service's validation and activation steps if needed. The playbook keeps sudoers and SSSD backup copies under `/var/lib/rhel8-stig/auth-backups` when those edits use the authentication helper, and GRUB backups under `/var/backups/rhel8-stig/boot`. The tools may create additional native backups. Permissions-only actions report prior modes or owners where available. Use those values or your existing backup to undo a metadata change.

Update the source policy in Satellite, image builds, configuration management, or provisioning when those systems own a file. Local edits alone can drift under a second manager, and package or workload updates can recreate files with their original modes. Compare the post-run scan against the same benchmark used for the finding and record approved exceptions and end-to-end evidence separately. Run one remediation process per target at a time. [DISA benchmark catalog entry](https://ncp.nist.gov/checklist/revision/4942) · [RHEL 8 STIG V2R9 controls](https://cyber.trackr.live/stig/Red_Hat_Enterprise_Linux_8/2/9)
