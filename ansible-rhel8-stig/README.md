# RHEL 8 STIG remediation

This bundle covers 76 selected RHEL 8 STIG V2R9 findings. [FINDINGS.md](FINDINGS.md) lists each finding, its default, and the evidence or site input it needs. The playbook targets RHEL 8 over SSH and processes one host at a time. The final STIG summary groups IPs with matching outcomes.

For local checks and fixes for 13 selected findings, see the [one-line Bash commands](BASH-COMMANDS.md).

## Run from the Ansible server

Use a Linux Ansible controller, an account that can become root, and a managed Python supported by your installed ansible-core. Current ansible-core releases may require a newer managed Python than RHEL 8's original platform Python. For example, on RHEL 8.10 with Python 3.12 installed, set the inventory interpreter to `/usr/bin/python3.12`. The play uses ansible-core modules and the bundled helpers. [Ansible's version matrix](https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html) · [Red Hat's Python availability guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_basic_system_settings/installing-and-using-dynamic-programming-languages_configuring-basic-system-settings)

Keep the extracted files together. Copy `inventory.example.yml` to `inventory.yml`, remove the empty `{}` under `hosts`, and add the target IPs under the `rhel8` group. Confirm the SSH host keys through your existing trust process. Set `ansible_user`, `ansible_port`, and the SSH credential through your inventory or normal Ansible options as needed. Run these commands from the extracted `rhel8-stig` directory.

```bash
ansible-playbook -i inventory.yml playbook.yml --syntax-check
ansible-playbook -i inventory.yml playbook.yml --limit "$TARGET_IP" --check
ansible-playbook -i inventory.yml playbook.yml --limit "$TARGET_IP"
```

Set `TARGET_IP` to a pilot host's inventory IP. Add `-u` for the SSH user and `-K` if sudo prompts for a password. Check mode runs read-only probes and predicts changes where possible. Some daemon validators can examine the new configuration only during an apply. Use a fresh SSH connection after modifying SSH, PAM, sudo, the firewall, or fapolicyd. Keep a console recovery path available for those controls.

## Select open findings from a checklist

For one target, put its STIG Viewer `.ckl` or `.cklb` on the Ansible controller and supply its path. The standalone files default to `all`, so one address with a trailing comma is enough to create an inline inventory. Start with check mode to review the selected changes.

```bash
ansible-playbook -i '192.0.2.10,' rhel8-stig-standalone-readable.yml \
  -e 'stig_ckl_file=/secure/checklists/pilot.ckl' --check
```

### Match a folder to the inventory

Put the checklists in a directory on the Ansible controller and pass `stig_ckl_dir`. This example targets two inline inventory IPs. An inventory file or `--limit` works the same way.

```bash
ansible-playbook -i '192.0.2.10,192.0.2.11,' rhel8-stig-standalone-readable.yml \
  -e 'stig_ckl_dir=/secure/checklists' --check
```

The selector reads top-level `.ckl` and `.cklb` files. It prefers a matching asset IP and can match an asset hostname or FQDN against an inventory name or endpoint. Conflicting known IPs prevent a hostname match. For checklists that match the same host with equal priority, the selector uses the newest file modification time on the Ansible controller. This is the timestamp shown by `stat` on the controller. Preserve modification times when copying checklists if you want their original order. The run requests an explicit selection if the newest files share the same modification time or one checklist matches multiple hosts equally well. Use `stig_ckl_files` to choose a specific file. Checklists for hosts outside the target list are ignored. Inventory hosts without a matching RHEL 8 checklist are skipped before any remote connection. The report lists the checklist folder path or explicit file paths and flags unmatched hosts and malformed files.

### Assign checklists explicitly

For a fleet that needs explicit assignments, pass a private extra-vars file with one checklist per inventory name or connection IP. You can reuse the map with `--limit` to select a subset.

```yaml
stig_ckl_files:
  '192.0.2.10': /secure/checklists/host-10.ckl
  '192.0.2.11': /secure/checklists/host-11.cklb
```

Pass it with `-e @checklist-selection.yml`. With an explicit map, every targeted host needs an assigned checklist. Choose one of `stig_ckl_file`, `stig_ckl_files`, or `stig_ckl_dir` per run. Relative paths are resolved from the playbook's directory on the controller. The play validates each matched checklist before starting remediation. For an intentionally anonymous export with all asset identifiers blank, `stig_ckl_allow_unidentified: true` allows an explicitly assigned file. Keep the asset identifiers, STIG and finding IDs, and status fields when exporting. [DISA STIG Viewer and checklist tools](https://www.cyber.mil/stigs/srg-stig-tools)

Checklist mode automatically turns on every supported Open finding for that host, including findings whose default switches are false. Each task still evaluates its prerequisites and reports when it needs site inputs or manual work. Missing, Not Reviewed, Not Applicable, and Not a Finding entries stay off. The end-of-run summary includes open IDs outside this playbook. To use the configured switches and approvals, set `stig_ckl_auto_enable_open: false` in a YAML extra-vars file or pass `-e '{"stig_ckl_auto_enable_open":false}'`. In that mode, an Open finding runs only when its configured switch is true or its ID appears in `stig_ckl_approved_ids`. The effective switches apply to that run. Keep real checklists private and use a fresh scan to record the post-remediation results.

### Preview the checklist selection

Add `-e stig_ckl_preview=true` to your checklist command to read the checklists on the Ansible controller and save a timestamped `stig-preview` report under `/opt/ansible/logs`. The playbook prints the path after saving and makes zero remote connections in preview mode. It works with `stig_ckl_dir`, `stig_ckl_file`, and `stig_ckl_files`, and honors `--limit`, category and task group tags, and individual `--skip-tags V-...` exclusions. Keep the `always` tag available for the preview tasks.

```bash
ansible-playbook -i inventory.yml rhel8-stig-standalone-readable.yml \
  -e stig_ckl_dir=/secure/checklists -e stig_ckl_preview=true --tags cat2
```

Each selected finding appears once, with the matching IP addresses at the end of the line. A target with no match or no selected findings is listed on a single status line. The preview shows which findings the remediation run would evaluate. Whether a finding changes depends on the host, its prerequisites, and any required approvals. Use `--check` on the regular remediation command for a host-level dry run.

## Run or skip specific findings

Use `--tags cat1`, `--tags cat2`, or `--tags cat3` to limit a run to CAT I, II, or III findings. With `stig_ckl_dir`, the playbook first matches the checklist for each host and selects its eligible Open findings. The category tag then narrows that selection. The same category tags work with a single checklist, an explicit checklist map, and the controller-only checklist preview.

```bash
ansible-playbook -i inventory.yml rhel8-stig-standalone-readable.yml \
  -e 'stig_ckl_dir=/secure/checklists' --tags cat2 --check
```

Use `--tags cat1,cat2` to include both categories. If you combine category, task-group, or V-number tags, a finding is in scope when it matches any requested tag. `--skip-tags cat3` excludes CAT III findings, including when another requested tag would include them. Without a checklist, the configured switches still control which findings can run.

Use `--tags V-230494` to run one finding, or pass several IDs as a comma-separated list. Group tags and V-number tags can be combined. In a V-number-tagged run, the report shows the requested findings and any explicitly requested groups. Checklist selection, configured switches, and per-finding prerequisites still apply. Add `--check` to see the findings and proposed changes in the normal `stig-check` report. The playbook prints the saved report path after a successful run.

```bash
ansible-playbook -i inventory.yml rhel8-stig-standalone-readable.yml \
  --limit HOST_OR_GROUP --check --tags V-230233
```

Append `--skip-tags network` to your existing command to skip the network group, including SSH server and client policy, crypto policy, time, DNS, firewall, forwarding, and the six protocol or module controls. If your runner exposes extra vars, set `stig_skip_network: true` or pass `-e '{"stig_skip_network":true}'` for the same exclusion. The final summary marks those findings as `Skipped by run options`. The SSH private host-key permission check is a storage task. To skip it as well, use `--skip-tags network,V-230287`.

To exclude individual findings, pass a comma-separated list such as `--skip-tags V-230484,V-230496`. These exclusions take precedence over tag and checklist selection. Leave the `always` tag available for initialization, checklist processing, and report creation. The four SSH algorithm findings use a shared system crypto policy, so skipping one of those findings still allows an enabled companion to change that policy.

### Use safe or guided checklist remediation

Set `stig_cat2_mode=safe` to run the automatic CAT II set against matching Open checklist findings. This set covers V-230233, V-230471, V-274877, V-288831, and V-244536 where applicable. An immutable audit configuration may require a separate approved reboot to load staged rules. The existing task checks still apply.

Set `stig_cat2_mode=guided` to include the automatic set and answer questions on the controller before any target changes. The first menu lets you retain usable configured values and answer what's missing, review settings, run automatic fixes only, or cancel. Each guided task header shows the STIG ID or the IDs that share its setting. The question describes the proposed change, what to verify before approving it, and the eligible IPs. Press Enter at the decision prompt to skip that item. Choose **Keep** to use a configured value and **Prepare** to enter values or request the displayed change for review.

**Keep** uses the inputs shown under **Playbook inputs for this run**, including the shipped defaults, any values you edited, and overrides passed with `-e` or `-e @site-vars.yml`. The prompts appear before the playbook checks the live settings on the target hosts. Empty values such as an unset NTP server list show **Not set**. If a required input is missing or an approval is **No**, keeping that value can leave the finding for review.

```bash
ansible-playbook -i inventory.yml rhel8-stig-standalone-readable.yml \
  -e 'stig_ckl_dir=/secure/checklists' -e stig_cat2_mode=guided --tags cat2 --check
```

The other category switches are `stig_cat1_mode` and `stig_cat3_mode`. Set any combination of the three switches to `off`, `safe`, or `guided`. When you select a mode, the run is limited to the categories with active modes and still honors `--limit`, run tags, skip tags, and the checklist selection policy. The CAT I automatic set is V-230530. CAT III remediation uses guided approvals for the Chrony settings and protocol or module restrictions because those controls can affect host workloads. Keep all three modes `off` to use the existing workflow.

After choosing to keep or prepare a setting, enter `all` for the IPs shown, `group web` for an inventory group, or `ips 192.0.2.10,192.0.2.11` for specific hosts. Only eligible hosts in the run can receive the answer. Each question accepts one shared set of answers. To enter a different set for another group, use a separate run limited to that group.

The prompts show an example of the value to type. For NTP sources, enter a comma-separated list such as `time-a.example.org, time-b.example.org`, using your approved servers. For a group ownership mapping, enter a path and group such as `/srv/app/cache=appgroup`. For a multiline banner, type `file /path/to/approved-banner.txt` using a file on the Ansible controller. For a yes-or-no question, read what **yes** would allow before answering. In a value prompt, Enter keeps the configured value if available. The examples are for format only.

At the end, the playbook shows the guided changes and their target hosts. Type `yes` to confirm the displayed plan or press Enter to use automatic fixes only. In `--check` mode, confirmation runs the guided checks and reports the proposed changes. Review-only findings still use their existing checks or evidence messages.

The guided workflow works with `--check`, which still connects to the managed hosts for checks. The controller-only checklist preview stays prompt-free. For unattended runs use `safe`. If guided input is unavailable, eligible automatic work can continue and the report explains what needs review. The existing reboot decision is separate.

## Read the final STIG summary

The report shows one finding line per outcome. It starts with the outcome, finding ID, and STIG category, and ends with the IPs that share the outcome. Short shared reasons appear on that line. For filesystem findings, the line shows any totals for proposed or completed adjustments and remaining review items across those IPs. Different outcomes keep their own lines, so a finding can show **Would change** for some hosts and **Skipped** for others. **Outside Open checklist selection** means that host's checklist did not select that finding for the run.

When the report has filesystem evidence, differing host details, or long result messages, it lists a companion filename near the top under **Details file**. The companion uses the same timestamp and permissions, with `-details` before `.txt`. It preserves the original result details and groups hosts that share identical evidence. Filesystem path samples are listed individually there. Open the main report for the overview and the companion when you need to investigate a specific path or host.

Open findings outside the playbook use the checklist's title and base severity when available and consistent. An unavailable or conflicting severity displays as **CAT unknown**. Findings disabled or outside checklist selection on every host are omitted by default. Add `-e '{"stig_summary_show_unselected":true}'` to include them and show the individual files matched in folder mode and the selection modes.

The per-IP totals count each in-scope finding once. Checklist runs count Open findings only, including Open findings held for review or outside the playbook. Runs without a checklist count all configured switches. **Fixed** means the finding changed on this run and passed the applicable playbook checks. **Already satisfied** means those checks passed without a change. **Skipped** covers findings disabled for the run, excluded by tags, or detected as inapplicable. **Needs review** includes manual work, partial results, and settings still awaiting activation or validation. Check mode reports **Would change** separately and records zero fixes. Each host without a matching checklist is labeled as having no totals. Use a fresh scan to verify closure against the benchmark.

Each run saves a new report under `/opt/ansible/logs` on the Ansible controller and prints its path. Filenames include `stig-report` for apply, `stig-check` for `--check`, or `stig-preview` for checklist preview. The controller adds a unique suffix before the UTC date and time to preserve reports from runs in the same minute. For example, `--limit web` can produce `web-stig-check-a3v5k9dw-2026-12-14_1530Z.txt`. An exact inventory group passed in `--limit` or `stig_targets` supplies the optional prefix. Set `-e stig_report_prefix=pilot` to supply your own. Filenames use letters, digits, hyphens, and underscores, with the prefix capped at 64 characters.

Each report defaults to mode `0644` and may contain internal IPs and configuration details. Set `-e stig_report_mode=0640` or `-e stig_report_mode=0600` to restrict access. Set `-e stig_report_dir=/absolute/path` for a different directory or `-e stig_report_become=true` to use sudo on the controller.

The default Nano syntax file is `/opt/ansible/stig-report.nanorc`. With a custom `stig_report_dir`, the syntax file is saved in that directory. On Nano versions that support `--rcfile`, open the exact report path printed by the playbook in view mode with the generated rules.

```bash
nano --rcfile=/opt/ansible/stig-report.nanorc -v -Y stig-report /opt/ansible/logs/web-stig-check-a3v5k9dw-2026-12-14_1530Z.txt
```

To use Nano without extra flags, add `include "/opt/ansible/stig-report.nanorc"` once to your active Nano config, typically `~/.nanorc`. Then open the path printed by the playbook with `nano`. Finding IDs are red for CAT I, yellow for CAT II, and green for CAT III. **Already satisfied** is green, **Needs review** is yellow, **Would change** is magenta, and **Fixed** is blue. The colors apply to the outcome labels and per-IP totals, and common review phrases are highlighted in finding details. [GNU Nano syntax highlighting](https://www.nano-editor.org/dist/latest/nanorc.5.html#SYNTAX_HIGHLIGHTING)

Ansible still prints its own `PLAY RECAP`. If a fatal error stops the rollout before the final report, use the failing task and `PLAY RECAP`. To hide messages for skipped tasks with Ansible's default callback, prefix the run command with `ANSIBLE_DISPLAY_SKIPPED_HOSTS=false`.

## Troubleshoot fapolicyd activation

The playbook starts and verifies an inactive fapolicyd service before enabling it at boot. If startup or an enforcement restart fails, it reports the recent service journal and rolls back the changes from that attempt where possible. A successful rollback allows other findings to run. A failed rollback stops the play and reports both errors.

To finish the rest of a run while you investigate, add `--skip-tags fapolicyd`. To see the service's original failure and check its configuration on the affected host, run:

```bash
sudo journalctl -u fapolicyd.service -b -n 40 --no-pager
sudo fapolicyd-cli --check-config
```

If an earlier run failed while enabling the service, check its current boot setting with `systemctl is-enabled fapolicyd.service` before changing that setting. [Red Hat application allowlisting and troubleshooting guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/assembly_blocking-and-allowing-applications-using-fapolicyd_security-hardening)

## Choose controls and activate changes

For a run without a checklist, edit the `stig_enabled` booleans in [switches.yml](switches.yml) or at the top of the standalone playbook. Review the inputs immediately below the switches and in the findings list. A false switch skips the control on that run. Undoing an earlier change requires restoring its configuration. Use separate limited runs for hosts with different approved values. The play-level variables take precedence over ordinary inventory variables for switches and site inputs. To supply a separate complete configuration file, pass `-e @site-switches.yml` with the same map and variable names.

Handlers update the dconf database and restart logind where its configuration changed. The SSH, time, application policy, and log forwarding tasks that need immediate validation and rollback activate their own changes. Permanent files or vendor configuration tools hold the settings across normal service restarts and reboots.

### Review boot, network, and peripheral changes

The newly added findings default to off for runs without a checklist. Checklist mode selects matching Open findings and still applies their individual prerequisites. For a UEFI GRUB password, set `stig_grub_password_reviewed` after verifying console recovery and supply `stig_grub_password` from a private Ansible Vault variables file. An existing valid password is preserved. Confirm access at the boot console. [Red Hat GRUB password procedure](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/managing_monitoring_and_updating_the_kernel/assembly_protecting-grub-with-a-password_managing-monitoring-and-updating-the-kernel)

If V-230223 is selected, the shared crypto transaction requires `stig_system_crypto_change_reviewed` before changing the host policy. Review RHEL package compatibility and the SSH, TLS, Kerberos, and IdM workloads on the specific host. For V-244525 or V-288830, set `stig_sshd_restart_reviewed` only after confirming console or independent management access. V-244525 configures its required `ClientAliveCountMax 1` as part of the same SSH transaction. [Red Hat crypto policy guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening)

V-230485 and V-230486 set `port 0` and `cmdport 0` in `/etc/chrony.conf`. Set `stig_ntp_server_approved: true` in inventory host variables only for documented, ISSO-approved NTP servers. Both findings are then reported as not applicable, even if an older checklist still marks them Open. For eligible systems, the playbook restarts an active `chronyd` once when it changes the configuration. These two findings require no reboot. [V-230485](https://stigui.com/stigs/RHEL_8_STIG/groups/V-230485) · [V-230486](https://www.stigaview.com/products/rhel8/latest/RHEL-08-030742/)

List reviewed NFS mountpoints in `stig_nfs_mounts`. The three finding switches add their respective `noexec`, `nodev`, and `nosuid` options to fstab. Already mounted shares retain their running options until approved activation. For USBGuard, supply a host-specific approved policy in `stig_usbguard_policy`, or use an existing reviewed policy, and set `stig_usbguard_activation_approved` after confirming a non-USB recovery path. The activation path needs the vendor USBGuard rule parser. [Red Hat USBGuard guide](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/security_hardening/assembly_protecting-systems-against-intrusive-usb-devices_security-hardening)

## Reboot after remediation

After remediation finishes, an interactive apply prompts once if any hosts have a pending reboot. It lists the hosts and waits for you to type `yes`. Ansible then reboots the approved hosts one at a time and waits for each to return. Enter, any other response, or a run without interactive input leaves the reboot pending. Check mode skips both the prompt and reboot.

For an approved maintenance run that should reboot without prompting, pass `-e '{"stig_allow_reboot":true}'`. To disable the prompt and defer reboots, leave `stig_allow_reboot` false and set `stig_prompt_reboot: false`. Pending activation is tracked across runs by boot ID at `/var/lib/rhel8-stig/reboot-pending`. Re-run the relevant checks and rescan after rebooting. [Ansible pause behavior](https://docs.ansible.com/projects/ansible/latest/collections/ansible/builtin/pause_module.html)

Configuration edits keep prior active lines as comments immediately above their replacement where the file format and control allow it. A dedicated drop-in is used when the service has a suitable persistent include mechanism. Review timestamped backups on the target after an apply, then restore individual files using the service's validation and activation steps if needed. The playbook keeps sudoers and SSSD backup copies under `/var/lib/rhel8-stig/auth-backups` when those edits use the authentication helper, and GRUB backups under `/var/backups/rhel8-stig/boot`. The tools may create additional native backups. Permissions-only actions report prior modes or owners where available. Use those values or your existing backup to undo a metadata change.

Update the source policy in Satellite, image builds, configuration management, or provisioning when those systems own a file. Local edits alone can drift under a second manager, and package or workload updates can recreate files with their original modes. Compare the post-run scan against the same benchmark used for the finding and record approved exceptions and end-to-end evidence separately. Run one remediation process per target at a time. [DISA benchmark catalog entry](https://ncp.nist.gov/checklist/revision/4942) · [RHEL 8 STIG V2R9 controls](https://cyber.trackr.live/stig/Red_Hat_Enterprise_Linux_8/2/9)
