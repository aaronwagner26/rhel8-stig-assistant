# RHEL 8 Assistant

This standalone Bash utility checks 78 findings from the [DISA RHEL 8 STIG V2R9 sunset baseline](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_RHEL_8_V2R9_STIG.zip). It supports conditional fixes for 36 findings. The other 42 are check only. Version 1.5 in this folder is independent of the repository's Urwid and Classic editions.

## Start with a check

Review [rhel8-stig.sh](rhel8-stig.sh), confirm the baseline is approved for your environment, and test on a disposable RHEL 8.10 VM with console access. A successful run alone does not establish compliance.

```bash
bash rhel8-stig.sh --help
bash rhel8-stig.sh --list
sudo bash rhel8-stig.sh --only V-284948,V-284949
sudo bash rhel8-stig.sh --tui
```

The terminal interface needs Python 3 with curses. Legacy XML checklist import needs XMLStarlet. On RHEL 8.10 the optional packages are available through AppStream as `python3.12` and `xmlstarlet`. The script does not install packages.

Use **Space** to select a finding, **A** to toggle a category, and **R** to review. A **+** means Apply may fix the finding if the host meets the prerequisites. **Check only** makes no remediation changes. Import adds supported Open findings to the current selection. Use Clear before importing to start a new selection.

## Keep settings for one session or future runs

Press **G** for Settings. Edit values with Enter and toggle checkboxes with Space. Finish editing a field with Enter.

- **Save for future runs** starts unchecked each time Settings opens. Press **S** to use the draft for this session and leave any previously saved file untouched.
- To keep all eight values for this host, click **Save for future runs** or press **F**, then **S**. Later CLI and terminal runs load the saved values, including opt-ins for boot and networking changes. This also affects unattended runs.
- **Restore defaults** resets the draft to the script defaults. To make those defaults permanent, check **Save for future runs** before saving. **Esc** cancels a draft or undoes the field being edited.

The settings file is `/etc/rhel8-stig/settings.conf`. It is root-owned with mode `0600` inside a root-owned `0700` directory. The utility reads the file as data and stops before running controls if it detects unsafe permissions or an invalid file structure. Saving never starts remediation. Finding selections, CKL content, and approval to Apply are not stored.

## Before applying changes

Check the selection, warnings and potential service or reboot impact. Plan recovery and take a snapshot. Interactive Apply defaults to **No**. An unattended CLI invocation with `--apply` authorizes eligible changes, subject to the script's safety checks. The utility never reboots the host automatically.

Review results and recheck the host after changes. Logs are in `/var/log/rhel8-stig` and file backups are in `/var/lib/rhel8-stig`. Keep these, your site settings, and CKL files private.

The utility was tested with isolated fixtures and simulated controls under AlmaLinux 8 WSL. Live RHEL validation is still needed. See the repository's [third-party notices](../THIRD_PARTY_NOTICES.md).
