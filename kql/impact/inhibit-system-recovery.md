---
id: TH-KQL-0007
title: Inhibit System Recovery - Shadow Copy, Boot Recovery and Backup Catalog Destruction
platform: kql
product: Microsoft Defender XDR
tactic: impact
techniques:
  - T1490
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - DeviceProcessEvents
query_file: inhibit-system-recovery.kql
---

# Inhibit System Recovery - Shadow Copy, Boot Recovery and Backup Catalog Destruction

## Hypothesis
- **What is happening:** Before or while encrypting, ransomware operators remove the ways a victim could roll back: they delete Volume Shadow Copies (`vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, PowerShell `Win32_ShadowCopy` + `.Delete()`/`Remove-CimInstance`, `diskshadow delete shadows all`), shrink shadow storage so Windows drops existing copies (`vssadmin resize shadowstorage ... /maxsize=401MB`, as Ryuk did), turn off automatic repair (`bcdedit /set {default} recoveryenabled no`, `bootstatuspolicy ignoreallfailures`) and delete the Windows Server Backup catalog or backups (`wbadmin delete catalog -quiet`, `wbadmin delete systemstatebackup`).
- **Why it blends in / why alerts miss it:** These are signed, built-in admin tools, and admins do list, create and resize shadow copies, read boot settings and run backups with the same binaries. This hunt keys on the destructive verbs only and drops the read/create forms.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel (`DeviceProcessEvents`).
- **Prerequisites:** Windows endpoints and servers onboarded to Defender for Endpoint.

## Query Logic
1. **Tunable Parameters (`let` block):** `Lookback`, `BurstWindow` (default 1h), `RecoveryProcs` (the tools plus `cmd`/`powershell`/`pwsh` wrappers) and `ExcludedParents` (backup software).
2. **Behavior Labels (first match wins; unlabelled events are dropped):**
   - `Shadow Copy Deletion`: `delete shadows` (vssadmin, diskshadow), `vssadmin delete shadowstorage`, `wmic ... shadowcopy ... delete`, `Win32_ShadowCopy` with `.Delete(`, `ForEach-Object Delete` (`% Delete`), `Remove-CimInstance`/`Remove-WmiObject` (`rcim`/`rwmi`).
   - `Shadow Storage Shrunk (bytes/KB/MB)`: `vssadmin resize shadowstorage` with a `/maxsize=` below 1 GB in bytes (no unit, up to 9 digits), KB (up to 6 digits) or MB (up to 3 digits).
   - `Boot Recovery Disabled`: `bcdedit ... /set` or `-set` (also `bcdedit/set` with no space) `... recoveryenabled no|off|false|0` (quoted or not) or `bootstatuspolicy ignoreallfailures|ignorebootfailures`.
   - `Backup Deletion (wbadmin)`: `wbadmin delete catalog|systemstatebackup|backup`, or PowerShell `Remove-WBCatalog`/`Remove-WBBackupSet`. A line with `-keepVersions:N` or `Remove-WBBackupSet -KeepVersions N` (N of 1 or more) or `-deleteOldest` is dropped after labelling: it is a retention job that keeps the newest backups. `-keepVersions:0` still matches, and so does a line that also deletes the catalog (`wbadmin delete catalog` or `Remove-WBCatalog`).
3. **Triage Output:** One row per device per `BurstWindow` with labels, commands, parent processes, accounts and counts. `Severity` is `critical` when two or more different labels occur in the same window (for example shadow copy deletion plus `bcdedit`), otherwise `high`.

### How to Adapt This Query
- **Resize decision:** `/maxsize=` values in GB/TB/PB/EB, byte/KB/MB values of 1 GB or more (`/maxsize=51200MB`), percentages (`20%`) and `UNBOUNDED` are treated as admin tuning and not matched; sub-GB sizes are matched because a tiny limit forces Windows to purge existing copies. If your admins set limits in MB, add their hosts to a device filter rather than loosening the regex.
- **`ExcludedParents`:** The defaults (`veeamagent.exe`, `veeam.backup.service.exe`, `cvd.exe`) are examples, not verified product binaries. Check which process launches `vssadmin`/`wmic` in your Veeam, Commvault or other backup deployment and replace them. Do not add `cmd.exe` or `powershell.exe` here.
- **`BurstWindow`:** `bin()` uses fixed clock buckets, so two actions minutes apart can straddle a boundary; widen to 2h-4h for fewer splits.
- **`RecoveryProcs`:** The `cmd`/`powershell` wrappers give a second row for the same action (wrapper and tool). Remove them if that is noisy, at the cost of losing PowerShell `Win32_ShadowCopy` deletion.
- **Known gaps:** a PowerShell line that chains a retention `Remove-WBBackupSet -KeepVersions N` with a second `Remove-WBBackupSet` that keeps nothing is dropped as a retention job; `diskshadow /s script.txt` hides the `delete shadows` verb in a script file; encoded PowerShell (`-enc`) hides everything (see TH-KQL-0001); deletion through the VSS API from a custom binary starts no tool at all.

## Triage & Investigation Steps
1. Any `critical` row is a likely pre-encryption step: isolate the device and check other devices for the same `Commands` in the same hour.
2. Review `Parents` and `Accounts`: a script host, RMM tool, PsExec (`PSEXESVC.exe`) or an unusual service account is a strong signal; a known backup product is not.
3. Pivot to `DeviceFileEvents` around `FirstSeen` for mass file renames or ransom notes, and to `DeviceLogonEvents` for how the account reached the device.
4. Confirm whether backups and shadow copies still exist (`vssadmin list shadows`, `wbadmin get versions`) before planning recovery.

## Known False Positives
- Backup software or storage admins rotating snapshots with `vssadmin delete shadows /oldest`.
- Imaging or VDI build scripts that disable boot recovery on golden images.
- Admins clearing a corrupted backup catalog with `wbadmin delete catalog` (Microsoft documents this as a repair step).
- Scheduled retention jobs (`wbadmin delete backup|systemstatebackup -keepVersions:N` or `-deleteOldest`) are excluded by design; an attacker using `-keepVersions:1` or `-deleteOldest` still leaves backups and is not flagged.

## References
- MITRE ATT&CK T1490 Inhibit System Recovery: https://attack.mitre.org/techniques/T1490/
- vssadmin delete shadows: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-delete-shadows
- vssadmin resize shadowstorage: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-resize-shadowstorage
- BCDEdit /set (bootstatuspolicy): https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set
- BCDEdit command-line options: https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/bcdedit-command-line-options
- wbadmin: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin
- wbadmin delete catalog: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-delete-catalog
- wbadmin delete systemstatebackup: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-delete-systemstatebackup
