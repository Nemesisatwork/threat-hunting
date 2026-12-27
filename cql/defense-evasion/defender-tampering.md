---
id: TH-CQL-0007
title: Microsoft Defender Tampering - Protection Disabled, Exclusions, Service Stop or Policy Registry
platform: cql
product: CrowdStrike Falcon LogScale
tactic: defense-evasion
techniques:
  - T1562.001
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - ProcessRollup2
query_file: defender-tampering.cql
---

# Microsoft Defender Tampering - Protection Disabled, Exclusions, Service Stop or Policy Registry

## Hypothesis
- **What is happening:** Before dropping tools or ransomware, attackers switch Microsoft Defender Antivirus off or blind it: `Set-MpPreference -DisableRealtimeMonitoring $true` (and behavior, IOAV, script scanning, block-at-first-sight, `-MAPSReporting 0`, `-SubmitSamplesConsent 2`), exclusions with `Add-MpPreference -ExclusionPath C:\` or `-ExclusionExtension exe`, `sc stop WinDefend` / `sc config WinDefend start= disabled` / `net stop WinDefend`, policy values such as `DisableAntiSpyware=1` under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, or `MpCmdRun -RemoveDefinitions -All`. Many hosts running Falcon keep Defender as a second layer, so this is worth hunting even where Falcon is the primary EDR.
- **Why it blends in / why alerts miss it:** The same cmdlets and tools are used every day to read settings, update signatures and add legitimate exclusions. This hunt only keeps the disabling forms (`$true`/`1`, `disabled`, `/d 1`, `-All`) and drops reads, re-enables and updates.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM (`#event_simpleName=ProcessRollup2`, `event_platform=Win`).
- **Prerequisites:** Falcon sensor on Windows hosts with `CommandLine` collected.

## Query Logic
1. **Base Telemetry Scope:** Windows process starts of `powershell`, `powershell_ise`, `pwsh`, `sc`, `net`/`net1`, `reg` or `MpCmdRun`, with a `CommandLine` prefilter on `mppreference`, `windefend`, `windows defender`, `defender antivirus service` or `removedefinitions`.
2. **Environment Exclusions:** Drops allowlisted hosts (`gold_image_build_example`).
3. **Modular Behavior Indicators:** A `case` block (first match wins; events with no label are dropped) labels:
   - `Defender Protection Disabled (Set-MpPreference)`: `-DisableRealtimeMonitoring`, `-DisableBehaviorMonitoring`, `-DisableIOAVProtection`, `-DisableScriptScanning`, `-DisableBlockAtFirstSeen`, `-DisableIntrusionPreventionSystem`, `-DisableArchiveScanning` (also prefixes such as `-DisableRealtime`, and the documented aliases `drtm`, `dbm`, `dioavp`, `dscrptsc`, `dbaf`, `dips`, `darchsc`) set to `$true`, `1` or `:$true`; `-MAPSReporting 0|Disabled`; `-SubmitSamplesConsent 2|NeverSend`; `-Low|Moderate|High|Severe|UnknownThreatDefaultAction` (aliases `ltdefac`, `mtdefac`, `htdefac`, `stdefac`, `unktdefac`) or `-ThreatIDDefaultAction_Actions` (`tiddefaca`, allow-listing one detection) set to `6|9|Allow|NoAction` (Defender detects but takes no action). Parameter prefixes may be an ASCII hyphen, en dash, em dash or horizontal bar, as PowerShell accepts all four.
   - `Defender Tampered via MSFT_MpPreference (CIM)`: `MSFT_MpPreference` with `-MethodName` or its alias `-Name` `Set|Add` (before `-Arguments`, the normal order; `Get-CimClass ... MSFT_MpPreference | Invoke-CimMethod` also counts) and a `Disable*=$true|1` or any `Exclusion*=` argument in the same statement. `-MethodName Remove` and PowerShell variables such as `$exclusionPaths =` are not matched.
   - `Defender Broad or User-Writable Exclusion Added`: `Add-`/`Set-MpPreference -ExclusionPath|-ExclusionProcess` pointing at a drive root (`C:\`, `C:\*`, `C:/`, `$env:SystemDrive` or `${env:SystemDrive}`), `\Users`, `\ProgramData`, `\Temp`, `\AppData`, `\Public`, `\Downloads` (also with `/`), `%TEMP%`-style, `$env:` or `${env:TEMP}`-style paths (checked only up to the next `;` or `|`, so a later statement cannot make a narrow exclusion look broad); or `-ExclusionExtension` for `exe`, `dll`, `ps1`, `bat`, `cmd`, `vbs`, `js`, `hta`, `scr`.
   - `Defender Exclusion Added`: any other `Add-`/`Set-MpPreference -Exclusion*`. Like the broad branch, the parameter must sit in the same statement as the cmdlet, so a later `Remove-MpPreference -Exclusion*` does not count.
   - `WinDefend Service Stopped or Disabled`: `sc stop|delete WinDefend`, `sc config WinDefend start= disabled`, `net stop WinDefend` or the display name (`Microsoft|Windows Defender Antivirus Service`), `Stop-Service`/`Set-Service ... Disabled`/`Set-Service ... -Status Stopped` in either order (`Get-Service WinDefend | Stop-Service`, `Set-Service -StartupType Disabled -Name WinDefend`), and the service `Start` value set to `4` (`reg add ...\Services\WinDefend /v Start ... /d 4`, `Set-ItemProperty ... -Name Start -Value 4`, either order). Matching stops at `;` and `|` (and `&` for `sc config`), so stopping another service and starting WinDefend in one script is not matched.
   - `Defender Disabled via Policy Registry`: `reg add ...\Policies\Microsoft\Windows Defender ... /v Disable* ... /d 1` (`DisableAntiSpyware`, `AntiVirus`, `RealtimeMonitoring`, `BehaviorMonitoring`, `OnAccessProtection`, `ScanOnRealtimeEnable`, `IOAVProtection`, `RoutinelyTakingAction`, `ScriptScanning`, `BlockAtFirstSeen`) or `Set-/New-ItemProperty` (or the `sp` alias) with `-Value 1` or a positional `1` (`-Value 1` may also come before `-Name`). The key path, `Disable*` name and value must sit in one statement (no `;` or `|` between them), so a remediation that writes `0` and then reads the value back, or a hardening script that sets `Disable*` to `0` and another value to `1` is not matched.
   - `Defender Definitions Removed (MpCmdRun)`: `-RemoveDefinitions -All` (`-DynamicSignatures` alone is not matched).
4. **Aggregation & Triage Output:** Groups by host, user and label with counts, first/last seen and up to ten parent/image/command-line samples. The sort keeps up to 20000 rows, because the default of 200 would cut off the rare ones.

### How to Adapt This Query
- **Allowlist hosts:** Replace `gold_image_build_example` with imaging, VDI build or lab hosts that configure Defender by script.
- **Exclusion paths:** Add your own high-risk folders (shares, build output) to the broad-exclusion branch, or move a noisy, approved exclusion into a `CommandLine!=/.../i` filter before the `case`.
- **Other services:** Add `WdNisSvc` or `Sense` to the service branch and prefilter if you also want to catch those being stopped.
- **Parameter abbreviations:** PowerShell accepts any unambiguous prefix. The common prefixes and documented aliases are covered; a very short prefix (for example `-DisableR`) is not.
- **Known gap - encoded PowerShell:** `powershell -enc <base64>` hides every string this hunt looks for. Use TH-KQL-0001 (LOLBin & Encoded PowerShell Execution) for that, or decode and re-run. `wmic` calls to `MSFT_MpPreference`, Group Policy and Intune changes also start none of these processes; PowerShell CIM calls are covered.
- **Registry order:** The `reg add` branch expects `/v` before `/d`, as in normal usage.

## Triage & Investigation Steps
1. Check the parent (`ParentBaseFileName`) and user: a script host, Office app, RMM agent or PsExec service is suspicious; a known config-management agent on a build host is less so.
2. On the same host, look at the next 30 minutes of process and file activity for the payload the attacker wanted to run unscanned, especially in any newly excluded path.
3. Confirm Defender's current state on the host (`Get-MpComputerStatus`, `Get-MpPreference`) and remove rogue exclusions.
4. Search other hosts for the same command lines: tampering is often pushed to many machines at once before ransomware.

## Known False Positives
- Software installers or vendor guides that add exclusions for their own folders (often under `ProgramData`).
- Admins turning real-time protection off briefly during troubleshooting or performance testing.
- Machines moving to a third-party antivirus that disable Defender by policy during the switch.

## References
- MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools: https://attack.mitre.org/techniques/T1562/001/ (page could not be fetched while writing; not re-verified)
- Set-MpPreference: https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- Add-MpPreference: https://learn.microsoft.com/en-us/powershell/module/defender/add-mppreference
- MpCmdRun command-line arguments: https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus
- sc.exe config: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-config
