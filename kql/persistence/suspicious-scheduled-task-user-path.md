---
id: TH-KQL-0003
title: Suspicious Scheduled Task Creation from User-Writable Paths
platform: kql
product: Microsoft Defender XDR
tactic: persistence
techniques:
  - T1053.005
status: testing
severity: medium
author: Nemesisatwork
date: 2026-11-29
data_sources:
  - DeviceProcessEvents
query_file: suspicious-scheduled-task-user-path.kql
---

# Suspicious Scheduled Task Creation from User-Writable Paths

## Hypothesis
Adversaries frequently establish persistence or escalate privileges by registering Windows Scheduled Tasks via `schtasks.exe` or PowerShell (`Register-ScheduledTask`, `New-ScheduledTaskAction`) that point to payloads staged in user-writable directories (`AppData`, `Temp`, `ProgramData`, `Users\Public`) or invoke living-off-the-land binaries (LOLBins). Standard EDR detections often ignore scheduled task creation because legitimate updaters and IT tools create tasks constantly; focusing on user-writable payload paths, script interpreters, and `SYSTEM`/elevated execution flags isolates suspicious persistence without drowning in updater noise.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel (`DeviceProcessEvents`).
- **Prerequisites:** Microsoft Defender for Endpoint onboarded Windows devices; for Sentinel, the Defender XDR connector streaming `DeviceProcessEvents`.

## Query Logic
1. **Tuning & Environment Parameters (`let` block):** Lookback window, user-writable path fragments, LOLBin names, and allowlists for service accounts, deployment-tool parents and known per-user updater binaries.
2. **Core Hunt Logic:** Finds `schtasks.exe /create`, `schtasks.exe /change` with `/tr` (an existing task pointed at a new program), or PowerShell `Register-ScheduledTask` / `New-ScheduledTaskAction` / `Set-ScheduledTask`, applies the allowlists, and keeps tasks that point at a user-writable path or a LOLBin. The program name at the start of the command line is left out of the LOLBin check, so `powershell.exe` does not match itself. `cmd` without `.exe` counts when `/c`, `/k`, `/q` or `/r` follows it, also after other switches (`cmd /d /c`) or without a space (`cmd/c`). The user folders count with forward slashes too when the path starts with a drive letter (`C:/Users/Public/a.exe`), so the folders of a web address do not. Paths written as `$env:APPDATA`, `%APPDATA%`, `$HOME` and similar count as user-writable. Flags tasks set to run as `SYSTEM` (`/ru`, `-User`, `-UserId`, by name or as `S-1-5-18`, and the empty `/ru ""`) or with highest privileges (`/rl highest`, `-RunLevel Highest`), quoted or not.
3. **Triage Output:** Projects device, account, parent and task command line with `SignalScore` (user path + LOLBin + SYSTEM, 2 points each), sorted highest first.

### How to Adapt This Query

1. **`LookbackWindow`**: Defaults to `7d`. Expand to `14d` or `30d` for periodic persistence sweeps.
2. **`ExcludedParents`**: Add your organization's software deployment or RMM binaries (for example, `taniumclient.exe`, `puppet.exe`, or custom IT installers).
3. **`ExcludedUpdaterPaths`**: Add the full per-user path of benign updaters in your environment. Do not add task names: malware often borrows names such as `GoogleUpdateTaskMachineCore`.
4. **`ExcludedAccounts`**: Remove `NT AUTHORITY\SYSTEM` if you want to hunt for post-compromise persistence created from an already-elevated shell (combine with stricter `ExcludedParents` filtering).
5. **Sentinel-Only Environments**: If `DeviceProcessEvents` is unavailable, adapt the same logic to `SecurityEvent` (`EventID == 4698`, parsing `EventData` XML for `<Command>` and `<Arguments>`).

## Triage & Investigation Steps

* **Inspect the parent chain:** Check `InitiatingProcessFileName` and `InitiatingProcessCommandLine`. Tasks spawned from `winword.exe`, `excel.exe`, `mshta.exe`, `wscript.exe`, or an interactive `cmd.exe` / `powershell.exe` session warrant immediate escalation.
* **Verify the payload on disk:** Pivot to `DeviceFileEvents` on the same `DeviceName` around `Timestamp` to see what created the file referenced in `/tr` or `-Execute`.
* **Check task execution & network activity:** Pivot to `DeviceNetworkEvents` for outbound connections from the scheduled task's target binary within 15 minutes of creation.
* **Confirm privilege context:** Flag any task specifying `/ru SYSTEM`, `/rl highest` or `-RunLevel Highest` created by a non-IT user account.

## Known Gaps

* A path with forward slashes is missed when it has no drive letter (`/Users/Public/a.exe`, `%SystemDrive%/Users/...`) or a space before the user folder (`D:/my files/temp/a.exe`).
* A task is shown only if the command line holds a user-writable path or a LOLBin name. A task that points at a program elsewhere (for example `C:\Windows\a.exe`), or takes its action from a variable or an XML file, is not shown.
* A command line that contains one of the `ExcludedUpdaterPaths` is dropped, even if that updater file was replaced or the path is only an extra argument.

## Known False Positives

* Browser, Zoom, or developer tool updaters installing per-user tasks under `%LocalAppData%`.
* Legitimate IT administration scripts executed manually via PowerShell during maintenance windows.

## References

* MITRE ATT&CK: `T1053.005` — Scheduled Task/Job: Scheduled Task
