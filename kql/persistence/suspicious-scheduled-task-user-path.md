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
1. **Tuning & Environment Parameters (`let` block):** Lookback window, user-writable path fragments, LOLBin names, and allowlists for service accounts, deployment-tool parents and known updater task names.
2. **Core Hunt Logic:** Finds `schtasks.exe /create` or PowerShell `Register-ScheduledTask` / `New-ScheduledTaskAction` / `Set-ScheduledTask`, applies the allowlists, and keeps tasks that point at a user-writable path or a LOLBin. Flags tasks set to run as `SYSTEM` or with highest privileges.
3. **Triage Output:** Projects device, account, parent and task command line with `SignalScore` (user path + LOLBin + SYSTEM, 2 points each), sorted highest first.

### How to Adapt This Query

1. **`LookbackWindow`**: Defaults to `7d`. Expand to `14d` or `30d` for periodic persistence sweeps.
2. **`ExcludedParents`**: Add your organization's software deployment or RMM binaries (for example, `taniumclient.exe`, `puppet.exe`, or custom IT installers).
3. **`ExcludedCmdPatterns`**: Add benign enterprise updater task names that appear in your environment.
4. **`ExcludedAccounts`**: Remove `NT AUTHORITY\SYSTEM` if you want to hunt for post-compromise persistence created from an already-elevated shell (combine with stricter `ExcludedParents` filtering).
5. **Sentinel-Only Environments**: If `DeviceProcessEvents` is unavailable, adapt the same logic to `SecurityEvent` (`EventID == 4698`, parsing `EventData` XML for `<Command>` and `<Arguments>`).

## Triage & Investigation Steps

* **Inspect the parent chain:** Check `InitiatingProcessFileName` and `InitiatingProcessCommandLine`. Tasks spawned from `winword.exe`, `excel.exe`, `mshta.exe`, `wscript.exe`, or an interactive `cmd.exe` / `powershell.exe` session warrant immediate escalation.
* **Verify the payload on disk:** Pivot to `DeviceFileEvents` on the same `DeviceName` around `Timestamp` to see what created the file referenced in `/tr` or `-Execute`.
* **Check task execution & network activity:** Pivot to `DeviceNetworkEvents` for outbound connections from the scheduled task's target binary within 15 minutes of creation.
* **Confirm privilege context:** Flag any task specifying `/ru SYSTEM` or `HighestAvailable` created by a non-IT user account.

## Known False Positives

* Browser, Zoom, or developer tool updaters installing per-user tasks under `%LocalAppData%`.
* Legitimate IT administration scripts executed manually via PowerShell during maintenance windows.

## References

* MITRE ATT&CK: `T1053.005` — Scheduled Task/Job: Scheduled Task
