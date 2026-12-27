---
id: TH-CQL-0003
title: ClickFix-Style User-Initiated Shell & Remote Payload Staging
platform: cql
product: CrowdStrike Falcon LogScale
tactic: command-and-control
techniques:
  - T1204.004
  - T1059.001
  - T1105
status: testing
severity: high
author: Nemesisatwork
date: 2026-11-29
data_sources:
  - ProcessRollup2
query_file: clickfix-runmru-powershell-c2.cql
---

# ClickFix-Style User-Initiated Shell & Remote Payload Staging

## Hypothesis
In ClickFix and similar fake-CAPTCHA or troubleshooting social-engineering campaigns, victims are tricked into copying a malicious one-liner and pasting it into the Windows Run dialog (`Win + R`), which spawns `powershell.exe`, `mshta.exe`, or `cmd.exe` directly under `explorer.exe`. Because the user manually executes the command and initial stages often rely on legitimate tools (`irm`, `iwr`, `curl`, `mshta`) to pull a second-stage payload from a remote C2 server, signature-based AV may not fire until the payload lands on disk or attempts injection. Hunting for `explorer.exe` spawning shells or script interpreters with remote download or obfuscation flags catches the staging step early.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM (`#event_simpleName=ProcessRollup2`).
- **Prerequisites:** Falcon sensor on Windows endpoints with process-creation telemetry (including full `CommandLine`) ingested into LogScale.

## Query Logic
1. **Tuning & Environment Parameters:** Scopes to shells and script interpreters (`powershell`, `pwsh`, `mshta`, `cmd`, `wscript`, `cscript`, `curl`, `conhost`) whose parent is `explorer.exe` (the Run dialog) or `cmd.exe`, and drops service/build accounts and known package-manager command lines. A package name after a `#` does not count, because PowerShell treats that text as a comment.
2. **Core Hunt Logic:** Keeps command lines with remote-fetch, hidden-window or encoded-command primitives, including the short forms of the switches (`-win hidden`, `-ec`, `-en`), the slash prefix (`/w hidden`, `/enc`), the en dash, em dash and horizontal bar that PowerShell also accepts as a prefix, and quoted values, then a `case` block (first match wins) labels each as `Remote Script Fetch`, `Encoded Command`, `Hidden Shell Execution` or `Suspicious Explorer-Spawned Network Command`.
3. **Triage Output:** Groups by host, user, parent, image and signal with execution count, first/last seen and up to five sample command lines. The sort keeps up to 20,000 rows, because the default of 200 would cut off users who ran the command only once.

### How to Adapt This Query

1. **Time Picker**: Run across `Last 7 days` for routine hunting or `Last 24 hours` for rapid triage.
2. **Account Exclusions (`UserName!=`)**: Add developer or IT admin naming conventions if engineers frequently run `curl` or `irm` from `Win + R` or `cmd.exe`.
3. **Domain/Package Exclusions (`CommandLine!=`)**: Replace `raw.githubusercontent.com/your-org/` with trusted internal script repositories or package managers used in your environment.
4. **Broaden to Browser Parents**: If hunting for drive-by protocol handler abuse alongside `Win + R`, extend `ParentBaseFileName` to include `chrome.exe`, `msedge.exe`, and `firefox.exe`.

### Known gaps

* The package-manager exclusion is a plain text match. The same words before any `#`, for example in a chained command, still hide a row. Clear the exclusion if you want to see everything.
* `-w 1` also hides the window, but it looks the same as the timeout in `ping -w 1`. It is not counted as a hidden window, so such a command is only reported when another pattern matches.

## Triage & Investigation Steps

* **Pivot to network telemetry:** Search `NetworkConnectIP4` and `DnsRequest` on the same `ComputerName` using the `TargetProcessId` (or within 2 minutes of `FirstSeen`) to identify the remote C2 domain/IP and verify whether Falcon blocked the connection.
* **Check RunMRU & browser history context:** Review surrounding `ProcessRollup2` events for browser activity (`chrome.exe`, `msedge.exe`) immediately prior to `FirstSeen` to identify the lure URL.
* **Inspect follow-on child processes:** Follow the process tree from the matched `TargetProcessId` to check for dropped binaries (`PeFileWritten`, `ScriptFileWritten`) or persistence (`ScheduledTaskRegistered`).
* **Verify domain reputation:** Check any URL or IP in `CommandLine` against threat intelligence; pay special attention to typosquatted vendor domains, Cloudflare Tunnel / Paste / raw hosting links, or newly registered domains.

## Known False Positives

* Developers installing CLI tools from official websites using `irm <url> | iex` (for example, `uv`, `scoop`, or `starship` installers).
* IT administrators running documented troubleshooting commands from internal knowledge-base articles.

## References

* MITRE ATT&CK: `T1204.004` — User Execution: Malicious Copy and Paste
* MITRE ATT&CK: `T1059.001` — Command and Scripting Interpreter: PowerShell
* MITRE ATT&CK: `T1105` — Ingress Tool Transfer
