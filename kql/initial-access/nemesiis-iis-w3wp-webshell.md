---
id: TH-KQL-0004
title: NemesIIS Exploitation Footprint on IIS Servers
platform: kql
product: Microsoft Defender XDR
tactic: initial-access
techniques:
  - T1190
  - T1505.003
status: experimental
severity: critical
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - DeviceProcessEvents
  - DeviceFileEvents
query_file: nemesiis-iis-w3wp-webshell.kql
---

# NemesIIS Exploitation Footprint on IIS Servers

## Hypothesis
- **What is happening:** After NemesIIS (CVE-2026-142748) gives an attacker code execution inside the IIS worker process (`w3wp.exe`), they run commands (`cmd /c whoami`, `ipconfig`, `netstat`), compile and run tooling through `MSBuild.exe`, and drop web shell pages (`.aspx`, `.ashx`) into the web root so they keep access after the server is patched. Reported shells use keyed names like `_vti_<6 hex>.aspx` in `aspnet_client` or `system_web`.
- **Why it blends in / why alerts miss it:** `w3wp.exe` legitimately starts the VB and C# compilers every time ASP.NET compiles a page, so naive "w3wp spawned a process" alerts are noisy and often tuned away. This hunt ignores the compilers and looks only for shells, recon tools, MSBuild and new script pages.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel (`DeviceProcessEvents`, `DeviceFileEvents`).
- **Prerequisites:** IIS servers onboarded to Microsoft Defender for Endpoint.

## Query Logic
1. **Tunable Parameters (`let` block):** Lookback, the list of suspicious child processes, web-root folder names, and a device allowlist.
2. **Signal A, suspicious children:** `w3wp.exe` starting a shell, recon tool, `certutil`, `reg`, `schtasks` or `MSBuild.exe`. MSBuild is labelled separately because it has no legitimate use under IIS.
3. **Signal B, script pages:** `w3wp.exe` creating, changing or renaming an `.aspx`/`.ashx`/`.asmx`/`.asp` file in a web root. Keyed `_vti_<hex>.aspx` names are labelled separately.
4. **Triage Output:** One row per server and app pool with the signals seen, command lines or file paths, counts and first/last seen, sorted by number of distinct signals.

### How to Adapt This Query
- **`Lookback`:** The default 30d is the most that Defender advanced hunting keeps. Exploitation started on 8 Dec 2026. Once that date is more than 30 days ago, run the hunt in Sentinel with a longer `Lookback` and portal time range, if your workspace keeps the data that long. The Sentinel tables have no `Timestamp` column, so replace `Timestamp` with `TimeGenerated` there.
- **`ExcludedDevices`:** Add build or test web servers where apps legitimately shell out.
- **`SuspiciousChildren`:** Add other tools seen in your environment; never add `vbc.exe`, `csc.exe` or `cvtres.exe` (normal page compilation).
- **`WebRoots`:** Add custom site folders if your sites do not live under `inetpub`.
- **Confidence note:** the `_vti_<hex>.aspx` name pattern comes from a single vendor summary; treat it as a hint, not proof.

## Triage & Investigation Steps
1. Open the device timeline at `FirstSeen` and confirm the parent is the IIS worker serving a public site.
2. For a script page, look at the file contents and hash; a small page with `Request`/`eval`-style code or a key check is a web shell. Remove it only after evidence is captured.
3. Look for persistence around the same time: scheduled tasks under `\Microsoft\Windows\DeviceHealth\`, folders `C:\ProgramData\DeviceHealth_*`, and a DLL listed in `preStartInitList.web` under `Temporary ASP.NET Files`.
4. Assume the ASP.NET machine key is stolen: patch, rotate the `machineKey`, and reset credentials used on the server.

## Known False Positives
- Web apps that legitimately call `cmd.exe` or PowerShell (report generators, legacy admin pages).
- Deployment tools (Web Deploy, CI agents) that run as the app-pool identity and write `.aspx` files during releases.

## References
- Unit 42: NemesIIS (CVE-2026-142748) exploitation and MSBuild post-exploitation (Dec 2026).
- Huntress: NemesIIS exploitation on IIS servers running ASP.NET (Dec 2026).
- CISA alert, 10 Dec 2026: Critical vulnerabilities impacting ASP.NET and .NET Framework.
