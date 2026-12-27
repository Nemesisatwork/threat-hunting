---
id: TH-KQL-0013
title: Quick Assist Session Followed by a Payload
platform: kql
product: Microsoft Defender XDR
tactic: command-and-control
techniques:
  - T1219
  - T1566.004
  - T1218.007
  - T1547.001
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-22
data_sources:
  - DeviceProcessEvents
  - DeviceRegistryEvents
query_file: quick-assist-session-payload.kql
---

# Quick Assist Session Followed by a Payload

## Hypothesis
- **What is happening:** Someone posing as IT support contacts a user over Microsoft Teams and talks them into opening Quick Assist and handing over control. The caller then installs malware by hand. In the case Unit 42 published on 2026-12-09, Quick Assist started at 16:48:21. The caller ran an MSI from the user's Downloads folder, and by 16:51:50 a Run key pointed at the malware. A second MSI followed about two minutes after the first payload ran. That malware's operators also run `nltest /dclist:` by hand within about 10 minutes of a new infection. Microsoft described a similar scam on 2026-10-30 that ran a renamed Bun runtime from a fake update folder, `AppData\Roaming\KB<numbers>`.
- **Why it blends in / why alerts miss it:** Quick Assist is a signed Microsoft tool and the user opened it willingly. The payload is started from the desktop, so `QuickAssist.exe` is usually not its parent. This hunt links the two by device and time instead.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting: `DeviceProcessEvents` (`FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessVersionInfoOriginalFileName`) and `DeviceRegistryEvents` (`RegistryKey`, `RegistryValueName`, `RegistryValueData`).
- **Prerequisites:** Windows devices onboarded to Defender for Endpoint.

## Query Logic
1. **Tunable Parameters:** `Lookback`, `SessionWindow` (60 minutes), `ExcludedDevices`, runtime names, context tools and the path patterns.
2. **Sessions:** Quick Assist starts several processes each time. Starts on one device that are no more than `SessionWindow` apart become one session. Each start keeps the window open, so a payload 20 minutes after a restart still counts.
3. **Signals after a Quick Assist start, on the same device:**

   | Signal | What matches | Alone? |
   |---|---|---|
   | `MSI from User-Writable Path` | `msiexec.exe` with an install, repair or advertise switch (`/i`, `/package`, `/a`, `/f`, `/j`) followed by an `.msi` under `Users`, `ProgramData`, `PerfLogs`, `C:\Temp` or `Windows\Temp`. Removal (`/x`, `/uninstall`) does not match | Yes |
   | `Run Key to User-Writable Path or Script` | A `Run` or `RunOnce` value pointing at such a path, at a script file, at `powershell.exe`, `pwsh.exe` or `mshta.exe`, or at those names without `.exe` when given arguments | Yes |
   | `Logon Task to User-Writable Path` | `schtasks /create` with `ONLOGON` and such a path | Yes |
   | `Domain Discovery (nltest)` | `nltest /dclist` or `/domain_trusts` | Yes |
   | `Script Runtime from User-Writable Path` | Bun, Python, Java or Node running from such a path | Only if renamed or in `AppData\Roaming\KB<numbers>` |

4. **Rule for developers:** Many developers run Python, Node, Java or Bun from their own profile. A runtime under its normal name therefore never makes a row alone. It counts only when another signal is present.
5. **Evidence and Context:** `Evidence` lists the signals that can make a row alone, up to 100. `Context` lists ordinary runtimes and `ipconfig`, `tasklist`, `klist` and `whoami`, up to 50. The four tools are never scored. Each entry starts with its time, and both lists are sorted by it.
6. **Triage Output:** One row per device and session. Severity follows the number of different signals: one is medium, two is high, three or more is critical. Repeats of one signal do not raise it. `FirstSignal` and `LastSignal` cover the listed signals only, not the four context tools.

### How to Adapt This Query
- **`ExcludedDevices`:** Add help desk and packaging devices. If your company does not use Quick Assist, leave it empty and treat every row as important.
- **`SessionWindow`:** Use 30 minutes for fewer rows. The published case fits inside 20.
- **`KnownRunRx`:** Skips OneDrive's own autostart and its cleanup commands. Other per-user apps such as chat clients also write Run values into `AppData`; add their exact paths, not whole folders.
- **`ContextTools`:** Add other tools you want to see beside a row.

### Not verified
- **Nothing here has been run on live data.** The tests replay made-up events through a Python copy of the logic, including the Unit 42 timeline.
- **Scheduled task path:** Unit 42 prints the `schtasks` command without the program it runs, and says the attempt was blocked. Requiring a user-writable path is inferred. A command logged exactly as printed would not match.
- **Other inferred parts:** `/domain_trusts`, the script file types, the PowerShell and `mshta` Run values, the OneDrive forms, the `python3.14t.exe` name of free-threaded Python, and the original file names of Python, Java and Node. Bun's comes from Microsoft's query. The `KB<numbers>` folder pattern was rebuilt from a summary of the Microsoft page, not copied from its text.

### Known gaps
- An MSI given by a relative path, by a network share, by a web address or with the `\\?\` prefix does not match. A package without the `.msi` extension (`msiexec /i C:\Users\a\b.tmp`) does not match either; whether msiexec installs it was not checked.
- A Run value that holds only a web address or another downloader, such as `curl`, does not match. A web address alone is left out because browser web apps start that way.
- A portable runtime under its normal name, outside a `KB` folder and with no other signal, is not reported.
- Startup folder shortcuts, which Unit 42 also saw, are not covered. Neither are tasks created from an XML file or with PowerShell.
- Other remote support tools are not covered.
- In a run of Quick Assist starts longer than a day, a payload near the split can appear in two rows.

## Triage & Investigation Steps
1. Ask the user who called them and how. Real support staff should have a ticket for the session.
2. Read `Evidence` from top to bottom; it is in time order. An MSI from Downloads followed by a Run key or `nltest` within minutes is close to the published attack.
3. Check Teams for a chat or call from an outside account just before `SessionStart`.
4. In `DeviceNetworkEvents`, look for where the MSI came from and what the new program connected to.
5. If it is malicious, isolate the device and reset the user's password. Also reset any admin account used in that window: in the Unit 42 case an admin prompt appeared about 15 minutes into the session, while the caller could still see the screen.

## Known False Positives
- Real help desk sessions that install an MSI from Downloads. Expect single-signal, medium rows.
- Per-user apps that write a Run value during a session, such as chat or meeting clients.
- Admins who run `nltest` while fixing a domain problem over Quick Assist.
- Programs that ship a renamed runtime. Tools compiled with Bun may keep Bun's original file name (not checked).
- A developer's ordinary runtime can raise another signal by one level.

## Indicators (reported 2026-12-09 and 2026-10-30; leads only, not used by the query)
- `z2026v.msi` `7b480d9c12d9a674d1535fd96ded484956c44762fa2b4577eb28f519dad6c39b`, `nv26.msi` `be5654d2c1985e19c397bb6691fdd08940f25aae82f3267ddeb87a60495f291d`, `PanelClient.exe` `9968294eed98a669e0c989e14f7584998ce59e01167aba76ccce1bc145b26561` (SHA-256).
- `89.124.72[.]122` (command server) and `fpsrc-namezone.centralus.cloudapp.azure[.]com` (staging server).
- Folders `%LocalAppData%\PanelClient` and `%LocalAppData%\71nxNvWHFeDs`; Run value `PanelClient`.
- Microsoft, initial access scripts (SHA-256): `85b6c424117494d3056e88689dbc94c75e9afdb187a339714043aec0da109f17`, `f326201269f1ee2f803ae435317507263bb6e0dbfdeb70bd1bb5446e2e46f001`, `06c5c14f043aee3bcc5843b5f50909623d5c9a6239a7c1fba9cddad4111469e7`.

## References
- MITRE ATT&CK T1219 Remote Access Tools: https://attack.mitre.org/techniques/T1219/
- MITRE ATT&CK T1566.004 Spearphishing Voice: https://attack.mitre.org/techniques/T1566/004/
- MITRE ATT&CK T1218.007 Msiexec: https://attack.mitre.org/techniques/T1218/007/
- MITRE ATT&CK T1547.001 Registry Run Keys / Startup Folder: https://attack.mitre.org/techniques/T1547/001/
- Unit 42, fake IT support, Mister Shell and EtherRAT: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-09-Fake-IT-Support-for-Mister-Shell-RAT-and-EtherRAT-Dropper.txt
- Microsoft, help desk impersonation and AD CS abuse: https://www.microsoft.com/en-us/security/blog/2026/10/30/help-desk-impersonation-ad-cs-abuse-investigating-esc1-esc8-intrusion-paths/
