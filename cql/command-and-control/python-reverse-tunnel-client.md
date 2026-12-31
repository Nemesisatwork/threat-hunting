---
id: TH-CQL-0011
title: Python Reverse Tunnel Client - Interpreter Started with --server and --uuid, or Hidden in a Shared Folder
platform: cql
product: CrowdStrike Falcon LogScale
tactic: command-and-control
techniques:
  - T1572
  - T1090
  - T1059.006
status: testing
severity: high
author: Nemesisatwork
date: 2026-12-31
data_sources:
  - ProcessRollup2
query_file: python-reverse-tunnel-client.cql
---

# Python Reverse Tunnel Client - Interpreter Started with --server and --uuid, or Hidden in a Shared Folder

## Hypothesis
- **What is happening:** An intruder unpacks the normal Python runtime on a host, often in `C:\Users\Public\python\`, and uses it to run a small tunnel script. The script connects out to the attacker over port 443. The attacker then reaches other internal machines through that host. Huntress, ThreatDown (Barracuda ransomware) and Microsoft each described such a client between August and December 2026.
- **Why it blends in / why alerts miss it:** The runtime is genuine and comes from python.org, `pythonw.exe` shows no window, and the traffic looks like normal HTTPS. Server names change from case to case. What stayed the same in the published commands is that Python gets both a `--server` and a `--uuid` argument.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM, `#event_simpleName=ProcessRollup2`, Windows.
- **Prerequisites:** `CommandLine`, `ImageFileName`, `ParentBaseFileName` and `GrandParentBaseFileName` collected.

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** Build hosts, servers your own Python agents use, and known folders under `ProgramData`. Run it over at least 7 days: a tunnel that is already up makes no new process event.
2. **Normalization & Behavioral Indicators:**
   - **Python:** the file name is `python`, `pythonw`, `py` or `pyw`, with or without a version. Any other program counts only if its first argument, after short options such as `-u`, is a `.py`, `.pyc`, `.pyw`, `.pyz` or `.pyzw` script, and both tunnel arguments follow. PowerShell is left out, because the Python process it starts has its own event.
   - **Tunnel arguments:** both `--server` with a value and `--uuid` with a value, in any order, with one or two dashes, a space or `=`, and quotes or not. Longer names such as `--server-name` do not count. The script name, `--cert` and `--port` are not needed.
   - **Shared folder:** the runtime or the script itself is in `C:\Users\Public` or `C:\ProgramData`. A shared path that is only an argument, such as a log file, does not count. Known folders are checked for the runtime and the script separately, so a known runtime does not hide a script in another folder.
3. **Triage Output:** One row per host and finding, highest severity first, with the users, server names, parents and sample command lines:

   | Severity | Finding |
   |---|---|
   | 1-high | Python with both arguments, from a shared folder |
   | 1-high | Python with both arguments and no window (`pythonw`), outside Program Files |
   | 1-high | A script with both arguments, run by a program not named Python |
   | 2-medium | Python with both arguments and none of the signs above |
   | 3-low | `pythonw` running from a shared folder, or running a script there, without both arguments or with an approved server |

### How to Adapt This Query
- **Approved servers:** replace `agent-hub\.corp\.example` with the servers your own agents use, separated by `|`. Write each one as the `Server` column shows it, with any port or `https://`. Put a backslash before every dot and slash, and keep `^(` and `)$`. A match removes only the tunnel finding. The 3-low shared folder finding for `pythonw` stays.
- **Known folders:** replace `vendor_agent_example` with your vendor's folder under `ProgramData`. The list is on two lines, so change both. The conda names are the usual ones for an install for all users.
- **Do not add backup product names without checking the host.** In these intrusions the attackers named their own `ProgramData` folders `CommvaultCompleteBackup`, `ArcserveUDP`, `VeritasAltaRecoveryVault`, `AzureRecoveryServices` and `DattoBackupify`.
- **Build hosts:** replace `python_build_host_example`. Upper and lower case must match the `ComputerName` in your data.
- **Too many low rows:** remove the `3-low` line in section 5.

## Triage & Investigation Steps
1. Look at `Server`, the script path and the parent. Ask whether a known product or developer on that host uses this server. If nobody does, treat a high row as an open tunnel and isolate the host.
2. Save the script, any `cert.pem` next to it and the whole folder before cleaning up.
3. Check the parents. In the reports the client was started by PowerShell or by the intruder's own implant (`bin.exe`). Look for scheduled tasks and hidden folders with backup product names under `ProgramData`.
4. Look at network events from the Python process: a long connection to port 443, and connections to many internal hosts and ports such as 445 or 3389.
5. Look for logons on other machines that come from this host, and for registry hive files (`*.hive`) or archives in `C:\Users\Public`. If hives were taken, reset the credentials on them.
6. Search all hosts for the same server name and the same script.

## Known False Positives
- Your own or a vendor's Python agent that takes `--server` and `--uuid`. Under Program Files it shows as medium, and as high if it sits in `ProgramData`.
- Developers testing such an agent. In a virtual environment `python.exe` gives medium and `pythonw.exe` gives high.
- A tool with its own file name that runs a script with both arguments, for example PyPy or a test runner.
- Vendor agents that run `pythonw.exe`, or a script started by `pythonw.exe`, from `ProgramData` give low rows until their folder is in the list. A virtual environment inside a shared folder does the same.

**Not covered**
- A client packed into a single program, or a renamed Python started with `-m` or with a script that has none of the script endings above.
- Arguments that were renamed, shortened (`--serv`) or moved to a file or variable. `pythonw` in a shared folder still gives a low row then.
- A script in another folder without both arguments. Unit 42 describes a Python backdoor under `%LOCALAPPDATA%\<9 characters>\`.
- A script given by relative path while Python is installed elsewhere: the folder is not visible, so only the arguments can match.
- A script after a two-dash interpreter option, such as `--check-hash-based-pycs never`: the script path is not read.
- An interpreter path with spaces and no quotes: the script path is then not read, only the arguments and the runtime folder. A renamed interpreter started this way is missed.
- `python.exe` with a console window in a shared folder, when the two arguments are not both there.
- `pythonw` installed elsewhere that runs a shared-folder script with another ending, such as `.txt`, without both arguments.
- Short 8.3 names, network paths, paths with `..` and files placed inside a known folder.
- Linux and macOS.

**Not verified**
- The query has been tested on made-up events only, not on live Falcon data.
- Microsoft shows its command line only in a picture. The argument names there come from its hunting query. The Huntress loader article describes the same tunnel but shows neither argument.
- The sources do not say that all of these intrusions were by the same group.
- A renamed interpreter, a `.pyz` or `.pyzw` script and the `=` and quoted forms are assumed variants. The reports show `pythonw.exe` with spaces.
- The conda folder names under `ProgramData` were not confirmed in the vendor's documentation.
- Microsoft maps the tunnel to T1572. T1090 is added here because Microsoft describes SOCKS-style proxy access to internal hosts.

## Indicators (not used by the query)
- `forest-pet[.]com`: Huntress, 2026-12-15.
- `configs[.]centralus[.]cloudapp[.]azure[.]com`: ThreatDown, 2026-12-17. Do not block all of `cloudapp.azure.com`, which is a shared Microsoft domain.
- `gitnow[.]dev`: Microsoft, 2026-08-28.
- `client.py` MD5 `23445404d8332a80b949ea21d1800780`: ThreatDown, 2026-12-17.

## References
- MITRE ATT&CK T1572 Protocol Tunneling: https://attack.mitre.org/techniques/T1572/
- MITRE ATT&CK T1090 Proxy: https://attack.mitre.org/techniques/T1090/
- MITRE ATT&CK T1059.006 Python: https://attack.mitre.org/techniques/T1059/006/
- Huntress, TerminalFix intrusion: https://www.huntress.com/blog/terminalfix-lure-hands-on-keyboard-intrusion
- Huntress, Lorem Ipsum Loader: https://www.huntress.com/blog/inside-lorem-ipsum-loader
- ThreatDown, Barracuda ransomware: https://www.threatdown.com/blog/inside-barracuda-ransomware/
- Microsoft, TerminalFix campaign: https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/
- Unit 42, SynkLoader: https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-12-29-Fake-IT-Support-Campaign-Delivers-SynkLoader-Variants-and-28-Extension-Cloud-Exfiltration.txt
- Python on Windows (executable names): https://docs.python.org/3/using/windows.html
- Python zip applications (`.pyz`): https://docs.python.org/3/library/zipapp.html
- LogScale in(): https://library.humio.com/crowdstrike-query-language/functions-in.html
- LogScale case statements: https://library.humio.com/crowdstrike-query-language/syntax-conditional.html
- LogScale sort(): https://library.humio.com/crowdstrike-query-language/functions-sort.html
