---
id: TH-CQL-0009
title: Script Host Credential Harvest - Browser Stores, Credential Manager, PuTTY/WinSCP/FileZilla and SSH Keys
platform: cql
product: CrowdStrike Falcon LogScale
tactic: credential-access
techniques:
  - T1555.003
  - T1555.004
  - T1552.001
  - T1552.004
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-20
data_sources:
  - ProcessRollup2
query_file: script-host-credential-harvest.cql
---

# Script Host Credential Harvest - Browser Stores, Credential Manager, PuTTY/WinSCP/FileZilla and SSH Keys

## Hypothesis
- **What is happening:** A stealer delivered as VBScript, JScript, HTA or hidden PowerShell runs built-in tools to collect saved credentials: `findstr`/`Select-String` for browser databases (`Login Data`, `Cookies`, `Web Data`, `Local State`, Firefox `logins.json`, `key4.db`), `cmdkey /list` and `vaultcmd /list*` for Credential Manager, `reg query/export` of PuTTY and WinSCP saved sessions, and `type`/`copy` of FileZilla site files and SSH private keys. In the December 2026 DEUTZ SerDia updater supply-chain attack, `DeutzUpdateTool.exe` dropped `zz9911*` Startup VBScripts; `wscript.exe` then started a hidden `zz9911.ps1` and ran `reg`, `cmdkey` and `findstr` as children of the script hosts, plus `rundll32` on `C:\ProgramData\zz9911probe\zzd64.dll,Run` for browser-key recovery.
- **Why it blends in / why alerts miss it:** Every tool is a signed Windows binary and admins run `cmdkey /list` or `reg query` by hand. The tell is lineage: a script host (or a hidden or scheduled PowerShell) running these commands, not a person at a console.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM (`#event_simpleName=ProcessRollup2`, `event_platform=Win`).
- **Prerequisites:** Falcon sensor with `ImageFileName`, `CommandLine`, `ParentBaseFileName` and `GrandParentBaseFileName` collected.

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** Windows process starts of `findstr`, `cmdkey`, `vaultcmd`, `reg`, `regedit`, `cmd`, `xcopy`, `robocopy`, `esentutl`, `powershell`, `pwsh` or `rundll32` whose command line, after carets are removed (`co^py`, `ty^pe`, `.s^sh`: cmd builtins start no child process, so the obfuscated line is the only record), names a target (`Login Data`, `Cookies`, `cmdkey`, `SimonTatham`, `Martin Prikryl`, `FileZilla`, `.ssh`, `.dll`, `ProgramData`/`PROGRA~` ...). Allowlisted hosts and parent/grandparent agents (`backup_agent_example`, `edr_agent_example`, `password_manager_example`) are dropped. A lineage `case` with no default keeps only events where:
   - the parent is `wscript`, `cscript`, `mshta` or `WmiPrvSE` (WMI `Win32_Process.Create`); or
   - the parent is `cmd`, `powershell`, `pwsh` or `conhost` (`conhost --headless` hop) and the grandparent is `wscript`, `cscript`, `mshta`, `WmiPrvSE`, `svchost` (scheduled tasks) or `DeutzUpdateTool` (tunable updater list); or
   - the process is `cmd`, `powershell` or `pwsh` started directly by `svchost` (a scheduled task; `cmd` builtins such as `type` and `copy` create no child); or
   - the process is PowerShell started with a hidden window (`-w hidden`, `-WindowStyle h`, `-w 1`, also with an en/em dash). `-Width`, `-wd`, `-WaitSeconds` and `ping -w 1000` do not count.
   So `explorer -> cmd -> cmdkey /list` and `explorer -> powershell -> cmdkey /list` (an admin at a console) do not match.
2. **Behavioral Indicators:** The patterns below run on the command line without carets. The hidden-window test above and the IOC test read the line as logged. A `case` (first match wins; unmatched events are dropped) sets `Signal`:
   - `Browser Credential DB Copied`: `copy`/`xcopy`/`robocopy`/`Copy-Item`/`esentutl`/`Compress-Archive`, a read (`type`/`gc`/`Get-Content`/`cat`) or an inline .NET `::Copy(`/`::ReadAll*(` of `Login Data`, `Cookies`, `Web Data` or `Local State` under `Google\Chrome\User Data` or `Microsoft\Edge\User Data` (either slash; also `robocopy "...\User Data" dest "Login Data" /s`), or of `logins.json`/`key4.db` under `Mozilla\Firefox\Profiles\`. A copy of a wildcard such as `Login*` or `Cook*` also counts. A copy verb on the whole `User Data`, `User Data\Default` or `User Data\Profile N` folder also counts.
   - `Browser Credential Store Search`: `findstr` whose search string (after `/` or `-` flags, optionally `/c:`) is one of those file names, or `Select-String`/`sls` with the name as a quoted or separate argument. A name that is only part of a path (`C:\logs\Cookies\sync.log`) does not count.
   - `Windows Credential Manager Enumeration`: `cmdkey /list` (also `/list:<target>`), `vaultcmd /list`, `/listcreds:`, `/listschema` etc.
   - `PuTTY or WinSCP Saved Sessions Read`: `reg query|export|save`, `regedit /e`, or `Get-ItemProperty`/`Get-ChildItem`/`Get-Item` and their aliases (`gci`, `gp`, `gpv`, `gi`, `dir`, `ls`) on `SimonTatham\PuTTY`, `Martin Prikryl\WinSCP 2` or the vendor parent key (`SimonTatham`, `Martin Prikryl`, which holds the same sessions). `reg add` and `regedit /s` imports do not match.
   - `FileZilla or SSH Key File Read`: `type`/`copy`/`more`/`Get-Content`/`cat`/`Copy-Item` (and `findstr`/`Select-String` for FileZilla) of `FileZilla\sitemanager.xml`, `FileZilla\recentservers.xml` or `.ssh\id_rsa|id_ed25519|id_ecdsa|id_dsa` (either slash, so `~/.ssh/id_ed25519` too). `Compress-Archive` counts as a copy. A copy or read of the whole `.ssh` folder (`.ssh`, `".ssh\"`, `.ssh\*`, `.ssh\id_*`) and a copy or read of the whole `Roaming\FileZilla` / `%APPDATA%\FileZilla` folder (also `FileZilla\*.xml` and `FileZilla\*.*`, with or without a space before a redirect or pipe) also count. A `-Type` parameter (`New-Item -Type Directory ...\.ssh`) is not the `type` verb. Public keys (`id_rsa.pub`) and `ssh -i` do not match.
   - `Script Host Ran Rundll32 DLL from ProgramData`: `rundll32` loading a file of any extension under `\ProgramData\` (or the 8.3 form `\PROGRA~3\`) with an export (`,Run`, `,#1`).
   A last `case` appends ` + zz9911 IOC` when the command line holds `zz99NN` (`zz9911`, later `zz9977`), `zzd32.dll`/`zzd64.dll` or `deutz-diagnose.de`, the image name holds `zz99NN`, or the parent or grandparent is `DeutzUpdateTool.exe`. IOCs never surface an event on their own.
3. **Triage Output:** Groups by host, user and `Signal` with counts, first/last seen and up to ten grandparent, parent, image and command-line samples, sorted by count with `limit=20000`, because the default of 200 rows would cut off the rarest groups.

### How to Adapt This Query
- **Agent allowlist:** Replace `backup_agent_example|edr_agent_example|password_manager_example` in both exclusion lines with the image names of backup, EDR, RMM or password-manager agents that run scripts touching these files.
- **Updater list:** Add other vendor updaters that must never start scripts to `DeutzUpdateTool` in the lineage line; keep the IOC line for the DEUTZ-specific label.
- **Scheduled tasks:** `svchost` as parent or grandparent covers scheduled-task scripts. Remove both if your admin automation runs `cmdkey /list` from tasks and you prefer fewer hits.
- **Browsers:** Add `BraveSoftware\Brave-Browser`, `Opera Software` or other Chromium user-data paths to the copy line.
- **Hosts:** Replace `gold_image_build_example`.
- **Known gaps:** File reads done inside the script engine (VBScript `FileSystemObject`, PowerShell `[IO.File]::ReadAllBytes` in a script file) or by the DLL do not create a process event; pair with `FileOpen`/file-read telemetry. A non-hidden PowerShell under `explorer` running these commands is not matched. Neither are external tools (`cmdkey`, `reg`, `findstr`) started by a hidden `-File` script whose own parent is `explorer` (Startup-folder LNK such as `zz9911.lnk`, or a Run key): the hidden flag is only on the PowerShell line, and tagging it needs a self-join on `ParentProcessId`. Hunt those children with a `ParentBaseFileName=powershell.exe` + `GrandParentBaseFileName=explorer.exe` search and check the parent command line by hand. A script host further up than the grandparent is not matched either. The bare `DeutzUpdateTool.exe -> wscript.exe zz9911*.vbs` start and the collector traffic to `deutz-diagnose[.]de` are not surfaced here (no credential command); hunt them with the IOCs below in file and network telemetry. In the published chain the credential commands run under `wscript -> powershell`, so their own lines rarely carry `zz9911`: a missing `+ zz9911 IOC` suffix does not clear a hit; check the collected parent/grandparent and the script path. Locating files with `dir /s /b "Login Data"` or `gci -Filter 'Login Data'` is not matched. `findstr` or `Select-String` on `FileZilla\*.xml` is not matched either, only on the named files. FileZilla files given by another wildcard (`copy ...\FileZilla\sitemanager.*`, `type ...\FileZilla\site*.xml`) are missed. Carets inside an IOC name (`zz99^11probe`) hide only the IOC suffix, not the hit.

## Triage & Investigation Steps
1. Read the grandparent, parent and command line: which script (`.vbs`, `.js`, `.hta`, `.ps1`) ran it, from where (Startup folder, `C:\ProgramData\<folder>\`, `GroupPolicy\Machine\Scripts\Startup\`), and where output went (`>> keys.txt`, a copy target in ProgramData).
2. Check whether the script is known IT automation or a password-manager/backup agent; then add it to the allowlist.
3. Pivot on the host to file writes in the Startup and ProgramData paths, `rundll32` loads, and network connections from `wscript`, `cscript` or `powershell` around the same time. Reset browser, Credential Manager, PuTTY/WinSCP/FileZilla and SSH credentials for the user if confirmed.
4. **IOCs (DEUTZ SerDia updater stealer, published 2026-12, from the Microsoft source below):**
   - Parent: `C:\Program Files (x86)\Sontheim\DeutzUpdateTool\DeutzUpdateTool.exe`
   - Paths: `C:\ProgramData\zz9911probe\`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\zz9911*`, `C:\Windows\SysWOW64\GroupPolicy\Machine\Scripts\Startup\zz9911gpo.vbs`
   - Files: `zz9911_beacon.vbs`, `zz9911v8.vbs`-`zz9911v14.vbs`, `zz9911.ps1`, `zz9911.exe`, `zz9911.lnk`, `zzd32.dll`, `zzd64.dll`; outputs `keys.txt`, `done10.txt`, `bk_<user>.txt`, `zzd_ran.txt`, `sys.txt`
   - Command: `rundll32.exe "C:\ProgramData\zz9911probe\zzd64.dll", Run`
   - Network: `hxxps://deutz-diagnose[.]de/zz9911b/c.php` (also `/zz9911b/b.php`, `/p.ps1`, `/g.php`; variant `/zz9977b/c.php`); historical IP `85.209.49[.]57`. The domain also hosts the legitimate update service.
   - SHA-256: `zzd32.dll` `b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb`; `zzd64.dll` `0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470`; `zz9911.ps1` `9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38`; `zz9911.exe` `65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715`; `zz9911_beacon.vbs` `07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505`; `zz9911gpo.vbs` `682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea` (more in the source).

## Known False Positives
- Logon or scheduled scripts that list Credential Manager entries (`cmdkey /list`) before mapping drives or adding RDP credentials.
- Browser migration or profile-backup scripts that copy `Login Data`/`Cookies` or the whole profile folder with `robocopy` or `Copy-Item`, and dotfile backups that copy `.ssh`.
- Deployment scripts that export PuTTY/WinSCP sessions to move them to a new machine.
- Scripts searching logs for the word `cookies` with `findstr`.
- Backup, EDR or password-manager agents not yet in the allowlist.
- Provisioning that copies a deploy key or a FileZilla site file *onto* a host (`copy \\fs01\deploy\keys\build_ed25519 C:\Users\svc\.ssh\id_ed25519`): the copy signals do not check direction, so the protected path as the destination also matches. Check which argument is the source.
- WMI-based management tools that run `cmdkey /list` or registry reads through `Win32_Process.Create` (parent `WmiPrvSE`).

## References
- Microsoft Security Blog, DEUTZ SerDia updater supply-chain attack (zz9911): https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/
- MITRE ATT&CK T1555.003 Credentials from Web Browsers: https://attack.mitre.org/techniques/T1555/003/
- MITRE ATT&CK T1555.004 Windows Credential Manager: https://attack.mitre.org/techniques/T1555/004/
- MITRE ATT&CK T1552.001 Credentials In Files: https://attack.mitre.org/techniques/T1552/001/
- MITRE ATT&CK T1552.004 Private Keys: https://attack.mitre.org/techniques/T1552/004/
- cmdkey (`/list`): https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmdkey
- PuTTY FAQ (registry key `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY`): https://www.chiark.greenend.org.uk/~sgtatham/putty/faq.html
- WinSCP configuration storage (`HKEY_CURRENT_USER\SOFTWARE\Martin Prikryl\WinSCP 2`): https://winscp.net/eng/docs/config
- Chromium user data directory (`%LOCALAPPDATA%\Google\Chrome\User Data`): https://chromium.googlesource.com/chromium/src/+/HEAD/docs/user_data_dir.md
- LogScale process lineage (ParentBaseFileName, GrandParentBaseFileName): https://library.humio.com/kb/kb-shorthand-process-processlineage.html
