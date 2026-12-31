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
  - T1218.007
status: testing
severity: high
author: Nemesisatwork
date: 2026-12-31
data_sources:
  - ProcessRollup2
query_file: clickfix-runmru-powershell-c2.cql
---

# ClickFix-Style User-Initiated Shell & Remote Payload Staging

## Hypothesis
In ClickFix and similar fake-CAPTCHA or troubleshooting social-engineering campaigns, victims are tricked into copying a malicious one-liner and pasting it into the Windows Run dialog (`Win + R`), which spawns `powershell.exe`, `mshta.exe`, or `cmd.exe` directly under `explorer.exe`. Because the user manually executes the command and initial stages often rely on legitimate tools (`irm`, `iwr`, `curl`, `mshta`) to pull a second-stage payload from a remote C2 server, signature-based AV may not fire until the payload lands on disk or attempts injection. Hunting for `explorer.exe` spawning shells or script interpreters with remote download or obfuscation flags catches the staging step early.

The same trick also works with `msiexec.exe`, which can install a package straight from a web address. On 2026-12-18 Unit 42 described a case where the pasted command was a quiet `msiexec` install and two letters in the `/package` switch were replaced with look-alike Unicode letters. The package installed a Node.js backdoor. A rule that looks for the word `package` misses this. People normally install local files, so `msiexec` started from the desktop with a web address is worth a look.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM (`#event_simpleName=ProcessRollup2`).
- **Prerequisites:** Falcon sensor on Windows endpoints with process-creation telemetry (including full `CommandLine`) ingested into LogScale.

## Query Logic
1. **Tuning & Environment Parameters:** Scopes to shells and script interpreters (`powershell`, `pwsh`, `mshta`, `cmd`, `wscript`, `cscript`, `curl`, `conhost`, `msiexec`) whose parent is `explorer.exe` (the Run dialog) or `cmd.exe`, and drops service/build accounts and known package-manager command lines. A package name after a `#` does not count, because PowerShell treats that text as a comment. This exclusion is not applied to `msiexec`, because a lure could put such words in its own web address.
   - For `msiexec` the query works on a cleaned copy of the command line. Addresses on your approved installer servers, quoted settings that contain spaces and quoted local paths are taken out first.
   - `msiexec` under `cmd.exe` is kept when the grandparent is `explorer.exe` or `WindowsTerminal.exe`, or is not known. Under any other grandparent, such as a deployment agent, it is dropped.
2. **Core Hunt Logic:** Keeps command lines with remote-fetch, hidden-window or encoded-command primitives, including the short forms of the switches (`-win hidden`, `-ec`, `-en`), the slash prefix (`/w hidden`, `/enc`), the en dash, em dash and horizontal bar that PowerShell also accepts as a prefix, and quoted values, then a `case` block (first match wins) labels each as `Remote Script Fetch`, `Encoded Command`, `Hidden Shell Execution` or `Suspicious Explorer-Spawned Network Command`.
   - `msiexec` is kept only when an `http(s)` address or a WebDAV path (`\\host@SSL\`, `\\host@8080\`, `\\host\DavWWWRoot\`, also written as `file://host@SSL/`) is an argument of its own, is glued to a switch, or is the value of `TRANSFORMS` or `PATCH`. An address in any other setting, such as `SERVERURL=https://...` of a local package, does not count.
   - The switch name is not checked. The rule therefore still works if the sensor drops or changes the Unicode letters.

   | Msiexec label | Meaning |
   | :--- | :--- |
   | `Msiexec Web Address, Non-ASCII Switch` | A web address, and a switch that contains a non-ASCII character. No normal installer does this. Treat as high. |
   | `Msiexec Web Address` | A web address with normal-looking switches. Can be IT support. Treat as medium until the server is known. |
3. **Triage Output:** Groups by host, user, parent, image and signal with execution count, first/last seen and up to five sample command lines. The sort keeps up to 20,000 rows, because the default of 200 would cut off users who ran the command only once.

### How to Adapt This Query

1. **Time Picker**: Run across `Last 7 days` for routine hunting or `Last 24 hours` for rapid triage.
2. **Account Exclusions (`UserName!=`)**: Add developer or IT admin naming conventions if engineers frequently run `curl` or `irm` from `Win + R` or `cmd.exe`.
3. **Domain/Package Exclusions (`CommandLine!=`)**: Replace `raw.githubusercontent.com/your-org/` with trusted internal script repositories or package managers used in your environment.
4. **Approved Installer Servers (first `replace`)**: Replace `deploy\\.corp\\.example`, which appears twice in the line (web address and WebDAV path), with your own server. Use `|` for more than one, and escape each dot as `\\.`. Upper and lower case do not matter. Keep the slash after the host, because without it `https://your-server@evil.example/` would pass. A second address on another server is still reported.
5. **Broaden to Browser Parents**: If hunting for drive-by protocol handler abuse alongside `Win + R`, extend `ParentBaseFileName` to include `chrome.exe`, `msedge.exe`, and `firefox.exe`. For `msiexec`, also add these names to the `explorer.exe` line in the case block that drops deployment scripts, or its rows are lost.

### Known gaps

* The Unicode label needs the sensor to keep the original characters. Whether Falcon does so is not confirmed. If they are dropped or turned into `?`, the row shows as `Msiexec Web Address`.
* A disguised switch with a local package is not reported.
* `msiexec` started by other parents, for example PowerShell, is not matched. A pasted PowerShell command with an `http(s)` address is still caught by the shell part of the hunt. One with only a WebDAV path is missed.
* Switches joined without a space and glued to the address (`/q/ihttp://...`) and `\\?\UNC\` paths are missed. No source was found that says `msiexec` accepts them. That `file:` works together with `@SSL` is also not confirmed.
* A renamed copy of `msiexec.exe`, quotes placed inside the word `http`, and a `TRANSFORMS` or `PATCH` value that is quoted and contains a space are missed.
* A plain share path such as `\\host\share\a.msi` is not reported, even if the host is on the internet and Windows falls back to WebDAV.
* Two spellings of an approved server are still reported: `file://host@SSL/` and a WebDAV path glued to the switch (`/i\\host@SSL\`). A web address inside a setting in single quotes that contains a space is reported too.
* An approved server that redirects to another site, or that hosts a bad package, is not reported.
* The account exclusion matches the start of the name, so it also hides a person whose name starts with `jenkins`. Use full account names if that matters.
* The `msiexec` part was tested on made-up events only, not on live Falcon data.
* The package-manager exclusion is a plain text match. The same words before any `#`, for example in a chained command, still hide a row. Clear the exclusion if you want to see everything.
* `-w 1` also hides the window, but it looks the same as the timeout in `ping -w 1`. It is not counted as a hidden window, so such a command is only reported when another pattern matches.

## Triage & Investigation Steps

* **For the `Msiexec` labels:** Ask the user whether a web page told them to paste a command. Check who owns the server in the address and whether IT support uses it. Then look at what `msiexec.exe` started: in the Unit 42 case it ran `wscript.exe //B //Nologo` on a `.vbs` file, followed by `node.exe` from a folder in `%LOCALAPPDATA%` and a new `HKCU` Run value. If you see these, isolate the host. The install runs in the Windows Installer service, so its children may sit under another `msiexec.exe` process: also search the host by time.
* **Pivot to network telemetry:** Search `NetworkConnectIP4` and `DnsRequest` on the same `ComputerName` using the `TargetProcessId` (or within 2 minutes of `FirstSeen`) to identify the remote C2 domain/IP and verify whether Falcon blocked the connection.
* **Check RunMRU & browser history context:** Review surrounding `ProcessRollup2` events for browser activity (`chrome.exe`, `msedge.exe`) immediately prior to `FirstSeen` to identify the lure URL.
* **Inspect follow-on child processes:** Follow the process tree from the matched `TargetProcessId` to check for dropped binaries (`PeFileWritten`, `ScriptFileWritten`) or persistence (`ScheduledTaskRegistered`).
* **Verify domain reputation:** Check any URL or IP in `CommandLine` against threat intelligence; pay special attention to typosquatted vendor domains, Cloudflare Tunnel / Paste / raw hosting links, or newly registered domains.

## Known False Positives

* Developers installing CLI tools from official websites using `irm <url> | iex` (for example, `uv`, `scoop`, or `starship` installers).
* IT administrators running documented troubleshooting commands from internal knowledge-base articles.
* Help desk staff installing a package from an internal web server with `Win + R` or a command prompt. Add the server to the approved list.
* A user opening an `.msi` file in a SharePoint or other WebDAV folder shown in File Explorer.
* A user double-clicking a batch file that installs from a vendor's website.

## Indicators (dated 2026-12-18, from Unit 42, not used by the query)

* Script on hacked websites that shows the lure: `keywordstatic[.]com`
* Package delivery: `fitrecorscs[.]help`, `oconlrol[.]help`, `farecosdc[.]help`, `96.62.217[.]75`
* Command and control: `fltrecorscs[.]help`, `96.62.217[.]74`
* Files in `%LOCALAPPDATA%\IndigoSepia\`: `HostRuntime89.vbs`, `TanSlate.js`. The folder name is likely to differ on other hosts.
* SHA-256 of `ms-calidion.msi`: `02b2d470e1bd063d57603501d393c77ea8c5a4d3d68c974a13181d84798e3d1c`
* SHA-256 of `TanSlate.js`: `077fa18cc808a5e96b2e0e4e0632b99048c8881ca2bc2e4c8ab7f47952154001`
* SHA-256 of `HostRuntime89.vbs`: `4579c1a6d7edca7701bfa562d3b6184d76bf0a3ed1a9e981cd4320f83c24480c`

## References

* MITRE ATT&CK: `T1204.004` — User Execution: Malicious Copy and Paste
* MITRE ATT&CK: `T1059.001` — Command and Scripting Interpreter: PowerShell
* MITRE ATT&CK: `T1105` — Ingress Tool Transfer
* MITRE ATT&CK `T1218.007` Msiexec: https://attack.mitre.org/techniques/T1218/007/
* Unit 42, ClickFix pushes malicious MSI for Node.js backdoor (2026-12-18): https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-12-18-ClickFix-pushes-malicious-MSI-for-Node_js-backdoor.txt
* Microsoft, msiexec from a web address: https://learn.microsoft.com/en-us/windows/win32/msi/downloading-an-installation-from-the-internet
* Microsoft, msiexec command-line options: https://learn.microsoft.com/en-us/windows/win32/msi/command-line-options
* Microsoft, WebDAV path format: https://learn.microsoft.com/en-us/windows/win32/api/davclnt/nf-davclnt-davgethttpfromuncpath
* IT Hit, `DavWWWRoot` in WebDAV paths: https://ithittest.azurewebsites.net/server/access/windows
* LogScale `replace()`: https://library.humio.com/crowdstrike-query-language/functions-replace.html
* LogScale regex syntax: https://library.humio.com/crowdstrike-query-language/syntax-regex2-syntax.html
* LogScale regex flags: https://library.humio.com/crowdstrike-query-language/syntax-regex-flags.html
* LogScale operators, missing fields and `!=`: https://library.humio.com/crowdstrike-query-language/syntax-operators.html
