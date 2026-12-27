---
id: TH-KQL-0010
title: Chromium Secure Preferences Tampering, Headless CDP Extension Install and OpenCode --auto Runner (ClickFix PDF Viewer)
platform: kql
product: Microsoft Defender XDR
tactic: persistence
techniques:
  - T1176.001
  - T1053.005
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-20
data_sources:
  - DeviceFileEvents
  - DeviceProcessEvents
query_file: browser-secure-preferences-tamper.kql
---

# Chromium Secure Preferences Tampering, Headless CDP Extension Install and OpenCode --auto Runner (ClickFix PDF Viewer)

## Hypothesis
- **What is happening:** A ClickFix lure (fake reCAPTCHA) makes the user paste a PowerShell command that installs a fake "PDF Viewer" unpacked extension into Chrome, Edge, Brave or Opera. The installer closes the browser, points a temporary directory junction at the user-data folder, starts a hidden headless browser with a remote debugging port and clicks through the extensions page over the DevTools Protocol. It also rewrites `Secure Preferences` and recomputes the per-entry HMACs and the global `super_mac` so the browser accepts the extension. A second component downloads a real OpenCode release to `%LOCALAPPDATA%\PDFViewer\opencode` and runs it with `--auto` (automatic approval) and an `OPENCODE_CONFIG` file that allows everything, so an AI agent collects system info and browser cookie databases into `stage1_<device-id>.zip` and uploads it. A scheduled task, `PDFViewerMaintenance`, runs hidden PowerShell with an execution-policy bypass every hour to repair and relaunch all of it.
- **Why it blends in / why alerts miss it:** The browser rewrites its own `Secure Preferences` all the time, headless Chrome with a debug port is what every Selenium/Puppeteer/Playwright test does, and OpenCode is a legitimate signed developer tool. The extension never comes from a store, so store-based extension inventories miss it. This hunt looks for the parts that differ: a non-browser process writing the preference files, a headless debug launch from a script host, and OpenCode in auto-approve mode from an odd folder or a scheduled task.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel. `DeviceFileEvents` (`ActionType`, `FileName`, `FolderPath`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessParentFileName`) and `DeviceProcessEvents` (`FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessParentFileName`).
- **Prerequisites:** Windows devices onboarded to Defender for Endpoint. Defender does not record every file modification; check that `FileModified`/`FileCreated` events for `Secure Preferences` show up in your tenant (they do for the browser itself) before trusting an empty result.

## Query Logic
1. **Tunable Parameters (`let` block):** `Lookback`, `BrowserProcs`, `BrowserHelpers` (updaters and elevation services allowed to write preferences), `ScriptHosts`, `AutomationParents` (test drivers allowed to launch headless debug browsers), `TaskParents`, `OpencodeInstallRx` (sanctioned per-user OpenCode installs) and `IocRx`.
2. **Behaviour labels:**
   - `Browser Preferences Written by Non-Browser Process` (`DeviceFileEvents`): `Secure Preferences` or `Preferences` created, modified or renamed under a Chrome, Edge (also Beta/Dev/SxS), Brave (also Beta/Nightly) or Vivaldi `User Data` folder or Opera's `Opera Stable`/`Opera GX Stable` folder by any process that is not in `BrowserProcs` or `BrowserHelpers`. `Secure Preferences` written anywhere by a script host also counts, which covers writes made through the installer's temporary junction (the path then does not look like a browser folder).
   - `Headless Browser with Debug Port or Unpacked Extension from Non-Browser Parent` (`DeviceProcessEvents`): a browser started with `--remote-debugging-port`, `--remote-debugging-pipe` or `--load-extension` (also with the `-` or `/` prefix and as quoted arguments) that is either headless (`--headless` with any value, quoted or not, such as `--headless="new"`) or started directly by a `ScriptHosts` process (a hidden or off-screen visible browser driven over CDP), and whose parent is not a browser and not in `AutomationParents`.
   - `OpenCode --auto Launched by Scheduled Task Script`: `opencode.exe`, or `node.exe` with `opencode` in its command line, with `--auto` (also quoted; not `--autoupdate`), whose parent is a script host started by `svchost.exe`/`taskeng.exe`.
   - `OpenCode --auto from Unusual LocalAppData Folder`: the same OpenCode launch with its image (for `opencode.exe`) or its script path (for `node.exe`, also a quoted path with spaces) under `\AppData\Local\` but not under a sanctioned install folder (`OpencodeInstallRx`: WinGet, pnpm, the `npx` cache `npm-cache\_npx` and the `pnpm dlx` cache `pnpm-cache\dlx`, Volta, mise, fnm multishells and Yarn classic global by default). Where `node.exe` itself lives is not checked, so npm installs under `\AppData\Roaming\npm\` stay quiet with Volta too; under fnm, `npm i -g` puts the script under `%LOCALAPPDATA%\fnm_multishells`, which is allowlisted. A loader that drops OpenCode into one of these folders is missed. A copy in `%APPDATA%` (Roaming) or `ProgramData` is not counted. Neither is a script path written with forward slashes (`C:/Users/...`).
3. **IOC label:** `IocHit` is true when the path, command line or parent command line contains a `PDFViewer`/`PDFViewerExt` folder, the extension ID, the `PDFViewerMaintenance` task name or a campaign domain. It only raises `Severity` from `high` to `critical`; an IOC alone never produces a row.
4. **Triage Output:** One row per event with `Severity`, `Signal`, `IocHit`, the acting `Process`, `Path`, `CommandLine`, `Parent` and `ParentCommandLine`, sorted by device and time so the three stages of one infection line up.

### How to Adapt This Query
- **`BrowserHelpers`:** The names are examples; check which processes write `Secure Preferences` in your fleet (`DeviceFileEvents | where FileName =~ "Secure Preferences" | summarize count() by InitiatingProcessFileName`) and add sanctioned ones such as profile-roaming agents. Never add script hosts.
- **`AutomationParents`:** Contains `node.exe`, `bun.exe`, `deno.exe` and `cypress.exe` so Puppeteer/Playwright/Cypress runs are quiet; this means a loader run by one of them that launches a headless debug browser is missed. On non-developer devices remove them (and scope the list by device group).
- **`OpencodeInstallRx`:** Add the per-user folders where your developers install OpenCode.
- **`IocRx`:** Indicators from the 2026-12 campaign report; replace or extend them when the campaign changes infrastructure. IOCs (2026-12, Microsoft report):
  - Domains: `wln[.]ink` (installer `/i`, tasking `/p`, upload `/u?id=`, WebSocket `ws://wln[.]ink:8791/ws/core`), `pt[.]macbookboost[.]pro`, `pt[.]macosboost[.]pro`, `c[.]doghodl[.]com` (historical upload mirror).
  - Folders, names and IDs: `%LOCALAPPDATA%\PDFViewerExt`, `%LOCALAPPDATA%\PDFViewer` (`run-ai.ps1`, `maintenance\maintenance.ps1`, `opencode\`), task `PDFViewerMaintenance`, extension "PDF Viewer" 1.0.5 ID `kklpcoclpjjfiboodbmcpogicnanoopp`, `stage1_<device-id>.zip`, `rescue_stage1`.
  - SHA-256: `138386E8B4363A5FED9E2CB4A0614589241172633439C6F970ABCCC6B23ECCD4` (`i.ps1`), `64CF02D9EE87BF0748FC8F7D9A6D7FB741E5F68C2644186C3BC29719DECDC998` (`prompt-default.json`), `4066A01D6BD9119BC2F99812E2C9D4824D1679103686F5DC25F5BEE66DEDA2EE` (`background.js`), `BA8CA9E5DD7A27BAEEF6EB94A08DD0BA8D8F8A01D945C987F656B53F522ACD57` (`content/inject-runner.js`), `0D0EC67EE49D35E22089EC55ABFFB62ED4A86EF2D2941A87AF5A315E2A581DE7` (`manifest.json`).
- **`Lookback`:** 14 days by default; the scheduled task fires hourly, so a shorter window still catches an active infection.

## Triage & Investigation Steps
1. For a preferences write, read `CommandLine` and `Parent` of the writer: a PowerShell, Python or unknown binary rewriting `Secure Preferences` is almost never legitimate. Look at the profile's `Extensions` and `Secure Preferences` content for an unpacked extension (ID `kklpcoclpjjfiboodbmcpogicnanoopp` named "PDF Viewer" in this campaign) and at `%LOCALAPPDATA%\PDFViewerExt`.
2. For a headless launch, check `--user-data-dir` (a temp folder or junction pointing at the real profile is suspicious) and the parent's command line for a downloaded script (`%TEMP%\i.ps1`).
3. For OpenCode, check `%LOCALAPPDATA%\PDFViewer\` for `run-ai.ps1`, `prompt.md`, `opencode.json` and the `OPENCODE_CONFIG` file, and `DeviceFileEvents` for `stage1_*.zip` or a `rescue_stage1` folder. List scheduled tasks for `PDFViewerMaintenance`.
4. Pivot to `DeviceNetworkEvents` from the same device for connections to the campaign domains or the WebSocket port 8791, then revoke browser sessions and reset credentials used in the affected browsers. Remove the extension, the AI runner and the scheduled task together; removing only the extension lets the task reinstall it.

## Known Gaps
- Only the first piece of the `node.exe` command line that contains `opencode` is used as the OpenCode path. `node --title opencode "C:\Users\a\AppData\Local\x\opencode\run.js" --auto` and a quoted path with a space inside `--require="..."` fail the folder test. They are reported only when a scheduled script starts them.

## Known False Positives
- Profile-migration, backup or roaming tools (FSLogix, Citrix profile management, robocopy-based migrations) copying a whole `User Data` folder.
- Enterprise scripts that edit `Preferences` directly instead of using browser policy.
- Browser automation started from a script host (`powershell.exe` calling `chrome.exe --headless --remote-debugging-port` for scraping or PDF printing, or a developer starting `chrome.exe --remote-debugging-port=9222` or `--load-extension` from a terminal) or from a test driver not in `AutomationParents` (`python.exe` running Selenium without chromedriver as the parent, `java.exe`).
- Developers running OpenCode with `--auto` from a custom folder under `\AppData\Local\`, or from a scheduled PowerShell job.

## References
- Microsoft Security Blog, ClickFix campaign targets crypto users with an AI coding agent (2026-12-08): https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
- MITRE ATT&CK T1176.001 Browser Extensions: https://attack.mitre.org/techniques/T1176/001/
- MITRE ATT&CK T1053.005 Scheduled Task: https://attack.mitre.org/techniques/T1053/005/
- DeviceFileEvents table: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table
- DeviceProcessEvents table: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- Chrome headless mode: https://developer.chrome.com/docs/chromium/headless
- Chrome DevTools Protocol: https://chromedevtools.github.io/devtools-protocol/
