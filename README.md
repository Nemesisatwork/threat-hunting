# Threat Hunting

Hypothesis-driven threat hunting queries across **KQL** (Microsoft Sentinel / Defender XDR), **SPL** (Splunk Enterprise), and **CQL** (CrowdStrike Falcon LogScale / Next-Gen SIEM).

---

## Design Philosophy: Modular & Easy to Adapt

Every hunt in this repository is built to be **readable, modular, and simple to customize**:

1. **Plain-English Hypotheses:** Each hunt explains *what* the attacker is doing, *why* it matters, and *why* standard alerts often miss it—without unnecessary jargon.
2. **Modular Query Structure:** Time windows, indices/tables, allowlists, exclusions, and numeric thresholds sit cleanly at the top of each query, separated from the core detection and triage output stages.
3. **Adaptation Guides:** Every hunt brief includes a **How to Adapt This Query** section listing the exact parameters you can tune for your own environment.

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── validate.yml          # CI checks on every push/PR; GitHub Release on v* tags
├── docs/
│   └── HUNT_TEMPLATE.md          # Standard modular hunt documentation template
├── scripts/
│   ├── validate_hunts.py         # Multi-platform validation script (KQL, SPL, CQL)
│   └── generate_navigator_layer.py # Builds the ATT&CK Navigator layer from the hunt briefs
├── tests/                        # Dummy-data checks of the hunt regexes and logic
├── kql/                          # Microsoft Sentinel & Defender XDR (Kusto Query Language)
├── spl/                          # Splunk Enterprise (Search Processing Language)
├── cql/                          # CrowdStrike Falcon LogScale / NG-SIEM (CrowdStrike Query Language)
├── attack-navigator-layer.json   # Generated ATT&CK Navigator coverage layer (do not edit by hand)
└── LICENSE                       # MIT License
```

Inside each platform folder, hunts are organized by **MITRE ATT&CK Enterprise Tactic** (`initial-access/`, `execution/`, `defense-evasion/`, `credential-access/`, etc.). Each hunt consists of a raw query file (`.kql`, `.spl`, `.cql`) paired with a Markdown brief (`.md`).

---

## Hunts Index

| ID | Platform | Tactic | Techniques | Hunt |
| --- | --- | --- | --- | --- |
| `TH-KQL-0001` | KQL | Execution | `T1059.001`, `T1027` | [LOLBin & Encoded PowerShell Execution](kql/execution/lotl-lolbin-encoded-powershell.md) |
| `TH-KQL-0002` | KQL | Initial Access | `T1528`, `T1550.001` | [Suspicious OAuth Application Consent Grants](kql/initial-access/suspicious-oauth-app-consent.md) |
| `TH-SPL-0001` | SPL | Credential Access | `T1558.003` | [Kerberoasting via RC4 TGS Requests (Event 4769)](spl/credential-access/kerberoasting-rc4-tgs-requests.md) |
| `TH-SPL-0002` | SPL | Execution | `T1105`, `T1140` | [Certutil Web Download & Decode Abuse](spl/execution/lotl-certutil-web-download.md) |
| `TH-CQL-0001` | CQL | Credential Access | `T1003.001` | [LSASS Memory Dumping via LOLBins & Tools](cql/credential-access/lsass-memory-access-dumping.md) |
| `TH-CQL-0002` | CQL | Defense Evasion | `T1218.011` | [Suspicious Rundll32 Proxy Execution](cql/defense-evasion/suspicious-living-off-the-land-rundll32.md) |
| `TH-KQL-0003` | KQL | Persistence | `T1053.005` | [Suspicious Scheduled Task Creation from User-Writable Paths](kql/persistence/suspicious-scheduled-task-user-path.md) |
| `TH-SPL-0003` | SPL | Lateral Movement | `T1047`, `T1021.006`, `T1569.002` | [Remote Execution via WMI, WinRM, or PsExec Spawning Shells/LOLBins](spl/lateral-movement/remote-exec-wmi-winrm-psexec.md) |
| `TH-CQL-0003` | CQL | Command and Control | `T1204.004`, `T1059.001`, `T1105`, `T1218.007` | [ClickFix-Style User-Initiated Shell & Remote Payload Staging](cql/command-and-control/clickfix-runmru-powershell-c2.md) |
| `TH-SPL-0004` | SPL | Initial Access | `T1190` | [NemesIIS, IIS2Bleed & IIS Forms-Auth Bypass Exploit Requests in IIS Logs](spl/initial-access/nemesiis-iis-exploit-requests.md) |
| `TH-KQL-0004` | KQL | Initial Access | `T1190`, `T1505.003` | [NemesIIS Exploitation Footprint on IIS Servers](kql/initial-access/nemesiis-iis-w3wp-webshell.md) |
| `TH-CQL-0004` | CQL | Execution | `T1127.001`, `T1059.003` | [NemesIIS Post-Exploitation from the IIS Worker Process](cql/execution/nemesiis-w3wp-msbuild-postexploit.md) |
| `TH-SPL-0005` | SPL | Initial Access | `T1190` | [Vite Dev Server Exploit Requests (CVE-2026-140097)](spl/initial-access/vite-dev-server-exploit-requests.md) |
| `TH-KQL-0005` | KQL | Initial Access | `T1190`, `T1059`, `T1105` | [Vite Dev Server RCE - Node.js Spawning Recon or Download Commands](kql/initial-access/vite-dev-server-node-exec.md) |
| `TH-CQL-0005` | CQL | Execution | `T1059`, `T1105` | [Vite Dev Server RCE - Node.js Spawning Recon or Download Commands](cql/execution/vite-node-recon-download.md) |
| `TH-SPL-0006` | SPL | Initial Access | `T1190` | [Drupal Fail2Install Installer Re-Entry (CVE-2026-132165)](spl/initial-access/drupal-fail2install-installer-reentry.md) |
| `TH-KQL-0006` | KQL | Persistence | `T1505.003`, `T1190` | [Drupal Fail2Install - Web Server Writing settings.php or PHP Web Shells](kql/persistence/drupal-webserver-php-drop.md) |
| `TH-CQL-0006` | CQL | Execution | `T1059`, `T1105` | [Apache Roller XML-RPC RCE - Java App Server Spawning Recon, Download or Reverse Shells](cql/execution/java-appserver-shell-spawn.md) |
| `TH-SPL-0007` | SPL | Initial Access | `T1190` | [TeamCity Rogue Build-Agent Registration (CVE-2026-136858)](spl/initial-access/teamcity-rogue-agent-registration.md) |
| `TH-KQL-0007` | KQL | Impact | `T1490` | [Inhibit System Recovery - Shadow Copy, Boot Recovery and Backup Catalog Destruction](kql/impact/inhibit-system-recovery.md) |
| `TH-CQL-0007` | CQL | Defense Evasion | `T1562.001` | [Microsoft Defender Tampering - Protection Disabled, Exclusions, Service Stop or Policy Registry](cql/defense-evasion/defender-tampering.md) |
| `TH-SPL-0008` | SPL | Credential Access | `T1003.006` | [DCSync - Directory Replication Rights Used by a Non-DC Account (Event 4662)](spl/credential-access/dcsync-replication-from-non-dc.md) |
| `TH-SPL-0009` | SPL | Discovery | `T1482`, `T1087.002`, `T1069.002` | [Active Directory Discovery Burst - Trusts, Privileged Groups, Domain Accounts and AD Recon Tools](spl/discovery/ad-discovery-burst.md) |
| `TH-KQL-0008` | KQL | Collection | `T1560.001`, `T1074.001` | [Archive Staging Before Exfiltration - Password-Protected, Split, Share/Mass-Data or Staging-Path Archives](kql/collection/archive-staging-before-exfil.md) |
| `TH-CQL-0008` | CQL | Exfiltration | `T1567.002` | [Cloud Sync Tool Exfiltration - rclone, MEGAcmd, restic, AzCopy, AWS CLI and gsutil Uploads](cql/exfiltration/cloud-sync-tool-exfil.md) |
| `TH-SPL-0010` | SPL | Exfiltration | `T1567.002`, `T1567.003` | [Large Uploads to File-Sharing, Paste or Unsanctioned Web Services (Proxy Logs)](spl/exfiltration/large-upload-to-file-sharing.md) |
| `TH-KQL-0009` | KQL | Persistence | `T1098.005`, `T1528` | [Device-Code Phishing Followed by Rogue Entra Device Registration or Scripted Token Use](kql/persistence/device-code-phish-rogue-device-registration.md) |
| `TH-SPL-0011` | SPL | Initial Access | `T1190`, `T1505.003` | [Mitel MiCollab Exploitation - AWV CGI Abuse, vcs_conf_schedule Injection and Web Shells under /pictures or /slides](spl/initial-access/mitel-micollab-webshell.md) |
| `TH-CQL-0009` | CQL | Credential Access | `T1555.003`, `T1555.004`, `T1552.001`, `T1552.004` | [Script Host Credential Harvest - Browser Stores, Credential Manager, PuTTY/WinSCP/FileZilla and SSH Keys](cql/credential-access/script-host-credential-harvest.md) |
| `TH-KQL-0010` | KQL | Persistence | `T1176.001`, `T1053.005` | [Chromium Secure Preferences Tampering, Headless CDP Extension Install and OpenCode --auto Runner (ClickFix PDF Viewer)](kql/persistence/browser-secure-preferences-tamper.md) |
| `TH-SPL-0012` | SPL | Initial Access | `T1190`, `T1505.003` | [Veeam Service Provider Console Exploitation - Agent Impersonation, Path Traversal File Writes and Service Shell Spawns (CVE-2026-58073, CVE-2026-58072)](spl/initial-access/veeam-vspc-exploitation.md) |
| `TH-KQL-0011` | KQL | Defense Evasion | `T1562.001`, `T1068`, `T1543.003` | [EDR Killer - Vulnerable Driver Loaded or Security Filter Driver Removed](kql/defense-evasion/edr-killer-vulnerable-driver.md) |
| `TH-KQL-0012` | KQL | Defense Evasion | `T1564.008` | [Inbox Rule That Hides Mail - No Conditions and a Throwaway Name](kql/defense-evasion/inbox-rule-hides-mail.md) |
| `TH-KQL-0013` | KQL | Command and Control | `T1219`, `T1566.004`, `T1218.007`, `T1547.001` | [Quick Assist Session Followed by a Payload](kql/command-and-control/quick-assist-session-payload.md) |
| `TH-CQL-0010` | CQL | Command and Control | `T1219`, `T1204.002` | [Rogue ScreenConnect Client - User-Run Installer or Hands-On Activity on an Unknown Relay](cql/command-and-control/rogue-screenconnect-client.md) |
| `TH-SPL-0013` | SPL | Initial Access | `T1190`, `T1136.002`, `T1098.007` | [VMware vCenter Directory Service Auth Bypass and Rogue SSO Administrators (CVE-2026-123903, CVE-2026-123890)](spl/initial-access/vcenter-vmdir-auth-bypass.md) |
| `TH-KQL-0014` | KQL | Initial Access | `T1190`, `T1059`, `T1105` | [PaperCut NG/MF Server Exploitation - Commands Started and Code Files Written by pc-app](kql/initial-access/papercut-server-exploitation.md) |
| `TH-SPL-0014` | SPL | Initial Access | `T1190` | [Halo2Shell Exploit Requests Against Self-Hosted HaloPSA and HaloITSM (CVE-2026-160777, CVE-2026-160778)](spl/initial-access/halo2shell-halopsa-exploit-requests.md) |
| `TH-KQL-0015` | KQL | Persistence | `T1098.001`, `T1078.004` | [Application Adds a Credential to Another Application](kql/persistence/app-adds-credential-to-other-app.md) |
| `TH-CQL-0011` | CQL | Command and Control | `T1572`, `T1090`, `T1059.006` | [Python Reverse Tunnel Client - Interpreter Started with --server and --uuid, or Hidden in a Shared Folder](cql/command-and-control/python-reverse-tunnel-client.md) |

---

## CI/CD

- **CI (every push and pull request):** `.github/workflows/validate.yml` validates hunt metadata and query syntax, runs the dummy-data tests, and fails if `attack-navigator-layer.json` is out of date.
- **CD (on a version tag):** pushing a tag such as `v1.2.0` re-runs the checks and then publishes a GitHub Release with `attack-navigator-layer.json` and `hunts.zip` (all queries and briefs) attached.

```powershell
git tag v1.2.0
git push origin v1.2.0
```

---

## License

Licensed under the [MIT License](LICENSE).
