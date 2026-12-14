---
id: TH-CQL-0005
title: Vite Dev Server RCE - Node.js Spawning Recon or Download Commands
platform: cql
product: CrowdStrike Falcon LogScale
tactic: execution
techniques:
  - T1059
  - T1105
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - ProcessRollup2
query_file: vite-node-recon-download.cql
---

# Vite Dev Server RCE - Node.js Spawning Recon or Download Commands

## Hypothesis
- **What is happening:** After exploiting Vite CVE-2026-140097, the attacker's code runs inside the dev server's `node` process and calls the system shell. Reported follow-up includes `whoami`/`hostname` recon, `curl` and PowerShell `Net.WebClient` downloads, `start /b cmd /c` payload launch, `certutil` hash checks, and a watchdog that runs `echo ALIVE` about once a minute.
- **Why it blends in / why alerts miss it:** `node` legitimately starts shells constantly on developer and build machines. Only the command lines tell the attack apart.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM (`#event_simpleName=ProcessRollup2`).
- **Prerequisites:** Falcon sensor on hosts that run Vite (Windows or Linux), with `CommandLine` collected.

## Query Logic
1. **Base Telemetry Scope:** Process creations whose parent is `node`/`node.exe` and whose image is a shell or a recon/download tool.
2. **Environment Exclusions:** Drops allowlisted hosts.
3. **Modular Behavior Indicators:** A `case` block (first match wins) labels `Reverse Shell`, `Watchdog Beacon (echo ALIVE)`, `Download or Payload Staging` and `Recon Command`, then keeps listed tools as `Recon/Download Tool Spawned by Node`. A shell whose command line matches none of these is dropped, because a `case` with no matching branch drops the event.
4. **Aggregation & Triage Output:** Groups by host, user and label with counts, first/last seen and up to ten image/command-line pairs.

### How to Adapt This Query
- **Allowlist hosts:** Replace `ci_runner_example` with CI runners where node legitimately runs these tools.
- **Grandchildren:** This hunt sees only direct children of `node`. The shell's own command line (for example `cmd /c whoami`) still carries the signal. TH-KQL-0005 also checks grandchildren.
- **Recon label:** `tasklist` and `id` with arguments (`id -u`) are left out because node tooling runs them routinely; only a bare or chained `id` counts.
- **Known gap:** a node-spawned `powershell -enc <base64>` matches no label and is dropped. Adding it without decoding risks noise from tools that launch encoded PowerShell; if you add it, review hits by hand.
- **Verify the regex engine:** The recon pattern uses `\x22` for a double quote. If your LogScale version rejects it, replace `\x22` with `"`.

## Triage & Investigation Steps
1. Open the process tree and confirm the parent `node` is a Vite dev server (`vite`, `npm run dev`).
2. `Watchdog Beacon` or `Reverse Shell` hits are high-confidence: contain the host.
3. For `Download` hits, collect the downloaded file and look for network connections it makes (`NetworkConnectIP4` from the same process tree).
4. Rotate secrets readable by the dev server, upgrade Vite, and stop exposing it with `--host`.

## Known False Positives
- npm `postinstall` scripts that fetch binaries with `curl` or `wget`.
- Test suites that call `whoami` or `hostname`.

## References
- Unit 42 analysis of CVE-2026-140097 exploitation (Dec 2026).
- Cloud Security Alliance research note on Vite dev-server exploitation (Dec 2026).
- CISA Known Exploited Vulnerabilities catalog entry for CVE-2026-140097.
