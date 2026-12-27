---
id: TH-KQL-0005
title: Vite Dev Server RCE - Node.js Spawning Recon or Download Commands
platform: kql
product: Microsoft Defender XDR
tactic: initial-access
techniques:
  - T1190
  - T1059
  - T1105
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - DeviceProcessEvents
query_file: vite-dev-server-node-exec.kql
---

# Vite Dev Server RCE - Node.js Spawning Recon or Download Commands

## Hypothesis
- **What is happening:** Exploiting Vite CVE-2026-140097 runs attacker JavaScript inside the dev server's `node` process, which then calls the system shell. Unit 42 saw `whoami` and `hostname`, a connectivity test with `curl` and PowerShell `Net.WebClient`, `start /b cmd /c` to download a payload (`cellbudget.exe`), a `certutil` hash check, and a watchdog that runs `echo ALIVE` about once a minute.
- **Why it blends in / why alerts miss it:** On developer machines `node` starts shells all day (npm scripts, git, build tools), so "node spawned cmd" alerts are usually tuned off. This hunt only keeps shells whose command line does recon, downloading, a reverse shell or the watchdog, plus a short list of tools that have no business under a dev server.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel (`DeviceProcessEvents`).
- **Prerequisites:** Developer workstations, build hosts and cloud VMs that run Vite onboarded to Defender for Endpoint (Windows or Linux).

## Query Logic
1. **Tunable Parameters (`let` block):** Lookback, Node process names, shell names, tools suspicious on their own, and a device allowlist.
2. **Base:** `node` starting one of the tools or a shell, or `node` → shell → tool (grandchild, via `InitiatingProcessParentFileName`).
3. **Behavior Labels (first match wins):** `Reverse Shell`, `Watchdog Beacon (echo ALIVE)`, `Download or Payload Staging`, `Recon Command`. A shell with no label is dropped; a listed tool with no label is kept as `Recon/Download Tool Spawned by Node`.
4. **Triage Output:** One row per device and account with the labels, the commands, the parent `node` command lines (these show whether it was `vite`), counts and first/last seen.

### How to Adapt This Query
- **`ExcludedDevices`:** Add CI runners whose test suites legitimately run `curl` or `whoami` from node.
- **`DirectTools`:** Remove `curl`/`curl.exe` if your build scripts call it through node and it floods results; the `Download` label still catches `curl` inside shell command lines.
- **Recon label:** Matches whole words only, so `next dev --hostname` or `vite --host` do not count as recon.
- **Recon label:** `tasklist` and `id` with arguments (`id -u`) are left out because node tooling runs them routinely; only a bare or chained `id`, or one with a numbered redirect (`id 2>&1`), counts. `id>file` is not matched, because it looks like SQL (`id>5`).
- **Recon label:** The same commands inside `$(...)` count when no argument follows them, for example `echo $(hostname)`, `$(whoami;id)` or `$(whoami 2>/dev/null)`. The command must come first inside the brackets: `$(cd /tmp;id)` is missed, while in `$(cd /tmp; whoami)` only the separate `whoami` process is caught. Plain brackets such as `count(id)` and `$(id -u)` do not. Backticks count for every listed command except `id`, because `` `id` `` is also a column name in MySQL.
- **Known gap:** a node-spawned `powershell -enc <base64>` matches no label and is dropped. Adding it without decoding risks noise from tools that launch encoded PowerShell; if you add it, review hits by hand.
- **Indicators (dated Dec 2026, will go stale):** payload `cellbudget.exe` (SHA-256 `ed8381e7d14b8df61dc73133c030d1cce3e51c867853f192792cf5f1518516f0`), C2 `verify.windows-upgrade[.]app`, IPs 167.254.242[.]39 and 185.189.160[.]75. Search for these separately; they are not in the query logic.

## Triage & Investigation Steps
1. Check `ParentCommands`: a `vite` or `npm run dev` parent on a host reachable from the network makes this a likely exploit.
2. `Watchdog Beacon` or `Reverse Shell` hits are high-confidence: isolate the device.
3. For `Download` hits, find the downloaded file (DeviceFileEvents around `FirstSeen`), hash it and check for outbound connections from it.
4. Rotate secrets the dev server could read (`.env`, cloud CLI credentials, SSH keys), upgrade Vite, and stop exposing the dev server with `--host`.

## Known False Positives
- npm `postinstall` scripts or build tools that call `curl`/`wget` to fetch binaries.
- Test suites that run `whoami` or `hostname` to build fixtures, and npm scripts that use `$(hostname)` or the backtick form to set a host name.
- Developer tools such as Electron apps (VS Code extensions) that run under a `node`-named process.

## References
- Unit 42 analysis of CVE-2026-140097 exploitation and the Havoc payload (Dec 2026).
- Cloud Security Alliance research note on Vite dev-server exploitation (Dec 2026).
- CISA Known Exploited Vulnerabilities catalog entry for CVE-2026-140097.
