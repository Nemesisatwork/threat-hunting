---
id: TH-CQL-0010
title: Rogue ScreenConnect Client - User-Run Installer or Hands-On Activity on an Unknown Relay
platform: cql
product: CrowdStrike Falcon LogScale
tactic: command-and-control
techniques:
  - T1219
  - T1204.002
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-22
data_sources:
  - ProcessRollup2
query_file: rogue-screenconnect-client.cql
---

# Rogue ScreenConnect Client - User-Run Installer or Hands-On Activity on an Unknown Relay

## Hypothesis
- **What is happening:** A fake party or holiday invitation has a "View invitation" button that downloads a ScreenConnect installer. If the user runs it, a remote access client is installed as a service and connects back to the attacker's instance. Sublime saw this from late November 2026, and the same method with other pretexts such as documents to sign and quote requests.
- **Why it blends in / why alerts miss it:** The installer is genuine, signed by ConnectWise and served from `screenconnect.com`. Nearly every message used a different instance and every installer has its own hash, so blocklists go stale at once. Every unattended client also starts with `e=Access&y=Guest`, your own included, so that string proves nothing by itself. What differs is who started the installer, which relay the client calls, and what is run through it.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM, `#event_simpleName=ProcessRollup2`, Windows.
- **Prerequisites:** `CommandLine`, `ImageFileName`, `ParentBaseFileName` and `GrandParentBaseFileName` collected.
- The service-install event is not used, because its fields could not be confirmed from the sources.

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** Your own relay hosts and instance IDs, and the host count that makes a relay "rare" (2). Approved clients are tagged rather than dropped, so support work done through them is ignored too, as long as the client also started in the search window and the host has no unknown client. Run it over at least 7 days, and long enough to include a reboot or patch cycle: the relay is only visible when the client starts.
2. **Normalization & Behavioral Indicators:** Each event gets one label:
   - **Client Start:** a command line with `?e=Access&y=Guest&...h=<relay>`, whatever the file is called. The relay comes from `h=`, the instance ID from the `ScreenConnect Client (<id>)` folder.
   - **User-Run Installer:** `ScreenConnect.ClientSetup*.exe` run from under `\Users\` or started by a browser, mail client, archive tool or Explorer; `msiexec /i` of a ScreenConnect package from a user path, a URL or one of those parents; or the installer's unpacked files in a user's Temp folder, which is how a renamed installer is caught.
   - **... from Client:** recon, download, encoded PowerShell, a new MSI, or a program in a user, ProgramData or Temp folder, whose parent or grandparent is the ScreenConnect client, its hidden Backstage console or its file manager.

   Only the client start names the relay. The query therefore groups by host first, so the other events borrow the relay seen on that host, and then groups by relay and counts hosts.
3. **Triage Output:** One row per relay, highest severity first:

   | Severity | Finding |
   |---|---|
   | 1-high | Unknown relay on 1 or 2 hosts, with a user-run installer or activity from the client |
   | 2-medium | The same signs on a relay used by more hosts, or with no client start in the search window (one row per host) |
   | 3-low | Unknown relay on 1 or 2 hosts, client start only (for example a service restart) |

   A relay on 3 or more hosts with client starts only is not shown.

### How to Adapt This Query
- **Relay allowlist:** replace `support-relay\.corp\.example` with your relay hosts, separated by `|`. Escape the dots and keep `^(` and `)$`.
- **Instance allowlist:** replace `0000000000000000` with your instance IDs. Both lists can be left empty.
- **Do not exclude `*.screenconnect.com`.** The campaign uses cloud instances. Allow only your own full relay name.
- **Rare relay:** change both `HostCount <= 2` lines together.
- **Installer parents:** the browser and mail list appears on two lines. Add your own tools to both.

## Triage & Investigation Steps
1. Start with the hosts in `SignHost`: they had the installer or the hands-on activity. The other lists stop at 50 values each, so on a widely used relay search those hosts directly. Then check whether the relay in the row belongs to your IT team or a known supplier. If not, treat the host as remotely controlled.
2. Find how the installer arrived: the browser download, the email behind it, and whether other people received it.
3. List everything started by the client, including through `cmd.exe`, and look for other remote access tools installed as a second way in.
4. If it is rogue, isolate the host, remove the `ScreenConnect Client (<id>)` service and folder, block the relay, and reset credentials used on the host.
5. Search for the same relay and instance ID on all hosts.

## Known False Positives
- A host with both an approved and an unknown client: work or an installer run through the approved one is credited to the unknown relay and can reach high.
- A supplier's own ScreenConnect client that is not in the allowlist.
- Your helpdesk asking users to run the installer by hand, until your relay is in the allowlist.
- Support work through an approved client that did not start in the search window. It shows as medium, relay not seen.
- A widely used relay that is not in the allowlist can look rare, and so reach high, because only hosts whose client started in the window are counted.
- A host with two unknown relays shows both in one row, so its host count covers the pair and not each relay.
- The host link does not check order: an old unknown client plus an unrelated installer run in the same window can reach high.

**Not covered**
- On a host with only approved clients, an installer run is ignored. A rogue installer there shows only once its client starts.
- A renamed installer that leaves none of the traces above.
- `tasklist` and `net use` run through the client: support staff use them every day.
- One-time support sessions, which start with a different command line (inferred).

**Not verified**
- The query has been tested on made-up events only, not on live Falcon data.
- These strings are inferred, not taken from the cited pages: the unpacked `Temp\ScreenConnect` path, the `InstallerActions` names on `rundll32`, `ScreenConnect.WindowsClient.exe`, `ScreenConnect.WindowsBackstageShell.exe`, `ScreenConnect.WindowsFileManager.exe`, and the shape of the instance ID.
- The recon and download commands are general attacker behaviour. Sublime did not publish what was run after installation.

## Indicators (dated 2026-12-15, from Sublime, not used by the query)
- `myineverivitationyou[.]cc`: second link in one lure.
- Installer links: `<instance>.screenconnect[.]com/Bin/ScreenConnect.ClientSetup.exe?e=Access&y=Guest`, and the same with `.msi`.

## References
- MITRE ATT&CK T1219 Remote Access Tools: https://attack.mitre.org/techniques/T1219/
- MITRE ATT&CK T1204.002 Malicious File: https://attack.mitre.org/techniques/T1204/002/
- Sublime: https://sublime.security/blog/deck-the-halls-with-boughs-of-rmms-fake-holiday-invitations-deliver-remote-access/
- Elastic, Newly Observed ScreenConnect Host Server: https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/command_and_control_newly_observed_screenconnect_host_server
- Elastic, Remote Management Access Launch After MSI Install: https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/command_and_control_rmm_after_msi_install
