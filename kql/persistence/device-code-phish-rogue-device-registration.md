---
id: TH-KQL-0009
title: Device-Code Phishing Followed by Rogue Entra Device Registration or Scripted Token Use
platform: kql
product: Microsoft Sentinel
tactic: persistence
techniques:
  - T1098.005
  - T1528
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-20
data_sources:
  - SigninLogs
  - AADNonInteractiveUserSignInLogs
  - AuditLogs
query_file: device-code-phish-rogue-device-registration.kql
---

# Device-Code Phishing Followed by Rogue Entra Device Registration or Scripted Token Use

## Hypothesis
- **What is happening:** A phishing lure (in November 2026, a fake "Adobe-protected NDA") asks the victim to type a device code at the real Microsoft sign-in page. The attacker's polling client then receives tokens for the Microsoft Authentication Broker, uses them against the Device Registration Service (ROADtools, GraphSpy) to register a fake Windows device in Entra ID, and gets a Primary Refresh Token for it. The PRT keeps working after a password reset. Huntress counted 468 rogue devices in 305 organizations in November 2026.
- **Why it blends in / why alerts miss it:** The victim signs in on a genuine Microsoft page and completes MFA, so nothing looks like a fake login site. Device registration is a normal user action, and the follow-up sign-ins are non-interactive token refreshes that few teams review. The tells are in the details: tool-default device names and OS builds, and scripted HTTP clients (`python-requests`, `aiohttp`, `Go-http-client`, `curl`, `node`, `axios`, PHP `GuzzleHttp`, Java `Apache-HttpClient` and the JDK's `Java-http-client`, the PowerShell default UA, `HeadlessChrome`) using the tokens within hours.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Sentinel. `SigninLogs` and `AADNonInteractiveUserSignInLogs` (`AuthenticationProtocol`, `UserAgent`, `UserPrincipalName`, `IPAddress`, `AppId`, `AppDisplayName`, `ResultType`); `AuditLogs` (`OperationName`, `InitiatedBy`, `TargetResources[0].modifiedProperties` with `CloudDisplayName` and `CloudDeviceOSVersion`, `CorrelationId`).
- **Prerequisites:** Microsoft Entra ID diagnostic settings streaming SignInLogs, NonInteractiveUserSignInLogs and AuditLogs to the workspace (Entra ID P1/P2 for sign-in logs).

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** `Lookback` (7d), `CorrelationWindow` (24h after each device-code sign-in), `AllowedUsers` and `AllowedDeviceCodeApps` (empty by default), `ScriptedUaRx`, `RogueNameRx`, `RogueOsBuilds` and the four device audit operations in `DeviceOps`.
2. **Normalization & Behavioral Indicators:**
   - Every sign-in with `AuthenticationProtocol == "deviceCode"` in either sign-in table, successful or not (the first one often fails with `AADSTS50199`).
   - Sign-ins by the same user whose `UserAgent` is a scripted client or headless browser (`ScriptedUA`). Device-code sign-ins are left out here, so one sign-in or its retry cannot count as its own follow-up.
   - Device registrations (`Add device` from Core Directory, `Register device` from the Device Registration Service), stitched by `CorrelationId` to the `Add registered owner/users to device` events that carry the user's UPN. Microsoft does not document which `TargetResources` entry holds that UPN, so every entry is searched for a `userPrincipalName`. A registration is `RogueDevice` when the name matches `MH-` + 16 hex, `DESKTOP-` + 8 characters (Windows itself uses 7; `DESKTOP-` + 6 is a valid hostname, so that ROADtools variant only counts through its OS build), `Device-` + 8 hex or `GraphSpy-Device`, or the OS build is exactly one of the tool defaults; otherwise `DeviceReg`.
   - Follow-ups are joined to the device-code sign-in by user and must start within `CorrelationWindow`.
3. **Triage Output:** One row per user with `Severity` (`critical` for a rogue registration, else `high`), `Signal`, device-code time and first follow-up, device names/builds or user agents (`Details`), the device-code apps and result codes, the device-code IPs, and `NewIPs` (scripted sign-in IPs that the device-code sign-in did not use).

### How to Adapt This Query
- `Lookback`, `CorrelationWindow` (widen to 72h for slow operators).
- `AllowedUsers`: admins who run `az login --use-device-code` or similar CLI tools; their refreshes use `python-requests` UAs and otherwise hit.
- `AllowedDeviceCodeApps`: AppIds that sign in with device code by design (Teams Rooms, kiosks, conference devices). Attackers can reuse first-party client IDs, so prefer `AllowedUsers` (room accounts) over apps.
- Add new tool-default names to `RogueNameRx` and builds to `RogueOsBuilds` as they appear.
- To hunt rogue devices without a device-code sign-in (token from another phishing kit), run only the `Registrations` block and filter `Kind == "RogueDevice"`.

### Known gaps
- A device-code sign-in made by a scripted client, with no other scripted sign-in or device registration after it, is not reported. A second device-code sign-in does not count.
- `mv-apply` may drop an audit event whose first target has an empty `modifiedProperties` list. If the event that carries the user is dropped, the registration is missed. This was not checked on live data.

## Triage & Investigation Steps
1. Open the device in Entra ID (Devices > All devices): owner, join type, registration time, OS build, and whether it has hardware identifiers. A tool-default name and build with no hardware IDs is a rogue device.
2. Check the device-code sign-in: app (Microsoft Authentication Broker is the Huntress pattern), `ResultType` 50199 on the first attempt, IP and country versus the user's usual locations.
3. Review the user's non-interactive sign-ins after the device-code time for scripted user agents, new IPs and countries, and resources accessed (Exchange, Graph, SharePoint).
4. Check Defender XDR for "User session compromised by device code phishing", "Suspicious Entra device join or registration" and "Possible use of a stolen session cookie", and the mailbox for the lure and new inbox rules.
5. If malicious: delete the device in Entra ID, revoke the user's sessions and refresh tokens, reset credentials, review MFA methods, and block device code flow with Conditional Access for users who do not need it. A password reset alone does not end PRT-backed access.

## Known False Positives
- Admins and developers using device code for CLI tools (`az login --use-device-code`, PowerShell modules) followed by scripted token refreshes: add them to `AllowedUsers`.
- Teams Rooms, shared kiosks and conference devices that sign in with device code: allowlist the room accounts.
- A user who joins a genuine new PC the same day as a device-code sign-in shows as `Device Registration after Device Code` (high). Autopilot/Intune joins with a real name and a full current build (for example `10.0.26100.2605`) stay at `high`, unless the name fits a tool pattern.
- A name typed by hand with exactly 8 letters or digits after `DESKTOP-`, such as `DESKTOP-KITCHEN1`, looks the same as a ROADtools name and shows as `critical`. It is 16 characters long, one more than a NetBIOS name allows, so it should be rare. Check the OS build and hardware IDs before you act.
- Internal automation or admin CLIs using `python-requests`, `urllib`, `aiohttp`, Go, `curl`, `wget`, `okhttp`, `node`, `axios`, Bun, Deno, PHP `GuzzleHttp`, Java (`Java/`, `Java-http-client`, `Apache-HttpClient`), Perl `libwww-perl`, `PostmanRuntime` or PowerShell `Invoke-RestMethod` (`WindowsPowerShell/` UA) for a user account that also used device code in the window.

## Indicators (dated 2026-12, from Huntress; not used by the query)
- Scripted sign-in IPs, in order of first use: `181.214.147.42`, `92.62.251.249`, `37.252.11.196`, `146.103.38.149`, `193.109.193.166`.
- Most reused device names: `MH-51FB898341CEA47A`, `MH-AD72DAD766A59028`, `MH-4AE06D5094ABCAD7`, `MH-F80EA97CA5FB3E90`, `MH-8588A5E037F15197`.
- Registration user agent: `Dsreg/10.0 (Windows 10.0.19041.928)`. Scripted user agents: `python-requests/2.32.5`, `python-requests/2.34.2`.
- Residential proxy providers seen: DataImpulse, Oxylabs, NodeMaven, IPRoyal, Shifter.

## References
- https://www.huntress.com/blog/device-code-phishing-m365-registrations
- https://attack.mitre.org/techniques/T1098/005/
- https://attack.mitre.org/techniques/T1528/
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs
- https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs
- https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
- https://www.elastic.co/guide/en/security/8.19/prebuilt-rule-8-19-34-entra-id-device-registration-with-roadtools-default-os-build.html
