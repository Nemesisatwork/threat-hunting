---
id: TH-KQL-0002
title: Suspicious OAuth Application Consent Grants
platform: kql
product: Microsoft Sentinel
tactic: initial-access
techniques:
  - T1528
  - T1550.001
status: testing
severity: high
author: Nemesisatwork
date: 2026-11-26
data_sources:
  - AuditLogs
query_file: suspicious-oauth-app-consent.kql
---

# Suspicious OAuth Application Consent Grants

## Hypothesis
- **What is happening:** Instead of stealing a password, an attacker tricks a user (or admin) into clicking "Accept" on a malicious third-party cloud app. That single click hands the app an OAuth token with permission to read emails, download OneDrive/SharePoint files, or even modify directory roles—without ever needing the user's password or MFA again.
- **Why it blends in / why alerts miss it:** Granting permissions to cloud apps looks like normal SaaS onboarding in Entra ID, and no traditional failed-login or malware alert fires because the user legitimately approved the prompt.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Sentinel (`AuditLogs` from Microsoft Entra ID).
- **Prerequisites:** Microsoft Entra ID Diagnostic Settings streaming `AuditLogs` to your Log Analytics / Sentinel workspace.

## Query Logic
1. **Tunable Parameters (`let` block):** Defines the lookback window, Entra ID consent operation names (including `Add app role assignment to service principal`, the application-permission path), high-risk Microsoft Graph permissions, and allowlists for approved apps and admins. `offline_access` is deliberately not in the high-risk list because nearly every consent includes it.
2. **Allowlist Filtering:** Filters `AuditLogs` (`ApplicationManagement`) and skips pre-approved `AllowedServicePrincipalIds`, `AllowedAppDisplayNames` or `AllowedActors`. In a direct grant (`Add delegated permission grant`, `Add app role assignment to service principal`) the target can be the API, such as Microsoft Graph, and not the app that got the permission. The query therefore takes the app from the `ServicePrincipal.ObjectID` and `ServicePrincipal.DisplayName` properties when the ID is present, and from the target otherwise. Both IDs are service principal **object IDs**, not application (client) IDs. The actor falls back to the initiating app when no user is present.
3. **Permission Parsing & Risk Flagging:** Expands `modifiedProperties` to inspect the exact permissions granted and sets `HasHighRiskScope = true` when sensitive scopes like `Mail.ReadWrite` or `Files.ReadWrite.All` appear.
4. **Triage Output:** Summarizes who granted consent, from what IP, for which app, and floats high-risk scopes to the top.

### How to Adapt This Query
- **Reduce noise quickly:** Set `OnlyShowHighRiskScopes = true` to focus strictly on sensitive mailbox, file, and directory permissions.
- **Allowlist known SaaS apps:** Add the Object ID of each trusted enterprise app (Entra ID > Enterprise applications > Object ID) to `AllowedServicePrincipalIds`, and identity admins to `AllowedActors`. Display-name allowlisting is weaker because names can be spoofed.
- **Customize risky scopes:** Add or remove Microsoft Graph scopes inside `HighRiskPermissions` (e.g., `Calendars.Read` or `Notes.Read.All`).
- **Verify property names:** Confirm the `modifiedProperties` names (`ConsentAction.Permissions`, `AppRole.Value`, etc.) against a sample event in your tenant. Do the same for `ServicePrincipal.ObjectID` and `ServicePrincipal.DisplayName`: Microsoft's own Sentinel rules read them for app role assignments, but they were not checked on a live event here.

### Known gaps
- If a direct grant does not log `ServicePrincipal.ObjectID`, the row shows the API (for example Microsoft Graph) as the app, and different apps can share that row. Do not add Microsoft Graph to an allowlist.
- If the ID is logged without the name, `AppDisplayName` is empty. Look up `ServicePrincipalId` in Enterprise applications.

## Triage & Investigation Steps
1. Verify whether `AppDisplayName` and `ServicePrincipalId` belong to a sanctioned company tool or an unverified external publisher.
2. Check `ActorIP` and correlate with `SigninLogs` around `ConsentTimestamp` for unfamiliar locations, VPNs, or suspicious user-agents.
3. Review Microsoft 365 activity (`OfficeActivity`) for inbox rule changes, mail searches, or bulk SharePoint/OneDrive downloads tied to that user or app.

## Known False Positives
- Approved third-party productivity apps (calendar schedulers, CRM plugins) consented to by employees or IT admins.

## References
- [MITRE ATT&CK T1528 - Steal Application Access Token](https://attack.mitre.org/techniques/T1528/)
- [Microsoft Sentinel rule that reads the client app from the ServicePrincipal properties](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/AdminPromoAfterRoleMgmtAppPermissionGrant.yaml)
- [Microsoft Guidance - Detect and Remediate Illicit Consent Grants](https://learn.microsoft.com/en-us/defender-office-365/detect-and-remediate-illicit-consent-grants)
