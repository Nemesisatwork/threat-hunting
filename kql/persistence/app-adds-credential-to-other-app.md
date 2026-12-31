---
id: TH-KQL-0015
title: Application Adds a Credential to Another Application
platform: kql
product: Microsoft Sentinel
tactic: persistence
techniques:
  - T1098.001
  - T1078.004
status: testing
severity: high
author: Nemesisatwork
date: 2026-12-31
data_sources:
  - AuditLogs
  - AADServicePrincipalSignInLogs
  - MicrosoftGraphActivityLogs
query_file: app-adds-credential-to-other-app.kql
---

# Application Adds a Credential to Another Application

## Hypothesis
- **What is happening:** An attacker who steals the client secret of a vendor integration can sign in to the customer's Entra ID tenant as that app, with no user and no MFA. If the app may manage other apps, the attacker adds a secret or certificate to them. This keeps access alive after the first secret is replaced. Microsoft described this on 2026-12-22 for Storm-3429, which used stolen Ivanti ITSM integration secrets from 2026-12-18 on, added credentials to other apps, signed in with the new keys and searched mailboxes for words such as "password" and "vpn".
- **Why it blends in / why alerts miss it:** Every sign-in uses a valid secret. The change is made by a known vendor app, not by a user, and rotation tools make the same change every day. Watching user sign-ins or consent grants shows nothing.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Sentinel.
  - `AuditLogs` (required): who changed which app, and the key IDs before and after.
  - `AADServicePrincipalSignInLogs` (optional): `ServicePrincipalCredentialKeyId`, `IPAddress`, `AppId`, `ServicePrincipalId`.
  - `MicrosoftGraphActivityLogs` (optional): mailbox searches made by an app.
- **Prerequisites:** The Entra ID diagnostic settings must send audit logs, service principal sign-in logs and Graph activity logs to the workspace. They cannot be filled in afterwards. If one of these tables is on the Basic plan, also set the time range picker to 30 days. If an optional table is empty or missing, the core finding still appears, but it is not raised. Without sign-in logs, more rows may read "Maybe Its Own" (see below).

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** `Lookback` (14 days), `History` (30 days of sign-ins), `RaiseWindow` (3 days) and `AllowedChanges`.
2. **Core event:** `Add service principal credentials`, or `Update application` with "Certificates and secrets management" in the name, started by an app and with no user name. The new key IDs are the `KeyIdentifier` values in the new `KeyDescription` that are not in the old one. Only keys with `KeyUsage=Verify` count, because these can sign an app in. Removing or renaming a key adds no key ID and is left out.
3. **Is the target really another app?** One app has up to three IDs:

   | ID | Where it is in the event |
   |---|---|
   | App ID (client ID), the same everywhere | Target: the GUID in `TargetId.ServicePrincipalNames`, or `AppId` in `AdditionalDetails`. Acting app: `InitiatedBy.app.appId`, or the GUID in `ActorId.ServicePrincipalNames` |
   | Service principal object ID | `InitiatedBy.app.servicePrincipalId`, and `TargetResources.id` when the type is `ServicePrincipal` |
   | Application object ID | `TargetResources.id` when the type is `Application` |

   The query compares the two service principals if the event has both, because one app has only one in a tenant. Otherwise it compares app ID with app ID. It never compares an application object ID with a service principal ID, because these differ even for the same app. The acting app's app ID can be empty in the event; the query then looks it up in the sign-in logs. An app that changes itself is dropped. If no pair of IDs can be compared, the row stays with the words "an App, Maybe Its Own".
4. **Signals.** Use of the new key raises a row most. Three other things also raise it, and the first that applies, in this order, is added to the label unless the new key was used. The columns `ActorNewIPs`, `TargetNewIPs` and `MailSearches` show all of them.
   - `, Acting App on New Address`: the acting app signed in from a new address within 3 days of the change.
   - `, Target App on New Address`: the target app signed in from a new address within 3 days of the change.
   - `, Mailbox Searched for Credential Words`: one of the two apps did so within 3 days of the change.

   | Signal | Severity |
   |---|---|
   | Credential Added to Another App, Key Used from New Address | critical |
   | Credential Added to Another App, Key Used | high |
   | Credential Added to Another App | medium, or high with one of the three additions |
   | Credentials Changed on Another App, Added Key Not Logged | medium, or high with one of the three additions |
   | Credential Added to (or Credentials Changed on) an App, Maybe Its Own | medium |
   | Credential Change Failed on Another App, or on an App, Maybe Its Own | low, or medium with one of the three additions |

   An address is new only when the app has older sign-ins from other addresses, from before the 3-day window. An address first seen in the days just before the change still counts as new, because the thief may already have been there. With no older history nothing is called new, so a sleeping app can reach high but not critical.
5. **Failed changes** stay in as a low finding. Microsoft reports that most of this actor's requests to add credentials failed, so many failures by one app against many targets matter. A failed event may also be a failed removal.
6. **Triage Output:** One row per change and target, highest severity first.

### How to Adapt This Query
- **`AllowedChanges`:** Add your rotation tools and deployment pipelines. Prefer pairs, `"acting app ID > target app ID"`, in lower case with spaces around `>`. A single ID hides everything that app does, including what a thief does with its secret. Never add a vendor integration as a single ID. The default entry is Microsoft's Managed Service Identity.
- **`RaiseWindow`:** A longer window finds slower attackers but shows more normal address changes of cloud-hosted apps.
- **`Lookback` / `History`:** For the Ivanti case, cover 2026-12-17 onward. Keep `History` well above `Lookback`, or old changes have no baseline.
- **`WordRx`:** Add words in your own language.

### Not verified
- **Nothing here has been run on live data.** The tests replay made-up events through a Python copy of the logic.
- **Event shape:** We found no public sample of a credential change made by an app. The field layout comes from Microsoft's own queries, a public Entra sample of a managed identity being created, and a public Microsoft 365 audit sample of a user adding a secret. In both samples `AppId` in the details is the target's. If it were the acting app's in your events, changes on application objects would be dropped as "own app", so check this first.
- **Failed events:** We do not know which properties they carry. The query needs only the target with its type.
- **Key ID match:** Microsoft reports that the key ID in the sign-in log matched the added secrets. We found no such statement for certificates.
- **`ResultType`:** Microsoft's table page says "Success or Failure", while its sample query uses `0`. The query accepts both.
- **Managed Service Identity:** Its app ID `ef5d5c69-a5df-46bb-acaf-426f161a21a2` is seen creating an identity in the public sample. That it also renews credentials through the operations used here is an assumption.

### Known gaps
- A thief who adds a second secret to the stolen app itself is not shown, because apps also renew their own secrets.
- Changes made in a user session, federated credentials (sign-in without a secret), and keys logged only under `Update service principal` or during app creation are not covered.
- Events that name the acting app only by display name, with no ID, are dropped.
- A managed identity signs in through another table (`AADManagedIdentitySignInLogs`). If it is the acting app, its new addresses are not seen.
- A thief who used the acting app from the same address for more than 3 days before the change does not raise the row by that address.
- Searches sent as `POST`, inside a Graph batch or through other mail protocols do not appear in the URL.
- Mail searches alone make no row. Microsoft's report has a separate query for them.
- If the target app is owned by another tenant, activity in that tenant is not visible here.

## Triage & Investigation Steps
1. Read `ActorName` and `TargetName`, and ask both owners whether the change was planned. A name can be chosen freely, so confirm the app IDs.
2. Search `AADServicePrincipalSignInLogs` for each ID in `NewKeyIds`. Check `KeyUsedFrom`, `ActorNewIPs` and `TargetNewIPs` against the vendor's address ranges.
3. If it was not planned, remove the new key from the target, and also replace the secret of the acting app. Remove keys from the app registration and from the service principal, because each can hold its own. Tokens already issued can keep working for a while.
4. List the permissions of both apps. `Application.ReadWrite.OwnedBy`, `Application.ReadWrite.All` or `Directory.ReadWrite.All` lets an app add secrets.
5. In `MicrosoftGraphActivityLogs`, follow both apps by `AppId`: directory listing, mailbox searches and single messages read afterwards. Link a Graph call to its sign-in by matching `SignInActivityId` with `UniqueTokenIdentifier`.
6. Look at all changes by the same acting app, including failures and new role or permission grants (TH-KQL-0002).

## Known False Positives
- Secret rotation tools, Terraform and other deployment pipelines that sign in as an app and renew keys of other apps. Here the new key is soon used too, so expect high until the pair is allowed.
- Vendor products that manage app registrations for you, such as backup, identity governance and SaaS onboarding tools.
- Onboarding tools that create a SAML signing certificate for another app. Microsoft Graph adds a `Sign` and a `Verify` key together, so this looks like a new credential.
- Cloud-hosted apps whose outgoing address changes often.
- eDiscovery, archiving and data loss prevention apps that search mailboxes for words such as "password".

## Indicators (reported 2026-12-22; leads only, not used by the query)
- App names seen: `Ivanti`, `Ivanti Service Manager (ISM)`, `Ivanti ITSM Email`, `Ivanti Entra ID Connector`. Customers choose these names.
- New secrets were set to expire in December 2028, new certificates in January 2027.
- User agents: `python-requests/2.31.0`, `Python-urllib/3.12`, `curl/7.88.1`. Many honest scripts send the same.
- Addresses seen by Microsoft: `43.162.217[.]241`, `43.162.133[.]89`, `119.28.10[.]96`, `101.32.76[.]2`, `43.132.115[.]221`, `43.132.131[.]52`, `43.162.132[.]81`, `101.32.72[.]225`, `43.132.193[.]105`, `43.154.207[.]124`, `129.226.120[.]225`, `43.135.41[.]35`, `43.135.19[.]148`, `43.129.162[.]44`, `43.135.87[.]132`, `43.135.15[.]21`, `43.132.198[.]185`, `43.132.192[.]10`, `101.32.202[.]214`, `124.156.107[.]54`, `43.159.193[.]195`, `150.109.104[.]46`, `101.32.207[.]229`.
- `129.226.67[.]248`: listed only in Ivanti's advisory, not seen by Microsoft.
- An address match alone does not prove a compromise.

## References
- MITRE ATT&CK T1098.001 Additional Cloud Credentials: https://attack.mitre.org/techniques/T1098/001/
- MITRE ATT&CK T1078.004 Cloud Accounts: https://attack.mitre.org/techniques/T1078/004/
- Microsoft, Storm-3429 and Ivanti integration credentials: https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
- Cybersecurity Dive, Ivanti suspends ITSM cloud services: https://www.cybersecuritydive.com/news/ivanti-suspends-itsm-cloud-services-ai-attacker-steals-creden/886566/
- Microsoft, application and service principal objects: https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals
- Microsoft, audit activity names: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
- AuditLogs table: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs
- AADServicePrincipalSignInLogs table: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs
- MicrosoftGraphActivityLogs table: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs
- Microsoft Graph, permissions to add a secret: https://learn.microsoft.com/en-us/graph/api/application-addpassword?view=graph-rest-1.0
- Microsoft Graph, keys made for a SAML signing certificate: https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addtokensigningcertificate?view=graph-rest-1.0
- Azure Monitor, queries on Basic tables: https://learn.microsoft.com/en-us/azure/azure-monitor/logs/basic-logs-query
- Microsoft Sentinel rule, new credential on an app: https://raw.githubusercontent.com/Azure/Azure-Sentinel/master/Solutions/Microsoft%20Entra%20ID/Analytic%20Rules/NewAppOrServicePrincipalCredential.yaml
- Public Entra audit sample (managed identity created): https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1136.003/azure_automation_account/azure-activity.log
- Public Microsoft 365 audit sample (secret added): https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1098.001/o365_service_principal_credentials/o365_service_principal_credentials.log
