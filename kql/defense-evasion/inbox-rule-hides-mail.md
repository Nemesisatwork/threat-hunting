---
id: TH-KQL-0012
title: Inbox Rule That Hides Mail - No Conditions and a Throwaway Name
platform: kql
product: Microsoft Sentinel
tactic: defense-evasion
techniques:
  - T1564.008
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-22
data_sources:
  - OfficeActivity
query_file: inbox-rule-hides-mail.kql
---

# Inbox Rule That Hides Mail - No Conditions and a Throwaway Name

## Hypothesis
- **What is happening:** After stealing a Microsoft 365 session, the attacker creates an inbox rule that catches every incoming message and deletes it or moves it to a folder nobody opens. Replies, bounces and security notices never reach the victim. Reco saw this on eight accounts at one organization in October and November 2026: every rule had a one- to three-character name (`a`, `c`, `cc`, `d`, `V`, `...`), no conditions and stop-processing turned on, and it deleted the mail, permanently deleted it or moved it to Archive. The fastest rule appeared 48 seconds after sign-in.
- **Why it blends in / why alerts miss it:** Creating a rule is a normal user action, Archive is a normal folder, and the name looks like a stray keystroke. Many inbox-rule alerts look for forwarding or for words such as "invoice", and these rules have neither.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Sentinel `OfficeActivity`, Exchange workload. `Parameters` (a JSON string) for `New-InboxRule` and `Set-InboxRule`; `OperationProperties` for `UpdateInboxRules`.
- **Prerequisites:** The Microsoft 365 connector with Exchange enabled, and mailbox auditing on.

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** `Lookback` (14 days), `AllowedUsers` (empty), `ShortName` (3), the rarely read folders, and the money and security words.
2. **Normalization & Behavioral Indicators:** Name/value pairs are read from `Parameters` or `OperationProperties`, then checked for:
   - **Junk name:** 1 to 3 characters, only punctuation, or a logged but empty name. The name comes from `Name`, `RuleName`, or the last part of `Identity`. A name that is not logged at all is unknown, not junk.
   - **No conditions:** nothing in the event narrows which mail the rule applies to. Conditions that are empty, `False` or one character long (`@`, `.`) do not count as narrowing. Exceptions (`ExceptIf...`) and actions such as forwarding are not conditions.
   - **Hides mail:** a delete action set to `True`, or a move to Archive, RSS Feeds, RSS Subscriptions, Conversation History, Junk or Deleted Items.

   | Severity | Signal | Meaning |
   |---|---|---|
   | high | Catch-All Rule with Junk Name Hides Mail | All three signs, on `New-InboxRule` or `UpdateInboxRules`. |
   | medium | Junk-Named Rule Hides Mail, Conditions or Name Not Confirmed | Same shape on `Set-InboxRule`, which may log only the parameters that changed, so the rule may have conditions we cannot see. Also `UpdateInboxRules` with an empty name. |
   | medium | Junk-Named Rule Moves Mail to Another Folder, No Conditions Logged | The folder is not on the list. This covers localised folder names, custom folders, and `UpdateInboxRules` moves, where the folder field is not known. Three of Reco's eight rules moved mail to Archive; logged this way they show here, not as high. |
   | medium | Junk-Named Rule Hides Money or Security Mail | The rule has conditions, and they mention words such as invoice, payment or password. |
   | medium | Punctuation-Named Rule Hides Selected Mail | The name has no letters or digits (`.`, `..`) and the rule has other conditions, for example one supplier's address. |
   | medium | Catch-All Rule with Ordinary Name Hides Mail | `New-InboxRule` only. |

3. **Triage Output:** One row per event with severity, signal, user, client IP, rule name, folder, stop-processing, conditions and all logged properties. Stop-processing is shown but not scored, because ordinary rules use it too.

### How to Adapt This Query
- **`AllowedUsers`:** mailbox migration service accounts and any account that creates rules in bulk.
- **`RareFolderRx`:** the names are English. Folder names follow the mailbox language, so add yours (for example `Archiv`). Until then, those rules show as medium.
- **`HideWordRx`:** add words in your own language.
- **`ShortName`:** raising it adds noise from real names such as `Work`.
- **`Lookback`:** widen it for a first sweep.

## Triage & Investigation Steps
1. Ask the user whether they made the rule. Read the live rule in the mailbox, because the log may not show all of it.
2. Check the sign-ins before the rule: a new IP or ASN, an anomalous-token risk detection, or a new MFA method within about 15 minutes.
3. Check the minutes after the rule for a burst of sent mail or SharePoint sharing (`SharingSet`, `SharingInvitationCreated`, `AnonymousLinkCreated`, `CompanyLinkCreated`).
4. If it is malicious, disable the account, revoke sessions, reset the password, and remove the rule and any new MFA method. An access token already issued can keep working for a while. Then review what the rule hid.

## Known False Positives
- Users who delete or archive everything in an unused or shared mailbox (usually the ordinary-name tier).
- Mailbox migrations and admin scripts that recreate rules with short names.
- Edits to an old short-named rule through `Set-InboxRule`.
- Rules named only with a symbol or emoji, which count as punctuation.

**Not covered**
- A rule with a one- to three-character name that has a letter or digit (`a`, `HR`), and real conditions without a money or security word, is left out: teams use names like that.
- An ordinary-named rule that hides mail matching "invoice" or "password" is left out: users write rules like that themselves.
- An ordinary-named catch-all made through `UpdateInboxRules` or `Set-InboxRule` is left out to limit noise: `Set-InboxRule` may not log the conditions, and the `UpdateInboxRules` format has not been checked.
- A short-named rule changed with `Set-InboxRule` and logged only by its numeric ID is missed, because the name is not in the event.
- A condition longer than one character that still matches all mail (for example a very old received-after date) counts as a real condition.

**Not verified**
- The query has been tested on made-up events only, not on live data.
- Removing a rule in Outlook is also logged as `UpdateInboxRules`. The query skips it by `RuleOperation` = `RemoveMailboxRule`; that value comes from a public audit script and has not been checked on a real event.
- The `UpdateInboxRules` fields (`RuleName`, `RuleCondition`, `RuleActions`) come from Reco's post alone, and the format of their values is unknown. Check a real event first. If `RuleCondition` is not logged in your tenant, a short-named rule with real conditions would show as high.
- `SoftDeleteMessage`, the condition names not in Reco's post, the junk, deleted-items, conversation-history and RSS-subscriptions folder names, and the word list are inferred, not taken from this intrusion.

## Indicators (published 2026-11-18 by Reco, low confidence, not used by the query)
Both IPs are shared infrastructure, also seen at other organizations.
- `187.13.143.77`: VPN exit, failed sign-ins after containment.
- `194.62.107.95`: hosting provider, mail read after the account was disabled.
- `infomhoes.top`: certificate name on an attacker server.

## References
- MITRE ATT&CK T1564.008 Email Hiding Rules: https://attack.mitre.org/techniques/T1564/008/
- Reco: M365 session theft intrusion: https://www.reco.ai/blog/three-characters-no-conditions-an-m365-session-theft-intrusion-that-moved-at-machine-speed-was-ai-behind-it
- OfficeActivity table reference: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity
