---
id: TH-SPL-0008
title: DCSync - Directory Replication Rights Used by a Non-DC Account (Event 4662)
platform: spl
product: Splunk Enterprise
tactic: credential-access
techniques:
  - T1003.006
status: experimental
severity: critical
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - WinEventLog:Security EventCode 4662
query_file: dcsync-replication-from-non-dc.spl
---

# DCSync - Directory Replication Rights Used by a Non-DC Account (Event 4662)

## Hypothesis
- **What is happening:** With DCSync (Mimikatz `lsadump::dcsync`, Impacket `secretsdump`), an attacker pretends to be a domain controller and asks a real DC to replicate account secrets. The DC hands over password hashes, including `krbtgt` and Domain Admin hashes, so the attacker can forge Golden Tickets or pass the hash. The request uses the replication extended rights `DS-Replication-Get-Changes` (`1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`), `DS-Replication-Get-Changes-All` (`1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`, the one that returns secrets) and `DS-Replication-Get-Changes-In-Filtered-Set` (`89e95b76-444d-4c62-991a-0facbeda640c`).
- **Why it blends in / why alerts miss it:** Nothing runs on the DC and no malware touches LSASS. Replication is normal traffic between DCs, so the only tell is *who* used the right: a user, service or workstation account instead of a domain controller machine account.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk with Domain Controller Security logs (`source="*WinEventLog:Security"`, `EventCode=4662`). Filters use `source` so they work with current Splunk add-ons. Field names are accepted in both classic and XML (`renderXml=true`) form: `Account_Name`/`SubjectUserName`, `Account_Domain`/`SubjectDomainName`, `Logon_ID`/`SubjectLogonId`. The rights are read from `_raw`, so both renderings work, including classic events where the GUIDs sit on lines after `Properties:`, and forwarders with `evt_resolve_ad_obj=1` that print right names instead of GUIDs.
- **Prerequisites:** `Audit Directory Service Access` (Success) on Domain Controllers **and** an auditing entry (SACL) on the domain root object (e.g. `DC=corp,DC=local`) for `Everyone` (or `Authenticated Users`) covering the replication extended rights. Event 4662 is only written when a SACL matches the operation.

## Query Logic
1. **Tunable Scope:** Event `4662` on DCs, prefiltered in the indexed search by the three replication right GUIDs or the phrase `Replicating Directory Changes` (resolved names). Splunk term search is case-insensitive and ignores the braces around GUIDs.
2. **Field Normalization:** Lowercases `_raw` into `props`. The extracted `Properties` field is not used: in classic rendering it often holds only `Control Access`, and the GUIDs are on the following lines. Normalizes the subject account (domain suffix stripped, lowercase), domain, logon ID and the reporting DC. Missing values become `unknown` so `stats BY` never drops a row.
3. **Exclusions:** `dc_accounts`: the `NOT in(acct, ...)` list of every domain controller machine account. Entra Connect sync allowlist: a separate `NOT in(acct, ...)` line for your exact AD DS Connector account (`MSOL_<id>` in express installs). That account legitimately holds Replicate Directory Changes and Replicate Directory Changes All for password hash sync. Non-DC machine accounts (`ws01$`) are **not** excluded, because a workstation account using replication rights is itself an attack signal.
4. **Replication Right Label:** A `case()` picks the highest right present. Get-Changes-All comes first, then In-Filtered-Set, then Get-Changes. Matching is case-insensitive, with or without braces, on the GUID or the resolved name (`Replicating Directory Changes All|In Filtered Set`).
5. **Triage Output:** Aggregates by account, domain and reporting DC with event count, first/last seen, rights used and logon IDs. `priority` is `1-critical` when Get-Changes-All appears, otherwise `2-high`.

### How to Adapt This Query
- **`index`**: Point `index=wineventlog` at the index holding your DC Security logs.
- **`dc_accounts`** (`NOT in(acct, "dc01$", "dc02$")`): List every DC machine account in lowercase with the trailing `$`, including RODCs and DCs of child domains that log here. For large estates, swap in a lookup (`NOT [| inputlookup domain_controllers.csv | fields acct]`).
- **Sync allowlist** (`NOT in(acct, "msol_1a2b3c4d5e6f")`): Replace the sample with your real AD DS Connector account(s), and any other approved replication tooling (e.g. an identity backup product). Name them exactly. Do not use `like()`: its `%` and `_` wildcards also exclude look-alikes such as `msol_<id>_bkp`, which lets an attacker hide behind the prefix.
- **Time range**: Run over `-7d@d` for a weekly hunt; DCSync is a few events, so long ranges stay cheap after the GUID prefilter.

## Triage & Investigation Steps
1. **Find the source machine:** 4662 has no source IP, and `dc_host` is the DC that logged the event, not the attacker. Pivot from `logon_ids` to Event `4624` on the same DC (`TargetLogonId` = the logon ID) to get `IpAddress` and `WorkstationName`.
2. **Check legitimacy:** Is the account a DC that's missing from `dc_accounts`, a new DC being promoted, or the Entra Connect connector? Confirm with the AD and identity teams and check change tickets.
3. **Check who holds the right:** Review the domain root ACL for non-default holders of Replicating Directory Changes (All). A newly granted ACE is often how attackers prepare DCSync.
4. **Assume compromise on Get-Changes-All:** If `priority=1-critical` and the account is not approved, treat the domain as compromised. Hunt for Golden Ticket use, reset `krbtgt` twice, and rotate the account's credentials.

## Known False Positives
- Domain controllers missing from `dc_accounts` (new DCs, DCs in another domain of the forest).
- Microsoft Entra Connect AD DS Connector accounts (`MSOL_*` or custom) performing password hash sync.
- Identity backup/recovery, AD migration and directory-sync products granted replication rights.
- Some identity security sensors that query replication metadata; allowlist only after confirming the exact account.

## References
- MITRE ATT&CK: T1003.006 - OS Credential Dumping: DCSync - https://attack.mitre.org/techniques/T1003/006/
- Microsoft Learn: 4662(S, F) An operation was performed on an object - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4662
- Microsoft Learn: DS-Replication-Get-Changes extended right - https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes
- Microsoft Learn: DS-Replication-Get-Changes-All extended right - https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all
- Microsoft Learn: DS-Replication-Get-Changes-In-Filtered-Set extended right - https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-in-filtered-set
- Microsoft Learn: Microsoft Entra Connect accounts and permissions - https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions
