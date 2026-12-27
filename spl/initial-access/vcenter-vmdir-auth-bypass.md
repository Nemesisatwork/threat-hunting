---
id: TH-SPL-0013
title: VMware vCenter Directory Service Auth Bypass and Rogue SSO Administrators (CVE-2026-123903, CVE-2026-123890)
platform: spl
product: Splunk Enterprise
tactic: initial-access
techniques:
  - T1190
  - T1136.002
  - T1098.007
status: experimental
severity: critical
author: Nemesisatwork
date: 2026-12-22
data_sources:
  - vCenter Directory Service log (vmdird) forwarded by syslog
  - vCenter and appliance management (VAMI) web access logs
  - Firewall connection logs for TCP 2012 (optional)
query_file: vcenter-vmdir-auth-bypass.spl
---

# VMware vCenter Directory Service Auth Bypass and Rogue SSO Administrators (CVE-2026-123903, CVE-2026-123890)

## Hypothesis
- **What is happening:** vCenter keeps its single sign-on (SSO) users and groups in an LDAP directory called vmdir. Two bugs give an attacker an administrator session on it without a password. In CVE-2026-123903 (fixed 2026-11-24) the attacker sends an SRP login over LDAP (TCP 389/636) that claims to be `administrator@vsphere.local`. The login fails with error 49, but the connection keeps the administrator's rights. In CVE-2026-123890 (fixed 2026-11-19, exploited since early September 2026) a flaw in the RPC interface on TCP 2012 leaks the session key. In both cases attackers then add an SSO account, put it in Administrators, and log in with it.
- **Why it blends in / why alerts miss it:** A failed login followed by a directory change is also what a mistyped password looks like. The rogue accounts look like service accounts, the change can come less than a second after the failure, and the appliance usually has no endpoint agent.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk Enterprise. `index=vcenter` holds the forwarded vmdird log (`/var/log/vmware/vmdird/vmdird.log` on the appliance) and the vCenter and VAMI (port 5480) access logs. `index=firewall` is optional and needs `src_ip`, `dest_ip` and `dest_port`.
- **Prerequisites:** Forward the vmdird log and the access logs off the appliance, because an attacker with directory administrator rights can change what stays on it. Splunk's `host` must be the vCenter server, not the syslog relay. Keep logs back to 2026-09-01.

### Which Signal Covers Which CVE

| Signal | CVE-2026-123903 (LDAP) | CVE-2026-123890 (RPC, TCP 2012) |
| :--- | :--- | :--- |
| Failed SASL bind, then a write (within 300 s, or within a day under a bind DN) | Yes | No, this path has no failed bind |
| Account added or Administrators changed over LDAP by a non-vCenter client | Yes | Only if the attacker makes the change over LDAP |
| Account added or Administrators changed with no client address | No | Yes, if made over RPC (inferred from the source code) |
| TCP 2012 from a non-vCenter host | No | Yes, needs firewall logs |
| Known rogue account names | Yes | Yes (`sps-*`) |
| `PUT` to the SSH access setting | Follow-on | Follow-on, reported by Google |
| `vcadmin` or `Python-urllib/3.10` login | Follow-on, reported by Lupovis | Not reported |

## Query Logic
1. **Tunable Parameters / Scope & Exclusions:** The base search keeps vmdird bind-failure and Add/Modify/Delete lines, requests for the SSH access setting, the two user agents, and TCP 2012 connections to your vCenter servers that the firewall did not block. `from_node` lists the vCenter nodes, including the appliance itself (`127.0.0.1`, `::1`). The correlation window is 300 seconds, plus a wider one-day window for `sig_held`.
2. **Normalization & Behavioral Indicators:**
   - `sig_chain`: a failed bind with error 49 and `Method: SASL`, then an Add, Modify or Delete from the same client to the same vCenter within the window. Only LDAP client operations (`via Ext`) count, never replication (`via Rep`) or vmdir's own changes (`via Int`).
   - Priority of `sig_chain`: a mistyped password followed by that admin's change is common, and the successful login in between is only logged at a debug level. The "by" field helps. After the bypass the open-source code logs the writer as a directory name (`cn=Administrator,cn=Users,...`). After a real SASL login it logs `administrator@vsphere.local`. The first is priority 1. The second is priority 4, or priority 2 if the write added an account or changed Administrators. A successful *simple* bind also logs a directory name, so priority 1 is strong but not proof.
   - `sig_held` (priority 3): the bypass lasts as long as the connection, so an attacker can reset a password or delete an account long after the failed bind. This reports a write logged under a directory name up to a day after a failed SASL bind from the same client. Writes after a completed SASL login are not included.
   - `sso_change`: an entry added directly under `cn=Users`, or any change to `cn=Administrators,cn=Builtin`, by a client that is not a vCenter node (priority 2) or with no client address (priority 3). Edits to ordinary users are reported only through `sig_chain` or `sig_held`. The log prints the name exactly as the client sent it, so spaces around commas and equals signs are removed first.
   - `sig_name`: `svcmon` / `Service Monitor`, `svc-vpx*`, `vwadmin` / `VW Admin`, `vwsrp*` and `sps-*`, as a user under `cn=Users` or as the account that acted or failed to log in. This applies to every client and also to replicated copies.
   - `sig_ssh`: `PUT /rest/appliance/access/ssh` turns SSH on or off. A `GET` only reads it and is not matched.
   - `sig_vcadmin` / `sig_urllib`: those exact user agents on `/api/session`, `/rest/com/vmware/cis/session` or `/sdk`. `vcadmin` is specific to the reported toolkit; `Python-urllib/3.10` is ordinary Python, so it ranks lowest.
   - Rows are filtered first. Failures sort before writes in the same second, and `streamstats` carries the latest failure forward per vCenter and client. Rows with no client address are never correlated.
3. **Triage Output:** One row per vCenter, client and finding, with first and last seen, the last failed bind, and the matching lines. On TCP 2012 rows `host` is the firewall that sent the log, and the vCenter address is in `details`. `last_failed_bind` is the latest failure from that client at any earlier time in the search, so compare the times on rows that are not a chain. Priority 1 comes first. A failed bind on its own is not reported.

### How to Adapt This Query
- `index=vcenter` / `index=firewall`: set these to your indexes.
- `dest_ip IN ("192.0.2.20")`: your vCenter IPs. The TCP 2012 signal finds nothing until this is set.
- `from_node`: replace `192.0.2.20` with every vCenter node IP, including Enhanced Linked Mode partners. Do not add admin workstations or backup servers, because that also hides attacks from them.
- `_time-last_fail<=300`: the gap allowed between the failed bind and the write. `<=86400` is the same limit for `sig_held`. For a look back at an exposed server, raise the second one.
- `NOT action IN (...)`: use the words your firewall logs for a denied connection. Remove it to see blocked attempts too.
- Web field names: the query reads the request from a standard quoted access-log line, from the unquoted envoy line used on port 443, or from `http_method`, `uri_path` and `http_user_agent`. Check one raw event of each log, and check that `client` is the real client and not the syslog sender.

## Triage & Investigation Steps
1. Check the build. CVE-2026-123903 is fixed in 8.0 U3m, 9.0.2.0300, 9.1.2 and VCF 5.2.5. On 9.0 and 9.1 the CVE-2026-123890 fix does not cover it.
2. For a priority 1 or 2 finding, list the members of SSO Administrators and confirm who added the account. The vmdird `MOD` lines just before a `Modify Entry` line show which member was added.
3. For a priority 4 chain, or a priority 2 row with `last_failed_bind` just before it, ask the named admin whether they mistyped a password at that time.
4. Look for logins by the new account within seconds of the change, then SSH being switched on, SSH logins to the appliance and `vpxuser` or root activity on ESXi hosts.
5. If confirmed, assume the whole directory was copied. Remove the rogue accounts, rotate the STS signing certificate, and reset SSO, service and ESXi credentials. Patching alone does not remove a planted account or a stolen signing key.

## Known False Positives
- An admin mistypes a password in an LDAP tool or `dir-cli` and then makes a change from the same computer. Usually priority 4, priority 2 if the change was a new account or Administrators, or priority 1 if the second login was a simple bind.
- A computer with a failed SASL bind whose LDAP tool then makes changes with a simple bind on the same day (priority 3).
- Vulnerability scanners and monitoring tools that are allowed to reach TCP 2012 (priority 2). Confirm the scanner's address and exclude it from the firewall part only.
- Admins or identity tools that manage SSO users over LDAP from their own host (priority 2).
- A vCenter node missing from `from_node`, including a new one during deployment or upgrade.
- Upgrade, repair or `dir-cli` work that adds accounts through vmdir itself (priority 3).
- Deleting an SSO administrator: vmdir then removes the account from Administrators itself, with no client address (priority 3).
- An admin switching SSH on or off during support work.
- In-house scripts on Python 3.10 that log in with `urllib`.
- A real service account whose name starts with `svc-vpx` or `sps-`.

## Notes
- **Log formats not checked on a live appliance:** The bind-failure, `Entry` and `MOD` line formats come from VMware's archived open-source directory server (Project Lightwave), not from a running vCenter. The strings `Method: SASL`, `Add Entry` and `(by svcmon@` in the Lupovis and Hive Pro detections agree with them. The meaning of the "by" field and the missing client address on RPC changes are read from that code only. Test both in a lab.
- **Access-log layouts:** The unquoted envoy layout comes from public sample lines, not a live appliance. Some samples have no user agent, and then the two user-agent signals find nothing on port 443. A layout the query does not recognise shows `client` as `-`, or no web finding at all.
- **Inferred:** The newer path `/api/appliance/access/ssh` and the VAMI access-log layout are not in the sources below. That vSphere Client logins reach vmdir from the appliance's own address is also an assumption, and is why `127.0.0.1` is on the node list.
- **Blind spots:** Writes more than a day after the failed bind, or whose failed bind is outside the search range, are seen only if they add an account, change Administrators or use a known name. Searches are not in these log lines, so an attacker who only reads the directory (accounts, password verifiers, STS key) is seen only as a failed bind. Attacks run from a listed node are seen only through account names, web requests and changes with no client address. A forged SAML login is not covered.
- **IOCs (context only, not used by the query):**
  - Hive Pro, 2026-12-10: `23.95.245.183`.
  - Google, 2026-11-20 (suspected obfuscation network): `103.147.251.5`, `103.190.38.3`, `118.174.128.34`, `118.174.128.36`, `118.174.128.38`, `176.9.89.66`, `185.71.15.109`, `220.121.128.41`, `222.108.77.44`, `61.216.56.127`, `81.45.89.43`.

## References
- https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere
- https://www.hivepro.com/threat-advisory/ai-driven-actor-hijacks-vcenter-sso-via-cve-2026-123903
- https://www.lupovis.io/blog/vcenter-cve-2026-123903-exploitation-before-kev
- https://attack.mitre.org/techniques/T1190/
- https://attack.mitre.org/techniques/T1136/002/
- https://attack.mitre.org/techniques/T1098/007/
