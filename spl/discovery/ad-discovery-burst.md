---
id: TH-SPL-0009
title: Active Directory Discovery Burst - Trusts, Privileged Groups, Domain Accounts and AD Recon Tools
platform: spl
product: Splunk Enterprise
tactic: discovery
techniques:
  - T1482
  - T1087.002
  - T1069.002
status: experimental
severity: medium
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - Sysmon EventCode 1
  - WinEventLog:Security EventCode 4688
query_file: ad-discovery-burst.spl
---

# Active Directory Discovery Burst - Trusts, Privileged Groups, Domain Accounts and AD Recon Tools

## Hypothesis
- **What is happening:** Right after landing on a host, operators (and ransomware affiliates) map the domain. They list trusts (`nltest /domain_trusts`, `Get-ADTrust`), find the admins (`net group "domain admins" /domain`), list users and computers (`net user /domain`, `dsquery`, `Get-ADUser`), and check their own host (`whoami /all`, `ipconfig /all`, `systeminfo`). Often they just run AdFind or SharpHound to grab everything at once.
- **Why it blends in / why alerts miss it:** Every one of these commands is ordinary IT work, so single-command alerts drown in noise. The tell is breadth: one user on one host touching several discovery categories within minutes, or a dedicated AD recon tool at all.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk with Sysmon (`source="*Sysmon/Operational"`, `EventCode=1`: `Image`, `CommandLine`, `ParentImage`, `User`) or Windows Security (`source="*WinEventLog:Security"`, `EventCode=4688`). 4688 fields are accepted in XML (`NewProcessName`, `CommandLine`, `ParentProcessName`, `SubjectUserName`) and classic (`New_Process_Name`, `Process_Command_Line`, `Creator_Process_Name`, `Account_Name`) form.
- **Prerequisites:** Sysmon process-creation logging, or `Audit Process Creation` plus the "Include command line in process creation events" policy for 4688. Without command lines only image-based hits (`systeminfo`, `quser`, renamed-tool paths) remain.

## Query Logic
1. **Tunable Scope:** Process-creation events from Sysmon and 4688.
2. **Field Normalization:** Lowercase process, parent and a combined `cl` (image + command line), so empty command lines still categorize by image. The user has the domain prefix stripped, so Sysmon `CORP\jdoe` and 4688 `jdoe` group together.
3. **Exclusions:** Drops children of SCCM/MECM (`C:\Windows\CCM\CcmExec.exe`, `C:\Windows\ccmsetup\ccmsetup.exe`) and Intune (`Microsoft.Management.Services.IntuneWindowsAgent.exe`, `AgentExecutor.exe` under `Program Files (x86)\Microsoft Intune Management Extension\`) agents, matched on the full install path so a renamed loader elsewhere is not excluded, and children of the `powershell`/`cmd` wrappers those agents start, by a `<drive>:\Windows\CCM\`, `\Windows\ccmcache\`, `\Windows\IMECache\` or `<drive>:\Program Files[ (x86)]\Microsoft Intune Management Extension\` path in `ParentCommandLine` (anchored, so a folder of the same name under ProgramData, Temp or a profile is not excluded) (Sysmon only; 4688 has no parent command line).
4. **Discovery Categories:** One flag per category, merged with `mvappend`, so a chained one-liner counts every category it touches:
   - **Domain Trust** (T1482): `nltest /domain_trusts|/dclist|/trusted_domains`, `Get-ADTrust`, `Get-NetDomainTrust`/`Get-NetForestTrust` and PowerView 3.x `Get-DomainTrust`/`Get-ForestTrust`, `objectClass|objectCategory=trustedDomain` (or `-eq trustedDomain` in an AD-module filter), .NET `GetAllTrustRelationships()`, the WMI trust provider class `Microsoft_DomainTrustStatus`.
   - **Privileged Group** (T1069.002): `net group|localgroup` with `/domain` (or any abbreviation such as `/dom`) or Domain/Enterprise/Schema Admins or Administrators anywhere after it, in any quoting (not `/add` or `/delete`), `Get-ADGroupMember`, `Get-NetGroupMember`, `Get-DomainGroupMember`, `dsquery|dsget group`, `Get-ADGroup` naming Domain/Enterprise/Schema Admins.
   - **Domain Accounts** (T1087.002): `net user|users|accounts ... /domain` (or `/dom`, `/do`; not `/add` or `/delete`), `dsquery user|computer`, `Get-AD|Net|Domain` + `User|Computer`, `wmic useraccount` or `Win32_UserAccount` (`Get-CimInstance`, `gwmi`), `[adsisearcher]` or `DirectoryServices.DirectorySearcher`, the WMI LDAP provider (`root\directory\ldap`, `ds_user|ds_group|ds_computer`).
   - **AD Recon Tool**: `adfind`, `sharphound`, `Invoke-BloodHound`, `--CollectionMethod(s)`, plus switches that identify renamed copies: AdFind `-sc trustdmp|dcmodes|domainlist|adinfo|dclist`, `-gcb`, AdFind `-f "(objectCategory|objectClass=...)"` (also compound `(&(...`), SharpHound `-c` with `All`, `Default`, `DCOnly`, `Session`, `LocalAdmin`, `Trusts`, `Group`, `ACL`, `ObjectProps`, `LoggedOn` or `ComputerOnly` anywhere in a comma list (quoted or not) when that list is the whole `-c` argument (followed by another switch, the end of the line, or `&|;>`; so `shutdown -c "All open ..."` and `curl -c session.txt` do not match), `--ZipFileName`.
   - **Host & Network**: `whoami /all|/groups` (or `-all`, `-groups`, also after other switches such as `/user /groups`), `ipconfig /all|-all`, `systeminfo`, `arp -a`, `route print`, `net view`, `quser`/`query user`.
   `net`/`net1` must be a whole command, so `dotnet` and `netsh` never match and `net use` (logon scripts) matches no category.
5. **Burst Window & Threshold:** 10-minute bins with `dc(category)` per host and user. A finding is `min_categories` (3) or more categories, or any AD Recon Tool hit on its own.

### How to Adapt This Query
- **Indices & Sources**: Update `(index=windows OR index=sysmon)` and the `source` values to your environment.
- **Excluded parents**: Extend the `NOT match(parent, ...)` list with your RMM, EDR or inventory agents. Anchor each entry to the agent's full install path (`^[a-z]:\\...\.exe$`) so a loader that only copies the agent's file name is not excluded.
- **`min_categories`**: Use 2 on servers or tier-0 hosts where interactive discovery is rare, and 4 on IT admin workstations.
- **`span=10m`**: Widen to 30m for slow, hands-on operators. Fixed bins can split a burst that crosses a bin edge; switch to `streamstats time_window=10m` if that matters.
- **Categories**: Add tooling you see in your environment (e.g. `adexplorer`, `adrecon`, `csvde`) to the matching `c_*` regex.

## Triage & Investigation Steps
1. Review `commands` and `parents`: Office apps, browsers, `rundll32`, `wmiprvse.exe` or an unknown binary as a parent is far more suspicious than an admin's `cmd.exe`/`powershell.exe`.
2. Confirm the user: is it an IT admin on their admin workstation during a change, or a regular user or service account?
3. For AD Recon Tool hits, find the binary (path, hash, signer, how it arrived) and look for the output ZIP/JSON (SharpHound) or text dumps (AdFind).
4. Pivot ±1 hour on the host for the initial access vector (phishing payload, remote logon 4624 type 3/10) and for follow-on lateral movement or credential access (e.g. TH-SPL-0001, TH-SPL-0003, TH-SPL-0008).

## Known False Positives
- IT admins or helpdesk troubleshooting interactively (several categories in a few minutes) - validate against tickets.
- Inventory, compliance and vulnerability scanning scripts not covered by the excluded parents.
- AD assessment and red-team engagements (PingCastle, BloodHound runs by the security team).
- A single `whoami`, `ipconfig /all` or `net group "domain admins" /domain` does not trigger by design.

## References
- MITRE ATT&CK: T1482 - Domain Trust Discovery - https://attack.mitre.org/techniques/T1482/
- MITRE ATT&CK: T1087.002 - Account Discovery: Domain Account - https://attack.mitre.org/techniques/T1087/002/
- MITRE ATT&CK: T1069.002 - Permission Groups Discovery: Domain Groups - https://attack.mitre.org/techniques/T1069/002/
- Microsoft Learn: 4688(S) A new process has been created - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- Microsoft Learn: Sysmon (Event ID 1: Process creation) - https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft Learn: Get-ADTrust - https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adtrust
