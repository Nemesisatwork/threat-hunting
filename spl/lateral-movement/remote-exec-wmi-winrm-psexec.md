---
id: TH-SPL-0003
title: Remote Execution via WMI, WinRM, or PsExec Spawning Shells/LOLBins
platform: spl
product: Splunk Enterprise
tactic: lateral-movement
techniques:
  - T1047
  - T1021.006
  - T1569.002
status: testing
severity: high
author: Nemesisatwork
date: 2026-11-29
data_sources:
  - Sysmon EventCode 1
  - WinEventLog:Security EventCode 4688
query_file: remote-exec-wmi-winrm-psexec.spl
---

# Remote Execution via WMI, WinRM, or PsExec Spawning Shells/LOLBins

## Hypothesis
Once an attacker obtains valid domain credentials, they commonly pivot across endpoints using native Windows remote execution channels — WMI (`wmiprvse.exe`), WinRM (`wsmprovhost.exe`), or remote service execution tools (`psexesvc.exe`, `paexec.exe`, `remcomsvc.exe`). Because these mechanisms are built into Windows and widely used by IT administrators, individual network logons rarely trigger high-severity alerts. Hunting specifically for these remote host processes spawning interactive shells, scripting engines, or discovery/staging LOLBins surfaces active east-west lateral movement.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk Enterprise with Sysmon (`source="*Sysmon/Operational"`, `EventCode=1`) or Windows Security (`source="*WinEventLog:Security"`, `EventCode=4688`). Filters use `source` so they work with current Splunk add-ons, and field names are accepted in both classic and XML (`renderXml=true`) form.
- **Prerequisites:** Sysmon process-creation logging, or `Audit Process Creation` with command-line logging enabled for Event 4688.

## Query Logic
1. **Tuning & Environment Parameters:** Selects process-creation events, normalizes parent, child, command line, user and host across Sysmon and 4688 field names, and computes allowlist flags for users, hosts and command lines.
2. **Core Hunt Logic:** Drops allowlisted activity, labels the remote execution channel from the parent process (`wmiprvse.exe` = WMI, `wsmprovhost.exe` = WinRM, `psexesvc`/`paexec`/`csexec`/`remcomsvc` = service execution) and keeps only children that are shells, script hosts or discovery/staging LOLBins.
3. **Triage Output:** Aggregates by host and mechanism with execution count, first/last seen, child processes, sample commands and accounts, sorted by volume.

### How to Adapt This Query

1. **Indices & Sources**: Update `(index=windows OR index=sysmon)` and, if your channels are named differently, the `source` values to match your Splunk environment (or swap in CIM `datamodel=Endpoint.Processes` if accelerated).
2. **`is_allowed_user`**: Replace the sample service accounts (`svc_sccm`, `svc_ansible`, `svc_monitoring`, `svc_qualys`) with your legitimate vulnerability scanners, configuration management, and monitoring accounts.
3. **`is_allowed_host`**: Add bastion or management servers where WinRM/WMI administrative scripts are expected.
4. **`is_allowed_cmd`**: Exclude known benign administrative one-liners that generate recurring noise in your environment.
5. **Time Window**: Start with `-7d@d` to `now` for weekly hunts; narrow to `-24h@h` during active incident response.

## Triage & Investigation Steps

* **Identify the source host:** Pivot to Windows Security Event `4624` (Logon Type `3` - Network) on `host_norm` within +/- 2 minutes of `first_seen` to retrieve `IpAddress` and identify the origin workstation.
* **Check for service installation:** For PsExec-style hits, correlate with Windows System Event `7045` or Security Event `4697` on the target host to inspect the service binary path and randomly named service executables.
* **Look for multi-host fan-out:** Pivot on `accounts` across the entire environment to see if the same credential executed commands across multiple hosts in a short window.
* **Inspect child command intent:** Escalate immediately if `sample_commands` show encoded PowerShell, credential access (`lsass`, `ntds`, `procdump`), shadow copy deletion (`vssadmin`), or reconnaissance (`nltest /dclist`, `net group "Domain Admins"`).

## Known False Positives

* IT automation platforms (SCCM/MECM, Ansible, Salt, Chef) running PowerShell over WinRM.
* Vulnerability scanners or asset inventory agents querying WMI.
* Helpdesk engineers using PsExec for remote troubleshooting (verify against change tickets).

## References

* MITRE ATT&CK: `T1047` — Windows Management Instrumentation
* MITRE ATT&CK: `T1021.006` — Remote Services: Windows Remote Management
* MITRE ATT&CK: `T1569.002` — System Services: Service Execution
