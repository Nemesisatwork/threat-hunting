---
id: TH-CQL-0006
title: Apache Roller XML-RPC RCE - Java App Server Spawning Recon, Download or Reverse Shells
platform: cql
product: CrowdStrike Falcon LogScale
tactic: execution
techniques:
  - T1059
  - T1105
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - ProcessRollup2
query_file: java-appserver-shell-spawn.cql
---

# Apache Roller XML-RPC RCE - Java App Server Spawning Recon, Download or Reverse Shells

## Hypothesis
- **What is happening:** Apache Roller CVE-2026-129448 is a pre-auth deserialization bug (CWE-502) in the XML-RPC endpoint `/roller-services/xmlrpc`. It affects 4.0.0 to 6.1.4 and is fixed in 6.1.6 and later. Apache called it "actively exploited" (oss-security, 17 Nov 2026) and CISA added it to KEV on 20 Nov 2026. A successful payload runs inside the Java app server (Tomcat or similar), so the attacker's first commands show up as children of `java`/`java.exe`/`javaw.exe`/`tomcat*.exe`: recon (`whoami`, `id;uname -a`), downloads (`curl`, `wget`, `certutil`, `Net.WebClient`), reverse shells (`bash -i >& /dev/tcp/...`, `mkfifo`, `nc -e`, Python `pty.spawn`) or `powershell -enc`.
- **Why it blends in / why alerts miss it:** Java app servers and build tools start shells for ordinary reasons (startup scripts, `ulimit`, `ps`, `java -version`, `git`, `mvn`, `gradlew`). No IOCs were published, so there is nothing to match on except the command lines. This hunt is generic: it catches the same follow-up after any Java web-app exploit, not only Roller.

## Telemetry & Data Sources
- **Platform / Schema:** CrowdStrike Falcon LogScale / Next-Gen SIEM (`#event_simpleName=ProcessRollup2`).
- **Prerequisites:** Falcon sensor on hosts that run Roller or other Java app servers (Windows or Linux), with `CommandLine` collected.

## Query Logic
1. **Base Telemetry Scope:** Process creations whose parent is `java`, `javaw` or `tomcat<N>` (with or without `.exe`) and whose image is a shell, Python/Perl, or a recon/download tool. `git`, `mvn` and `hostname` images are not in the list.
2. **Environment Exclusions:** Drops allowlisted hosts (`jenkins_agent_example`).
3. **Modular Behavior Indicators:** A `case` block (first match wins) labels:
   - `Reverse Shell`: `/dev/tcp/`, `bash -i`, `nc -e`, `mkfifo`, `socat ... exec`, `pty.spawn`, `socket.socket`.
   - `Encoded PowerShell`: `powershell`/`pwsh` with `-e`, `-enc`, `-EncodedCommand` (any `-e...` switch) followed by 20 or more base64 characters.
   - `Download or Payload Staging`: `curl`, `wget`, `certutil`, `Net.WebClient`, `DownloadString/File`, `Invoke-WebRequest`, `iwr`, `bitsadmin`, `Start-BitsTransfer`.
   - `Recon Command`: `whoami`, `ipconfig`, `ifconfig`, `systeminfo`, `uname -a`, `net user/group/localgroup`, `cat /etc/passwd|shadow`.
   - `Chained Recon (id/hostname)`: `id` or `hostname` only when chained with `;`, `&`, `&&` or `|` (for example `cd /tmp; id`). A bare `hostname`, `hostname -f` or `id -gn <user>` is dropped, because JVMs and Hadoop-style libraries run those on their own.
   - `Recon/Download Tool Spawned by Java`: `whoami`, `curl`, `wget`, `certutil`, `bitsadmin`, `nc`, `ncat` started directly.
   A shell whose command line matches none of these is dropped, because a `case` with no matching branch drops the event.
4. **Aggregation & Triage Output:** Groups by host, user and label with counts, first/last seen and up to ten parent/image/command-line samples.

### How to Adapt This Query
- **Allowlist hosts:** Replace `jenkins_agent_example` with Jenkins agents, build servers and CI runners. On those hosts `java` legitimately runs `curl`, `wget` and shell scripts all day; do not hunt them with this query unscoped.
- **Other app servers:** Add parent names (for example `prunsrv`, `wrapper`) to the `ParentBaseFileName` regex if your service wrapper, not `java`, is the parent.
- **Grandchildren:** Only direct children of the Java process are seen. The shell's own command line (for example `sh -c "id;uname -a"`) still carries the signal.
- **Verify the regex engine:** The recon patterns use `\x22` for a double quote. If your LogScale version rejects it, replace `\x22` with `"`.

## Triage & Investigation Steps
1. Open the process tree. Confirm which web app the parent `java` runs (look for `roller` in the command line, `CATALINA_BASE`, or the deployed WAR). Check the Roller version: 4.0.0 to 6.1.4 is vulnerable; upgrade to 6.1.6 or later.
2. `Reverse Shell` and `Encoded PowerShell` hits are high-confidence: contain the host. Decode any `-enc` payload.
3. Pull web access logs for `POST /roller-services/xmlrpc` from the same minutes; an unauthenticated client with a large body is the likely entry point.
4. For `Download` hits, collect the dropped file and check network connections from the same process tree (`NetworkConnectIP4`).
5. Look for new JSP files or web shells under the app server's `webapps` directory, and rotate the database and admin credentials that Roller stores.

## Known False Positives
- Jenkins, TeamCity agents, Gradle/Maven builds that run `curl`/`wget` or `powershell -enc` in build steps (allowlist those hosts).
- Monitoring agents written in Java that run `whoami` or `ifconfig` to describe the host.
- Admin scripts launched from a Java scheduler (Quartz jobs, Elasticsearch/Kafka wrappers) that chain `hostname` with other commands.
- Not covered: shells started by a wrapper or service process instead of `java`, and Roller payloads that stay in memory (no child process).

**Single-source caveat:** the "actively exploited" status comes from Apache's oss-security post and the CISA KEV entry; no public write-up of the post-exploitation commands exists, so the labels describe common Java RCE follow-up, not observed Roller attacks.

## References
- https://www.openwall.com/lists/oss-security/2026/11/17/5
- CISA Known Exploited Vulnerabilities catalog entry for CVE-2026-129448 (added 20 Nov 2026): https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- MITRE ATT&CK T1059: https://attack.mitre.org/techniques/T1059/
- MITRE ATT&CK T1105: https://attack.mitre.org/techniques/T1105/
