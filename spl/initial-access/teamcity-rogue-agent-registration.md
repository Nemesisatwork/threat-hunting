---
id: TH-SPL-0007
title: TeamCity Rogue Build-Agent Registration (CVE-2026-136858)
platform: spl
product: Splunk Enterprise
tactic: initial-access
techniques:
  - T1190
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - TeamCity server log (teamcity-server.log)
  - Reverse-proxy, web or IIS access logs in front of TeamCity (CIM Web)
query_file: teamcity-rogue-agent-registration.spl
---

# TeamCity Rogue Build-Agent Registration (CVE-2026-136858)

## Hypothesis
- **What is happening:** JetBrains TeamCity CVE-2026-136858 lets an unauthenticated attacker pose as a build agent during agent registration. The fake agent is then handed builds and the secrets they use (VCS credentials, deploy keys, cloud tokens). Fixed in 2026.1.7, 2026.2.3 and 2026.3; a security patch plugin covers 2021.2 and later. watchTowr saw exploitation attempts on 3 Dec 2026, and CISA added it to KEV on 10 Dec 2026.
- **Why it blends in / why alerts miss it:** Agents talk to the server over the same `/app/agents` protocol all day, and agent re-registration after a reinstall or a cloud scale-up is normal. Nothing fails loudly: a rogue agent just looks like one more agent.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk Enterprise with `teamcity-server.log` indexed (here `index=teamcity`) and/or the reverse-proxy, web or IIS access logs in front of TeamCity (`index=web`, `index=proxy`).
- **Prerequisites:** Access logs must record path, client IP and method. If TeamCity sits behind a load balancer, the access logs must carry the real client IP (`X-Forwarded-For`), not the balancer's.

## Query Logic
1. **Tunable Scope:** Two scopes OR'd: server-log events containing `different authorization token`, and web/proxy events containing `/app/agents`.
2. **Field Normalization:** CIM Web, IIS and Apache/nginx field names are coalesced into `full`, `client`, `method`, `status`. Server-log lines have no client field, so the first IPv4 address in the line is used.
3. **Signals:**
   - `sig_token`: the server log says an agent registered with a **different authorization token**. This is a case-insensitive substring match.
   - `sig_agents`: a request to `/app/agents` or any subpath (for example `/app/agents/v1/...`), with or without a scheme and host or the common context path `/teamcity` in front. The REST API `/app/rest/agents` and look-alikes such as `/app/agentsfoo` do not match.
   - `known_agent`: the client is in the `in()` list of known agent IPs or in a `cidrmatch()` subnet. No lookup file is needed.
4. **Triage Output:** One row per host, client and finding:
   1. Agent registration with a different authorization token (possible impersonation).
   2. Agent protocol request from an IP not in the known-agent list.

### How to Adapt This Query
- **known_agent_ips:** Replace `"10.0.0.11", "10.0.0.12"` with your agent IPs, and `10.20.30.0/24` with your agent subnets or K8s pod ranges (add one `cidrmatch()` per range). This is the main tuning knob; until it is set, every agent shows up as finding 2.
- **Indexes and source:** Replace `index=teamcity source="*teamcity-server.log*"` and `index=web OR index=proxy` with where your logs land.
- **Context path:** If TeamCity runs under a path other than `/` or `/teamcity`, replace `teamcity` in `sig_agents` with it. Any other prefix is not matched, because `index=web` also holds other sites.
- **Registration only:** If your proxy logs show the registration path, narrow `sig_agents` to it to cut polling noise from unknown IPs.

## Triage & Investigation Steps
1. Check the TeamCity version (Administration > Server Administration). Below 2026.1.7 / 2026.2.3 / 2026.3 without the patch plugin is vulnerable.
2. In Administration > Agents, find agents registered or authorized near the finding time. Look for unknown names, unknown IPs, or a known agent name now coming from a new IP.
3. For finding 1, read the full log line and the lines around it: which agent name, which IP, and whether the original agent was still online at that time.
4. For finding 2, compare the client IP to your agent inventory. An internet IP talking the agent protocol is high priority.
5. If a rogue agent ran builds, treat every secret those build configurations use as exposed: rotate VCS tokens, deploy keys, cloud credentials and parameters marked `password`. Disable and delete the rogue agent.

## Known False Positives
- Agents reinstalled or re-imaged with a new token: finding 1 fires once per reinstall.
- Entries where the original token was empty (first registration): the hunt cannot parse the token, so the analyst must read the line.
- Cloud and Kubernetes agents whose IPs change: add their subnets with `cidrmatch()`.
- Normal agent polling from IPs you have not yet added to the known list.

**Unverified log format (read this):** the exact `teamcity-server.log` wording for this event is **not verified**. Public sources only paraphrase it as an agent registering with a "different authorization token". The query matches that substring case-insensitively. If your logs word it differently, the token signal will silently find nothing: test it against a real reinstall of an agent before relying on it.

**Single-source signals:** exploitation timing comes from watchTowr only; the log wording comes from secondary reporting only.

## References
- https://watchtowr.com/intelligence/jetbrains-teamcity-authentication-bypass-cve-2026-136858/
- https://www.helpnetsecurity.com/2026/12/03/teamcity-vulnerability-cve-2026-136858-fixed/
- CISA Known Exploited Vulnerabilities catalog entry for CVE-2026-136858 (added 10 Dec 2026): https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- MITRE ATT&CK T1190: https://attack.mitre.org/techniques/T1190/
