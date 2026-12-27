---
id: TH-SPL-0011
title: Mitel MiCollab Exploitation - AWV CGI Abuse, vcs_conf_schedule Injection and Web Shells under /pictures or /slides
platform: spl
product: Splunk Enterprise
tactic: initial-access
techniques:
  - T1190
  - T1505.003
status: experimental
severity: critical
author: Nemesisatwork
date: 2026-12-20
data_sources:
  - Web, proxy, WAF or MiCollab Border Gateway access logs (CIM Web or Apache-style fields)
query_file: mitel-micollab-webshell.spl
---

# Mitel MiCollab Exploitation - AWV CGI Abuse, vcs_conf_schedule Injection and Web Shells under /pictures or /slides

## Hypothesis
- **What is happening:** Mitel MiCollab 10.3 (10.3.0.18) and earlier has been hit by two waves of exploited bugs. Wave 1 (MISA-2026-0012: CVE-2026-133323, -133303, -133275, -133311, -133324; added to CISA KEV on 25 Nov 2026, exploited since at least 15 Nov 2026) chains an authentication bypass and file upload through `/awcuser/cgi-bin/`, then drops a web shell under `/pictures/`, called as `/pictures/*/shell.asp?c=<command>` (`shell.jsp` was also tried). Wave 2 (MISA-2026-0015: eight CVEs including CVE-2026-146888, CVE-2026-155111 and CVE-2026-146859; added to KEV on 18 Dec 2026) hides a command in the file name of a `vcs_conf_schedule` upload and uses path traversal to plant shells under `/slides/` with `.php`, `.sh`, `.log` or `.out` names. The fix is MiCollab 10.3 HF1 (10.3.0.105) or later.
- **Why it blends in / why alerts miss it:** `/awcuser/` is the normal MiCollab web portal and `/pictures/` and `/slides/` serve user photos and conference slides every day. The attacker reaches the shell with plain GET requests, and the actor filtered local MiCollab logs, so the upstream proxy, WAF or gateway log may be the only record.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk Enterprise. Web, reverse-proxy, WAF or MiCollab Border Gateway access logs in `index=web` or `index=proxy`, with CIM Web fields (`uri_path`, `uri_query`, `src`, `http_method`, `http_user_agent`, `status`, `url_domain`) or Apache-style fields (`uri`, `clientip`, `method`, `useragent`).
- **Prerequisites:** Logging of the full request URI including the query string. The `vcs_conf_schedule` command injection is often carried in the multipart upload **body** (the file name), which access logs do not record: this hunt only sees it when the metacharacters reach the path or query, or when your WAF logs request bodies into the URL fields. For the optional egress signal, outbound proxy logs from the MiCollab servers are needed.

## Query Logic
1. **Tunable Scope:** `index=web OR index=proxy`; time range from the time picker, back to at least 1 Nov 2026 (the actor's infrastructure was active from 9 Nov).
2. **Field Normalization:** `coalesce()` across CIM, IIS and Apache-style names; the path and query are URL-decoded once into `full`. An encoded question mark (`%3F`) in the path stays `%3F`, so it cannot hide what follows (`/x%3F/../pictures/a/shell.asp`). When a source has a full `url` but no `uri_query`, the query is taken from `url`. A leading `?` on the query field (Splunk's access extraction, Blue Coat `cs-uri-query`) is dropped. `target` is lower-cased with any `:port` and trailing dot removed.
3. **Signals:**
   - `sig_cgi_post`: POST to `/awcuser/cgi-bin/` (context only, never a finding on its own).
   - `sig_shell_file`: a request whose *path* is under `/pictures/` or `/slides/` and ends in a script or output extension (`.asp`, `.aspx`, `.jsp`, `.php`, `.phtml`, `.pht`, `.phar`, `.sh`, `.cgi`, `.pl`, `.py`, `.out`, `.log`). Apache PATH_INFO (`/slides/a.php/x`) and a Tomcat path parameter on the folder (`/pictures;x/a/shell.jsp`, served as `/pictures/`) also match. Images and documents (`.png`, `.jpg`, `.gif`, `.pdf`, `.pptx`) do not match.
   - `sig_shell_param`: any `/pictures/` or `/slides/` request with a `c=` or `cmd=` parameter.
   - `sig_vcs_inject`: a `vcs_conf_schedule` request whose path or query carries `;` (not `;jsessionid`), `|`, a backtick, `$(`, `&&` (not an empty `&&name=` parameter), `>`, a newline (`%0a`) or `../`.
   - `sig_egress`: a host in the `in(client, ...)` list reaching `trycloudflare.com`, `sslip.io`, `api.ipify.org`, `ifconfig.me` or `icanhazip.com`. The default list holds only the TEST-NET placeholder `192.0.2.10`, so this signal is off until you add your MiCollab servers. The domain is matched in the destination field (also as `host:port` from proxy CONNECT logs) or in `url`.
   - The four web signals only count when `target` is in the MiCollab target list in the `where` line (default placeholders `micollab.example.com`, `192.0.2.10`), or `dest` or the Splunk `host` is a MiCollab server (so a spoofed Host header on the MiCollab IP still counts), so `/pictures/` and `/slides/` folders on other sites in proxy logs are ignored.
4. **Correlation:** Rows are filtered to signal hits first, then `eventstats` marks clients that sent a CGI POST and then requested a script file in the same `bin span=1h` window. The last script request must be at or after the first POST; a script request with only later POSTs keeps its own lower finding. All signal rows of a marked client in that hour get finding 1, so earlier requests appear there as context. Rows with no client (field missing or `-`) are not correlated (they get `-` only after `eventstats`). A pair split across an hour boundary is missed; widen the span if needed.
5. **Triage Output:** One row per target, client and finding with methods, status codes, user agents, an `ioc` label and sample requests. The number in front of the finding is its priority (1 = CGI POST then shell, 2 = shell command or injection, 3 = script file, 4 = egress).

### How to Adapt This Query
- **Index:** change `index=web OR index=proxy` to where your gateway, WAF or proxy logs land.
- **Indexed terms:** the base search keeps only events holding `awcuser`, `pictures`, `slides`, `vcs_conf_schedule`, `trycloudflare`, `sslip`, `ipify`, `ifconfig` or `icanhazip`, one per signal (the last five are the `sig_egress` domains). If you add a signal or an egress domain, add its term too, or those events never reach the evals. A path that is percent-encoded in the raw event (for example `%70ictures`) is not matched.
- **MiCollab targets:** replace `"micollab.example.com", "192.0.2.10"` in the `where` line with the lower-case names and IPs your logs put in `target` (`url_domain`, `http_host`, `dest`, `site` or the Splunk `host` of the MiCollab server), and fill the `in(dest, ...)` and `in(host, ...)` lists with the MiCollab IPs and log-source host names. Until you do, the web signals find nothing.
- **MiCollab hosts:** replace `"192.0.2.10"` in `sig_egress` with your MiCollab and Border Gateway server IPs.
- **Extensions:** add or remove extensions in `sig_shell_file` if your deployment legitimately serves, for example, `.log` files from `/slides/`.
- **Window:** change `span=1h` to widen or narrow the CGI POST to shell correlation.
- **IOC label:** the `ioc` line holds the dated indicators below; update or remove it as they age.

## Triage & Investigation Steps
1. Any priority 1 or 2 row against an unpatched server (below 10.3.0.105) is a likely compromise. Check `statuses`: a 200 on a shell request means the file existed.
2. On the MiCollab server, list unexpected files under `/pictures/` and `/home/e-smith/awc/slides/` (`.asp`, `.jsp`, `.php`, `.sh`, `.log`, `.out`), and image the server before patching or rebuilding.
3. Pivot on the client IP across all web servers, and look for HTTP PUT uploads of `.tgz` archives (`/bkup/` paths) and outbound HTTPS sessions from the MiCollab host that recur around the clock.
4. Treat confirmed compromise as a directory compromise: the actor used the MiCollab LDAP connector account and Kerberoasting. Reset that account and any Kerberoastable service accounts, and hunt for RC4 service-ticket bursts with TH-SPL-0001.

## Known False Positives
- Vulnerability scanners probing MiCollab paths (they rarely get a 200; review and allowlist by client IP).
- Cache-busting `c=` parameters on images under `/pictures/` from custom front ends.
- Legitimate upload file names containing `;`, `&&` or `>` sent to `vcs_conf_schedule` (unusual). The query is matched after URL decoding, so a `%3B` or `%0a` inside a normal value (for example a multi-line meeting subject such as `Sync; weekly`) also matches.
- Administrators or monitoring on the MiCollab host checking their public IP with an IP-echo service (egress signal).

### Indicators (dated 2026-12, from Accenture; used only as the extra `ioc` label)
- Actor servers: `204.76.203[.]204`, `204.76.203[.]216`; `204-76-203-204.sslip[.]io`; `freeware-peter-desktop-parker.trycloudflare[.]com`.
- Egress checks: `api[.]ipify[.]org`, `ifconfig[.]me`.
- User agent seen in the activity: `curl/8.14.1` (common, label only).

## References
- https://fieldeffect.com/blog/active-exploitation-micollab
- https://accenture.github.io/cyber-intelligence/micollab-exploitation
- https://thehackernews.com/2026/12/hackers-exploit-eight-mitel-micollab.html
- https://attack.mitre.org/techniques/T1190/
- https://attack.mitre.org/techniques/T1505/003/
- https://help.splunk.com/en/data-management/common-information-model/6.0/data-models/web
