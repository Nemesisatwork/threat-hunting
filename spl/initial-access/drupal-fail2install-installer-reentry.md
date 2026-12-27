---
id: TH-SPL-0006
title: Drupal Fail2Install Installer Re-Entry (CVE-2026-132165)
platform: spl
product: Splunk Enterprise
tactic: initial-access
techniques:
  - T1190
status: experimental
severity: critical
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - Web, proxy, WAF or IIS access logs (CIM Web)
  - PHP / database error logs (optional)
query_file: drupal-fail2install-installer-reentry.spl
---

# Drupal Fail2Install Installer Re-Entry (CVE-2026-132165)

## Hypothesis
- **What is happening:** "Fail2Install" (CVE-2026-132165, SA-CORE-2026-017, 18 Nov 2026) lets an unauthenticated attacker re-enter the Drupal installer on a site that is already installed. The attacker floods the site until the database runs out of connections or PHP runs out of file handles. Drupal then fails its "is this site installed?" check and serves `/core/install.php`. The attacker re-installs the site, often onto a SQLite database they control, takes over the admin account and runs code. A follow-on bug (CVE-2026-136716, SA-CORE-2026-019, 25 Nov 2026) bypassed the first fix. Both are exploited in the wild and were added to CISA KEV on 24 Nov 2026.
- **Why it blends in / why alerts miss it:** The flood looks like an outage or a load spike (HTTP 500s or 503s, "too many connections"), not an attack. A single request to `/core/install.php` is common scanner noise that normally gets a 403 or a "Drupal already installed" page, so few teams alert on it.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk Enterprise with web, proxy, WAF or IIS access logs in front of Drupal sites. Optionally the PHP-FPM, web server or database error logs.
- **Prerequisites:** Access logs must record path, query, status code and method. Add the index holding error logs to the base search to see the exhaustion strings.

## Query Logic
1. **Tunable Scope:** `index=web OR index=proxy OR index=iis`; time range from the time picker. Hunt back to at least 18 Nov 2026.
2. **Field Normalization:** Accepts CIM Web names (`uri_path`, `uri_query`, `src_ip`, `http_method`), IIS names (`cs_uri_stem`, `c_ip`, `cs_method`) or Apache/nginx names (`uri`, `clientip`). The path and query are URL-decoded once into `full`. An encoded question mark (`%3F`) in the path stays `%3F`, because a server treats it as part of a name. So `/a%3F/../core/install.php` still counts as a path.
3. **Signals:**
   - `sig_installer`: `/core/install.php`, a root `/install.php`, or the code-execution form `<file>.php/core/<file>.php` (for example `/index.php/core/install.php`). `/core/install.php.bak`, `/core/INSTALL.txt` and WordPress `/wp-admin/install.php` do not match. An installer path that only appears in the query (`/x?u=/core/install.php`) does not match.
   - `sig_dberr`: error-log lines `FATAL:  sorry, too many clients already` (PostgreSQL), `SQLSTATE[HY000] [1040] Too many connections`, `SQLSTATE[HY000] [2002] Cannot assign requested address` (MySQL) and `EMFILE: Too many open files`.
   - Only these rows and HTTP 5xx rows are kept before `eventstats`, which then counts 5xx answers per target and client in 15-minute windows. All 5xx codes count, because a proxy in front of PHP often answers an exhausted site with 502, 503 or 504. Rows with no client (field missing or `-`) are not counted, so different unknown visitors are never added up as one client.
4. **Triage Output:** One row per target, client and finding. The number in front of the finding is its priority (1 is highest):
   1. Installer hit with 10 or more 5xx answers to the same client in the same 15 minutes. An installer request answered 403 or 404 was refused and stays in finding 4; `max_5xx_per_15m` still shows the burst. A row with no status code counts as not refused.
   2. `POST` to the installer answered with 302 or 303 (an install step was accepted).
   3. Installer answered 200.
   4. Any other installer request (usually 403 or 404).
   5. Exhaustion error line.

### How to Adapt This Query
- **Match your index:** Replace the index list with wherever your web logs land; add the error-log index for `sig_dberr`.
- **Burst threshold:** `err5xx>=10` and `span=15m`. Lower them for small sites; raise them for busy ones.
- **Distributed floods or no client field:** If the flood comes from many IPs, or your logs have no client IP, change `BY target, client, win` to `BY target, win` in the `eventstats`.
- **Subfolder installs:** A root `/install.php` is only matched at the top of the path; edit the regex if Drupal lives under a subfolder.

## Triage & Investigation Steps
1. Check the Drupal version. Fixed: 10.6.23, 11.3.23 and 11.4.14 (SA-CORE-2026-019). The first fix (10.6.22, 11.3.22, 11.4.13) is not enough. After updating, run the database updates (`drush updatedb` or `/update.php`): the second fix ships an update hook that must run.
2. Run `drush state:get install_time` (or read `install_time` from the `key_value` table). A recent value means the site was re-installed.
3. Open `sites/*/settings.php`. Look for `'driver' => 'sqlite'` on a site that runs MySQL or PostgreSQL, a changed `$settings['hash_salt']`, or a new database block.
4. Check user 1 and all admin accounts for new names, emails or passwords, and recent logins.
5. Look for PHP files under `sites/*/files` outside the Twig cache (`php/twig`), and for `.php` files whose content starts with `SQLite format 3`. Run TH-KQL-0006 on the server.
6. Treat a confirmed hit as full compromise: restore from a known-good backup, rotate database credentials, `hash_salt` and admin passwords.

## Known False Positives
- Real new installs and CI pipelines that install Drupal from scratch (expect a run of installer requests, but no 5xx burst).
- Scanners hitting `/core/install.php` and getting 403 or 404 (finding 4; allowlist known scanners by client).
- A scanner that probes a site during an outage or maintenance, when every answer including the installer is a 5xx (finding 1; check `statuses` for a 200, 302 or 303).
- Outages and load tests that cause 5xx answers and "too many connections" without any installer request (finding 5 only).
- It is not confirmed what status an already-installed Drupal returns for `GET /core/install.php`, so a 200 alone is not proof of success.

**Single-source signals:** the POST to installer redirected with 302/303 pattern comes from the CSA research note only. The `EMFILE: Too many open files` string comes from one source only. Treat both as hints.

## References
- https://www.drupal.org/sa-core-2026-017
- https://www.drupal.org/sa-core-2026-019
- https://www.stepsecurity.io/blog/fail2install-cve-2026-132165
- https://labs.cloudsecurityalliance.org/research/csa-research-note-drupal-fail2install-ai-found-installer-tak/
- https://www.slcyber.io/research/fail2install-system-limits-pre-auth-rce-drupal
- MITRE ATT&CK T1190: https://attack.mitre.org/techniques/T1190/
