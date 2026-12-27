---
id: TH-KQL-0006
title: Drupal Fail2Install - Web Server Writing settings.php or PHP Web Shells
platform: kql
product: Microsoft Defender XDR
tactic: persistence
techniques:
  - T1505.003
  - T1190
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-14
data_sources:
  - DeviceFileEvents
query_file: drupal-webserver-php-drop.kql
---

# Drupal Fail2Install - Web Server Writing settings.php or PHP Web Shells

## Hypothesis
- **What is happening:** In Fail2Install (CVE-2026-132165, SA-CORE-2026-017, and its bypass CVE-2026-136716, SA-CORE-2026-019) an attacker forces Drupal back into its installer and re-installs the site. The installer runs as the web server user, so it rewrites `sites/*/settings.php`, often pointing the site at a SQLite database. The attacker then keeps access by writing PHP files into the docroot, for example a `.php` file under public files (`sites/*/files`) or a SQLite database file named `.php` whose content starts with `SQLite format 3`. Both CVEs are exploited in the wild (CISA KEV, 24 Nov 2026).
- **Why it blends in / why alerts miss it:** Drupal's web server process writes PHP files all the time: the Twig template cache under `sites/*/files/php/twig/`. Rules on "web server wrote a .php file" get tuned away because of it. This hunt excludes the Twig cache and labels the writes that matter. T1190 is listed because the `settings.php` rewrite is the installer exploit itself; the dropped PHP files are T1505.003.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel (`DeviceFileEvents`).
- **Prerequisites:** Drupal servers (Linux or Windows) onboarded to Microsoft Defender for Endpoint with file events.

## Query Logic
1. **Tunable Parameters (`let` block):** `Lookback`, the writer process regex (`httpd`, `apache2`, `nginx`, `php`, `php-cgi`, `php-fpm*`, `w3wp.exe`, `php-cgi.exe`), the PHP extension regex, and the Twig cache, `settings.php` and public-files path regexes. Paths match with `/` or `\`.
2. **Filter:** `.php`, `.php5`-style, `.pht`, `.phtml` or `.phar` files created, modified or renamed by those processes. Writes from a `composer` command line and anything in the Twig cache are dropped. `.htaccess` and image uploads never match the extension filter.
3. **Labels (the number is the priority):**
   1. **High:** `sites/<site>/settings.php` or `settings.local.php` changed.
   2. **Web shell:** a PHP file under `sites/<site>/files/` outside the Twig cache.
   3. **Review:** a PHP file anywhere else. The folder is not checked, so this includes files outside the docroot such as `/tmp/x.php`.
4. **Triage Output:** One row per device, label and web server account, with file paths, writer command lines, counts and first/last seen.

### How to Adapt This Query
- **`ExcludedDevices`:** Add dev or staging servers where the web server legitimately writes PHP (for example sites that install modules through the admin UI).
- **`Lookback`:** The default 30d is the most that Defender advanced hunting keeps. The attacks go back to 18 Nov 2026. When that date is more than 30 days ago, run the hunt in Sentinel with a longer `Lookback` and portal time range, if your workspace keeps the data that long. The Sentinel tables have no `Timestamp` column, so replace `Timestamp` with `TimeGenerated` there.
- **`WebProcRx`:** Add your PHP runtime if it has another name (for example `frankenphp` or `lsphp`).
- **Other PHP apps:** Label 3 will also show compiled caches of other PHP apps on the same server (Laravel `storage/framework/views`, Symfony `var/cache`). Add `| where not(FolderPath has "...")` lines for them.
- **Twig cache layout:** `TwigCacheRx` excludes only the two-level `files/php/twig/<dir>/<file>.php` layout. This layout was inferred from observed Drupal caches, not from Drupal documentation. Check it against your own `files/php/twig/` and widen the regex if your Drupal version uses another layout.
- **Deploy users:** If deploys run `php` as a dedicated user, add `| where InitiatingProcessAccountName != "<deploy user>"`.

## Triage & Investigation Steps
1. Check the Drupal version. Fixed: 10.6.23, 11.3.23 and 11.4.14. The first fix (10.6.22, 11.3.22, 11.4.13) is bypassed. After updating, run `drush updatedb` (or `/update.php`): the second fix ships an update hook that must run.
2. For label 1, open `settings.php`: look for `'driver' => 'sqlite'` on a MySQL or PostgreSQL site, a new database block, or a changed `$settings['hash_salt']`. Run `drush state:get install_time`; a recent value means the site was re-installed.
3. For labels 2 and 3, read the file. Check whether it starts with `SQLite format 3` or contains `eval`, `system`, `base64_decode` or `$_REQUEST`. Capture it before removing it.
4. Check user 1 and other admin accounts for changes, and run TH-SPL-0006 for the installer requests and 5xx bursts before the write.
5. Treat a confirmed hit as full compromise: restore from a known-good backup and rotate database credentials, `hash_salt` and admin passwords.

## Known False Positives
- Real new installs and CI pipelines that install Drupal (the installer writes `settings.php` through the web server or `drush site:install`).
- Installing or updating modules through the admin UI (Update Manager writes PHP into `modules/` as the web server user; label 3).
- Twig cache files are excluded; other compiled template caches are not (see above).
- Composer is excluded only by command line. A deploy user running plain `php` (for example `php vendor/bin/drush`) cannot be told apart from PHP running as the web user, so those writes show up under label 3.

**Single-source signals:** the SQLite-in-`.php` file pattern and the `install_time` check come from vendor write-ups, not the Drupal advisories. File content is not in `DeviceFileEvents`; confirm it on the host.

## References
- https://www.drupal.org/sa-core-2026-017
- https://www.drupal.org/sa-core-2026-019
- https://www.stepsecurity.io/blog/fail2install-cve-2026-132165
- https://labs.cloudsecurityalliance.org/research/csa-research-note-drupal-fail2install-ai-found-installer-tak/
- https://www.slcyber.io/research/fail2install-system-limits-pre-auth-rce-drupal
- MITRE ATT&CK T1505.003: https://attack.mitre.org/techniques/T1505/003/
