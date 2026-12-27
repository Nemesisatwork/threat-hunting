---
id: TH-SPL-0010
title: Large Uploads to File-Sharing, Paste or Unsanctioned Web Services (Proxy Logs)
platform: spl
product: Splunk Enterprise
tactic: exfiltration
techniques:
  - T1567.002
  - T1567.003
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-20
data_sources:
  - Web proxy / secure web gateway logs (CIM Web data model or W3C-style fields)
query_file: large-upload-to-file-sharing.spl
---

# Large Uploads to File-Sharing, Paste or Unsanctioned Web Services (Proxy Logs)

## Hypothesis
- **What is happening:** Before ransomware or extortion, attackers copy stolen data out to a file-sharing or anonymous transfer service: MEGA (often via rclone or MEGAsync), gofile, transfer.sh, temp.sh, file.io, WeTransfer, Dropbox, or a paste site such as Pastebin. On the proxy this shows up as one user or host sending far more data to one of these domains in an hour than normal browsing ever would. When the attacker uses their own server instead, the tell is an hour of heavy upload to a single unsanctioned domain that sends almost nothing back.
- **Why it blends in / why alerts miss it:** It is plain HTTPS to popular, legitimately categorised sites, often from a real user account. Single requests look normal; only the summed outbound volume per user, host and domain stands out. Many URL filters allow "file sharing" or "online storage" categories, and endpoint tools may not flag rclone or curl.

## Telemetry & Data Sources
- **Platform / Schema:** Splunk with web proxy or secure web gateway logs in `index=proxy`. Fields accepted: CIM Web data model `bytes_out`, `bytes_in`, `url_domain`, `url`, `dest`, `src`, `user`, `http_method`, plus W3C-style vendor names as Splunk extracts them (`cs_bytes`, `sc_bytes`, `cs_host`, `c_ip`, `cs_username`, `cs_method`). Proxy-direction W3C naming: `cs-bytes` is client-to-server (upload), `sc-bytes` server-to-client.
- **Prerequisites:** The proxy must log request (upload) bytes. For HTTPS without TLS inspection, the proxy usually logs one `CONNECT` row per tunnel with the tunnel byte counts and `host:port` as the URL; the query handles that, but per-request detail is lost. User attribution needs proxy authentication; otherwise the source IP is the key.

## Query Logic
1. **Tunable Scope:** `index=proxy` and the Splunk time picker.
2. **Field Normalization:** `coalesce()` picks CIM or vendor field names. W3C `-` placeholders and empty values in the host, URL, user and source fields become null (such a value would otherwise win the `coalesce()` and hide the next field, for example `dest`, `cs_username` or `c_ip`), and byte fields are converted one by one, so a `-` in `sc_bytes` counts as 0 received. The domain comes from `url_domain`, then `cs_host`, then the host part of `url` (scheme, `user:pass@` and port dropped; a bracketed IPv6 literal is kept whole; a path-only `url` such as `/api/upload` is skipped), then `dest`, then the text `unknown`, so a row without a destination is not lost in the allowlist filter; it is lowercased and a trailing dot or `:port` removed (only after a host name, IPv4 address or bracketed IPv6 literal, so a bare IPv6 address such as `2001:db8:10::1` is kept whole). A row with no user or source gets `unknown`.
3. **Sanctioned-Domain Allowlist:** Rows with no outbound bytes, or to an allowlisted domain or its subdomains, are dropped before any aggregation.
4. **File-Sharing List:** `fileshare=1` when the domain is a listed file-sharing, paste or anonymous transfer domain or a subdomain of one. A subdomain is replaced by its listed domain before summing, so an upload spread over storage nodes (`gfs201n071...`, `gfs270n071.userstorage.mega.co.nz`, `store1/2/3.gofile.io`) is summed as `mega.co.nz` or `gofile.io`. `paste=1` for `pastebin.com` and `paste.ee`. Both lists match on domain boundaries `(^|\.)...$`, so `evilmega.nz`, `mega.nz.evil.com` and `contoso.sharepoint.com.evil.net` do not match.
5. **Hourly Upload Volume:** `fillnull` first so no row is dropped by `stats BY`, then sums bytes out/in, request count, first/last seen and methods per hour, user, source and domain.
6. **Thresholds & Output:** `Paste Site Upload` when a paste site gets at least `paste_mb` MB in the hour (pastes are capped at a few MB each, so the file-sharing threshold would never fire). `File-Sharing Upload` when a file-sharing domain gets at least `fs_mb` MB in the hour. Both need at least half as many bytes sent as received, so pure downloads do not count. `Upload Outlier` when any other domain gets at least `outlier_mb` MB and the bytes sent are at least `out_in_ratio` times the bytes received. Sorted by MB out.

### How to Adapt This Query
- **`index`**: Point `index=proxy` at your proxy/SWG index, or add `sourcetype=` for your vendor.
- **Sanctioned allowlist** (`NOT match(domain, "(?i)(^|\.)(...)$")`): Replace `contoso(-my)?\.sharepoint\.com` with your own SharePoint/OneDrive tenant names and add approved backup, EDR/AV cloud, software update, CDN and conferencing domains. Add an approved Google Drive or Box only if your proxy can tell your tenant apart; a domain-level entry like `googleapis.com` also allows uploads to an attacker's account.
- **File-sharing list** (`rex field=domain "...(?<fs_domain>...)$"`): Add services your threat intel reports (for example 4shared, pCloud, Wasabi, anonymous paste sites). Remove `content.dropboxapi.com`/`dropboxusercontent.com` if Dropbox is sanctioned.
- **`paste_mb`** (default `1`): Raise it if developers paste large logs to Pastebin; add other paste sites to both the file-sharing list and the `paste=` match.
- **`fs_mb`** (default `50`), **`outlier_mb`** (default `500`), **`out_in_ratio`** (default `10`): Lower `fs_mb` to catch smaller theft (credentials, source code); raise `outlier_mb` in estates with heavy legitimate SaaS uploads.
- **Bin size** (`bin _time span=1h`): Use `4h` or `1d` to catch slow exfiltration kept under the hourly threshold.
- **Known gap:** WeTransfer upload bytes go to its S3 bucket hosts, not to `wetransfer.com`; the list matches `wetransfer-*.s3*.amazonaws.com` (seen as `wetransfer-eu-prod-outgoing.s3.eu-west-1.amazonaws.com`), so check the bucket host names in your own proxy logs. The paste and file-sharing findings need `bytes_out*2 >= bytes_in` in the hour, so paste scrapers, analysts reading pastes and restores from MEGA are not reported as uploads; an upload hidden behind more than twice as much download to the same domain in the same hour is missed. For domains not on the file-sharing list, volume is summed per full host name, so an upload spread over many subdomains of one attacker domain (`n0..n3.attacker.net`) can stay under `outlier_mb`. Grouping by registrable domain would also merge unrelated cloud tenants (`*.amazonaws.com`, `*.core.windows.net`) into false outliers.

## Triage & Investigation Steps
1. **Identify the actor:** Resolve `src_norm` to a host (DHCP/asset inventory) and confirm `user_norm`. A server or service account uploading to MEGA or transfer.sh is rarely legitimate.
2. **Find the process:** Pivot on the host and time window to EDR process and network events: rclone, MEGAsync/MEGAcmd, curl/wget, PowerShell `Invoke-WebRequest`, or a browser. Check the proxy user agent for tool names.
3. **Look for staging:** Search the same host for archive creation in the hours before (7-Zip/WinRAR/tar with passwords or split volumes) and for access to file shares.
4. **Size the loss:** Sum `mb_out` across all hours and domains for the host and user, and check whether the same destination was used by other hosts.
5. **Contain:** If unexplained, block the destination at the proxy, isolate the host, reset the account's credentials, and start incident response; exfiltration often precedes ransomware by days.

## Known False Positives
- Users legitimately sending large files with WeTransfer, Dropbox or similar to customers or vendors.
- Unsanctioned but tolerated personal cloud backup or sync clients.
- Backup, log shipping, telemetry or crash-dump upload services and CI/CD artifact uploads to domains not yet in the allowlist.
- Video conferencing, screen sharing and streaming upload tools (webinars, live broadcast) not in the allowlist.
- Shared NAT or proxy egress addresses as `src` when the proxy has no user authentication, which merges many users into one row.
- An `Upload Outlier` with domain `unknown` adds up all rows of that user and source that have no destination field. Fix the field extraction or read the raw events.

## References
- MITRE ATT&CK: T1567.002 - Exfiltration Over Web Service: Exfiltration to Cloud Storage - https://attack.mitre.org/techniques/T1567/002/
- MITRE ATT&CK: T1567.003 - Exfiltration Over Web Service: Exfiltration to Text Storage Sites - https://attack.mitre.org/techniques/T1567/003/
- Splunk CIM: Web data model fields (bytes_in, bytes_out, url_domain, src, user, http_method) - https://help.splunk.com/en/splunk-enterprise/common-information-model/8.8/data-models/web
- Microsoft Learn: W3C logging fields (cs-bytes, sc-bytes, cs-host, c-ip, cs-username) - https://learn.microsoft.com/en-us/windows/win32/http/w3c-logging
- NCC Group: Detecting Rclone - An Effective Tool for Exfiltration (userstorage.mega.co.nz upload hosts) - https://www.nccgroup.com/research/detecting-rclone-an-effective-tool-for-exfiltration/
- rclone: MEGA backend - https://rclone.org/mega/
- temp.sh: upload usage and limits - https://temp.sh/
