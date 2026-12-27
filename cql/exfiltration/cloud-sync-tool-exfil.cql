// Threat Hunt: Cloud Sync Tool Exfiltration - rclone, MEGAcmd, restic, AzCopy, AWS CLI and gsutil Uploads
// MITRE ATT&CK: T1567.002 (Exfiltration Over Web Service: Exfiltration to Cloud Storage)
// Windows and Linux. rclone ls/lsd/version/about/config show, cmd copy, Robocopy, git remotes, local restic repos,
// downloads from buckets and uploads started by CI agents do not match.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| event_platform=/^(Win|Lin)$/i
| CommandLine=/\s(copy|copyto|sync|bisync|rsync|move|moveto|cp|mv|backup|create|rcat|mount)\s|mega/i
// --- 2. ENVIRONMENT EXCLUSIONS (Customize: sanctioned backup hosts, full rclone config paths in admin-only folders) ---
| !in(field="ComputerName", values=["backup_server_example"])
// The approved config is ignored with a connection-string remote
| case {
    CommandLine!=/--config[=\s]+[\x22']?(C:\\Program Files\\rclone\\|\/etc\/rclone\/)approved-rclone\.conf([\x22'\s]|$)/i;
    CommandLine=/\s[\x22']?:[A-Za-z]\w*[,:]/i;
}
// CI agents (Customize): aws/gsutil/azcopy whose parent or grandparent is one of these are dropped below
| case {
    ParentBaseFileName=/^(jenkins|buildkite-agent|gitlab-runner[\w.-]*|Agent\.Worker|Runner\.Worker)(\.exe)?$/i | CiParent := "true";
    GrandParentBaseFileName=/^(jenkins|buildkite-agent|gitlab-runner[\w.-]*|Agent\.Worker|Runner\.Worker)(\.exe)?$/i | CiParent := "true";
    * | CiParent := "false";
}
// --- 3. MODULAR BEHAVIOR INDICATORS (first match wins; events with no label are dropped) ---
// Remote = an rclone upload-type subcommand followed by a name:path remote: 2+ char name (single letters are drives),
// ':' not followed by '//' (http:// is a URL) or by a bare port (host:443). AzSas = an Azure Storage URL carrying a SAS,
// unless the first path after flags and valued AzCopy options is a URL (a download).
| case {
    CommandLine=/(^|[\s\x22'\\\/])rsync(\.exe)?\s/i | Remote := "false";
    CommandLine=/(^|[\s\x22'])(copy(to)?|(bi)?sync|move(to)?|rcat|mount)\s(.*[\s\x22'])?\w[\w.+@-]*[\w@][\x22']?:([^\/\s\d]|\d+[^\d\s\x22']|\/[^\/]|\s|$)/i | Remote := "true";
    * | Remote := "false";
}
| case {
    CommandLine=/(^|[\s\x22'])(copy|cp|sync)\s+(--(log-level|(in|ex)clude-(pattern|path)|from-to|cap-mbps|block-size-mb|list-of-files|overwrite)\s+\S+\s+|-\S+\s+)*[\x22']?https?:\/\//i | AzSas := "false";
    CommandLine=/https:\/\/[\w.-]+\.(blob|dfs|file)\.core\.(windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)(:\d+)?\/[^\s\x22']*[?&]sv=/i | AzSas := "true";
    * | AzSas := "false";
}
// S3Down = the first path after flags and common valued options (--region, --profile, --endpoint-url, --sse ...) is s3:// (a download)
| case {
    CommandLine=/\ss3\s+(-\S+(\s+[^-\s]\S*)?\s+)*(cp|sync|mv)\s+(--(region|profile|endpoint-url|sse\S*|storage-class|acl|(in|ex)clude|expires|content-type|cache-control|ca-bundle|page-size)\s+\S+\s+|-\S+\s+)*[\x22']?s3:\/\//i | S3Down := "true";
    * | S3Down := "false";
}
// Connection strings (:mega:x, :sftp,host=..:, gdrive,opt:) only for rclone-named images.
// -P also matches -p under /i; acceptable only because subcommand + remote + include/exclude are also required.
| case {
    CommandLine=/\sconfig\s+create\s+[\x22']?[^\s\x22']+[\x22']?\s+[\x22']?(mega|s3|ftp|sftp|webdav|pcloud)[\x22']?(\s|$)/i | Tool := "rclone";
    ImageFileName=/[\\\/]rclone[^\\\/]*$/i | Remote="true" | Tool := "rclone";
    ImageFileName=/\\(Users\\Public|ProgramData|AppData\\Local\\Temp)\\|^\/(tmp|dev\/shm)\//i | Remote="true" | Tool := "rclone";
    Remote="true" | ImageFileName!=/[\\\/](argocd|devspace|lxc|incus)(\.exe)?$/i | CommandLine=/\s--(config|transfers|checkers|multi-thread-streams)(\s|=|$)/i | Tool := "rclone";
    Remote="true" | CommandLine=/\s--(ignore-existing|no-check-certificate|auto-confirm|max-age|max-size|bwlimit|fast-list|max-transfer|min-age|min-size|tpslimit|no-traverse)(\s|=|$)/i | Tool := "rclone";
    Remote="true" | CommandLine=/\s--((include|exclude|files)-from|(s3|mega|drive|b2|sftp|ftp|webdav|onedrive|dropbox)-[\w-]+)(\s|=|$)/i | Tool := "rclone";
    Remote="true" | CommandLine=/\s--(include|exclude)[=\s]/i | CommandLine=/\s(-P|--progress)(\s|$)/i | Tool := "rclone";
    ImageFileName=/[\\\/]rclone[^\\\/]*$/i | CommandLine=/(^|[\s\x22'])(copy(to)?|(bi)?sync|move(to)?|rcat|mount)\s(.*\s)?[\x22']?(:[A-Za-z]\w*[,:]|[A-Za-z_][\w.+@-]*[\w@],\w|[A-Za-z_][\w.+@-]*[\w@][\x22']?:\d)/i | Tool := "rclone";
    ImageFileName=/[\\\/](MEGAcmdServer|MEGAclient|MEGAcmdShell|mega-cmd-server|mega-cmd)(\.exe)?$/i | Tool := "MEGAcmd";
    CommandLine=/(^|[\s\x22'\\\/])(mega-(put|login|sync|backup|export|webdav)(\.bat)?|(megaput|megacopy)(\.exe)?|megatools(\.exe)?\s+(put|copy))([\s\x22']|$)/i | Tool := "MEGAcmd";
    CommandLine=/\s(backup|copy)(\s|$)/i | CommandLine=/\s(-r|--repo)(\s+|=)?[\x22']?(sftp|rest|s3|b2|azure|gs|rclone|swift):([^\/]|\/[^\/])/i | Tool := "restic";
    CiParent="false" | AzSas="true" | CommandLine=/(^|[\s\x22'])(copy|cp|sync)\s.*https:\/\//i | Tool := "AzCopy";
    CiParent="false" | S3Down="false" | CommandLine=/\ss3\s+(-\S+(\s+[^-\s]\S*)?\s+)*(cp|sync|mv)\s.*s3:\/\//i | Tool := "AWS CLI";
    CiParent="false" | CommandLine=/gsutil[^|;&]*\s(cp|rsync|mv)\s[^|;&]*gs:\/\//i | CommandLine!=/\s(cp|rsync|mv)\s+(-[xLzjsa]\s+\S+\s+|-[^I\s]\S*\s+)*[\x22']?gs:\/\// | Tool := "gsutil";
}
// Sanctioned remotes (Customize): dropped only for rclone, renamed or not, and only as the destination (last positional argument).
// For restic or megatools the last word is just one more path (their 'copy' from a staging folder is labelled rclone above).
// The word before the destination must be a path, --flag=value or a flag that takes no value, so '--log-file corp-backup:x' is not a destination
| case {
    Tool!=/^rclone$/;
    CommandLine=/\s(-r|--repo)(\s+|=)?[\x22']?(sftp|rest|s3|b2|azure|gs|rclone|swift):|megatools(\.exe)?[\x22']?\s+(put|copy)\s/i;
    CommandLine!=/\s([\x22'][^-\x22'\r\n][^\x22'\r\n]*[\x22']|[^-\s\x22']\S*|-[cnPquv]+|--((delete|ignore|no)-[\w-]+|checksum|create-empty-src-dirs|dry-run|fast-list|progress|quiet|size-only|update|verbose)|--[\w-]+=([\x22'][^\x22'\r\n]*[\x22']|[^\s\x22']+))\s+([\x22'](corp-backup|approved-remote):[^\x22'\r\n]*[\x22']|[\x22']?(corp-backup|approved-remote)[\x22']?:\S*)(\s+-\S+(\s+([\x22'][^\x22'\r\n]*[\x22']|[^-\s]\S*))?)*\s*$/i;
}
// Shells, interpreters and launchers start the real tool with its full command line: not a renamed binary
| case {
    ImageFileName=/[\\\/](cmd|powershell|pwsh|(ba|da|z|k)?sh|ssh|su|runuser|setsid|systemd-run|xargs|stdbuf|python\d*|sudo|doas|env|nice|ionice|timeout|nohup|flock|docker|podman|schtasks)(\.exe)?$/i | Wrapper := "true";
    * | Wrapper := "false";
}
// Higher priority (Customize paths): staging folders, or a Go binary (rclone/restic/AzCopy) whose file name is not the tool's
| case {
    ImageFileName=/\\(Users\\Public|ProgramData|AppData\\Local\\Temp)\\|^\/(tmp|dev\/shm)\//i | format("%s (Staging Path or Renamed)", field=[Tool], as=Signal);
    Tool=/^(rclone|restic|AzCopy)$/i | ImageFileName!=/[\\\/][^\\\/]*(rclone|restic|azcopy)[^\\\/]*$/i | Wrapper="false" | format("%s (Staging Path or Renamed)", field=[Tool], as=Signal);
    * | format("%s", field=[Tool], as=Signal);
}
// --- 4. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, UserName, Signal], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([ParentBaseFileName, GrandParentBaseFileName, ImageFileName, CommandLine], limit=10)])
| sort(ExecCount, order=desc, limit=20000)
