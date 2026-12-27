// Threat Hunt: Script Host Credential Harvest - Browser Stores, Credential Manager, PuTTY/WinSCP/FileZilla and SSH Keys
// MITRE ATT&CK: T1555.003 (Credentials from Web Browsers), T1555.004 (Windows Credential Manager), T1552.001 (Credentials In Files), T1552.004 (Private Keys)
// Windows. Needs script-host lineage (wscript/cscript/mshta/WmiPrvSE, or cmd/powershell/conhost under one, or cmd/powershell from or under svchost for scheduled tasks) or hidden PowerShell.
// Admins at an explorer-launched console, browsers, PuTTY/WinSCP themselves, reg add and .pub key reads do not match.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| event_platform="Win"
| ImageFileName=/\\(findstr|cmdkey|vaultcmd|reg|regedit|cmd|xcopy|robocopy|esentutl|powershell|pwsh|rundll32)\.exe$/i
// cmd builtins (copy/type) spawn no child, so drop DOSfuscation carets before the word filter and the verbs
// copy first, then replace in place: the replace() docs do not say whether as= is set when nothing matches
| CmdClean := CommandLine
| replace("\\^", with="", field=CmdClean)
| CmdClean=/Login Data|Cookies|Web Data|Local State|logins\.json|key4\.db|User Data|cmdkey|vaultcmd|SimonTatham|Martin Prikryl|FileZilla|\.ssh|\.dll|ProgramData|PROGRA~/i
// --- 2. ENVIRONMENT EXCLUSIONS (Customize: hosts, and backup / EDR / password-manager agents that launch scripts) ---
| !in(field="ComputerName", values=["gold_image_build_example"])
| ParentBaseFileName!=/^(backup_agent_example|edr_agent_example|password_manager_example)\.exe$/i
| GrandParentBaseFileName!=/^(backup_agent_example|edr_agent_example|password_manager_example)\.exe$/i
// Lineage (no default: anything else is dropped). svchost covers scheduled tasks; DeutzUpdateTool is the tunable updater list.
| case {
    ParentBaseFileName=/^(wscript|cscript|mshta|wmiprvse)\.exe$/i;
    ParentBaseFileName=/^(cmd|powershell|pwsh|conhost)\.exe$/i | GrandParentBaseFileName=/^(wscript|cscript|mshta|wmiprvse|svchost|DeutzUpdateTool)\.exe$/i;
    ParentBaseFileName=/^svchost\.exe$/i | ImageFileName=/\\(cmd|powershell|pwsh)\.exe$/i;
    ImageFileName=/\\(powershell|pwsh)\.exe$/i | CommandLine=/\s[-\/–—―]w(i|in\w*)?\s+[\x22']?(h\w*|1)\b/i;
}
// --- 3. MODULAR BEHAVIOR INDICATORS (first match wins; events with no label are dropped) ---
| case {
    CmdClean=/\b(x?copy|robocopy|copy-item|cpi|cp|esentutl|compress-archive)(\.exe)?[\x22']?\s[^|;&]*(Google[\\\/]Chrome|Microsoft[\\\/]Edge)[\\\/]User Data[\x22']?[\\\/\s][^|;&]*(Login Data|Cookies|Web Data|Local State|(Log|Coo|Web|Loc)[\w ]*[*?])/i | Signal := "Browser Credential DB Copied";
    CmdClean=/\b(x?copy|robocopy|copy-item|cpi|cp|compress-archive)(\.exe)?[\x22']?\s[^|;&]*(Google[\\\/]Chrome|Microsoft[\\\/]Edge)[\\\/]User Data([\\\/](Default|Profile \d+))?[\\\/]?\*?[\x22']?(\s|$)/i | Signal := "Browser Credential DB Copied";
    CmdClean=/((^|[^-\w])(type|gc|get-content|cat)[\x22']?\s|::(copy|readall\w+)\()[^|;&]*(Google[\\\/]Chrome|Microsoft[\\\/]Edge)[\\\/]User Data[\x22']?[\\\/\s][^|;&]*(Login Data|Cookies|Web Data|Local State)/i | Signal := "Browser Credential DB Copied";
    CmdClean=/(\b(x?copy|robocopy|copy-item|cpi|cp|esentutl|compress-archive|type|gc|get-content|cat)(\.exe)?[\x22']?\s|::(copy|readall\w+)\()[^|;&]*Mozilla[\\\/]Firefox[\\\/]Profiles[\\\/][^|;&]*(logins\.json|key4\.db)/i | Signal := "Browser Credential DB Copied";
    CmdClean=/\bfindstr(\.exe)?[\x22']?(\s+[\/-]\S+)*\s+(\/c:)?[\x22']?(Login Data|Cookies|Web Data|Local State|logins\.json|key4\.db)([\x22'\s]|$)/i | Signal := "Browser Credential Store Search";
    CmdClean=/(select-string|\bsls)\s[^|;&]*[\s\x22',](Login Data|Cookies|Web Data|Local State|logins\.json|key4\.db)([\x22',\s]|$)/i | Signal := "Browser Credential Store Search";
    CmdClean=/\b(cmdkey|vaultcmd)(\.exe)?[\x22']?\s+\/list/i | Signal := "Windows Credential Manager Enumeration";
    CmdClean=/(\breg(\.exe)?[\x22']?\s+(query|export|save)|\bregedit(\.exe)?[\x22']?\s+\/e\w?|get-item\w*|get-childitem|\b(gci|gpv?|gi|dir|ls))\s[^|;&]*(SimonTatham|Martin Prikryl)([\\\x22'\s]|$)/i | Signal := "PuTTY or WinSCP Saved Sessions Read";
    CmdClean=/(^|[^-\w])(type|x?copy|robocopy|more|findstr|select-string|sls|get-content|gc|cat|copy-item|cpi|cp|compress-archive)(\.exe)?[\x22']?\s[^|;&]*FileZilla[\\\/](sitemanager|recentservers)\.xml/i | Signal := "FileZilla or SSH Key File Read";
    CmdClean=/(^|[^-\w])(type|x?copy|robocopy|more|get-content|gc|cat|copy-item|cpi|cp|compress-archive)(\.exe)?[\x22']?\s[^|;&]*(Roaming|APPDATA%?)[\\\/]FileZilla[\\\/]?(\*(\.(xml|\*))?)?[\x22']?([\s>|;&)]|$)/i | Signal := "FileZilla or SSH Key File Read";
    CmdClean=/(^|[^-\w])(type|x?copy|robocopy|more|get-content|gc|cat|copy-item|cpi|cp|compress-archive)(\.exe)?[\x22']?\s[^|;&]*\.ssh([\\\/](id_(rsa|ed25519|ecdsa|dsa)([^\w.]|$)|id_\w*\*|\*)|[\\\/]?[\x22']?(\s|$))/i | Signal := "FileZilla or SSH Key File Read";
    ImageFileName=/\\rundll32\.exe$/i | CmdClean=/\\(ProgramData|PROGRA~\d)\\[^,]*[\x22']?\s*,\s*#?\w+/i | Signal := "Script Host Ran Rundll32 DLL from ProgramData";
}
// IOC suffix only on top of a behavioural hit (DEUTZ SerDia updater stealer, Dec 2026); IOCs alone never surface
| case {
    CommandLine=/zz99\d\d|zzd(32|64)\.dll|deutz-diagnose\.de/i | format("%s + zz9911 IOC", field=[Signal], as=Signal);
    ImageFileName=/zz99\d\d/i | format("%s + zz9911 IOC", field=[Signal], as=Signal);
    ParentBaseFileName=/^DeutzUpdateTool\.exe$/i | format("%s + zz9911 IOC", field=[Signal], as=Signal);
    GrandParentBaseFileName=/^DeutzUpdateTool\.exe$/i | format("%s + zz9911 IOC", field=[Signal], as=Signal);
    *;
}
// --- 4. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, UserName, Signal], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([GrandParentBaseFileName, ParentBaseFileName, ImageFileName, CommandLine], limit=10)])
| sort(ExecCount, order=desc, limit=20000)
