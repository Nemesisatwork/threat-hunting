// Threat Hunt: Apache Roller XML-RPC Deserialization (CVE-2026-129448) - Java App Server Spawning Recon, Download, Reverse-Shell or Encoded PowerShell
// MITRE ATT&CK: T1059 (Command and Scripting Interpreter), T1105 (Ingress Tool Transfer)
// Windows and Linux. No IOCs were published, so this catches generic post-exploitation from any Java app server.
// Startup scripts, ulimit/ps checks, java -version, git/mvn/gradle builds and bare `hostname` lookups do not match.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(javaw?|tomcat\d*)(\.exe)?$/i
| ImageFileName=/[\\\/](cmd|powershell|pwsh|sh|bash|dash|zsh|python[\d.]*|perl|whoami|cat|net1?|curl|wget|certutil|bitsadmin|nc|ncat)(\.exe)?$/i
// --- 2. ENVIRONMENT EXCLUSIONS (Customize: Jenkins agents / build servers where java legitimately runs these) ---
| !in(field="ComputerName", values=["jenkins_agent_example"])
// --- 3. MODULAR BEHAVIOR INDICATORS (first match wins; a shell with no matching command line is dropped) ---
| case {
    CommandLine=/\/dev\/tcp\/|(^|[\s\/\x22';&|])(ba|z|da)?sh\s+-i\b|\bnc(at)?(\.exe)?\s(.*\s)?-e\s|mkfifo|socat\s.*exec|pty\.spawn|socket\.socket|use\s+Socket|IO::Socket|\/dev\/udp\//i | Signal := "Reverse Shell";
    CommandLine=/(powershell|pwsh)\S*\s(.*[\s\x22'^])?[-\/–—]{1,2}e(c|n(c[a-z]*)?)?[\x22']?\s+[\x22']?[A-Za-z0-9+\/=]{20,}/i | Signal := "Encoded PowerShell";
    CommandLine=/\b(curl|wget)(\.exe)?\s|certutil|Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|\biwr\s|bitsadmin|Start-BitsTransfer/i | Signal := "Download or Payload Staging";
    CommandLine=/(^|[\s&|;\/\\\x22'])(whoami|ipconfig|ifconfig|systeminfo|uname\s+-a|net1?(\.exe)?[\x22']?\s+(user|localgroup|group)|cat\s+\/etc\/(passwd|shadow))(\.exe)?([\s&|;>\x22']|$)/i | Signal := "Recon Command";
    CommandLine=/(^|[\s&|;\/\\\x22'])(id|hostname)(\.exe)?\s*[;&|]|[;&|]\s*(id|hostname)(\.exe)?\s*([;&|\x22']|$)|[;&|]\s*id\s*\d?>+\s*([\x22']?[\/~.]|&)|\s-c\s+[\x22']?id\s*>+\s*[\x22']?[\/~.][^;&|]*[;&|]/i | Signal := "Chained Recon (id/hostname)";
    ImageFileName=/[\\\/](whoami|curl|wget|certutil|bitsadmin|nc|ncat)(\.exe)?$/i | Signal := "Recon/Download Tool Spawned by Java";
}
// --- 4. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, UserName, Signal], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([ParentBaseFileName, ImageFileName, CommandLine], limit=10)])
| sort(ExecCount, order=desc, limit=20000)
