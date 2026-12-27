// Threat Hunt: Vite Dev Server RCE (CVE-2026-140097) - Node.js Spawning Recon, Download or Reverse-Shell Commands
// MITRE ATT&CK: T1059 (Command and Scripting Interpreter), T1105 (Ingress Tool Transfer)
// Windows and Linux. Normal dev-tool children of node (git, npm, esbuild, vite itself) do not match.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^node(js)?(\.exe)?$/i
| ImageFileName=/[\\\/](cmd|powershell|pwsh|sh|bash|dash|zsh|whoami|hostname|ipconfig|systeminfo|curl|wget|certutil|bitsadmin|nc|ncat)(\.exe)?$/i
// --- 2. ENVIRONMENT EXCLUSIONS (Customize: CI runners or hosts where node legitimately runs these) ---
| !in(field="ComputerName", values=["ci_runner_example"])
// --- 3. MODULAR BEHAVIOR INDICATORS (first match wins; a shell with no matching command line is dropped) ---
| case {
    CommandLine=/\/dev\/tcp\/|(^|[\s\/\x22';&|])(ba|z|da)?sh\s+-i\b|\bnc(at)?(\.exe)?\s(.*\s)?-e\s|mkfifo|socat\s.*exec|\/dev\/udp\//i | Signal := "Reverse Shell";
    CommandLine=/echo\s+ALIVE/i | Signal := "Watchdog Beacon (echo ALIVE)";
    CommandLine=/\b(curl|wget)(\.exe)?\s|certutil|Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|\biwr\s|bitsadmin|start\s+\/b\s|Invoke-RestMethod|\birm\s|Start-BitsTransfer/i | Signal := "Download or Payload Staging";
    CommandLine=/(^|[\s&|;\/\\\x22'\x60])(whoami|hostname|ipconfig|ifconfig|systeminfo|uname\s+-a|net\s+user)(\.exe)?([\s&|;>\x22'\x60]|$)|(^|[\s&|;\/\\\x22'])id(\.exe)?\s*(\d>|[;&|\x22']|$)|\$\(([^\s()]*[\/\\])?(whoami|hostname|ipconfig|ifconfig|systeminfo|uname\s+-a|net\s+user|id)(\.exe)?\s*(\d?>|[);&|])/i | Signal := "Recon Command";
    ImageFileName=/[\\\/](whoami|hostname|ipconfig|systeminfo|curl|wget|certutil|bitsadmin|nc|ncat)(\.exe)?$/i | Signal := "Recon/Download Tool Spawned by Node";
}
// --- 4. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, UserName, Signal], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([ImageFileName, CommandLine], limit=10)])
| sort(ExecCount, order=desc, limit=20000)
