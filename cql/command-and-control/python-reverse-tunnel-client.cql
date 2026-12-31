// Threat Hunt: Python Reverse Tunnel Client - Interpreter Started with --server and --uuid, or Hidden in a Shared Folder
// MITRE ATT&CK: T1572 (Protocol Tunneling), T1090 (Proxy), T1059.006 (Python)
// Windows. The script name, --cert and --port are not needed: they differ between the reports or are easy to change.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| event_platform="Win"
// --- 2. ENVIRONMENT EXCLUSIONS (Customize: more settings in sections 3 and 4) ---
| !in(field="ComputerName", values=["python_build_host_example"])
// --- 3. PYTHON, BY FILE NAME OR BY A COMMAND LINE THAT STARTS WITH A SCRIPT ---
// Script = first argument after the interpreter's own options, so a .py path further on is not taken for it
| case {
    CommandLine=/^\s*(\x22[^\x22]*\x22|[^\s\x22]+)\s+(-(\w+|[XW]\s*[^\s\x22]+)\s+)*(?<Script>\x22[^\x22]+\.py(c|w|zw?)?\x22|[^-\s\x22][^\s\x22]*\.py(c|w|zw?)?)(\s|$)/i;
    *;
}
| case {
    ImageFileName=/\\py(thon)?w?(\d[\w.-]*)?(_d)?\.exe$/i | Python := "true";
    Script=/\S/i | ImageFileName!=/\\(powershell|pwsh)\.exe$/i | Python := "false";
}
// Tunnel arguments (Customize: approved servers of your own Python agents)
| case {
    CommandLine=/[\s\x22']--?server([\x22']?\s+|=)[\x22']*(?<Server>[^\s\x22'=-][^\s\x22']*)/i | CommandLine=/[\s\x22']--?uuid([\x22']?\s+|=)[\x22'{]*\w/i | Server!=/^(agent-hub\.corp\.example)$/i | Tunnel := "true";
    * | Tunnel := "false";
}
// --- 4. SHARED FOLDER: runtime or script (Customize: known folders under ProgramData, in both lines) ---
// Do not add backup product names: the intruders name their own folders after them.
// The conda names are the usual ones, not confirmed in vendor documentation
| case {
    ImageFileName=/^(\\Device\\HarddiskVolume\d+|[A-Z]:)\\(Users\\Public|ProgramData)\\/i | ImageFileName!=/^(\\Device\\HarddiskVolume\d+|[A-Z]:)\\ProgramData\\(anaconda3|miniconda3|miniforge3|vendor_agent_example)\\/i | Shared := "true";
    Script=/^\x22?(\\\\\?\\)?[A-Z]:[\\\/]+(Users[\\\/]+Public|ProgramData)[\\\/]/i | Script!=/^\x22?(\\\\\?\\)?[A-Z]:[\\\/]+ProgramData[\\\/]+(anaconda3|miniconda3|miniforge3|vendor_agent_example)[\\\/]/i | Shared := "true";
    * | Shared := "false";
}
// --- 5. SEVERITY (first match wins; events with no finding are dropped) ---
| case {
    Python="false" | Tunnel="true" | Severity := "1-high" | Finding := "Python Script with --server and --uuid, Interpreter Not Named Python";
    Tunnel="true" | Shared="true" | Severity := "1-high" | Finding := "Python with --server and --uuid, Shared Folder";
    Tunnel="true" | ImageFileName=/\\py(thon)?w(\d[\w.-]*)?(_d)?\.exe$/i | ImageFileName!=/^(\\Device\\HarddiskVolume\d+|[A-Z]:)\\Program Files( \(x86\))?\\/i | Severity := "1-high" | Finding := "Windowless Python with --server and --uuid";
    Tunnel="true" | Severity := "2-medium" | Finding := "Python with --server and --uuid";
    Shared="true" | ImageFileName=/\\py(thon)?w(\d[\w.-]*)?(_d)?\.exe$/i | Severity := "3-low" | Finding := "Windowless Python from Users Public or ProgramData";
}
// --- 6. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, Severity, Finding], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([UserName, Server, ParentBaseFileName, GrandParentBaseFileName, ImageFileName, CommandLine], limit=10)])
| sort(Severity, order=asc, type=string, limit=20000)
