// Threat Hunt: LSASS Memory Dumping via LOLBins & Tools (command-line based)
// MITRE ATT&CK: T1003.001 (OS Credential Dumping: LSASS Memory)
// Scope: process-creation command lines only. Does NOT see handle/memory-access telemetry,
// so direct-syscall or in-memory dumpers that use no distinctive command line are not covered.

// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| event_platform=Win

// --- 2. TARGET BINARIES & ENVIRONMENT EXCLUSIONS (Customize allowlists here) ---
| ImageFileName=/\\(rundll32|procdump(64a?)?|sqldumper|createdump|mimikatz|nanodump[^\\]*|pypykatz|powershell|pwsh)\.exe$/i
| !in(field="UserName", values=["authorized_ir_admin"])

// --- 3. MODULAR BEHAVIOR INDICATORS (first match wins) ---
| case {
    CommandLine=/comsvcs(\.dll)?.*(MiniDump|#\+?0*24\b)/i | DumpMethod := "comsvcs.dll MiniDump (name or #24 ordinal)";
    CommandLine=/lsass/i AND CommandLine=/([\s\x22'][-\/](ma|mp)\b|MiniDump|Out-Minidump|sekurlsa)/i | DumpMethod := "Explicit LSASS Dump Flag";
    ImageFileName=/\\(mimikatz|nanodump[^\\]*|pypykatz)\.exe$/i | DumpMethod := "Known Credential Dumper Binary";
    ImageFileName=/\\sqldumper\.exe$/i AND CommandLine=/0x01100/i | DumpMethod := "SQLDumper Full Memory Dump";
    CommandLine=/sekurlsa::\w/i | DumpMethod := "Mimikatz sekurlsa Command";
    ImageFileName=/\\createdump\.exe$/i AND CommandLine=/lsass/i | DumpMethod := "createdump of LSASS";
}
| DumpMethod=*

// --- 4. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, UserName, DumpMethod], function=[
    count(as=ExecCount),
    min(@timestamp, as=FirstSeen),
    max(@timestamp, as=LastSeen),
    collect([ParentBaseFileName, ImageFileName, CommandLine, SHA256HashData])
])
| sort(LastSeen, order=desc, limit=20000)
