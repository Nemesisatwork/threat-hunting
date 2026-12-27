// ============================================================================
// Hunt ID:      TH-CQL-0003
// Title:        ClickFix-Style User-Initiated Shell & Remote Payload Staging
// Platform:     CrowdStrike Falcon LogScale / Next-Gen SIEM (CQL)
// Tactic:       Command and Control (TA0011), Execution (TA0002)
// Technique:    T1204.004, T1059.001, T1105
// ============================================================================

// --- 1. Tuning & Environment Parameters ---
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(explorer|cmd)\.exe$/i
| ImageFileName=/\\(powershell|pwsh|mshta|cmd|wscript|cscript|curl|conhost)\.exe$/i

// Exclude known benign internal automation or developer hosts/users
| UserName!=/^(svc_|buildagent|jenkins)/i
// Text after a # is a PowerShell comment, so a package name there does not exclude the row
| CommandLine!=/^[^#]*(winget\s+upgrade|choco\s+upgrade|chocolatey\.org|raw\.githubusercontent\.com\/your-org\/)/i

// --- 2. Core Hunt Logic ---
// Flag explorer-spawned shells or interpreters containing remote fetch,
// hidden window, encoded command, or clipboard/script-staging primitives
// PowerShell also accepts en dash, em dash and horizontal bar as the switch prefix
| CommandLine=/(https?:\/\/|\birm\s+|\biwr\s+|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile|iex\s*\(|[-–—―\/]w(i(n[a-z]*)?)?\s+["']?h[iden]*\b|[-–—―\/]e(c|n|nc(o[a-z]*)?)?\s+["']?[a-z0-9+\/=]{20,}|mshta\s+http|curl(\.exe)?\s+.*https?:\/\/)/i
| case {
    CommandLine=/(mshta(\.exe)?["']?\s+["']?https?|\b(irm|iwr)\s+["']?https?|invoke-webrequest|invoke-restmethod|downloadstring)/i | SignalCategory := "Remote Script Fetch";
    CommandLine=/([-–—―\/]e(c|n|nc(o[a-z]*)?)?\s+["']?[a-z0-9+\/=]{20,})/i | SignalCategory := "Encoded Command";
    CommandLine=/([-–—―\/]w(i(n[a-z]*)?)?\s+["']?h[iden]*\b)/i | SignalCategory := "Hidden Shell Execution";
    * | SignalCategory := "Suspicious Explorer-Spawned Network Command";
}

// --- 3. Triage Output ---
| groupBy(
    [ComputerName, UserName, ParentBaseFileName, ImageFileName, SignalCategory],
    function=([
        count(as=ExecCount),
        min(@timestamp, as=FirstSeen),
        max(@timestamp, as=LastSeen),
        collect([CommandLine], limit=5)
    ])
)
| sort(ExecCount, order=desc, limit=20000)
