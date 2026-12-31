// ============================================================================
// Hunt ID:      TH-CQL-0003
// Title:        ClickFix-Style User-Initiated Shell & Remote Payload Staging
// Platform:     CrowdStrike Falcon LogScale / Next-Gen SIEM (CQL)
// Tactic:       Command and Control (TA0011), Execution (TA0002)
// Technique:    T1204.004, T1059.001, T1105, T1218.007
// ============================================================================

// --- 1. Tuning & Environment Parameters ---
#event_simpleName=ProcessRollup2
| ParentBaseFileName=/^(explorer|cmd)\.exe$/i
| ImageFileName=/\\(powershell|pwsh|mshta|cmd|wscript|cscript|curl|conhost|msiexec)\.exe$/i

// Exclude known benign internal automation or developer hosts/users
| UserName!=/^(svc_|buildagent|jenkins)/i
// Text after a # is a PowerShell comment, so a package name there does not exclude the row
// msiexec skips this exclusion: a lure could put these words in its own address
| case {
    ImageFileName=/\\msiexec\.exe$/i;
    CommandLine!=/^[^#]*(winget\s+upgrade|choco\s+upgrade|chocolatey\.org|raw\.githubusercontent\.com\/your-org\/)/i;
}
// msiexec rows are matched on a cleaned copy of the command line
| MsiText := CommandLine
// Customize: your own installer web servers, (host1|host2), dots escaped, in both places. The slash after the host must stay, or host@evil.example passes
| replace("(?i)(https?://(deploy\\.corp\\.example)(:[0-9]+)?/|[\\s\\x22=;]\\\\\\\\(deploy\\.corp\\.example)(@SSL)?(@[0-9]+)?\\\\)", with="approved/", field=MsiText)
// Quoted settings with spaces and quoted local paths are not read as the package address. Two quotes inside a setting are one escaped quote
| replace("(\\s\\w+=\\x22([^\\x22]|\\x22\\x22)*\\s([^\\x22]|\\x22\\x22)*\\x22|(^|[\\s=])\\x22[A-Za-z]:\\\\[^\\x22;]*\\x22)", with=" ", field=MsiText)
// msiexec under cmd: drop deployment scripts, keep a user's own prompt. An unknown grandparent is kept (last line)
| case {
    ImageFileName!=/\\msiexec\.exe$/i;
    ParentBaseFileName=/^explorer\.exe$/i;
    GrandParentBaseFileName=/^(explorer|WindowsTerminal)\.exe$/i;
    GrandParentBaseFileName!=/\S/;
}

// --- 2. Core Hunt Logic ---
// Flag explorer-spawned shells or interpreters containing remote fetch,
// hidden window, encoded command, or clipboard/script-staging primitives
// PowerShell also accepts en dash, em dash and horizontal bar as the switch prefix
// msiexec: a web address (http, https or WebDAV path) as its own argument, glued to a switch, or in TRANSFORMS / PATCH.
// The switch name is not checked, so it still works if the sensor drops or changes look-alike letters
| case {
    ImageFileName=/\\msiexec\.exe$/i | MsiText=/\s["']?((TRANSFORMS|PATCH)=["']?|[-–—―\/][^\s=:;"'\\\/]*["']?)?([^\s"=]*;)?(https?:[\\\/]|(file:)?[\\\/]{2,}[^\\\/\s"@]+(@(ssl|\d+)(@\d+)?|[\\\/]DavWWWRoot)[\\\/])/i;
    ImageFileName!=/\\msiexec\.exe$/i | CommandLine=/(https?:\/\/|\birm\s+|\biwr\s+|invoke-restmethod|invoke-webrequest|downloadstring|downloadfile|iex\s*\(|[-–—―\/]w(i(n[a-z]*)?)?\s+["']?h[iden]*\b|[-–—―\/]e(c|n|nc(o[a-z]*)?)?\s+["']?[a-z0-9+\/=]{20,}|mshta\s+http|curl(\.exe)?\s+.*https?:\/\/)/i;
}
| case {
    // No i flag here: ignoring case can turn a look-alike such as the Kelvin sign into a plain k
    ImageFileName=/\\msiexec\.exe$/i | MsiText=/\s["']?[-–—―\/][A-Za-z]*[^\x00-\x7F\s][^\s.\\\/:]*[\s"':]/ | SignalCategory := "Msiexec Web Address, Non-ASCII Switch";
    ImageFileName=/\\msiexec\.exe$/i | SignalCategory := "Msiexec Web Address";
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
