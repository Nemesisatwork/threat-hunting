// Threat Hunt: Microsoft Defender Tampering - Protection Disabled, Exclusions Added, Service Stopped, Policy Registry, Definitions Removed
// MITRE ATT&CK: T1562.001 (Impair Defenses: Disable or Modify Tools)
// Windows. Get-MpPreference, re-enabling ($false/0), Update-MpSignature, MpCmdRun -SignatureUpdate, sc query, reg query and ASR rule changes do not match.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| event_platform=Win
| ImageFileName=/[\\\/](powershell|powershell_ise|pwsh|sc|net1?|reg|MpCmdRun)\.exe$/i
| CommandLine=/mppreference|windefend|windows defender|defender antivirus service|removedefinitions/i
// --- 2. ENVIRONMENT EXCLUSIONS (Customize: imaging / golden-build hosts where Defender is configured by script) ---
| !in(field="ComputerName", values=["gold_image_build_example"])
// --- 3. MODULAR BEHAVIOR INDICATORS (first match wins; events with no label are dropped) ---
| case {
    CommandLine=/[-–—―](DisableRealtime\w*|drtm|DisableBehavior\w*|dbm|DisableIOAV\w*|dioavp|DisableScript\w*|dscrptsc|DisableBlockAt\w*|dbaf|DisableIntrusion\w*|dips|DisableArchive\w*|darchsc)(\s+|\s*:\s*)\$?(true|1)\b/i | Signal := "Defender Protection Disabled (Set-MpPreference)";
    CommandLine=/[-–—―]MAPS\w*(\s+|\s*:\s*)[\x22']?(0|Disabled)\b|[-–—―]SubmitSamples\w*(\s+|\s*:\s*)[\x22']?(2|NeverSend)\b/i | Signal := "Defender Protection Disabled (Set-MpPreference)";
    CommandLine=/[-–—―]((Low|Moderate|High|Severe|Unknown)ThreatDefaultAction\w*|[lmhs]tdefac|unktdefac|ThreatIDDefaultAction_A\w*|tiddefaca)(\s+|\s*:\s*)[\x22']?(6|9|Allow|NoAction)\b/i | Signal := "Defender Protection Disabled (Set-MpPreference)";
    CommandLine=/msft_mppreference[^;]*-(MethodName|Name)\s+[\x22']?(Set|Add)\b[^;|]*(Disable(Realtime|Behavior|IOAV|Script|BlockAt)\w*\s*=\s*\$?(true|1)\b|[{;\s]Exclusion\w*\s*=)/i | Signal := "Defender Tampered via MSFT_MpPreference (CIM)";
    CommandLine=/(add|set)-mppreference\s[^;|]*[-–—―]ExclusionP\w*(\s+|\s*:\s*)[^;|]*((\b[A-Za-z]:|\$env:SystemDrive|\$\{env:SystemDrive\}|%SystemDrive%)[\\\/*.\x22']*([\s,;)}]|$)|[\\\/](Users|ProgramData|Temp|AppData|Public|Downloads)\b|%(temp|tmp|appdata|localappdata|programdata|public|userprofile)%|\$\{?env:(temp|tmp|appdata|localappdata|programdata|public|userprofile))/i | Signal := "Defender Broad or User-Writable Exclusion Added";
    CommandLine=/(add|set)-mppreference\s[^;|]*[-–—―]ExclusionE\w*(\s+|\s*:\s*)[\x22']?\.?(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)\b/i | Signal := "Defender Broad or User-Writable Exclusion Added";
    CommandLine=/(add|set)-mppreference\s[^;|]*[-–—―]Exclusion\w*(\s+|\s*:)/i | Signal := "Defender Exclusion Added";
    CommandLine=/\bsc(\.exe)?[\x22']?\s+(\\\\\S+\s+)?(stop|delete)\s+[\x22']?WinDefend\b|\bsc(\.exe)?[\x22']?\s+(\\\\\S+\s+)?config\s+[\x22']?WinDefend\b[^;&|]*start=\s*disabled/i | Signal := "WinDefend Service Stopped or Disabled";
    CommandLine=/\bnet1?(\.exe)?[\x22']?\s+stop\s+[\x22']?(WinDefend\b|(Microsoft|Windows) Defender Antivirus Service)|(stop-service|spsv)\s[^;|]*(WinDefend|Defender Antivirus Service)/i | Signal := "WinDefend Service Stopped or Disabled";
    CommandLine=/WinDefend[^;]*\|\s*(stop-service|spsv)\b|WinDefend[^;]*\|\s*set-service\b[^;|]*(disabled|-Status\s+[\x22']?Stopped)|set-service\s[^;|]*WinDefend[^;|]*disabled/i | Signal := "WinDefend Service Stopped or Disabled";
    CommandLine=/set-service\s[^;|]*disabled[^;|]*WinDefend|set-service\s[^;|]*(WinDefend[^;|]*-Status\s+[\x22']?Stopped|-Status\s+[\x22']?Stopped[^;|]*WinDefend)/i | Signal := "WinDefend Service Stopped or Disabled";
    CommandLine=/\\Services\\WinDefend\b[^;|]*([\/-]v\s+[\x22']?Start\b[^;|]*[\/-]d\s+[\x22']?(0x0*)?4\b|-Name\s+[\x22']?Start\b[^;|]*-Value\s+[\x22']?4\b|-Value\s+[\x22']?4\b[^;|]*-Name\s+[\x22']?Start\b)/i | Signal := "WinDefend Service Stopped or Disabled";
    CommandLine=/reg(\.exe)?[\x22']?\s+add\s.*\\Policies\\Microsoft\\Windows Defender.*[\/-]v\s+[\x22']?Disable(AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|OnAccessProtection|ScanOnRealtimeEnable|IOAVProtection|RoutinelyTakingAction|ScriptScanning|BlockAtFirstSeen)\b[^;&|]*[\/-]d\s+[\x22']?(0x0*)?1\b/i | Signal := "Defender Disabled via Policy Registry";
    CommandLine=/((set|new)-itemproperty|\bsp)\s[^;|]*Policies\\Microsoft\\Windows Defender[^;|]*Disable(AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|OnAccessProtection|ScanOnRealtimeEnable|IOAVProtection|RoutinelyTakingAction|ScriptScanning|BlockAtFirstSeen)\b[^;|]*(-Value\s+|\s)[\x22']?1\b/i | Signal := "Defender Disabled via Policy Registry";
    CommandLine=/((set|new)-itemproperty|\bsp)\s[^;|]*Policies\\Microsoft\\Windows Defender[^;|]*-Value\s+[\x22']?1\b[^;|]*Disable(AntiSpyware|AntiVirus|RealtimeMonitoring|BehaviorMonitoring|OnAccessProtection|ScanOnRealtimeEnable|IOAVProtection|RoutinelyTakingAction|ScriptScanning|BlockAtFirstSeen)\b/i | Signal := "Defender Disabled via Policy Registry";
    CommandLine=/[\/-]RemoveDefinitions\s.*[\/-]All\b/i | Signal := "Defender Definitions Removed (MpCmdRun)";
}
// --- 4. AGGREGATION & TRIAGE OUTPUT ---
| groupBy([ComputerName, UserName, Signal], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), collect([ParentBaseFileName, ImageFileName, CommandLine], limit=10)])
| sort(ExecCount, order=desc, limit=20000)
