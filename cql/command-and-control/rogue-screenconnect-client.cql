// Threat Hunt: Rogue ScreenConnect Client - User-Run Installer or Hands-On Activity on an Unknown Relay
// MITRE ATT&CK: T1219 (Remote Access Tools), T1204.002 (User Execution: Malicious File)
// Windows. Every unattended client starts with e=Access&y=Guest, so that alone is never high.
// Cloud relays (*.screenconnect.com) are not excluded: the December 2026 invitation lures use them.
// --- 1. BASE TELEMETRY SCOPE ---
#event_simpleName=ProcessRollup2
| event_platform="Win"
// --- 2. EVENT LABELS (first match wins; events with no label are dropped) ---
| case {
    ParentBaseFileName=/^ScreenConnect\.(ClientService|WindowsClient|WindowsBackstageShell|WindowsFileManager)\.exe$/i | FromClient := "true";
    GrandParentBaseFileName=/^ScreenConnect\.(ClientService|WindowsClient|WindowsBackstageShell|WindowsFileManager)\.exe$/i | FromClient := "true";
    * | FromClient := "false";
}
| case {
    CommandLine=/\?e=Access&y=Guest&(\S*&)?h=(?<RelayHost>[^&\s\x22]+)/i | Signal := "Client Start";
    FromClient="true" | CommandLine=/(^|[\s&|;\/\\\x22'])(whoami|systeminfo|nltest|quser|ipconfig|net1?(\.exe)?\x22?\s+(user|localgroup|group|view))(\.exe)?([\s&|;\x22']|$)/i | Signal := "Recon from Client";
    FromClient="true" | CommandLine=/\b(curl|wget|iwr|irm|bitsadmin)(\.exe)?\x22?\s|mshta.*https?:|certutil.*urlcache|Net\.WebClient|Download(String|File)|Invoke-(WebRequest|RestMethod)|Start-BitsTransfer/i | Signal := "Download from Client";
    FromClient="true" | CommandLine=/(powershell|pwsh)\S*\s.*[-\/]e(c|nc[a-z]*)?\s+[\x22']?[A-Za-z0-9+\/=]{20,}/i | Signal := "Encoded PowerShell from Client";
    FromClient="true" | ImageFileName=/\\msiexec\.exe$/i | CommandLine=/\s[\/-](i|package)/i | CommandLine!=/ScreenConnect/i | Signal := "New Installer from Client";
    FromClient="true" | ImageFileName=/\\(Users|ProgramData|Windows\\Temp)\\.*\.exe$/i | ImageFileName!=/\\ScreenConnect\.[^\\]*$/i | Signal := "Program from User or Temp Path from Client";
    ImageFileName=/\\Users\\.*\\ScreenConnect\.ClientSetup[^\\]*\.exe$/i | Signal := "User-Run Installer";
    ImageFileName=/\\ScreenConnect\.ClientSetup[^\\]*\.exe$/i | ParentBaseFileName=/^(explorer|chrome|msedge|firefox|brave|opera|outlook|olk|thunderbird|7zFM|7zG|winrar|winzip\d*)\.exe$/i | Signal := "User-Run Installer";
    ImageFileName=/\\msiexec\.exe$/i | CommandLine=/\s[\/-](i|package)\s*(\x22[^\x22]*|[^\s\x22]*)(\\Users\\|https?:\/\/)[^\x22]*ScreenConnect/i | Signal := "User-Run Installer";
    ImageFileName=/\\msiexec\.exe$/i | CommandLine=/\s[\/-](i|package)\s.*ScreenConnect/i | ParentBaseFileName=/^(explorer|chrome|msedge|firefox|brave|opera|outlook|olk|thunderbird|7zFM|7zG|winrar|winzip\d*)\.exe$/i | Signal := "User-Run Installer";
    ImageFileName=/\\rundll32\.exe$/i | CommandLine=/\\Users\\.*\\Temp\\.*ScreenConnect\.(ClientInstallerActions|InstallerActions|WindowsInstaller)/i | Signal := "User-Run Installer";
}
| case {
    Signal="Client Start" | ImageFileName=/\\ScreenConnect Client \((?<InstanceId>\w+)\)\\/i;
    *;
}
// --- 3. YOUR OWN CLIENTS (Customize: relay hosts and instance ids; tagged, not dropped, so their child shells are ignored too) ---
| case {
    Signal="Client Start" | RelayHost=/^(support-relay\.corp\.example)$/i | Signal := "Approved Client";
    InstanceId=/\w/i | InstanceId=/^(0000000000000000)$/i | Signal := "Approved Client";
    Signal="Client Start" | Relay := RelayHost;
    *;
}
// --- 4. ONE ROW PER HOST: only client starts carry the relay, so installers and child shells borrow it from the host ---
| groupBy([ComputerName], function=[collect([Signal, Relay, InstanceId, UserName]), collect([ParentBaseFileName, ImageFileName, CommandLine], limit=20), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)])
// Hosts with only approved clients are dropped here
| case {
    Relay=/\S/i;
    Signal!=/Approved Client/i | format("no relay seen on %s", field=[ComputerName], as=Relay);
}
// Hosts with an installer or hands-on sign get their own field, so a busy relay cannot crowd them out
| case {
    Signal=/Installer|from Client/i | SignHost := ComputerName;
    *;
}
// --- 5. ONE ROW PER RELAY & TRIAGE OUTPUT (Customize: 2 = most hosts a rare relay may have) ---
| groupBy([Relay], function=[count(ComputerName, distinct=true, as=HostCount), collect([Signal, SignHost, ComputerName, UserName, InstanceId, ParentBaseFileName, ImageFileName, CommandLine], limit=50), min(FirstSeen, as=FirstSeen), max(LastSeen, as=LastSeen)])
| case {
    Relay=/^no relay seen on /i | Severity := "2-medium" | Finding := "Installer or Hands-On Activity, Relay Not Seen";
    Signal=/Installer|from Client/i | HostCount <= 2 | Severity := "1-high" | Finding := "Rogue ScreenConnect Client";
    Signal=/Installer|from Client/i | Severity := "2-medium" | Finding := "Installer or Hands-On Activity, Widely Used Relay";
    HostCount <= 2 | Severity := "3-low" | Finding := "Rare Relay, Client Start Only";
}
| sort(Severity, order=asc, type=string, limit=20000)
