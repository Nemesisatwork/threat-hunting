---
id: TH-KQL-0011
title: EDR Killer - Vulnerable Driver Loaded or Security Filter Driver Removed
platform: kql
product: Microsoft Defender XDR
tactic: defense-evasion
techniques:
  - T1562.001
  - T1068
  - T1543.003
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-22
data_sources:
  - DeviceEvents
  - DeviceProcessEvents
  - DeviceFileEvents
query_file: edr-killer-vulnerable-driver.kql
---

# EDR Killer - Vulnerable Driver Loaded or Security Filter Driver Removed

## Hypothesis
- **What is happening:** Before encrypting, ransomware crews switch off security software from the kernel. They drop a signed but abusable driver in a temporary folder, load it as a kernel service and use it to kill protected processes. The Emperador group's tool writes `KSLDriver.sys` to a temporary folder, loads it as a service named `SystemKiller`, and has a `--kill-svc` option that disables and stops security services. The public DefenderKiller project uses the same driver under the service name `DefenderKiller`. In an INC ransomware case the driver was `C:\Users\Public\HWAuidoOs2Ec.sys`, loaded by a service named `HwAudio`. Another toolkit simply detaches the product's file system filter: `fltmc unload WdFilter`, then `reg delete ...\Services\<driver>\Instances`.
- **Why it blends in / why alerts miss it:** The driver has a genuine signature, and installers drop and load drivers every day. Once the driver runs, the sensor may be dead, so the few events just before it matter most. This hunt looks at where the driver is loaded from and what happens next, not at its hash.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting: `DeviceEvents` (`ActionType == "ServiceInstalled"`, `FolderPath`, `FileName`, `AdditionalFields.ServiceType`, `AdditionalFields.ServiceName`), `DeviceProcessEvents` and `DeviceFileEvents`.
- **Prerequisites:** Windows devices onboarded to Defender for Endpoint. Check first that `DeviceEvents | where ActionType == "ServiceInstalled"` returns rows in your tenant.

## Query Logic
1. **Tunable Parameters:** `Lookback`, `CorrWindow` (30 minutes), service names of known killers, services to exclude, security filter names, security service and process names, and the path patterns.
2. **Signals:**

   | Signal | What matches | Alone? | Severity |
   |---|---|---|---|
   | `Known EDR-Killer Service` | Service named `SystemKiller` or `DefenderKiller` | Yes | critical |
   | `Kernel Driver from User-Writable Path` | Kernel or file system driver service (`ServiceType` 1 or 2) whose image is under `Users`, `ProgramData`, `PerfLogs`, `AppData`, `C:\Temp`, `Windows\Temp` or `Windows\SystemTemp` | Yes | high |
   | `EDR-Killer Switch (--kill-svc)` | The switch anywhere in a command line | Yes | high |
   | `Security Filter Driver Unloaded or Detached` | `unload <filter>`, `detach <filter>`, or `delete` / `Remove-Item` on `...\Services\<filter>\Instances`, for a filter in `SecurityFilters` | Yes | high |
   | `Security Service Stopped` | `sc stop`, `sc delete`, `sc config start= disabled`, `net stop`, `taskkill /im`, `Stop-Service`, `Stop-Process`, `Set-Service ... Disabled` or `reg add ...\Services\<name> /v Start ... /d 4`, naming an entry in `SecurityNames` or `SecurityFilters` | Only after a driver drop | high |
   | `Kernel Driver Installed` | Any other kernel or file system driver service | Only after a driver drop | medium |

3. **Driver drop:** A `.sys` file created or renamed in a user-writable folder makes no row by itself. It counts when one of the signals above follows on the same device within `CorrWindow`. It then raises the strong signals to critical and lets the last two appear.
4. **Defender's own drivers are left out:** `KslD.sys` under `System32\drivers\wd`, the `MpKsl*.sys` driver in Defender's `Definition Updates` folder, and drivers in its `Platform\<version>\Drivers` folder. The full path must match from the drive or Windows root, so a copy of these folders under `Users\Public` is still reported. They neither match nor count as the follow-up to a drop.
5. **Triage Output:** One row per action, with up to 10 drivers dropped just before it in `DroppedDrivers`.

### How to Adapt This Query
- **`SecurityFilters` and `SecurityNames`:** Add the products you run. `fltmc filters` on one of your own devices lists its filter names.
- **`CorrWindow`:** Raise it to catch slower operators. This also pairs more installers with unrelated drops.
- **`ExcludedServices`:** Add kernel services of hardware tools you allow to load from Temp. Do not add a whole folder.
- **`KillerServices`:** Add names from new reports. `HwAudio` is left out because it could be a real audio service; its path in `C:\Users\Public` already matches.

### Not verified
- **Nothing here has been run on live data.** The tests replay made-up events through a Python copy of the logic.
- **Where the driver path sits:** Microsoft documents `FolderPath` and `FileName` in `DeviceEvents` as the file the action applied to, and publishes a query that uses `ServiceType == 1`. We found no Microsoft page stating that `FolderPath` holds the driver image for `ServiceInstalled`. If it is empty in your tenant, the user-writable-path signal cannot fire. Service names and the drop-then-install pairing still work.
- **`AdditionalFields.ServiceName`** appears in community queries, not in the Microsoft pages we read.
- **Inferred names and forms:** Of the filter names, only `WdFilter` comes from the cited reports. The other filters, all service and process names, `fltmc detach`, the `reg add` and PowerShell forms, `Windows\SystemTemp`, `ServiceType` 2 and Defender's own driver paths are inferred.

### Known gaps
- Symantec does not say how `--kill-svc` stops services. If it calls Windows directly, there is no `sc` command to see.
- A driver without a `.sys` extension, or one copied straight into `System32\drivers`, makes no drop.
- A tool that loads its driver without registering a service, or a killer that blinds the sensor first, may leave nothing.
- Any file name inside the real `C:\Windows\System32\drivers\wd` or Defender's own `ProgramData` driver folders is trusted. Writing there needs admin rights, which this attacker has.
- Killing a product with `wmic process ... delete`, or setting its `Start` value to 4 with `Set-ItemProperty` or the Windows API, is not covered.
- Only the first filter named in a command line is checked. Chained `fltmc` commands still show up as separate processes.
- Deleting the `Instances` key through the Windows API leaves no command line.

## Triage & Investigation Steps
1. Read `Evidence` and `DroppedDrivers`. Get the driver's hash and signer, and check it against Microsoft's vulnerable driver blocklist and LOLDrivers.
2. Check whether the device still reports to Defender. A device that goes quiet after the row should be isolated by other means.
3. Look at `InitiatingProcessFileName`: a scheduled task, `cmd.exe` from a remote execution tool, or a binary in `Users\Public` or `Windows\Temp` is a bad sign. A signed vendor installer is usually not.
4. In `DeviceRegistryEvents`, look for `AllowedProcessName` under the new service's key. DefenderKiller sets it so that its own process can talk to the driver.
5. Search other devices for the same driver and command in the same hour. Emperador staged two companies within about a minute.
6. Look for what usually comes next: `vssadmin delete shadows` (TH-KQL-0007), new scheduled tasks and mass file changes.

## Known False Positives
- Hardware monitoring, overclocking and forensic tools that unpack a driver into Temp and load it from there. These look the same as the attack; confirm the tool, then use `ExcludedServices`.
- Security products that load their own drivers from `ProgramData`, for example Symantec's `BHDrvx64.sys` in its definitions folder (not checked on live data). Confirm the path, then add the service name shown in `Evidence` to `ExcludedServices`.
- VPN, printer, storage and virtualization installers that unpack a `.sys` file in Temp and then install a driver properly. They appear as `Kernel Driver Installed`, medium.
- Removing or upgrading a security product, which may unload its filter or stop its services.
- Driver developers loading test builds from their own profile.

## Indicators (reported 2026-12-09 and 2026-09-21; leads only, not used by the query)
- `KSLDriver.sys`, SHA-256 `d5764d24e78914ab2a9db6b24e323342d0b37998f43add1a9e49b00992b0d645`. It is a genuine Microsoft-signed driver, so a match is a lead, not proof.
- SystemKiller tool, SHA-256 `d336264a61c9931a4309b195b7c438884b3bdb367387ccd9970eb2b8760eda29` and `e7ab5096638ae37fd4aff9fd88246545dc0114c2cfe196315cad697ab266f209`. File names seen: `systemkiller.exe`, `k1.exe`, `sk.exe`, `sk1.exe`, `ekd.exe`.
- INC case: `C:\Users\Public\hwau.exe`, `C:\Users\Public\HWAuidoOs2Ec.sys`, service `HwAudio`.

## References
- MITRE ATT&CK T1562.001 Disable or Modify Tools: https://attack.mitre.org/techniques/T1562/001/
- MITRE ATT&CK T1068 Exploitation for Privilege Escalation: https://attack.mitre.org/techniques/T1068/
- MITRE ATT&CK T1543.003 Windows Service: https://attack.mitre.org/techniques/T1543/003/
- Symantec, Emperador ransomware and SystemKiller: https://www.security.com/threat-intelligence/emperador-ransomware-pivots-affiliate
- Microsoft, monitoring and preventing vulnerable driver attacks: https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/strategies-to-monitor-and-prevent-vulnerable-driver-attacks/4103985
- Acronis report (PDF), `fltmc unload WdFilter` and `Instances` deletion: https://staticfiles.acronis.com/downloads/f51ac363561dce4bb737725bdd41825a
- Flashpoint, DefenderKiller: https://flashpoint.io/blog/defenderkiller-how-vulnerable-drivers-are-being-abused-to-disable-endpoint-security/
- Huntress, two INC ransom notes: https://www.huntress.com/blog/two-inc-ransom-notes
