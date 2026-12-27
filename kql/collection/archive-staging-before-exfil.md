---
id: TH-KQL-0008
title: Archive Staging Before Exfiltration - Password-Protected, Split, Share/Mass-Data or Staging-Path Archives
platform: kql
product: Microsoft Defender XDR
tactic: collection
techniques:
  - T1560.001
  - T1074.001
status: experimental
severity: high
author: Nemesisatwork
date: 2026-12-20
data_sources:
  - DeviceProcessEvents
query_file: archive-staging-before-exfil.kql
---

# Archive Staging Before Exfiltration - Password-Protected, Split, Share/Mass-Data or Staging-Path Archives

## Hypothesis
- **What is happening:** Before data leaves the network, intruders gather it in one place and pack it: `7z a -p<pwd> -mhe=on`, `rar a -hp<pwd> -v200m`, `tar -czf`, `makecab`/`diantz` or PowerShell `Compress-Archive`. They password-protect the archive (and encrypt its headers so file names are hidden), split it into volumes that fit an upload limit, sweep file shares (`\\server\share`), user folders (`Documents`, `Desktop`, `Downloads`), mailbox and office files (`*.pst`, `*.docx`) or a whole drive, and write the result to folders nobody watches (`C:\ProgramData`, `C:\Users\Public`, `C:\PerfLogs`, `C:\Windows\Temp`, `%TEMP%`, `$Recycle.Bin`). Some rename `7z.exe`/`rar.exe` to hide the tool.
- **Why it blends in / why alerts miss it:** Archivers are everyday software and are mostly used to *extract* downloads. This hunt drops every extract/list/test command and keeps only archive creation that carries an exfiltration trait.

## Telemetry & Data Sources
- **Platform / Schema:** Microsoft Defender XDR advanced hunting or Microsoft Sentinel (`DeviceProcessEvents`: `FileName`, `ProcessVersionInfoOriginalFileName`, `ProcessCommandLine`, `InitiatingProcessFileName`).
- **Prerequisites:** Windows devices onboarded to Defender for Endpoint.

## Query Logic
1. **Tunable Parameters (`let` block):** `Lookback`, the archiver lists (`SevenRarNames`, `OtherArchivers`), `ExcludedParents` (backup software), `BuildParents` + `BuildOutputRx` (build tools writing to `build`/`dist`/`out`/`target`; never applied when a password switch, a share or a profile/user-folder/drive source is present), and the signal regexes.
2. **Create gate:** Every archiver is matched by `FileName` or, when renamed, by `ProcessVersionInfoOriginalFileName` (`tar.exe` reports `bsdtar`, `powershell.exe` `PowerShell.EXE.MUI`, `pwsh.exe` `pwsh.dll`); the console `Rar.exe` has an empty `OriginalFileName` and is matched by its `ProcessVersionInfoFileDescription` (`Command line RAR`). `7z`/`7za`/`7zr`/`rar`/`WinRAR` only when the first non-switch token is `a` (add), `u` (update) or `m`/`mf` (rar move), quoted (`"a"`) or not, with switches such as `-p"my pass"` allowed before it; `tar` (also renamed, via `OriginalFileName`) only with a `c` in the mode that follows the image itself (`-czf`, `cf`, `-c`, `--create`; uppercase `-C` is change-directory; a `c` in a member name after `tar -xf x.tar` does not count); PowerShell only with `Compress-Archive`, `[IO.Compression.ZipFile]::CreateFromDirectory` or `[IO.Compression.ZipFileExtensions]::CreateEntryFromFile`; `makecab`/`diantz` always (they only create cabinets). Extraction (`x`, `e`, `tar -x`, `Expand-Archive`) never counts.
3. **Behavior Labels (first match wins; unlabelled events are dropped):**
   - `Password-Protected or Header-Encrypted Archive`: 7z/rar `-p<pwd>`, `-hp<pwd>`, bare `-p`/`-hp` (prompt), `-mhe` or `-mhe=on`. The switch must start a token, so `my-project` does not match; `-p-` and `-mhe=off` do not match. Not applied to PowerShell or tar (where `-Path`/`-p` mean something else).
   - `Split Archive Volumes`: `-v<size>[b|k|m|g]` (7z) or rar `-v<size>`, including fractional sizes (`-v1.5g`). tar `-v` (verbose) has no size and does not match.
   - `Archive of Network Share or Mass User Data`: a UNC path at the start of a token (`\\server\share` or `\\?\UNC\server\share`, not `\\?\C:` or `\\.\`; the 7z/rar archive name, the tar `-f`/`-czf`/`cf`/`--file` value, the `-DestinationPath` value and a UNC second argument of `CreateFromDirectory` are ignored, so writing an archive to a NAS is not a sweep; a doubled backslash inside a local path such as `%~dp0\` output is not UNC), every profile (`C:\Users` or `C:\Users\`), a whole profile (`C:\Users\bob`; `Users` must sit at a drive root, `%SystemDrive%` or MSYS `/c/`, so a repo folder such as `src\users\controllers` or a one-letter CI folder such as `_work\1\s\users\` does not count), a whole `Documents|Desktop|Downloads` folder (or `\*`) under `\Users\<name>\`, `\Users\<name>\OneDrive - <Org>\`, `%USERPROFILE%` or `$env:USERPROFILE` (bare or with `\`), `$HOME\` or `~\`, `*.pst|ost|doc(x)|xls(x)|ppt(x)|pdf|kdbx` wildcards, or a bare drive root (`C:\`, `C:\*`). 7-Zip/rar exclusion switches (`-x!`, `-xr!*.pdf`, `-x@list`, `-x*.pdf`) are ignored, so leaving documents out is not collecting them. A profile, user folder or drive root is not counted when it is the value of tar `-C`/`--directory` (only the members after it are archived) or `-DestinationPath`; a share given as `-C` still counts. Paths may use `\` or `/` and be double- or single-quoted.
   - `Archive Touches Staging Path` (source or destination): `C:\ProgramData\`, `C:\Users\Public\`, `C:\PerfLogs\`, `C:\Windows\Temp\`, `C:\$Recycle.Bin\`, `\AppData\Local\Temp\`, `$env:TEMP`/`${env:TEMP}`/`%TEMP%`-style variables (also `ProgramData`, `Public`, `ALLUSERSPROFILE`), or `%windir%`/`%SystemRoot%`/`%LOCALAPPDATA%\Temp\` (and the `$env:` forms). `/` separators and MSYS `/c/ProgramData/` paths count too. The archiver's own image path (first token) is ignored, so a 7-Zip installed under `C:\ProgramData\chocolatey\` is not staging by itself.
   - `Renamed Archiver`: `ProcessVersionInfoOriginalFileName` is a 7-Zip/RAR binary (or the description is `Command line RAR`) but `FileName` is not.
4. **Triage Output:** One row per process with every flag (`Pwd`, `Split`, `MassData`, `Staging`, `Renamed`) so a row's other traits stay visible. `Severity` is `critical` when a password/encryption switch is combined with share/mass data or a staging path, otherwise `high`.

### How to Adapt This Query
- **`ExcludedParents`:** `veeamagent.exe` and `cvd.exe` are example backup-agent names, not verified product binaries; replace them with what launches archivers in your backup tooling. Do not add `cmd.exe` or `powershell.exe`.
- **`BuildParents` / `BuildOutputRx`:** Both must match, and no password switch may be present, to drop a row, so a Java web shell (`java.exe`) archiving `Documents` or a share, or writing a password-protected archive, still hits even when its output folder is named `out`/`target`. Add `dotnet.exe`, `node.exe` or CI agents if your build servers are noisy.
- **`DocTypesRx` extensions:** Add `*.csv`, `*.sql`, `*.bak`, `*.dwg` or other crown-jewel types.
- **`StagingRx`:** Add your own scratch folders (`C:\temp\`, `C:\Windows\Debug\`) only if they are not used by IT scripts.
- **Renamed-archiver names:** The `ProcessVersionInfoOriginalFileName` values in `SevenRarNames` (`7z.exe`, `7za.exe`, `7zr.exe`, `rar.exe`, `winrar.exe`) are assumed; verify them in your telemetry for the 7-Zip and RAR builds you have.
- **Installers:** `msiexec.exe`/`setup.exe` are not excluded: installers unpack (extract), which never matches, and a loader named `setup.exe` must not be able to archive freely.
- **Archivers:** Add `7zG.exe` to `SevenRarNames` if you want right-click "Add to archive" activity; it is excluded by default because it is the 7-Zip GUI helper driven by users.
- **Known gaps:** `tar` with the archive name attached to the switch (`tar -cfD:\x.tar \\fs01\hr`) fails the create gate and is missed; `makecab /f directives.ddf` and `7z a ... @listfile.txt` hide the file list; encoded PowerShell (`-enc`, see TH-KQL-0001) hides `Compress-Archive`; `tar -C <profile or drive root> .` archives the whole folder but is not counted as mass data (it still hits on a password or staging path); a share or profile path inside a `@listfile` is not parsed; archivers implemented in-process (malware with a zip library, `rclone` streaming without an archive) start no archiver at all.

## Triage & Investigation Steps
1. Read `ProcessCommandLine`: what was collected (share, user folders, file types) and where the archive went. Any `critical` row is likely pre-exfiltration staging.
2. Check `InitiatingProcessFileName`/`InitiatingProcessCommandLine` and `AccountName`: a remote shell (`wmiprvse.exe`, `PSEXESVC.exe`), web server or unexpected service account is a strong signal; a known backup or packaging job is not.
3. Pivot to `DeviceFileEvents` for the archive file (size, later deletion) and to `DeviceNetworkEvents` from the same device for uploads to cloud storage, file-sharing sites or `rclone`/`curl` shortly after `Timestamp`.
4. For `Renamed Archiver`, check the binary's `FolderPath` and hash, and when it was written to disk.

## Known False Positives
- Users or admins sending password-protected archives by hand (`7z a -p` of a few files): usually `high`, not `critical`.
- IT log-collection scripts that zip `C:\Windows\Temp`, `%TEMP%` or vendor logs under `C:\ProgramData` (Intune, SCCM) for support cases.
- Backup or migration tools archiving whole profiles or shares under an account not in `ExcludedParents`.
- Developers packaging builds outside the default build folders or from a parent not in `BuildParents`.
- `Compress-Archive` with a positional destination on a NAS (`Compress-Archive D:\AppLogs\* \\nas01\backups\logs.zip`) counts as a share source; only the `-DestinationPath` form is ignored.
- An archiver started from a share (`\\nas01\tools\7za.exe a D:\x.7z D:\src`, or `tar` with or without a dash before `cf`) also gets the share label, because its own path is a share. Check the source argument. It is kept because intruders also run tools from shares such as `\\tsclient`.

## References
- MITRE ATT&CK T1560.001 Archive via Utility: https://attack.mitre.org/techniques/T1560/001/
- MITRE ATT&CK T1074.001 Local Data Staging: https://attack.mitre.org/techniques/T1074/001/
- DeviceProcessEvents table: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- 7-Zip commands: https://7-zip.opensource.jp/chm/cmdline/commands/index.htm
- 7-Zip switches: https://7-zip.opensource.jp/chm/cmdline/switches/index.htm
- 7-Zip `-p` (password) and `-mhe`: https://7-zip.opensource.jp/chm/cmdline/switches/password.htm
- 7-Zip `-v` (volumes): https://7-zip.opensource.jp/chm/cmdline/switches/volume.htm
- WinRAR commands (`a`, `m`, `u`, `x`, `e`, `t`): https://techshelps.github.io/WinRAR/html/HELPCommands.htm
- WinRAR switches (`-hp`, `-p`, `-v`, `-r`): https://techshelps.github.io/WinRAR/html/HELPSwitches.htm
- WinRAR `-p` switch: https://techshelps.github.io/WinRAR/html/HELPSwP.htm
- tar on Windows (bsdtar): https://learn.microsoft.com/en-in/windows/tar/
- bsdtar(1) (`-c`, `-C`, `-x`, `-t`, bundled `cf` form): https://man.freebsd.org/cgi/man.cgi?query=bsdtar&sektion=1&format=html
- makecab: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/makecab
- Compress-Archive: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.archive/compress-archive
- ZipFile.CreateFromDirectory: https://learn.microsoft.com/en-us/dotnet/api/system.io.compression.zipfile.createfromdirectory
