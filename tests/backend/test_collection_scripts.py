"""The collection scripts REMN writes (frontend/src/data/requests/*.ps1): that they only read, that
what they bring back imports, and that the answers they carry reach the case.

The Windows script runs whole on a Windows runner, on that machine's own logs. The Microsoft 365 one
runs wherever PowerShell 7 is, against stand-ins of the cmdlets that answer in the shapes Microsoft
documents: no tenant is reached.
"""

from __future__ import annotations

import csv
import ctypes
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from services.ingest import answers
from services.ingest.package import PackageSource
from services.parsers.mail.common import ParseContext

SCRIPTS = Path(__file__).resolve().parents[2] / "frontend" / "src" / "data" / "requests"
REQUEST = "r20260401-0a1b2c"
PWSH = shutil.which("pwsh")
WINDOWS_POWERSHELL = shutil.which("powershell.exe") if sys.platform == "win32" else None
ENV = {**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1"}


def script(kind: str, plan: list[str], to: Path) -> Path:
    """As script.ts writes it."""
    text = (SCRIPTS / f"collect-{kind}.ps1").read_text(encoding="ascii")
    for key, value in {"REQUEST": REQUEST, "WRITTEN": "2026-04-01T00:00:00Z", "FILE": f"collect-{kind}.ps1", "PLAN": "\n".join(plan)}.items():
        text = text.replace(f"@@{key}@@", value)
    assert "@@" not in text
    path = to / f"collect-{kind}.ps1"
    path.write_bytes(text.replace("\n", "\r\n").encode("ascii"))
    return path


def read_back(path: Path, tmp_path: Path):
    data = path.read_bytes()
    source = PackageSource(path.name, None, data, str(tmp_path), ParseContext(analyze_attachments=False), package_id=hashlib.sha256(data).hexdigest())
    return [row for row in source if isinstance(row, dict)], source.stats()


# ---- they only read
ALLOWED = {
    # reads
    *("Get-ChildItem Get-CimInstance Get-Content Get-Item Get-ItemProperty Get-Location Get-Module Get-NetTCPConnection Get-WinEvent").split(),
    *("Get-AdminAuditLogConfig Get-MessageTraceV2 Search-UnifiedAuditLog Invoke-MgGraphRequest").split(),
    *("Connect-ExchangeOnline Connect-MgGraph Disconnect-ExchangeOnline Disconnect-MgGraph Import-Module Resolve-Path Test-Path").split(),
    # the language, and the console
    *("Add-Type ConvertFrom-Json ConvertTo-Json ForEach-Object Join-Path New-Object Out-Null Out-String Select-Object Set-StrictMode Sort-Object").split(),
    *("Split-Path Start-Sleep Where-Object Write-Host Write-Verbose Write-Warning").split(),
    # writes, each checked below to be in the output folder
    *("Export-Csv New-Item Remove-Item").split(),
}
LIST_COMMANDS = r"""
param($Path)
$e = $null; $t = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$t, [ref]$e)
if ($e.Count) { $e | ForEach-Object { 'error ' + $_.Message }; exit 1 }
$own = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name }
$ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object {
  $name = $_.GetCommandName()
  if ($own -notcontains $name) { ($name, $_.Extent.Text.Replace("`r", ' ').Replace("`n", ' ')) -join "`t" }
}
"""


@pytest.mark.skipif(not (PWSH or WINDOWS_POWERSHELL), reason="needs PowerShell to read the scripts")
@pytest.mark.parametrize("kind", ["windows", "m365"])
def test_a_script_runs_no_command_that_changes_anything(kind, tmp_path):
    path = script(kind, [], tmp_path)
    lister = tmp_path / "list.ps1"
    lister.write_text(LIST_COMMANDS, encoding="ascii")
    out = subprocess.run([PWSH or WINDOWS_POWERSHELL, "-NoProfile", "-File", lister, "-Path", path], capture_output=True, text=True, env=ENV, timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr
    native = []
    for line in filter(None, out.stdout.splitlines()):
        name, _, text = line.partition("\t")
        if not name:
            native.append(text)
            continue
        assert name in ALLOWED, text
        if name in ("New-Item", "Remove-Item"):
            assert re.search(r"\$(?:Out|work|path|folder|file|Target)\b", text), text
    # Windows' own tools, each with the one verb that reads; and the script blocks of the script itself
    tools = [t for t in native if ".exe" in t]
    assert all(re.search(r"reg\.exe\" save |wevtutil\.exe\" \$options|auditpol\.exe\" /backup ", t) for t in tools), tools
    assert len(tools) == (3 if kind == "windows" else 0)
    assert all(re.match(r"(?:return )?& \$(?:Call|read)\b", t) for t in native if t not in tools), native
    text = path.read_text()
    assert "'epl'" in text or kind == "m365"
    assert not re.search(r"ShadowCopy|vssadmin|esentutl|\\\\\.\\|config\\(?:SAM|SECURITY)|ntds\.dit|Invoke-Expression|DownloadString|\.Delete\(", text, re.I)


# ---- what the answers may be
def test_an_answer_is_kept_to_known_values():
    said = answers.read(
        {
            "request": {
                "id": REQUEST,
                "items": [
                    {"source": "sysmon", "outcome": "absent", "spans": [["", ""]], "detail": "not\x00installed\n" + "x" * 900},
                    {
                        "source": "security",
                        "outcome": "empty",
                        "spans": [["2026-04-01T00:00:00Z", ""], ["yesterday", ""], "x"],
                        "oldest": "2026-04-03T01:02:03.004Z",
                    },
                    {"source": "ual-exchange", "outcome": "collected", "only": "MailItemsAccessed", "narrowed": True, "spans": []},
                    {"source": "../x", "outcome": "absent"},
                    {"source": "system", "outcome": "clean"},
                    {"source": "system", "outcome": ["absent"]},
                    "x",
                ],
                "settings": {
                    "commandLine": True,
                    "scriptBlocks": "yes",
                    "audit": {"0CCE922B-69AE-11D9-BED3-505054503030": 1, "x": 1, "0CCE9215-69AE-11D9-BED3-505054503030": True},
                },
            }
        },
        {"host": "WS01", "collectedAt": "2026-04-05T00:00:00Z"},
    )
    assert said["host"] == "WS01"
    assert [(i["source"], i["outcome"]) for i in said["items"]] == [("sysmon", "absent"), ("security", "empty"), ("ual-exchange", "collected")]
    assert said["items"][0]["detail"].startswith("not installed x") and len(said["items"][0]["detail"]) <= 300
    assert said["items"][1]["spans"] == [["2026-04-01T00:00:00Z", ""]] and said["items"][1]["oldest"] == "2026-04-03T01:02:03.004Z"
    assert said["items"][2]["only"] == "MailItemsAccessed" and said["items"][2]["narrowed"] is True
    assert said["settings"] == {"commandLine": True, "audit": {"0CCE922B-69AE-11D9-BED3-505054503030": 1}}


@pytest.mark.parametrize("manifest", [{}, {"request": None}, {"request": []}, {"request": {"id": "../../x"}}, {"request": {"id": 7}}])
def test_a_manifest_of_another_tool_answers_nothing(manifest):
    assert answers.read(manifest, {}) is None


def package(host: str, outcome: str, files: int = 0) -> bytes:
    out = io.BytesIO()
    manifest = {
        "host": host,
        "collectedAt": "2026-04-05T00:00:00Z",
        "request": {"id": REQUEST, "items": [{"source": "sysmon", "outcome": outcome, "spans": [["", ""]]}]},
        "expectedFiles": [{"path": f"C/Windows/Prefetch/{'A' * 60}-{i}.pf", "size": 1, "sha256": "0" * 64} for i in range(files)],
    }
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("collection-manifest.json", json.dumps(manifest))
    return out.getvalue()


def test_the_packages_of_many_hosts_zipped_together_each_answer(tmp_path):
    path = tmp_path / "all.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("WS01.zip", package("WS01", "absent"))
        z.writestr("WS02.zip", package("WS02", "off"))
    _, stats = read_back(path, tmp_path)
    assert [(a["host"], a["items"][0]["outcome"]) for a in stats["requests"]] == [("WS01", "absent"), ("WS02", "off")]


def test_a_manifest_listing_a_thousand_files_is_read(tmp_path):
    path = tmp_path / "one.zip"
    path.write_bytes(package("WS01", "absent", files=1500))
    _, stats = read_back(path, tmp_path)
    assert stats["requests"][0]["host"] == "WS01"
    assert len(stats["reconciliation"]) == 1500


# ---- Microsoft 365, against stand-ins
GRAPH = r"""
function Connect-MgGraph { param($Scopes, [switch]$NoWelcome) if ("$Scopes" -ne 'AuditLog.Read.All') { throw 'more rights than it needs' } }
function Disconnect-MgGraph { }
function Invoke-MgGraphRequest { param($Method, $Uri, $OutputType)
  if ($Method -ne 'GET') { throw 'only reads' }
  Add-Content -LiteralPath $env:REMN_CALLS -Value ([Uri]::UnescapeDataString($Uri))
  if ($Uri -like '*directoryAudits*') { throw "Tenant is not a B2C tenant and doesn't have premium license" }
  $row = { param($Id, $Interactive) '{"id":"' + $Id + '","createdDateTime":"2026-04-02T08:00:00Z","userPrincipalName":"amy@example.test","ipAddress":"203.0.113.7","appDisplayName":"Outlook","isInteractive":' + $Interactive + ',"status":{"errorCode":0}}' }
  if ($Uri -like '*/beta/*') { return '{"@odata.context":"x","value":[' + (& $row 't1' 'false') + ']}' }
  if ($Uri -like '*skiptoken*') { return '{"@odata.context":"x","value":[' + (& $row 'i2' 'true') + ']}' }
  '{"@odata.context":"x","@odata.nextLink":"https://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=2","value":[' + (& $row 'i1' 'true') + ']}'
}
"""
EXCHANGE = r"""
$script:served = @{}
function Connect-ExchangeOnline { param([switch]$ShowBanner, $CommandName) }
function Disconnect-ExchangeOnline { param([switch]$Confirm) }
function Get-AdminAuditLogConfig { [pscustomobject]@{ UnifiedAuditLogIngestionEnabled = $true } }
function Search-UnifiedAuditLog { param($StartDate, $EndDate, $SessionId, $SessionCommand, $ResultSize, $RecordType, $Operations, $UserIds)
  Add-Content -LiteralPath $env:REMN_CALLS -Value "$RecordType $Operations $(($EndDate - $StartDate).TotalHours)"
  if ($RecordType -ne 'ExchangeItemAggregated') { return }
  # too many records for one search in anything longer than a day
  if (($EndDate - $StartDate).TotalHours -gt 24) { return 1..5000 | ForEach-Object { [pscustomobject]@{ Identity = [guid]::NewGuid(); AuditData = '{}' } } }
  if ($script:served[$SessionId]) { return }
  $script:served[$SessionId] = $true
  $at = $StartDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss')
  # one record twice in a page, as the service does
  1..2 | ForEach-Object { [pscustomobject]@{ Identity = $at; ResultCount = 2; AuditData = '{"CreationTime":"' + $at + '","Id":"' + [guid]::NewGuid() + '","Operation":"MailItemsAccessed","Workload":"Exchange","UserId":"amy@example.test"}' } }
}
function Get-MessageTraceV2 { param($StartDate, $EndDate, $ResultSize, $StartingRecipientAddress, $SenderAddress, $RecipientAddress)
  Add-Content -LiteralPath $env:REMN_CALLS -Value "trace $(($EndDate - $StartDate).TotalDays) $StartingRecipientAddress"
  $n = if ($StartingRecipientAddress) { 3 } else { 5000 }
  1..$n | ForEach-Object { [pscustomobject]@{ Received = [DateTime]::new(2026, 4, 2, 9, 0, 0); SenderAddress = 'amy@example.test'; RecipientAddress = "r$_@example.test"; Subject = 'Invoice, "due"'; Status = 'Delivered'; ToIP = $null; FromIP = '203.0.113.7'; Size = 10; MessageId = '<m@example.test>'; MessageTraceId = [guid]::NewGuid(); Extra = 1 } }
}
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell 7")
def test_the_microsoft_365_script_reads_page_by_page_and_its_package_imports(tmp_path):
    modules = tmp_path / "modules"
    for name, text in {"Microsoft.Graph.Authentication": GRAPH, "ExchangeOnlineManagement": EXCHANGE}.items():
        (modules / name).mkdir(parents=True)
        (modules / name / f"{name}.psm1").write_text(text, encoding="ascii")
    calls = tmp_path / "calls.txt"
    span = "From = '2026-04-01T00:00:00Z'; To = '2026-04-05T00:00:00Z'"
    path = script(
        "m365",
        [
            f"  @{{ Source = 'entra-signin'; {span}; Only = '' }}",
            f"  @{{ Source = 'entra-audit'; {span}; Only = '' }}",
            f"  @{{ Source = 'ual-exchange'; {span}; Only = 'MailItemsAccessed' }}",
            f"  @{{ Source = 'ual-files'; {span}; Only = '' }}",
            f"  @{{ Source = 'message-trace'; {span}; Only = '' }}",
        ],
        tmp_path,
    )
    env = {**ENV, "PSModulePath": str(modules) + os.pathsep + ENV.get("PSModulePath", ""), "REMN_CALLS": str(calls)}
    out = subprocess.run([PWSH, "-NoProfile", "-File", path, "-Out", tmp_path / "out"], capture_output=True, text=True, env=env, timeout=120)
    assert out.returncode == 0, out.stdout + out.stderr
    rows, stats = read_back(tmp_path / "out" / f"remn-m365-{REQUEST}.zip", tmp_path)
    assert {f["name"]: f["status"] for f in stats["files"]} == {
        "entra-signin.json": "parsed",
        "ual-exchange.json": "parsed",
        "message-trace.csv": "parsed",
        "collection-manifest.json": "metadata",
    }
    assert all(c["status"] == "matched" for c in stats["reconciliation"]) and len(stats["reconciliation"]) == 3
    by = lambda channel: [r for r in rows if r["channel"] == channel]  # noqa: E731
    assert [r["data"]["isInteractive"] for r in by("Entra SignIn")] == [True, True, False]
    # four days, cut in two until a day fits: one record each, the repeats left out
    assert sorted(r["tsIso"][:10] for r in by("Exchange")) == ["2026-04-01", "2026-04-02", "2026-04-03", "2026-04-04"]
    trace = by("Exchange MessageTrace")
    assert len(trace) == 5003 and trace[0]["tsIso"].startswith("2026-04-02T09:00:00")
    answer = stats["requests"][0]
    assert answer["host"] is None
    assert {i["source"]: i["outcome"] for i in answer["items"]} == {
        "entra-signin": "collected",
        "entra-audit": "absent",
        "ual-exchange": "collected",
        "ual-files": "empty",
        "message-trace": "collected",
    }
    assert answer["settings"] == {"unifiedAudit": True}
    said = calls.read_text()
    assert "signInEventTypes/any(t: t eq 'nonInteractiveUser')" in said
    assert "ExchangeItemAggregated MailItemsAccessed 96" in said and "ExchangeItemAggregated MailItemsAccessed 24" in said


# ---- the list of files: on a small folder, since a whole disk takes minutes
FILE_LIST = r"""
param($Script, $Root, $Work)
$e = $null; $t = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$t, [ref]$e)
foreach ($f in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($f.Extent.Text)) }
$Iso = "yyyy-MM-ddTHH:mm:ss.fff'Z'"; $Inv = [Globalization.CultureInfo]::InvariantCulture; $work = $Work
$r = Get-FileList @(@{ From = (Get-Utc '2026-04-01T00:00:00Z'); To = (Get-Utc '2026-04-02T00:00:00Z') }) @((New-Object IO.DirectoryInfo $Root))
"$($r.Outcome)|$($r.Detail)"
"""


@pytest.mark.skipif(not (PWSH or WINDOWS_POWERSHELL), reason="needs PowerShell")
def test_the_file_list_keeps_to_the_period_and_follows_no_link(tmp_path):
    root, work, away = tmp_path / "root", tmp_path / "work", tmp_path / "away"
    for folder in (root / "a b", work, away):
        folder.mkdir(parents=True)
    at = datetime(2026, 4, 1, 12, tzinfo=UTC).timestamp()
    for name, when in (
        (root / "a b" / "in, period.txt", at),
        (root / "before.txt", at - 5 * 86400),
        (root / "after.txt", at + 5 * 86400),
        (away / "linked.txt", at),
    ):
        name.write_text("x")
        os.utime(name, (when, when))
    try:
        (root / "link").symlink_to(away, target_is_directory=True)
    except OSError:
        pass  # Windows without the right to make one
    reader = tmp_path / "list.ps1"
    reader.write_text(FILE_LIST)
    out = subprocess.run(
        [WINDOWS_POWERSHELL or PWSH, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", reader, script("windows", [], tmp_path), root, work],
        capture_output=True,
        text=True,
        timeout=120,
        env=ENV,
    )
    assert out.stdout.strip().splitlines() == ["collected|"], out.stdout + out.stderr
    rows = list(csv.DictReader((work / "FileSystem" / "files.csv").open(encoding="utf-8-sig")))
    assert [(Path(r["FullName"]).name, r["Timestamp"]) for r in rows] == [("in, period.txt", "2026-04-01T12:00:00.000Z")]


# ---- Windows, for real
def _administrator() -> bool:
    return sys.platform == "win32" and bool(ctypes.windll.shell32.IsUserAnAdmin())


@pytest.mark.skipif(not _administrator(), reason="needs an administrator on Windows")
def test_the_windows_script_collects_this_machine_and_its_package_imports(tmp_path):
    host = os.environ["COMPUTERNAME"].split(".")[0]
    since = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = "settings security system sysmon powershell task-scheduler rdp defender dns-client web prefetch amcache shimcache bam srum ps-history processes connections services tasks registry"
    path = script(
        "windows", [f"  @{{ Host = '{host}'; Source = '{s}'; From = '{'' if s == 'settings' else since}'; To = '' }}" for s in items.split()], tmp_path
    )
    target = tmp_path / "out"
    out = subprocess.run(
        [WINDOWS_POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path, "-Out", target], capture_output=True, text=True, timeout=1500
    )
    print(out.stdout, out.stderr)
    assert out.returncode == 0
    assert [p.name for p in target.iterdir()] == [f"remn-{os.environ['COMPUTERNAME']}-{REQUEST}.zip"]
    rows, stats = read_back(next(target.iterdir()), tmp_path)
    answer = stats["requests"][0]
    said = {i["source"]: i for i in answer["items"]}
    for f in stats["files"]:
        if f["status"] not in ("parsed", "metadata"):
            print(f["status"], f["name"], f.get("reason"))
    kinds: dict[str, int] = {}
    for r in rows:
        k = r.get("channel") or r.get("category")
        kinds[k] = kinds.get(k, 0) + 1
    print(kinds)
    assert list(said) == items.split()
    assert said["sysmon"]["outcome"] == "absent"
    for name in ("settings", "security", "system", "processes", "connections", "services", "tasks", "registry", "shimcache"):
        assert said[name]["outcome"] in ("collected", "partial"), said[name]
    assert answer["settings"]["audit"]["0CCE9215-69AE-11D9-BED3-505054503030"] in (0, 1, 2, 3)
    # what came back is of the period asked, and the rows say what the coverage map looks for
    first = datetime.strptime(since, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp() * 1000
    assert all(r["ts"] >= first for r in rows if r.get("channel") in ("Security", "System") and r["ts"])
    for kind in (
        "Security",
        "System",
        "collection:process",
        "collection:connection",
        "collection:service",
        "collection:task",
        "collection:shimcache",
    ):
        assert kinds.get(kind), kind
    assert all(c["status"] in ("matched", "incomplete") for c in stats["reconciliation"]), [
        c for c in stats["reconciliation"] if c["status"] not in ("matched", "incomplete")
    ][:5]
