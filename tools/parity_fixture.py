"""Engine parity fixture: the same rows through the SQL engine, recorded for the browser engine test.

The browser engine (rules/engine.ts) exists so that confidential evidence can be analysed without a
row ever reaching the server; the SQL engine (services/store/rules.py) exists for GB-scale cases.
Both must produce the same findings for the same rules and rows. This script builds a small mixed
scenario (Windows events, M365 rows, mails), runs every bundled rule on the DuckDB engine and writes
the rows and the resulting findings (key, severity, count, escalation) to tests/fixtures/parity/.
frontend/src/rules/parity.test.ts runs the browser engine on the same rows and fails on any difference. The stacks of a few fields
over the same events (services/store/queries.stack) go to stacks.json for
frontend/src/data/stack.parity.test.ts, which stacks them in the browser store. A few rules past
their finding cap run on rows of their own, and cap.json records which findings the SQL engine kept
and what it said about the cut. A few rules read values longer than their regular expressions read
(RE_VALUE_MAX), and long.json records what the SQL engine found and how many rows it said it read in part.
A few rules take the paths a large case takes (more rows than a per-row rule keeps apart, groups
whose other entities differ from row to row, bursts), and scale.json records every field of their
findings that the detection level's folding reads, so that a server case folds as a browser case
does. The Sublime pack runs on the mails and on a few of their own (sublime.json). What the rows cover
(services/store/coverage.py), for these events and for rows of their own, goes to coverage.json for
frontend/src/data/coverage/scan.parity.test.ts.

    .venv\\Scripts\\python.exe tools\\parity_fixture.py        # rewrite the fixture after changing an engine or a rule
"""

from __future__ import annotations

import json
import os
import random
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "samples" / "synthetic"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "forensic.settings")

import make_m365  # noqa: E402
import rule_samples as RS  # noqa: E402
import web_requests  # noqa: E402
import sequence_samples  # noqa: E402
from mail_calibration import examples, message  # noqa: E402

from api.views.meta import load_rules  # noqa: E402
from services.parsers import m365  # noqa: E402
from services.parsers.mail.common import ParseContext, RawAttachment, build_row  # noqa: E402
from services.rules import packs  # noqa: E402
from services.store import queries as Q  # noqa: E402
from services.store import rules as R  # noqa: E402
from services.store.casestore import StoreRegistry  # noqa: E402
from services.store.coverage import coverage  # noqa: E402
from services.store.writers import EventWriter, MailWriter  # noqa: E402

OUT = ROOT / "tests" / "fixtures" / "parity"
# (field, filter, order): the stacks both stores must agree on
STACKS: list[tuple[str, dict[str, Any] | None, str]] = [
    ("image", None, "rare"),
    ("commandLine", None, "rare"),
    ("serviceName", None, "common"),
    ("targetUser", None, "rare"),
    ("ipAddress", {"conditions": [{"field": "eventId", "op": "in", "value": [4624, 4625]}]}, "rare"),
    ("providerEventId", None, "rare"),
    ("processName", {"text": "powershell"}, "rare"),
]
M365_EXPORTS = (
    "entra-risk-detections.graph.json",
    "entra-risky-users.graph.json",
    "entra-directory-audits.graph.json",
    "exo-messagetrace.get-messagetrace.csv",
    "exo-messagetrace.extended.csv",
)
SETTINGS: dict[str, Any] = {
    "internal_domains": ["contoso.com", "interne.fr"],
    "expected_countries": ["FR"],
    "vip_names": ["lefevre marie", "alice martin"],
    "admin_accounts": ["administrator", "adm-*"],
    "service_accounts": ["svc_backup"],
    "internal_ips": ["10.0.0.0/8", "192.168.0.0/16"],
    "brands": ["contoso"],
    "trusted_senders": [],
    "businessHours": {"start": 8, "end": 19, "tz": "Europe/Paris"},
    "weekendDays": [0, 6],
}


def events() -> list[dict[str, Any]]:
    rows = list(RS.build())
    for r in make_m365.ual_records():
        rows.append(m365.ual_row(r))
    for s in make_m365.entra_signins():
        rows.append(m365.entra_row(s))
    # ID Protection, directory audits and the message trace, as the import reads the test exports
    for name in M365_EXPORTS:
        data = (ROOT / "tests" / "fixtures" / "m365" / name).read_bytes()
        rows.extend(m365.iter_records(None, data, m365.detect_format(name, data) or "", include_raw=False))
    # an access log with the requests each rule over web logs looks for
    rows.extend(web_requests.rows("".join(hit for hit, _ in web_requests.CASES.values())))
    rows.sort(key=lambda r: r.get("ts") or 0)
    return rows


def mails() -> list[dict[str, Any]]:
    ctx = ParseContext(internal_domains=["contoso.com", "interne.fr"], brands=["contoso"], vip_names=["lefevre marie", "alice martin"])
    rows = [e["row"] for e in examples()]
    rows.append(
        message(
            "Payment update",
            "Please handle this urgent wire transfer today and keep it confidential; I am in a meeting. Thanks, Marie Lefevre",
            reply_to="Marie Lefevre <marie.lefevre.ceo@gmail.com>",
        )
    )
    lure = [
        ("From", "IT Support <it-support@contoso-secure.com>"),
        ("To", "Alice <alice@contoso.com>"),
        ("Subject", "Password expires today"),
        ("Date", "Tue, 1 Sep 2026 09:05:00 +0000"),
        ("Message-ID", "<lure-1@contoso-secure.com>"),
        ("Received", "from mail.contoso-secure.com ([203.0.113.10]) by mx.contoso.com; Tue, 1 Sep 2026 09:05:01 +0000"),
        ("Authentication-Results", "mx.contoso.com; spf=fail smtp.mailfrom=contoso-secure.com; dkim=none; dmarc=fail header.from=contoso-secure.com"),
    ]
    rows.append(
        build_row(
            lure,
            "Your password expires today. Verify your account now: https://login-contoso.evil-login.net/session",
            '<html><body><a href="https://login-contoso.evil-login.net/session">https://contoso.com/portal</a></body></html>',
            [],
            ctx,
        )
    )
    rows.append(
        build_row(
            lure[:2] + [("Subject", "Invoice attached")] + lure[3:],
            "See attached.",
            None,
            [
                RawAttachment(
                    "invoice.html", b'<html><body><form action="https://collect.evil-login.net/x"><input type="password" name="pw"></form></body></html>'
                )
            ],
            ctx,
        )
    )
    for r in rows:
        r.pop("id", None)
    return rows


# What the coverage map asks of a store (frontend/src/data/coverage/registry.ts has the real lists).
COVERAGE_REQUEST: dict[str, list[str]] = {
    "sources": ["Security", "System", "Microsoft-Windows-Sysmon/Operational"],
    "audited": ["Security", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational"],
    "operations": ["MailItemsAccessed", "Send", "UserLoggedIn"],
    "accounts": ["Quiet@contoso.com"],
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    ev_rows = events()
    ev_rows.extend(
        [
            {"artifactType": "service", "serviceName": "PSEXESVC", "serviceFile": r"C:\Users\Public\demo.exe", "recordKind": "observation"},
            {"artifactType": "process", "commandLine": "powershell.exe -enc AAAA", "recordKind": "observation"},
            {"artifactType": "connection", "image": r"C:\Windows\powershell.exe", "destinationIp": "203.0.113.10", "recordKind": "observation"},
            {"artifactType": "defender", "message": "Threat detected: synthetic", "recordKind": "observation"},
            {"artifactType": "prefetch", "processName": "POWERSHELL.EXE", "ts": 1788948000000, "recordKind": "event"},
            {"artifactType": "service", "serviceName": "Expected", "serviceFile": r"C:\Program Files\Vendor\demo.exe", "recordKind": "observation"},
            # appdata is the low rule's for an autorun and the high rule's for a service, and a temp folder under it is the high rule's
            {"artifactType": "autorun", "name": "Sync", "image": r"C:\Users\demo\AppData\Local\Sync\sync.exe", "recordKind": "observation"},
            {"artifactType": "autorun", "name": "Stage", "image": r"C:\Users\demo\AppData\Local\Temp\stage.exe", "recordKind": "observation"},
            {"artifactType": "service", "serviceName": "SyncSvc", "serviceFile": r"%APPDATA%\Sync\syncsvc.exe", "recordKind": "observation"},
            # the same programs on other hosts, spelled in other cases, for the stacks
            {"artifactType": "process", "image": r"C:\Windows\System32\svchost.exe", "computer": "WS02.contoso.com", "recordKind": "observation"},
            {"artifactType": "process", "image": r"c:\windows\system32\SVCHOST.EXE", "computer": "ws03", "recordKind": "observation"},
            {"artifactType": "process", "image": r"C:\WINDOWS\explorer.exe", "computer": "WS02", "recordKind": "observation"},
        ]
    )
    ml_rows = mails()
    bundled = [x["rule"] for x in load_rules(ROOT / "rules") if "rule" in x]
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            w = EventWriter(store, 1)
            for r in ev_rows:
                w.add(dict(r))
            w.flush()
            mw = MailWriter(store, 2)
            for r in ml_rows:
                mw.add(dict(r))
            mw.flush()
            with store.lock:
                stored_ev = store._con.execute('SELECT id, "eventId", ts FROM events ORDER BY id').fetchall()
                stored_ml = store._con.execute("SELECT id, subject FROM mails ORDER BY id").fetchall()
            res = R.run_rules(store, bundled, SETTINGS)
            covered = coverage(store, **COVERAGE_REQUEST)
            stacks = [{"field": f, "filter": flt, "order": o, "stack": Q.stack(store, flt, f, o, 500, SETTINGS)} for f, flt, o in STACKS]
        finally:
            reg.close_all()
    # the writers assign ids in insertion order starting at 1: give the browser rows the same ids
    for i, r in enumerate(ev_rows, 1):
        r["id"] = i
    for i, r in enumerate(ml_rows, 1):
        r["id"] = i
    assert [x[0] for x in stored_ev] == list(range(1, len(ev_rows) + 1)), "event ids are not sequential"
    assert [x[0] for x in stored_ml] == list(range(1, len(ml_rows) + 1)), "mail ids are not sequential"
    # severity, count and escalation too: two engines that agree on which findings exist can still
    # disagree on how bad they are
    expected: dict[str, list[dict[str, Any]]] = {}
    for f in res["findings"]:
        rated = {"key": f["key"], "severity": f["severity"], "count": f["count"], "escalation": f.get("escalation")}
        expected.setdefault(f["ruleId"], []).append(rated)
    for k in expected:
        expected[k].sort(key=lambda x: x["key"])
    (OUT / "events.json").write_text(json.dumps(ev_rows, default=str), encoding="utf-8")
    (OUT / "mails.json").write_text(json.dumps(ml_rows, default=str), encoding="utf-8")
    (OUT / "expected.json").write_text(
        json.dumps(
            {
                "settings": SETTINGS,
                "rules": sorted(r["id"] for r in bundled),
                "errors": res["errors"],
                "findings": expected,
                "diagnostics": {d["ruleId"]: d["reason"] for d in res["diagnostics"]},
            },
            indent=1,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    (OUT / "stacks.json").write_text(json.dumps({"settings": SETTINGS, "stacks": stacks}, indent=1, sort_keys=True, default=str), encoding="utf-8")
    fired = len(expected)
    print(
        f"{len(ev_rows)} events, {len(ml_rows)} mails, {len(bundled)} bundled rules: {fired} fired, {sum(len(v) for v in expected.values())} findings, {len(res['errors'])} error(s)"
    )
    for e in res["errors"]:
        print("  error", e)
    cap_case()
    long_case()
    scale_case()
    sequence_case()
    sublime_case(ml_rows)
    coverage_case(covered)


# Rules past their cap, each a different way of choosing what to keep. The rows are invented: first
# seen in an order unlike the order the cap keeps, with ties in time and a row without a time.
CAP_T0 = 1788300000000
CAP_RULES: list[dict[str, Any]] = [
    {"id": "cap-rows", "title": "log cleared", "severity": "high", "source": "events", "where": {"eventId": 1102}, "max_findings": 3},
    {
        "id": "cap-rarest",
        "title": "failures by account",
        "severity": "low",
        "source": "events",
        "where": {"eventId": 4625},
        "group_by": ["targetUser"],
        "max_findings": 2,
    },
    {
        "id": "cap-largest",
        "title": "repeated failures by account",
        "severity": "medium",
        "source": "events",
        "where": {"eventId": 4625},
        "group_by": ["targetUser"],
        "threshold": ">= 2",
        "max_findings": 2,
    },
    {
        "id": "cap-bursts",
        "title": "failure bursts by address",
        "severity": "medium",
        "source": "events",
        "where": {"eventId": 4625},
        "group_by": ["ipAddress"],
        "window": "1m",
        "threshold": ">= 2",
        "max_findings": 3,
    },
    {
        "id": "cap-collapsed",
        "title": "failed logons",
        "severity": "low",
        "source": "events",
        "where": {"eventId": 4625},
        "entities": ["targetUser"],
        "collapse_after": 3,
        "max_findings": 2,
    },
]


def cap_rows() -> list[dict[str, Any]]:
    # five log clearings, two at the same time and one without a time
    rows: list[dict[str, Any]] = [{"eventId": 1102, "computer": "WS01", "subjectUser": "operator"} for _ in range(5)]
    for r, offset in zip(rows, (50, 10, None, 10, 30), strict=True):
        if offset is not None:
            r["ts"] = CAP_T0 + offset * 1000
    # fifteen failed logons from three addresses, two bursts each; the accounts fail 1 (amy, zed), 2,
    # 3, 4 and 4 times, the smaller groups and the last address seen first
    failures = sorted((i * 20 + offset, ip) for i, ip in enumerate(("203.0.113.30", "198.51.100.20", "192.0.2.10")) for offset in (0, 10, 300, 310, 320))
    users = ["bob", "cat", "eve", "dan", "zed", "bob", "cat", "dan", "eve", "cat", "dan", "eve", "amy", "dan", "eve"]
    for (offset, ip), user in zip(failures, users, strict=True):
        rows.append({"eventId": 4625, "computer": "WS01", "ipAddress": ip, "targetUser": user, "ts": CAP_T0 + offset * 1000})
    return rows


def cap_case() -> None:
    rows = cap_rows()
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            w = EventWriter(store, 1)
            for r in rows:
                w.add(dict(r))
            w.flush()
            with store.lock:
                stored = [x[0] for x in store._con.execute("SELECT id FROM events ORDER BY id").fetchall()]
            res = R.run_rules(store, CAP_RULES, {})
        finally:
            reg.close_all()
    assert stored == list(range(1, len(rows) + 1)), "event ids are not sequential"
    for i, r in enumerate(rows, 1):
        r["id"] = i
    findings: dict[str, list[str]] = {}
    for f in res["findings"]:
        findings.setdefault(f["ruleId"], []).append(f["key"])
    cuts = {d["ruleId"]: {"detail": d["detail"], "dropped": d["dropped"]} for d in res["diagnostics"] if d["reason"] == "truncated"}
    assert not res["errors"] and set(cuts) == {r["id"] for r in CAP_RULES}, (res["errors"], cuts)
    (OUT / "cap.json").write_text(
        json.dumps(
            {"default": R.MAX_FINDINGS, "rows": rows, "rules": CAP_RULES, "findings": {k: sorted(v) for k, v in findings.items()}, "cuts": cuts},
            indent=1,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    print(f"{len(CAP_RULES)} rules past their cap: {', '.join(f'{k} left out {v["dropped"]}' for k, v in sorted(cuts.items()))}")


# Rules whose regular expressions read values longer than RE_VALUE_MAX characters, on rows of their
# own: a match past the characters read, one before them, one on the last of them, and a value as
# long in characters but longer in UTF-16 units (the browser's count of a string). A long text is
# written as pieces and how many times each repeats ({"repeat": [[piece, times], ...]}), so the
# fixture stays small; frontend/src/rules/parity.test.ts expands it the same way.
LONG_MAX = R.RE_VALUE_MAX
LONG_SPEC: list[dict[str, Any]] = [
    {"computer": "WS01", "commandLine": "cmd /c evil.bat"},
    {"computer": "WS02", "commandLine": {"repeat": [["a", LONG_MAX], [" evil", 1]]}},
    {"computer": "WS03", "commandLine": {"repeat": [["evil ", 1], ["a", LONG_MAX]]}},
    {"computer": "WS04", "commandLine": {"repeat": [["a", LONG_MAX - 5], [" evil", 1]]}},
    {"computer": "WS05", "commandLine": {"repeat": [["a", LONG_MAX - 6], ["\U0001d400", 1], [" evil", 1]]}},
]
LONG_RULES: list[dict[str, Any]] = [
    {"id": "long-re", "title": "evil", "severity": "low", "source": "events", "where": {"eventId": 4688, "commandLine|re": r"\bevil\b"}},
    {"id": "long-not-re", "title": "not evil", "severity": "low", "source": "events", "where": {"eventId": 4688, "commandLine|not_re": "evil"}},
    {"id": "long-re-cs", "title": "ends evil", "severity": "low", "source": "events", "where": {"eventId": 4688, "commandLine|re_cs": "evil$"}},
    {
        "id": "long-nested",
        "title": "evil batch or evil first",
        "severity": "low",
        "source": "events",
        "where": {"eventId": 4688, "any_of": [{"commandLine|re": r"evil\.bat"}, {"commandLine|re": "^evil"}]},
        "exclude": {"commandLine|re": "a{3}$"},
    },
    {
        "id": "long-collapsed",
        "title": "evil anywhere",
        "severity": "low",
        "source": "events",
        "where": {"eventId": 4688, "commandLine|re": "evil"},
        "entities": ["computer"],
        "collapse_after": 2,
    },
]


def expand(v: Any) -> Any:
    if isinstance(v, dict) and isinstance(v.get("repeat"), list):
        return "".join(piece * times for piece, times in v["repeat"])
    return v


def long_case() -> None:
    spec = [{"eventId": 4688, "ts": CAP_T0 + i * 1000, **r} for i, r in enumerate(LONG_SPEC)]
    rows = [{k: expand(v) for k, v in r.items()} for r in spec]
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            w = EventWriter(store, 1)
            for r in rows:
                w.add(dict(r))
            w.flush()
            with store.lock:
                stored = store._con.execute('SELECT id, "commandLine" FROM events ORDER BY id').fetchall()
            res = R.run_rules(store, LONG_RULES, {})
        finally:
            reg.close_all()
    assert [x[0] for x in stored] == list(range(1, len(rows) + 1)), "event ids are not sequential"
    assert [x[1] for x in stored] == [r["commandLine"] for r in rows], "the store cut a value"
    for i, r in enumerate(spec, 1):
        r["id"] = i
    findings: dict[str, list[str]] = {r["id"]: [] for r in LONG_RULES}
    for f in res["findings"]:
        findings[f["ruleId"]].append(f["key"])
    cuts = {d["ruleId"]: {"detail": d["detail"], "longValues": d["longValues"]} for d in res["diagnostics"] if d["reason"] == "values_cut"}
    assert not res["errors"] and set(cuts) == {r["id"] for r in LONG_RULES}, (res["errors"], cuts)
    (OUT / "long.json").write_text(
        json.dumps(
            {"max": LONG_MAX, "rows": spec, "rules": LONG_RULES, "findings": {k: sorted(v) for k, v in findings.items()}, "cuts": cuts},
            indent=1,
            sort_keys=True,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"{len(LONG_RULES)} rules on long values: {', '.join(f'{k} found {len(v)}' for k, v in sorted(findings.items()))}")


# Rules on the paths a large case takes, on rows of their own: a per-row rule matching more rows
# than COLLAPSE_AFTER with none of its own (collapsed into one finding per entity combination), a
# grouped rule whose other entities differ from row to row, and bursts. The rows are invented, with
# ties in time and rows without a time, so that the order of the rows a finding cites is tested.
SCALE_ROWS = 250
SCALE_RULES: list[dict[str, Any]] = [
    {"id": "scale-collapsed", "title": "logon", "severity": "low", "source": "events", "where": {"eventId": 4624}, "entities": ["computer", "targetUser"]},
    {
        "id": "scale-grouped",
        "title": "logons by account",
        "severity": "low",
        "source": "events",
        "where": {"eventId": 4624},
        "group_by": ["targetUser"],
        "entities": ["targetUser", "computer", "ipAddress"],
    },
    {
        "id": "scale-bursts",
        "title": "logon bursts by address",
        "severity": "medium",
        "source": "events",
        "where": {"eventId": 4624},
        "group_by": ["ipAddress"],
        "window": "30s",
        "threshold": ">= 4",
        "entities": ["ipAddress", "computer"],
    },
]
# what a finding carries that the folding of the detection level reads (frontend/src/data/detectionLevel.ts)
SCALE_FIELDS = ("key", "ruleId", "title", "severity", "count", "escalation", "ts", "tsEnd", "entities", "refs")


def scale_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for i in range(SCALE_ROWS):
        row = {
            "eventId": 4624,
            "computer": ("WS01", "ws02", "WS03")[i % 3],
            "targetUser": ("amy", "bob", "cat", "dan")[i * 7 % 4],
            "ipAddress": f"192.0.2.{i % 5 + 1}",
        }
        # two rows a second, and every fiftieth row without a time
        if i % 50 != 7:
            row["ts"] = CAP_T0 + (i // 2) * 1000
        rows.append(row)
    return rows


def scale_case() -> None:
    rows = scale_rows()
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            w = EventWriter(store, 1)
            for r in rows:
                w.add(dict(r))
            w.flush()
            with store.lock:
                stored = [x[0] for x in store._con.execute("SELECT id FROM events ORDER BY id").fetchall()]
            res = R.run_rules(store, SCALE_RULES, {})
        finally:
            reg.close_all()
    assert stored == list(range(1, len(rows) + 1)), "event ids are not sequential"
    assert SCALE_ROWS > R.COLLAPSE_AFTER and not res["errors"], res["errors"]
    for i, r in enumerate(rows, 1):
        r["id"] = i
    # in the order the engine gives them, which is the order a server case's findings are folded in
    findings: dict[str, list[dict[str, Any]]] = {r["id"]: [] for r in SCALE_RULES}
    for f in res["findings"]:
        findings[f["ruleId"]].append({k: f.get(k) for k in SCALE_FIELDS})
    (OUT / "scale.json").write_text(
        json.dumps(
            {"collapseAfter": R.COLLAPSE_AFTER, "maxRefs": R.MAX_REFS, "rows": rows, "rules": SCALE_RULES, "findings": findings},
            indent=1,
            sort_keys=True,
            default=str,
        ),
        encoding="utf-8",
    )
    print(f"{len(SCALE_RULES)} rules on the paths of a large case: {', '.join(f'{k} found {len(v)}' for k, v in sorted(findings.items()))}")


# Sequence rules on rows of their own, drawn at random with a fixed seed: many ties in time, rows that
# meet two steps, empty joining values, rows without a time, and groups that lack a step.
SEQUENCE_ROWS = 600
SEQUENCE_RULES: list[dict[str, Any]] = [
    {
        "id": "sequence-ordered",
        "sequence": {
            "by": ["computer"],
            "within": "40s",
            "steps": [
                {"name": "logon", "where": {"eventId": 4624}},
                {"name": "service", "where": {"eventId|in": [4697, 4624]}},
                {"name": "log cleared", "where": {"eventId": 1102}},
            ],
        },
        "entities": ["computer", "serviceName"],
    },
    {
        "id": "sequence-counted",
        "sequence": {
            "by": ["computer"],
            "within": "5m",
            "steps": [
                {"name": "failures", "where": {"eventId": 4625}, "count": 3, "window": "1m"},
                {"name": "logon", "link": ["ipAddress"], "within": "1m", "where": {"eventId": 4624}},
                {"name": "services", "where": {"eventId": 4697}, "count": 2, "distinct": "serviceName"},
            ],
        },
    },
    {
        "id": "sequence-linked",
        "exclude": {"targetUser": "dan"},
        "sequence": {
            "within": "1m",
            "steps": [
                {"name": "logon", "where": {"eventId": 4624}},
                {"name": "service", "link": ["targetUser=subjectUser", "computer"], "where": {"eventId": 4697}, "exclude": {"serviceName": "s1"}},
            ],
        },
        "entities": ["targetUser", "subjectUser", "ipAddress"],
        "max_findings": 5,
    },
    {
        "id": "sequence-renamed",
        "where": {"computer|in": ["WS01", "WS02"]},
        "sequence": {
            "by": ["targetUser", "computer"],
            "within": "30s",
            "steps": [
                {"name": "logon", "where": {"eventId": 4624}},
                {"name": "service", "by": ["subjectUser", "computer"], "where": {"eventId": 4697}},
            ],
        },
    },
    {
        "id": "sequence-any-order",
        "sequence": {
            "by": ["computer"],
            "within": "10s",
            "ordered": False,
            "min_steps": 3,
            "steps": [
                {"name": "log cleared", "where": {"eventId": 1102}},
                {"name": "services", "where": {"eventId": 4697}, "count": 2},
                {"name": "failure", "where": {"eventId|in": [4625, 1102]}},
                {"name": "logon", "where": {"eventId": 4624, "targetUser": "amy"}},
            ],
        },
    },
    {
        "id": "sequence-never",
        "sequence": {"by": ["computer"], "within": "1s", "steps": [{"name": "a", "where": {"eventId": 1102}}, {"name": "b", "where": {"eventId": 4720}}]},
    },
]


def sequence_rows() -> list[dict[str, Any]]:
    rng = random.Random(7)  # noqa: S311 - invented rows, the same at each run
    users = ["amy", "Bob", "bob", "cat", "dan", ""]
    rows: list[dict[str, Any]] = []
    t = 0
    for i in range(SEQUENCE_ROWS):
        t += rng.choice([0, 0, 0, 1, 1, 2, 3, 30])
        event_id = rng.choice([4624, 4624, 4625, 4625, 4625, 4697, 4697, 1102])
        row: dict[str, Any] = {
            "eventId": event_id,
            "computer": rng.choice(["WS01", "ws02", "WS03", "WS04"]),
            "ipAddress": rng.choice(["192.0.2.1", "192.0.2.2", ""]),
        }
        if event_id in (4624, 4625):
            row["targetUser"] = rng.choice(users)
        else:
            row["subjectUser"] = rng.choice(users)
        if event_id == 4697:
            row["serviceName"] = rng.choice(["s1", "s2", "S2", "s3"])
        if i % 40 != 9:
            row["ts"] = CAP_T0 + t * 1000
        rows.append(row)
    # stored in another order than their times
    rng.shuffle(rows)
    return rows


def _sequence_findings(rules: list[dict[str, Any]], rows: list[dict[str, Any]], never: str | None = None) -> dict[str, Any]:
    """What the SQL engine finds with sequence rules on rows, and what it says of `never`, the rule meant to find nothing."""
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            w = EventWriter(store, 1)
            for r in rows:
                w.add(dict(r))
            w.flush()
            with store.lock:
                stored = [x[0] for x in store._con.execute("SELECT id FROM events ORDER BY id").fetchall()]
            res = R.run_rules(store, [r for r in rules if r["id"] != never], {})
            diagnostics = [*res["diagnostics"], *(R.diagnose_zero(store, r, {}) for r in rules if r["id"] == never)]
        finally:
            reg.close_all()
    assert stored == list(range(1, len(rows) + 1)), "event ids are not sequential"
    assert not res["errors"], res["errors"]
    for i, r in enumerate(rows, 1):
        r["id"] = i
    findings: dict[str, list[dict[str, Any]]] = {r["id"]: [] for r in rules}
    for f in res["findings"]:
        findings[f["ruleId"]].append({k: f.get(k) for k in (*SCALE_FIELDS, "steps")})
    assert all(v for k, v in findings.items() if k != never), {k: len(v) for k, v in findings.items()}
    print(f"{len(rules)} sequence rules: {', '.join(f'{k} found {len(v)}' for k, v in sorted(findings.items()))}")
    return {"rows": rows, "rules": rules, "findings": findings, "details": {d["ruleId"]: d["detail"] for d in diagnostics}}


def sequence_case() -> None:
    rules = [{"title": r["id"], "severity": "high", "source": "events", **r} for r in SEQUENCE_RULES]
    shipped = [x["rule"] for x in load_rules(ROOT / "rules") if "sequence" in x.get("rule", {})]
    out = {**_sequence_findings(rules, sequence_rows(), "sequence-never"), "shipped": _sequence_findings(shipped, sequence_samples.rows())}
    (OUT / "sequence.json").write_text(json.dumps(out, indent=1, sort_keys=True, default=str), encoding="utf-8")


def coverage_rows() -> list[dict[str, Any]]:
    """A host whose process auditing is off, one whose Security log was cleared and falls silent, a Defender for
    Endpoint timeline, snapshots, rows without a time or a computer, and a tenant's records. All invented."""
    hour = 3_600_000
    t0 = 1788300000000
    sec = {"channel": "Security", "provider": "Microsoft-Windows-Security-Auditing"}
    sys_ = {"channel": "System", "provider": "Microsoft-Windows-Eventlog"}
    rows: list[dict[str, Any]] = []
    for i in range(72):
        rows.append({**sys_, "eventId": 7036, "computer": "SRV01.contoso.com", "ts": t0 + i * hour})
        # the Security log of SRV01 says nothing from hour 20 to hour 60
        if not 20 <= i < 60:
            rows.append({**sec, "eventId": 4624, "computer": "srv01.contoso.com", "targetUser": "amy", "ts": t0 + i * hour + 5})
    # process creation as Windows writes it at its own start, audited or not; and one more on the other host
    for i, name in enumerate([r"C:\Windows\System32\smss.exe", "Registry", r"C:\Windows\System32\CSRSS.exe"]):
        rows.append({**sec, "eventId": 4688, "computer": "SRV01.contoso.com", "processName": name, "ts": t0 + i})
        rows.append({**sec, "eventId": 4688, "computer": "WS02", "processName": name, "ts": t0 + i})
    rows.append(
        {**sec, "eventId": 4688, "computer": "WS02", "processName": r"C:\Windows\System32\cmd.exe", "commandLine": "cmd /c whoami", "ts": t0 + 9 * hour}
    )
    ps = {"channel": "Microsoft-Windows-PowerShell/Operational", "provider": "Microsoft-Windows-PowerShell", "eventId": 4104}
    rows.append({**ps, "computer": "WS02", "level": 3, "ts": t0 + hour})
    rows.append({**ps, "computer": "WS02", "level": 5, "ts": t0 + 2 * hour})
    rows.append({**ps, "computer": "WS02", "ts": t0 + 3 * hour})
    rows.append({**sec, "provider": "Microsoft-Windows-Eventlog", "eventId": 1102, "computer": "SRV01.contoso.com", "subjectUser": "amy", "ts": t0 + 60 * hour})
    rows.append({**sys_, "eventId": 104, "computer": "WS02", "subjectUser": "bob", "ts": t0 + 4 * hour, "data": {"Channel": "Application"}})
    rows.append(
        {
            **sec,
            "eventId": 4719,
            "computer": "WS02",
            "subjectUser": "bob",
            "ts": t0 + 10 * hour,
            "data": {"SubcategoryGuid": "0CCE922B-69AE-11D9-BED3-505054503030", "AuditPolicyChanges": "%%8448"},
        }
    )
    rows.append({**sys_, "provider": "Microsoft-Windows-Kernel-General", "eventId": 13, "computer": "WS02", "ts": t0 + 11 * hour})
    # a timeline's rows are named after the logs they read like, and are not those logs
    mde = {"channel": "Security", "provider": "Microsoft-Windows-Security-Auditing via Defender for Endpoint", "computer": "10.0.0.7"}
    rows.append({**mde, "eventId": 4624, "ts": t0 + 5 * hour})
    rows.append({**mde, "eventId": None, "category": "file created", "ts": t0 + 6 * hour})
    snap = {"recordKind": "observation", "observedAt": t0 + 80 * hour, "category": "collection:service", "artifactType": "service"}
    rows.append({**snap, "computer": "WS02", "serviceName": "One"})
    rows.append({**snap, "computer": "WS02", "serviceName": "Two", "observedAt": t0 + 81 * hour})
    rows.append({**snap, "serviceName": "Nowhere"})
    rows.append({**sec, "eventId": 4625, "ts": t0})
    cloud = {"channel": "Exchange", "category": "M365 Exchange"}
    for i in range(4):
        rows.append({**cloud, "operation": "MailItemsAccessed", "subjectUser": "Amy@contoso.com", "ts": t0 + i * 7 * hour})
    rows.append({**cloud, "operation": "New-InboxRule", "subjectUser": "amy@contoso.com", "ts": t0 + 30 * hour})
    rows.append({**cloud, "operation": "Send", "upn": "bob@contoso.com", "subjectUser": "S-1-5-21-1", "ts": t0 + 31 * hour})
    rows.append({"channel": "Entra SignIn", "category": "sign-in", "operation": "SignIn", "subjectUser": "quiet@contoso.com", "ts": t0 + 32 * hour})
    rows.append({"channel": "Entra SignIn", "category": "sign-in", "operation": "SignIn", "ts": t0 + 33 * hour})
    return rows


def coverage_case(of_events: dict[str, Any]) -> None:
    """What the rows cover, of the parity events and of rows of their own (services/store/coverage.py)."""
    rows = coverage_rows()
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            w = EventWriter(store, 1)
            for r in rows:
                w.add(dict(r))
            w.flush()
            found = coverage(store, **COVERAGE_REQUEST)
        finally:
            reg.close_all()
    for i, r in enumerate(rows, 1):
        r["id"] = i
    (OUT / "coverage.json").write_text(
        json.dumps({"request": COVERAGE_REQUEST, "rows": rows, "own": found, "events": of_events}, indent=1, sort_keys=True, default=str), encoding="utf-8"
    )
    print(
        f"coverage of {len(rows)} rows: {len(found['hosts'])} hosts, {len(found['logs'])} logs, {len(found['marks'])} marks, {len(found['accounts'])} account lines"
    )


# Mails of their own for the Sublime pack, besides the parity mails: the rules whose matching keeps
# case (an iOS mailer string, the paths and fragments of links) and the sender name the converter
# writes in a linear form, each on a mail that matches and on one that differs only in case or by
# the token that makes it match. All invented.
def _links(*urls: str) -> str:
    return "<html><body>" + " ".join(f'<a href="{u}">link</a>' for u in urls) + "</body></html>"


SUBLIME_MAILS: list[tuple[list[tuple[str, str]], str, str | None]] = [
    ([("X-Mailer", "iPhone Mail (3A101)")], "Sent from my phone.", None),
    ([("X-Mailer", "iphone mail (3A101)")], "Sent from my phone.", None),
    ([("X-Mailer", "iPad Mail (21B101)")], "Sent from my tablet.", None),
    ([("From", "Talent Team | Careers <talent@news.example.test>"), ("X-Sender", "bounce@s7.exacttarget.com")], "We are hiring.", None),
    ([("From", "Talent Team | careers <talent@news.example.test>"), ("X-Sender", "bounce@s7.exacttarget.com")], "We are hiring.", None),
    ([("From", "Talent Team Careers <talent@news.example.test>"), ("X-Sender", "bounce@s7.exacttarget.com")], "We are hiring.", None),
    ([], "Open the file.", _links("https://storage.googleapis.com/ab12-cd34-20260901-0f9e/doc.html", "https://files.example.test/page.html#x-ab101010")),
    ([], "Open the file.", _links("https://storage.googleapis.com/ab12-cd34-20260901-0f9e/doc.html", "https://files.example.test/page.html#x-AB101010")),
    ([], "Open the file.", _links("https://files.example.test/view.html#a.html/?0a.1b.2c.3d.4e.5f.6a.7b.8c.9d.0e.1f.2a.x")),
    ([], "Open the file.", _links("https://files.example.test/view.html#a.html/?0A.1B.2C.3D.4E.5F.6A.7B.8C.9D.0E.1F.2A.x")),
]


def sublime_mails() -> list[dict[str, Any]]:
    ctx = ParseContext(internal_domains=["contoso.com", "interne.fr"], brands=["contoso"], vip_names=["lefevre marie", "alice martin"])
    base = [
        ("From", "Notifications <notify@news.example.test>"),
        ("To", "Alice <alice@contoso.com>"),
        ("Subject", "Update"),
        ("Date", "Wed, 2 Sep 2026 10:00:00 +0000"),
        ("Received", "from mta.news.example.test ([198.51.100.40]) by mx.contoso.com; Wed, 2 Sep 2026 10:00:01 +0000"),
    ]
    rows = []
    for i, (headers, text, html) in enumerate(SUBLIME_MAILS):
        names = {k for k, _ in headers}
        own = [(k, v) for k, v in base if k not in names] + headers + [("Message-ID", f"<sublime-{i}@news.example.test>")]
        row = build_row(own, text, html, [], ctx)
        row.pop("id", None)
        rows.append(row)
    return rows


def sublime_case(ml_rows: list[dict[str, Any]]) -> None:
    pack = [r["rule"] for r in packs.load_pack("sublime")["rules"] if "rule" in r]
    extra = sublime_mails()
    rows = [dict(r) for r in ml_rows] + extra
    with tempfile.TemporaryDirectory() as tmp:
        reg = StoreRegistry()
        reg.configure(Path(tmp) / "cases")
        store = reg.get(str(uuid.uuid4()))
        try:
            mw = MailWriter(store, 2)
            for r in rows:
                r.pop("id", None)
                mw.add(dict(r))
            mw.flush()
            with store.lock:
                stored = [x[0] for x in store._con.execute("SELECT id FROM mails ORDER BY id").fetchall()]
            res = R.run_rules(store, pack, SETTINGS)
        finally:
            reg.close_all()
    assert stored == list(range(1, len(rows) + 1)), "mail ids are not sequential"
    for i, r in enumerate(extra, len(ml_rows) + 1):
        r["id"] = i
    findings: dict[str, list[dict[str, Any]]] = {}
    for f in res["findings"]:
        findings.setdefault(f["ruleId"], []).append({"key": f["key"], "severity": f["severity"], "count": f["count"], "escalation": f.get("escalation")})
    for v in findings.values():
        v.sort(key=lambda f: f["key"])
    (OUT / "sublime.json").write_text(
        json.dumps(
            {"rules": sorted(r["id"] for r in pack), "rows": extra, "errors": res["errors"], "findings": findings},
            indent=1,
            sort_keys=True,
            default=str,
        ),
        encoding="utf-8",
    )
    print(f"the Sublime pack, {len(pack)} rules on {len(rows)} mails: {len(findings)} fired, {sum(len(v) for v in findings.values())} findings")


if __name__ == "__main__":
    main()
