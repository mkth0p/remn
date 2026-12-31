"""What would have stopped it: each control's verdict on a step rests on what the step's record states."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from services.analysis import controls as C

ROOT = Path(__file__).resolve().parents[2]
HDR = {"HTTP_X_FORENSIC_CLIENT": "1"}
T0 = 1_780_000_000_000
MIN = 60_000
ATTACKER = "203.0.113.50"
SETTINGS = {"internal_domains": ["northstar.example"]}


def step(n, minutes=0, origin="host", rule="r", **kw):
    return {
        "id": f"event:{n}", "refs": [f"event:{n}"], "ts": T0 + minutes * MIN, "tsEnd": T0 + minutes * MIN, "origin": origin, "host": None, "ip": None,
        "phase": "execution", "session": None, "process": None, "hops": [], "accounts": ["id:alice"], "routine": False,
        "tie": {"kind": "flag", "confidence": "strong"}, "findings": [{"ruleId": rule, "title": rule, "severity": "high", "key": f"{rule}|{n}"}], **kw,
    }  # fmt: skip


def run(steps, rows, attack=(), tags=(), lineage=None, settings=SETTINGS):
    story = {"steps": steps, "lineage": lineage or {}, "attackerAddresses": [ATTACKER]}
    return C.replay(story, [{"ruleId": "r", "attack": list(attack), "tags": list(tags)}], {f"event:{k}": v for k, v in rows.items()}, settings)


def said(res, control, n=1):
    return next(((v["effect"], v["why"]) for v in res["verdicts"] if v["control"] == control and v["step"] == f"event:{n}"), None)


def sign_in(**data):
    return {
        "provider": "Microsoft Entra ID Sign-in",
        "operation": "SignIn",
        "status": "0",
        "user": "alice@northstar.example",
        "ipAddress": ATTACKER,
        "data": data,
    }


def one_sign_in(rule="r", tags=(), **data):
    story = {"steps": [step(1, origin="cloud", ip=ATTACKER, rule=rule)], "attackerAddresses": [ATTACKER]}
    return C.replay(story, [{"ruleId": rule, "tags": list(tags)}], {"event:1": sign_in(**data)}, SETTINGS)


def test_a_second_factor_stops_only_a_sign_in_that_needed_one():
    single = one_sign_in(authenticationRequirement="singleFactorAuthentication", isCompliant=False)
    assert said(single, "mfa") == ("stops", "mfa-single")
    assert said(single, "mfa-strong") == ("stops", "mfa-single")
    assert said(single, "managed-device") == ("stops", "device-unmanaged")
    met = one_sign_in(authenticationRequirement="multiFactorAuthentication")
    assert said(met, "mfa") == ("no", "mfa-met")
    assert said(met, "mfa-strong") == ("may", "strong-met")
    # what the record does not state is never read as stopped
    unknown = one_sign_in()
    assert said(unknown, "mfa") == ("may", "mfa-unknown")
    assert said(unknown, "managed-device") == ("may", "device-unknown")
    assert said(one_sign_in(clientAppUsed="IMAP"), "mfa") == ("may", "mfa-legacy")
    assert said(one_sign_in(clientAppUsed="IMAP"), "no-legacy-auth") == ("stops", "legacy")


@pytest.mark.parametrize(
    ("how", "strong", "device"),
    [("aitm", ("stops", "strong-aitm"), ("may", "device-unknown")), ("replay", ("no", "mfa-replay"), ("may", "device-replay")), ("device-code", ("no", "mfa-device-code"), ("may", "device-code"))],
)  # fmt: skip
def test_a_session_taken_after_the_prompt_is_not_stopped_by_a_second_factor(how, strong, device):
    # the sign-in needed one factor only: how the session was taken still decides
    res = one_sign_in(rule="session-theft", tags=["session", how], authenticationRequirement="singleFactorAuthentication")
    assert said(res, "mfa") == ("no", f"mfa-{how}")
    assert said(res, "mfa-strong") == strong
    assert said(res, "managed-device") == device
    assert said(res, "no-device-code") == (("stops", "device-code-flow") if how == "device-code" else None)


def test_the_owners_own_records_are_not_judged():
    own = {**sign_in(isCompliant=True), "ipAddress": "198.51.100.10"}
    res = run([step(1, origin="cloud", ip="198.51.100.10"), step(2, 1, origin="cloud", ip=ATTACKER)], {1: own, 2: sign_in(isCompliant=True)})
    assert [s["attack"] for s in res["steps"]] == [False, True]
    # a reply to the lure is the victim's, the lure is not
    mail = {"fromAddr": "alice@northstar.example", "to": [{"domain": "lure.example"}], "auth": {"dmarc": "pass"}}
    chain = {"origin": "mail", "findings": [], "tie": {"kind": "chain", "confidence": "strong"}}
    res = run([step(1, **chain), step(2, 1, **chain)], {1: {**mail, "fromAddr": "x@lure.example", "to": [{"domain": "northstar.example"}]}, 2: mail})
    assert [s["attack"] for s in res["steps"]] == [True, False]


def test_only_the_attachment_ties_a_step_surely_to_the_message():
    def chained(n, basis, kind="chain"):
        return step(n, n, host="ws-1", tie={"kind": kind, "confidence": "strong", "basis": basis})

    reply = step(5, 5, origin="mail", tie={"kind": "chain", "confidence": "strong"}, findings=[])
    lure = {"fromAddr": "x@lure.example", "to": [{"domain": "northstar.example"}]}
    steps = [
        step(1, origin="mail"),
        chained(2, "a step of the phishing chain: mail attachment a.pdf.exe"),
        chained(3, "the record names them; also a step of the phishing chain: mail URL domain lure.example", "flag"),
        reply,
    ]
    story = {"subject": {"kind": "person", "label": "alice@northstar.example"}, "steps": steps}
    rows = {"event:1": lure, "event:5": {"fromAddr": "alice@northstar.example", "to": [{"domain": "lure.example"}]}}
    # the case's own domains are not set: the person's own domain tells their reply apart
    res = C.replay(story, [], rows, {})
    assert [s["attack"] for s in res["steps"]] == [True, True, True, False]
    assert [(n["to"], n["kind"], n["sure"]) for n in res["needs"]] == [("event:2", "mail", True), ("event:3", "mail", False)]


def test_mail_controls_read_the_message():
    mail = {
        "fromAddr": "ceo@northstar.example",
        "to": [{"domain": "northstar.example"}],
        "auth": {"dmarc": "fail"},
        "attachments": [{"ext": "iso"}, {"ext": "docm", "category": "office_macro"}],
    }
    res = run([step(1, origin="mail")], {1: mail})
    assert said(res, "dmarc") == ("stops", "dmarc-fail")
    assert said(res, "attachment-types") == ("stops", "type-refused")
    assert said(res, "office") == ("stops", "macro-mail")
    assert said(res, "mail-filter") == ("may", "filter")
    res = run([step(1, origin="mail")], {1: {**mail, "auth": {"dmarc": "pass"}, "attachments": [{"ext": "pdf"}]}})
    assert said(res, "dmarc") == ("no", "dmarc-pass")
    assert said(res, "attachment-types") == ("no", "type-usual")
    assert said(res, "office") is None


@pytest.mark.parametrize(
    ("to", "verdict"),
    [("smtp:drop@evil.example", ("stops", "forward-out")), ("bob@paris.northstar.example", ("no", "forward-in")), ("Bob Martin", ("may", "forward-unknown"))],
)
def test_forwarding_is_stopped_only_when_it_leaves(to, verdict):
    row = {"operation": "Set-Mailbox", "user": "alice@northstar.example", "data": {"ForwardingSmtpAddress": to}}
    assert said(run([step(1, origin="cloud", ip=ATTACKER)], {1: row}), "no-forwarding") == verdict


def _ran(image, parent="C:\\Windows\\explorer.exe", **kw):
    return {"eventId": 4688, "processName": image, "parentProcessName": parent, **kw}


def test_programs_are_judged_by_where_they_ran_from_and_what_started_them():
    def of(image, parent="C:\\Windows\\explorer.exe"):
        return run([step(1)], {1: _ran(image, parent)})

    assert said(of("C:\\Users\\alice\\a.exe"), "allow-list") == ("stops", "allow-path")
    assert said(of("C:\\Windows\\Temp\\a.exe"), "allow-list") == ("stops", "allow-path")
    assert said(of("C:\\Windows\\System32\\whoami.exe"), "allow-list") == ("no", "allow-trusted")
    assert said(of("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"), "allow-list") == ("may", "allow-script")
    assert said(of("C:\\Windows\\System32\\cmd.exe", "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"), "office") == ("stops", "office-child")
    assert said(of("C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\PSEXESVC.exe"), "remote-exec") == ("stops", "remote-child")


def test_host_controls():
    assert said(run([step(1)], {1: {"eventId": 10}}, ["T1003.001"]), "lsass") == ("stops", "lsass-read")
    assert said(run([step(1)], {1: {"eventId": 4688}}, ["attack.t1003.001"]), "lsass") == ("may", "lsass")
    off = {"eventId": 4104, "scriptBlockText": "Set-MpPreference -DisableRealtimeMonitoring $true"}
    assert said(run([step(1)], {1: off}, ["T1685"]), "tamper") == ("stops", "defender-off")
    excluded = {"eventId": 4104, "scriptBlockText": "Add-MpPreference -ExclusionPath C:\\"}
    assert said(run([step(1)], {1: excluded}, ["T1685"]), "tamper") == ("may", "defender-changed")
    assert said(run([step(1)], {1: {"eventId": 1102}}), "no-local-admin") == ("may", "needs-admin")


def _logon(host, kind=3, ip="10.0.0.5", domain=None, user="admin"):
    return {
        "eventId": 4624,
        "logonType": kind,
        "ipAddress": ip,
        "computer": f"{host}.northstar.example",
        "targetUser": user,
        "targetDomain": domain or host.upper(),
    }


def test_a_local_password_used_on_several_hosts_is_what_laps_ends():
    two = run([step(1, host="ws-1"), step(2, 1, host="ws-2")], {1: _logon("ws-1"), 2: _logon("ws-2")})
    assert said(two, "laps", 2) == ("stops", "local-reused")
    assert said(run([step(1, host="ws-1")], {1: _logon("ws-1")}), "laps") == ("may", "local-once")
    assert said(run([step(1, host="ws-1")], {1: _logon("ws-1", domain="NORTHSTAR")}), "laps") is None


def test_remote_access_from_the_internet():
    res = run([step(1, host="ws-1", ip=ATTACKER)], {1: _logon("ws-1", 10, ATTACKER, "NORTHSTAR")})
    assert said(res, "not-exposed") == ("stops", "exposed-rdp")
    assert said(res, "mfa") == ("may", "mfa-remote")
    assert said(run([step(1, host="ws-1")], {1: _logon("ws-1", 10, "10.0.0.9", "NORTHSTAR")}), "not-exposed") is None


def test_a_named_vulnerability_is_a_fix_of_its_own_that_waits_for_its_date():
    st = step(1)
    st["findings"][0]["title"] = "Exploit request answered with 200 (CVE-2026-142748)"
    res = run([st], {1: {}}, ["T1190"], ["cve.2021-1675"])
    fixes = [v for v in res["verdicts"] if v["control"].startswith("patch")]
    assert [(v["control"], v["effect"], v["dated"]) for v in fixes] == [("patch:CVE-2021-1675", "may", True), ("patch:CVE-2026-142748", "may", True)]
    assert {c["id"] for c in res["controls"] if c.get("cve")} == {"patch:CVE-2021-1675", "patch:CVE-2026-142748"}
    assert said(run([step(1)], {1: {}}, ["T1190"]), "patch") == ("may", "patch-unnamed")


def test_a_folded_step_is_as_sure_as_all_its_records():
    st = {**step(1, origin="cloud", ip=ATTACKER), "refs": ["event:1", "event:2"]}
    single, met = sign_in(authenticationRequirement="singleFactorAuthentication"), sign_in(authenticationRequirement="multiFactorAuthentication")
    assert said(run([st], {1: single, 2: single}), "mfa") == ("stops", "mfa-single")
    assert said(run([st], {1: single, 2: met}), "mfa") == ("may", "some-records")
    assert said(run([st], {1: single}), "mfa") == ("may", "unread-records")


def test_a_refused_sign_in_is_not_counted_and_the_guesses_before_a_sign_in_are():
    refused = {**sign_in(), "status": "50126"}
    steps = [{**step(1, origin="cloud", ip=ATTACKER), "refs": ["event:1", *(f"event:{n}" for n in range(3, 8))]}, step(2, 5, origin="cloud", ip=ATTACKER)]
    res = run(steps, {1: refused, 2: sign_in(), **{n: refused for n in range(3, 8)}})
    assert res["steps"][0]["failed"] and not [v for v in res["verdicts"] if v["step"] == "event:1"]
    assert res["stats"]["attack"] == 1
    assert said(res, "lockout", 2) == ("may", "guessed")


def test_what_a_step_needed():
    lineage = {
        "sessions": [{"id": "s1", "host": "ws-1", "account": "NORTHSTAR\\alice", "start": T0, "end": None, "logonRef": "event:1"}],
        "processes": [{"id": "p1", "refs": ["event:2"], "parent": None}, {"id": "p2", "refs": ["event:3"], "parent": "p1"}],
        "hops": [{"id": "h1", "from": {"host": "ws-1"}, "to": "srv-1", "account": "alice", "ts": T0 + 4 * MIN, "confidence": "strong", "kind": "admin-share"}],
    }
    steps = [
        step(1, host="ws-1", session="s1", ip=ATTACKER),
        step(2, 1, host="ws-1", session="s1", process="p1"),
        step(3, 2, host="ws-1", process="p2"),
        step(4, 4, host="srv-1", hops=["h1"]),
        step(5, 5, host="srv-1", hops=["h1"]),
        step(6, 6, host="ws-1"),
        step(7, 7, host="ws-9"),
    ]
    res = run(steps, {1: _logon("ws-1", 10, ATTACKER, "NORTHSTAR")}, lineage=lineage)
    got = {(n["from"][6:], n["to"][6:], n["kind"], n["all"], n["sure"]) for n in res["needs"]}
    assert got == {
        ("1", "2", "session", True, True),
        ("2", "3", "process", True, True),
        ("1", "4", "source", True, True),
        ("4", "5", "hop", True, True),
        # the host and the hour only: it may fall, it is not said to
        ("1", "6", "presence", True, False),
    }
    assert said(res, "segment", 4) == ("may", "segment")


def test_the_ways_in_from_an_address_are_alternatives_and_a_logon_opens_no_mailbox():
    steps = [
        step(1, origin="cloud", ip=ATTACKER),
        step(2, 1, origin="cloud", ip=ATTACKER),
        step(3, 2, host="ws-1", ip=ATTACKER),
        step(4, 3, origin="cloud", ip=ATTACKER, accounts=["id:alice"]),
        step(5, 4, origin="cloud", ip=ATTACKER, accounts=["id:bob"]),
    ]
    read = {"operation": "MailItemsAccessed", "provider": "Microsoft 365 Unified Audit Log"}
    res = run(steps, {1: sign_in(), 2: sign_in(), 3: _logon("ws-1", 10, ATTACKER, "NORTHSTAR"), 4: read, 5: read})
    got = [(n["from"][6:], n["to"][6:], n["all"], n["sure"]) for n in res["needs"]]
    assert got == [("1", "4", False, True), ("2", "4", False, True), ("1", "5", False, False), ("2", "5", False, False)]


def test_hostile_input_is_read_as_nothing():
    story = {"steps": [None, {"id": "x", "ts": "?", "findings": "no", "hops": [1], "tie": 3, "refs": None}, step(1)], "lineage": {"hops": [{"id": "h"}, 4]}}
    row = {"logonType": "ten", "eventId": [], "data": "x", "attachments": [1], "auth": 4, "to": "a"}
    assert C.replay(story, [], {"event:1": row, "event:2": 4}, {"internal_domains": "x"})["stats"]["steps"] == 2


def test_the_page_posts_what_the_controls_read():
    ts = (ROOT / "frontend" / "src" / "data" / "controls" / "load.ts").read_text(encoding="utf-8")
    for name, fields in (("CONTROL_ROW_FIELDS", C.ROW_FIELDS), ("CONTROL_DATA_KEYS", C.DATA_KEYS)):
        block = re.search(rf"{name} = \[(.*?)\] as const", ts, re.S)
        assert block and tuple(re.findall(r"'([^']+)'", block.group(1))) == fields


def test_every_control_is_read_and_named_once():
    assert [c["id"] for c in C.CONTROLS] == list(C._READ)


def test_the_route(client):
    body = {"story": {"steps": [step(1, origin="cloud", ip=ATTACKER)], "attackerAddresses": [ATTACKER]}, "rows": {"event:1": sign_in()}}
    r = client.post("/api/controls/replay", json.dumps(body), content_type="application/json", **HDR)
    assert r.status_code == 200 and said(r.json(), "mfa") == ("may", "mfa-unknown")
    for bad in ("[]", "{", '{"story": []}', '{"story": {}, "findings": [1]}', '{"story": {}, "rows": []}'):
        assert client.post("/api/controls/replay", bad, content_type="application/json", **HDR).status_code == 400
