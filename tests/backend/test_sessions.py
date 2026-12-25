"""Microsoft 365 sessions: records linked by session, token, request and correlation id, and what makes
one the owner's or an attacker's. The tenants are synthetic (samples/synthetic/make_sessions.py); the
hand-made cases below each hold one thing the reading rests on."""

from __future__ import annotations

import base64
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import make_sessions as M
import pytest
from django.test import Client

from services.analysis import sessions as S
from services.parsers import m365
from services.reference import ip_networks
from services.store.casestore import registry

HDR = {"HTTP_X_FORENSIC_CLIENT": "1"}
ALICE = "alice@contoso.com"
T0 = datetime(2026, 9, 14, 9, 0, tzinfo=UTC)
HOME = M.Net("198.51.100.7", 12322, "FR")
CARRIER = M.Net("198.51.100.90", 51207, "FR")
RENTED = M.Net("203.0.113.9", 14061, "US")
RENTED2 = M.Net("203.0.113.77", 53667, "NL")
ABROAD = M.Net("192.0.2.4", 3352, "ES")
PC = M.Client("Windows10", "Edge 139.0.0", M.EDGE)
MAC = M.Client("MacOs", "Chrome 139.0.0", M.CHROME_MAC)
LINUX = M.Client("Linux", "Chrome 138.0.0", M.CHROME_LINUX)
IPHONE = M.Client("Ios 18.5", "Mobile Safari 18.5", M.IPHONE)


def bench(linked: str = "full", history: int = 10) -> M.Tenant:
    """A tenant of one account that worked from home for ten days."""
    t = M.Tenant(users=0, linked=linked)
    for d in range(history, 0, -1):
        t.signin(T0 - timedelta(days=d), ALICE, HOME, PC, t.gid("session"))
    return t


def read(t: M.Tenant, **settings) -> dict:
    return S.build_sessions(t.rows(), settings)


def only(result: dict) -> dict:
    assert len(result["sessions"]) == 1, [(s["verdict"], s["places"]) for s in result["sessions"]]
    return result["sessions"][0]


def codes(session: dict) -> set[str]:
    return {r["code"] for p in session["places"] for r in p["reasons"]}


def step(session: dict, operation: str) -> dict:
    return next(s for s in session["steps"] if s["operation"] == operation)


# -- identifiers ------------------------------------------------------------
def test_a_token_id_is_its_request_id_in_base64url():
    # the example Microsoft's documentation of the sign-in log gives an id of
    rid = "66ea54eb-6301-4ee5-be62-ff5a759b0100"
    token = base64.urlsafe_b64encode(uuid.UUID(rid).bytes_le).decode().rstrip("=")
    assert len(token) == 22
    assert S.token_request(token) == rid
    assert S.token_request("not-a-token") is None
    assert S.token_request("A" * 22) is None  # the null id
    assert S.token_request("é" * 22) is None


def test_a_null_or_malformed_session_id_links_nothing():
    assert S.guid("00000000-0000-0000-0000-000000000000") is None
    assert S.guid("{66EA54EB-6301-4EE5-BE62-FF5A759B0100}") == "66ea54eb-6301-4ee5-be62-ff5a759b0100"
    assert S.guid("66ea54eb63014ee5be62ff5a759b0100") == "66ea54eb-6301-4ee5-be62-ff5a759b0100"
    assert S.guid("session-1") is None


def test_every_step_names_the_identifier_it_rests_on_and_the_record_it_leads_to():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    token = t.signin(T0 + timedelta(hours=1), ALICE, RENTED, LINUX, sid, "x", interactive=False)
    t.audit(T0 + timedelta(hours=2), ALICE, RENTED, "MailItemsAccessed", "Exchange", "x", sid, token)
    # SharePoint wrote the token's id and not the session's
    t.audit(T0 + timedelta(hours=3), ALICE, RENTED, "FileDownloaded", "SharePoint", "x", AppAccessContext={"UniqueTokenId": token})
    rows = t.rows()
    by_id = {r["id"]: r for r in rows}
    s = only(S.build_sessions(rows))
    assert (s["verdict"], s["how"], s["sessionId"]) == ("attacker", "replay", sid)
    for st in s["steps"]:
        link = st["link"]
        assert link["on"] in S.LINK_STRENGTH and link["value"]
        name = link["field"].removeprefix("data.")
        assert str(by_id[st["rows"][0]]["data"].get(name, by_id[st["rows"][0]].get(name))) == link["value"]
        if link["to"] is not None:
            assert link["toField"].removeprefix("data.") in by_id[link["to"]]["data"]
    mail, files = step(s, "MailItemsAccessed")["link"], step(s, "FileDownloaded")["link"]
    assert (mail["on"], mail["field"]) == ("session", "data.AppAccessContext.AADSessionId")
    assert (files["on"], files["field"], files["value"]) == ("token", "data.AppAccessContext.UniqueTokenId", token)
    assert sum(st["link"]["to"] is None for st in s["steps"]) == 1  # the record the session starts from


def test_a_graph_sign_in_without_a_session_id_joins_by_the_request_the_audit_log_names():
    t = bench("v1")
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    t.signin(T0 + timedelta(hours=1), ALICE, RENTED, LINUX, sid, "x")
    s = only(read(t))
    assert (s["verdict"], s["sessionId"]) == ("attacker", sid)
    link = step(s, "SignIn")["link"]
    assert (link["on"], link["field"], link["toField"]) == ("request", "data.id", "data.IntraSystemId")


def test_a_correlation_id_two_sessions_share_links_to_neither():
    t = bench()
    a, b = t.gid("session"), t.gid("session")
    t.signin(T0, ALICE, HOME, PC, a, correlationId="7d0c1f7e-6a53-4c55-9a5e-2a0f8f3e9d11")
    t.signin(T0, ALICE, HOME, PC, b, correlationId="7d0c1f7e-6a53-4c55-9a5e-2a0f8f3e9d11")
    row = {"id": 999, "ts": int(T0.timestamp() * 1000), "provider": m365.RISK_PROVIDER, "operation": "RiskDetection", "user": ALICE, "ipAddress": HOME.ip}
    row["data"] = {"correlationId": "7d0c1f7e-6a53-4c55-9a5e-2a0f8f3e9d11", "riskEventType": "anomalousToken"}
    case = S._Case([*t.rows(), row], {})
    assert [r.id for r in case.loose] == [999]


def test_a_case_imported_before_the_device_properties_were_named_still_links():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    rows = [r for r in t.rows() if r["provider"] == m365.UAL_PROVIDER]
    for r in rows:
        r["data"] = {k: v for k, v in r["data"].items() if not k.startswith("DeviceProperties.")}
    assert sid in S._Case(rows, {}).sessions


# -- the owner's ------------------------------------------------------------
@pytest.mark.parametrize("client", [PC, IPHONE])
def test_wifi_then_the_carrier_is_the_owner(client):
    t = bench()
    sid = t.gid("session")
    for m in range(6):
        t.signin(T0 + timedelta(minutes=9 * m), ALICE, CARRIER if m % 2 else HOME, client, sid, interactive=m == 0)
    assert read(t)["sessions"] == []


def test_a_trip_and_a_rule_of_ones_own_are_the_owner():
    t = bench()
    sid = t.gid("session")
    token = t.signin(T0, ALICE, ABROAD, PC, sid)
    t.audit(T0 + timedelta(hours=1), ALICE, ABROAD, "New-InboxRule", "Exchange", "", sid, token, Parameters=[{"Name": "MoveToFolder", "Value": "Archive"}])
    assert read(t)["sessions"] == []


def test_a_vpn_turned_off_is_the_owner():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, RENTED, PC, sid)
    t.signin(T0 + timedelta(minutes=30), ALICE, HOME, PC, sid, interactive=False)
    assert all(s["verdict"] != "attacker" for s in read(t)["sessions"])


def test_an_ipad_asking_for_desktop_pages_is_one_device():
    assert not S.other_os("ios", "macos")
    assert not S.other_os("android", "linux")
    assert not S.other_os("", "linux")
    assert S.other_os("windows", "macos")


def test_microsofts_own_addresses_in_the_audit_log_are_no_place():
    t = bench()
    sid = t.gid("session")
    token = t.signin(T0, ALICE, HOME, PC, sid)
    t.read_mail(T0 + timedelta(minutes=5), ALICE, M.Net("52.97.1.1", 8075, "US"), sid, token, 3)
    result = read(t)
    assert result["sessions"] == []
    assert next(q for q in result["quiet"] if q["sessionId"] == sid)["service"] == 3


def test_an_address_the_settings_call_internal_is_usual():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    t.signin(T0 + timedelta(hours=1), ALICE, RENTED, PC, sid, interactive=False)
    t.hide(T0 + timedelta(hours=2), ALICE, RENTED, sid, "", "")
    assert only(read(t))["verdict"] == "attacker"
    assert read(t, internal_ips=["203.0.113.0/24"])["sessions"] == []


# -- someone else's ---------------------------------------------------------
def test_a_relayed_sign_in_is_followed_to_the_operator():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, RENTED, PC, sid, "x", app=M.OFFICE_HOME)
    token = t.signin(T0 + timedelta(minutes=12), ALICE, RENTED2, MAC, sid, "x", interactive=False)
    t.hide(T0 + timedelta(minutes=40), ALICE, RENTED2, sid, token, "x")
    s = only(read(t))
    assert (s["verdict"], s["how"], s["certainty"]) == ("attacker", "aitm", "high")
    assert [p["role"] for p in s["places"]] == ["relay", "attacker"]
    assert {"relayed", "other-system", "actions"} <= codes(s)
    assert s["since"] == int(T0.timestamp() * 1000)
    assert s["acts"]["hiding-rule"] == 1


def test_a_stolen_cookie_leaves_the_owners_part_to_the_owner():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    token = t.signin(T0 + timedelta(hours=1), ALICE, RENTED, LINUX, sid, "x", interactive=False)
    t.read_mail(T0 + timedelta(hours=1, minutes=5), ALICE, RENTED, sid, token, 4, "x")
    own = t.read_mail(T0 + timedelta(hours=2), ALICE, HOME, sid, "", 2)
    assert own is None
    rows, labels = t.rows(), t.labels()
    s = only(S.build_sessions(rows))
    assert [p["role"] for p in s["places"]] == ["owner", "attacker"]
    assert set(s["rowIds"]) == {i for i, a in labels.items() if a}
    assert s["since"] == int((T0 + timedelta(hours=1)).timestamp() * 1000)


def test_the_network_alone_makes_no_attacker():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    t.signin(T0 + timedelta(minutes=40), ALICE, RENTED, PC, sid, interactive=False)
    assert only(read(t))["verdict"] == "suspect"


def test_entras_own_token_detection_reaches_its_session_by_the_request():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, RENTED, PC, sid)
    rid = t.signins[-1]["id"]
    risk = m365.risk_detection_row(
        {
            "id": "a" * 64,
            "requestId": rid,
            "riskEventType": "attackerinTheMiddle",
            "riskLevel": "high",
            "riskState": "atRisk",
            "activityDateTime": "2026-09-14T09:00:00Z",
            "userPrincipalName": ALICE,
            "ipAddress": RENTED.ip,
        }
    )
    s = only(S.build_sessions([*t.rows(), {**risk, "id": 500}]))
    assert (s["verdict"], s["how"]) == ("attacker", "aitm")
    link = step(s, "RiskDetection")["link"]
    assert (link["on"], link["field"], link["value"]) == ("request", "data.requestId", rid)


def test_what_a_session_set_up_is_followed_by_its_own_id():
    t = bench()
    sid, app = t.gid("session"), "5b0f6d62-1c1f-4c7e-9a33-0d7c9b1a2e44"
    device = "0d0b8a34-7e9e-4f3f-8f0c-6a0c1d2e3f40"
    t.signin(T0, ALICE, HOME, PC, sid)
    token = t.signin(T0 + timedelta(hours=1), ALICE, RENTED, LINUX, sid, "x", interactive=False)
    at = T0 + timedelta(hours=1, minutes=5)
    t.audit(
        at,
        ALICE,
        RENTED,
        "Consent to application.",
        "AzureActiveDirectory",
        "x",
        sid,
        token,
        Target=[{"ID": app, "Type": 2}, {"ID": "00000003-0000-0000-c000-000000000000", "Type": 2}],
    )
    t.audit(at, ALICE, RENTED, "Add registered owner to device.", "AzureActiveDirectory", "x", sid, token, Target=[{"ID": device, "Type": 2}])
    t.read_mail(T0 + timedelta(days=2), ALICE, M.Net("192.0.2.200", 16509, "US"), "", "", 3, "x", ClientAppId=app)
    t.read_mail(T0 + timedelta(days=2), ALICE, HOME, "", "", 3, "", ClientAppId="00000003-0000-0000-c000-000000000000")
    again = t.gid("session")
    t.signin(T0 + timedelta(days=6), ALICE, ABROAD, M.Client("Windows10", "Edge 139.0.0", M.EDGE, device), again, "x")
    rows, labels = t.rows(), t.labels()
    result = S.build_sessions(rows)
    first, second = result["sessions"]
    assert (first["how"], first["followed"], second["how"]) == ("replay", 3, "device")
    link = next(st for st in first["steps"] if st["link"]["on"] == "app")["link"]
    assert (link["value"], link["field"]) == (app, "data.ClientAppId")
    consent = next(r["id"] for r in rows if r["operation"] == "Consent to application.")
    registered = next(r["id"] for r in rows if r["operation"] == "Add registered owner to device.")
    assert link["to"] == consent
    assert next(st for st in second["steps"] if st["link"]["on"] == "device")["link"]["to"] == registered
    assert {i for s in result["sessions"] for i in s["rowIds"]} == {i for i, a in labels.items() if a}


def test_without_any_identifier_the_link_is_the_address_and_says_so():
    t = bench("none")
    t.signin(T0, ALICE, RENTED, M.Client("", "", "axios/1.15.2"), "", "x")
    t.hide(T0 + timedelta(minutes=20), ALICE, RENTED, "", "", "x")
    result = read(t)
    s = only(result)
    assert (s["verdict"], s["certainty"], s["sessionId"]) == ("attacker", "medium", None)
    assert {st["link"]["on"] for st in s["steps"]} == {"address"}
    assert {st["link"]["strength"] for st in s["steps"]} == {"weak"}
    assert any("session id" in x for x in result["limits"])


def test_an_attackers_second_visit_is_not_made_usual_by_the_first():
    t = bench()
    for d in range(5):
        sid = t.gid("session")
        t.signin(T0 + timedelta(days=d), ALICE, RENTED, M.Client("", "", "axios/1.15.2"), sid, "x", app=M.OFFICE_HOME)
    assert [s["verdict"] for s in read(t)["sessions"]] == ["attacker"] * 5


# -- whole tenants, and the other ways in ------------------------------------
@pytest.mark.parametrize("linked", ["full", "v1"])
def test_a_labelled_tenant(linked):
    t = M.tenant(seed=1, linked=linked)
    result = S.build_sessions(t.rows())
    labels = t.labels()
    found = {i for s in result["sessions"] if s["verdict"] == "attacker" for i in s["rowIds"]}
    assert not [i for i in found if not labels[i]], "a record of an owner's is called an attacker's"
    sids = {s["sessionId"] for s in result["sessions"]}
    assert set(t.truth) <= sids
    assert all(s["verdict"] != "attacker" for s in result["sessions"] if s["sessionId"] not in t.truth)


def test_a_clean_tenant_has_no_attacker():
    assert S.build_sessions(M.tenant(seed=2, attacks=False).rows())["stats"]["attacker"] == 0


def test_a_server_case_a_posted_case_and_the_engine_agree():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, RENTED, PC, sid, "x", app=M.OFFICE_HOME)
    t.signin(T0 + timedelta(minutes=12), ALICE, RENTED2, MAC, sid, "x", interactive=False)
    rows = t.rows()
    key = str(uuid.uuid4())
    store = registry.get(key)
    try:
        store.insert_rows("events", rows)
        c = Client()
        by_store = c.post("/api/sessions/build", {"storeKey": key}, content_type="application/json", **HDR).json()
        posted = c.post("/api/sessions/build", {"events": rows}, content_type="application/json", **HDR).json()
        assert by_store["sessions"] == posted["sessions"]
        assert only(posted)["how"] == "aitm"
        cut = S.sessions_for_store(store, cap=15)
        assert cut["stats"]["cut"] == len(rows) - 15 and any("were not read" in x for x in cut["limits"])
    finally:
        registry.delete(key)


def test_the_route_refuses_what_it_cannot_read():
    c = Client()
    for body in ("[", "[]", '{"events": {}}', '{"events": [1]}', '{"settings": [1]}'):
        assert c.post("/api/sessions/build", body, content_type="application/json", **HDR).status_code == 400
    assert c.post("/api/sessions/build", {"storeKey": str(uuid.uuid4())}, content_type="application/json", **HDR).status_code == 404


def test_what_the_mailbox_part_reads():
    t = bench()
    sid = t.gid("session")
    t.signin(T0, ALICE, HOME, PC, sid)
    token = t.signin(T0 + timedelta(hours=1), ALICE, RENTED, LINUX, sid, "x", interactive=False)
    (a,) = S.attacker_sessions(read(t))
    assert (a["user"], a["sessionId"], a["addresses"], a["tokens"], a["how"]) == (ALICE, sid, [RENTED.ip], [token], "replay")


def test_the_page_posts_what_the_build_reads():
    source = (Path(__file__).resolve().parents[2] / "frontend/src/data/sessions.ts").read_text(encoding="utf-8")
    for name, fields in (("SESSION_ROW_FIELDS", S.ROW_FIELDS), ("SESSION_DATA_KEYS", S.DATA_KEYS)):
        listed = re.findall(r"'([^']+)'", source.split(f"export const {name}")[1].split("] as const")[0])
        assert tuple(listed) == fields


# -- the network table ------------------------------------------------------
def test_the_network_table():
    info = ip_networks.table_info()
    assert info["licence"] == "PDDL-1.0" and info["v4"] > 300_000 and info["v6"] > 50_000
    n = ip_networks.network_of
    assert (n("8.8.8.8").asn, n("2a01:4f8::1").asn, n("::ffff:8.8.8.8").asn) == (15169, 24940, 15169)
    assert n("95.217.1.1").kind == "hosting" and n("82.64.10.3").kind == "other" and n("40.126.31.1").kind == "microsoft"
    assert n("10.0.0.1").kind == "private" and n("nonsense").kind == "unknown" and n(None).asn == 0
    # what the record itself states goes before the table
    assert n("8.8.8.8", 16276).asn == 16276


def test_the_network_table_is_what_the_tool_writes(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("build_ip_networks", Path(__file__).resolve().parents[2] / "tools" / "build_ip_networks.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    ten = int.from_bytes(bytes([20, 0, 0, 0]))
    v4 = [(ten, ten + 255, 64500, "ONE"), (ten + 256, ten + 511, 64500, "ONE"), (ten + 1024, ten + 2047, 64501, "TWO VPS  Ltd")]
    v6 = [(0x2A00 << 112, (0x2A00 << 112) + (1 << 96) - 1, 64501, "TWO VPS  Ltd")]
    import ipaddress
    import lzma

    table = ip_networks._Table(lzma.decompress(tool.build(v4, v6, "2026-01-01")))
    at = {
        a: table.asn(ipaddress.ip_address(a)) for a in ("19.255.255.255", "20.0.0.0", "20.0.1.255", "20.0.2.0", "20.0.4.0", "20.0.8.0", "2a00::1", "2a00:1::")
    }
    assert list(at.values()) == [0, 64500, 64500, 0, 64501, 0, 64501, 0]
    assert table.name_of[64501] == "TWO VPS Ltd"
    assert ip_networks.network_kind(64501, "TWO VPS Ltd") == ("hosting", "its name")
