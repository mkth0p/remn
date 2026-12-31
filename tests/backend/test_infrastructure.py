"""What an attacker's infrastructure is worth as a link between two cases (docs/attacker-memory.md)."""

from __future__ import annotations

import uuid

import pytest
from django.test import Client, override_settings
from test_api import HDR

from services.analysis import infrastructure as I
from services.store.casestore import registry
from services.store.writers import EventWriter


def one(kind: str, value: str) -> dict:
    return I.assess([{"kind": kind, "value": value}])[0]


@pytest.mark.parametrize(
    ("kind", "value", "key", "reach"),
    [
        # rented servers, VPNs, gateways and Microsoft are shared; an access network's address may be a whole site's
        ("ip", "52.95.110.1", "52.95.110.1", "shared"),
        ("ip", "185.65.135.10", "185.65.135.10", "shared"),
        ("ip", "104.16.1.1", "104.16.1.1", "shared"),
        ("ip", "40.97.1.1", "40.97.1.1", "shared"),
        ("ip", "90.0.0.1", "90.0.0.1", "limited"),
        ("ip", "::ffff:90.0.0.1", "90.0.0.1", "limited"),
        ("ip", "10.1.2.3", "10.1.2.3", "out"),
        ("ip", "not an address", "not an address", "out"),
        # the registered name is compared, not the host under it
        ("domain", "https://Login.Acct-Portal-Check.com:8443/a?u=jean", "acct-portal-check.com", "own"),
        ("domain", "cdn.pay.collector.example", "collector.example", "own"),
        ("domain", "a.b.acct-check.co.uk", "acct-check.co.uk", "own"),
        ("domain", "x.kit-7f3.workers.dev", "kit-7f3.workers.dev", "own"),
        ("domain", "workers.dev", "workers.dev", "shared"),
        ("domain", "mail.google.com", "google.com", "shared"),
        ("domain", "gmail.com", "gmail.com", "shared"),
        ("domain", "bit.ly", "bit.ly", "shared"),
        # a tenant's name would name the organisation
        ("domain", "contoso-my.sharepoint.com", "contoso-my.sharepoint.com", "out"),
        ("domain", "contoso.onmicrosoft.com", "contoso.onmicrosoft.com", "out"),
        ("domain", "srv01.contoso.local", "srv01.contoso.local", "out"),
        ("domain", "http://[bad", "", "out"),
        ("hash", "A" * 64, "a" * 64, "own"),
        ("hash", "d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427e", "out"),
        ("hash", "xyz", "xyz", "out"),
        ("app", "{4765445B-32C6-49B0-83E6-1D93765276CA}", "4765445b-32c6-49b0-83e6-1d93765276ca", "shared"),
        ("app", "7f3c2a10-1111-4222-8333-444455556666", "7f3c2a10-1111-4222-8333-444455556666", "limited"),
        ("agent", "axios/1.7.9", "axios/1.7.9", "shared"),
        ("agent", "BAV2ROPC-kit  2", "bav2ropc-kit 2", "limited"),
        ("agent", "Mozilla/5.0 (Windows NT 10.0)", "Mozilla/5.0 (Windows NT 10.0)", "out"),
    ],
)
def test_what_a_value_is_worth(kind, value, key, reach):
    got = one(kind, value)
    assert (got["key"], got["reach"]) == (key, reach), got
    assert got["why"]


def test_a_store_says_which_values_it_holds():
    key = str(uuid.uuid4())
    store = registry.get(key)
    try:
        ts = 1_790_000_000_000
        writer = EventWriter(store, 1)
        for row in (
            {"id": 1, "ts": ts, "eventId": 3, "destinationIp": "90.0.0.1", "destinationHostname": "c2.collector.example"},
            {"id": 2, "ts": ts + 5, "eventId": 22, "query": "www.collector.example"},
            {"id": 3, "ts": ts + 9, "eventId": 1, "hashes": "SHA256=" + "AB" * 32},
            {"id": 4, "ts": ts + 12, "eventId": 1, "url": "https://files.other-kit.example/x"},
            {"id": 5, "ts": ts, "eventId": 22, "query": "notcollector.example"},
        ):
            writer.add(row)
        writer.flush()
        values = [
            {"kind": "ip", "value": "90.0.0.1"},
            {"kind": "ip", "value": "90.0.0.2"},
            {"kind": "domain", "value": "collector.example"},
            {"kind": "domain", "value": "other-kit.example"},
            {"kind": "hash", "value": "ab" * 32},
        ]
        r = Client().post("/api/infrastructure/assess", {"storeKey": key, "values": values}, content_type="application/json", **HDR)
        assert r.status_code == 200, r.content
        seen = {(s["kind"], s["value"]): (s["count"], s["first"], s["last"]) for s in r.json()["seen"]}
        assert seen == {
            ("ip", "90.0.0.1"): (1, ts, ts),
            ("domain", "collector.example"): (2, ts, ts + 5),
            ("domain", "other-kit.example"): (1, ts + 12, ts + 12),
            ("hash", "ab" * 32): (1, ts + 9, ts + 9),
        }
    finally:
        registry.delete(key)


def test_the_route_refuses_what_it_cannot_read():
    c = Client()
    post = lambda body: c.post("/api/infrastructure/assess", body, content_type="application/json", **HDR)  # noqa: E731
    for body in ("[", "[]", "{}", '{"values": [1]}', '{"values": [{"kind": "user", "value": "x"}]}', '{"values": [{"kind": "ip", "value": 1}]}'):
        assert post(body).status_code == 400, body
    assert post({"values": [{"kind": "ip", "value": "1.1.1.1"}] * (I.MAX_VALUES + 1)}).status_code == 400
    assert post({"values": [], "storeKey": str(uuid.uuid4())}).status_code == 404
    with override_settings(FORENSIC_BROWSER_ONLY=True):
        assert post({"values": [], "storeKey": str(uuid.uuid4())}).status_code == 403
        assert post({"values": [{"kind": "ip", "value": "10.0.0.1"}]}).json() == {
            "values": [{"kind": "ip", "value": "10.0.0.1", "key": "10.0.0.1", "reach": "out", "why": "not an internet address"}],
            "seen": [],
        }
