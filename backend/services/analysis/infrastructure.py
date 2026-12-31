"""
What an attacker's address, domain, file or application is worth as a link between two cases.

Two investigations that met the same rented server or the same mail provider met a service, not an
attacker. ``assess`` says of each value whether it is its user's own or shared with strangers, and
gives a domain the name it is compared by. ``recall`` says which of the values a server case holds.
Nothing is looked up outside REMN, and nothing sent here is kept (docs/attacker-memory.md).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from services.analysis.lookalike import _extract
from services.analysis.sessions import _FIRST_PARTY, _TOOL_UA, KIT_APPS, guid
from services.analysis.urls import FILE_HOSTING, SHORTENERS
from services.common import is_public_ip
from services.reference.brand_domains import BRAND_OWNED_DOMAINS, BRAND_TLDS
from services.reference.ip_networks import GATEWAY, HOSTING, KIND_LABEL, MICROSOFT, VPN, network_of
from services.reference.lists import builtin_list
from services.rules.mql import FREE_EMAIL_PROVIDERS, FREE_SUBDOMAIN_HOSTS

KINDS = ("ip", "domain", "hash", "app", "agent")
MAX_VALUES = 5_000

# own: its user's alone, as far as REMN can tell. limited: an address that may change hands or stand
# for a whole site. shared: a service strangers use too. out: not infrastructure to remember.
OWN, LIMITED, SHARED, OUT = "own", "limited", "shared", "out"

_SHARED_NETWORKS = frozenset({HOSTING, VPN, GATEWAY, MICROSOFT})
# a name under these is an organisation's tenant: it says whose it is, and is as likely a victim's
_TENANTS = (
    "sharepoint.com",
    "onmicrosoft.com",
    "mail.protection.outlook.com",
    "service-now.com",
    "salesforce.com",
    "force.com",
    "okta.com",
    "atlassian.net",
    "zendesk.com",
    "slack.com",
    "myshopify.com",
)
# anyone can take a name under these, and it is theirs alone
_PLATFORMS = frozenset(FREE_SUBDOMAIN_HOSTS) - set(_TENANTS)
_HOST = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_HASH = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$")
_EMPTY = frozenset(
    {
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
)
# Microsoft's own applications beyond those sessions.py knows: every tenant has them
_MICROSOFT_APPS = frozenset(
    {
        "14d82eec-204b-4c2f-b7e8-296a70dab67e",
        "1950a258-227b-4e31-a9cf-717495945fc2",
        "1fec8e78-bce4-4aaf-ab1b-5451cc387264",
        "27922004-5251-4030-b22d-91ecd9a37ea4",
        "5d661950-3475-41cd-a2c3-d671a3162bc1",
        "872cd9fa-d31f-45e0-9eab-6e460a02d1f1",
        "ab9b8c07-8f02-4f72-87fa-80105867a763",
    }
)


def _under(host: str, names: Iterable[str]) -> str | None:
    """Which of these names the host is, or stands under."""
    wanted = names if isinstance(names, (set, frozenset)) else set(names)
    labels = host.split(".")
    return next((n for i in range(len(labels)) if (n := ".".join(labels[i:])) in wanted), None)


def host_of(value: str) -> str:
    """The host of a URL, or the value itself, in lower case."""
    v = value.strip().lower()
    if "://" in v or v.startswith("//"):
        try:
            v = urlsplit(v).hostname or ""
        except ValueError:
            return ""
    return v.strip(".")


def _domain(value: str) -> dict[str, Any]:
    host = host_of(value)
    if not _HOST.match(host):
        return {"key": host, "reach": OUT, "why": "not a domain name"}
    if tenant := _under(host, _TENANTS):
        return {"key": host, "reach": OUT, "why": f"an organisation's own space on {tenant}: it would name the organisation"}
    platform = _under(host, _PLATFORMS)
    if platform and host != platform:
        own = host.split(".")[-platform.count(".") - 2 :]
        return {"key": ".".join(own), "reach": OWN, "why": f"a name of its own on {platform}, where anyone can take one"}
    parts = _extract(host)
    # .example is reserved for documentation, and what laboratory evidence is written with
    key = parts.top_domain_under_public_suffix or (".".join(host.split(".")[-2:]) if host.endswith(".example") else "")
    if not key:
        return {"key": host, "reach": OUT, "why": "no public domain"}
    if key in BRAND_OWNED_DOMAINS or parts.suffix in BRAND_TLDS:
        return {"key": key, "reach": SHARED, "why": "a known company's own domain"}
    if platform or _under(host, set(FILE_HOSTING) | set(SHORTENERS) | set(FREE_EMAIL_PROVIDERS)):
        return {"key": key, "reach": SHARED, "why": "a public service anyone can use"}
    if key in _popular():
        return {"key": key, "reach": SHARED, "why": "one of the 10,000 most visited sites"}
    return {"key": key, "reach": OWN, "why": "a registered name outside the most visited sites"}


def _popular() -> frozenset[str]:
    global _POPULAR
    if _POPULAR is None:
        _POPULAR = frozenset(builtin_list("tranco_10k") or ())
    return _POPULAR


_POPULAR: frozenset[str] | None = None


def _address(value: str) -> dict[str, Any]:
    ip = value.strip().lower()
    ip = ip[7:] if ip.startswith("::ffff:") and "." in ip else ip
    net = network_of(ip)
    # the table knows some ranges Python calls reserved; an address in neither is not on the internet
    if not net.asn and not is_public_ip(ip):
        return {"key": ip, "reach": OUT, "why": "not an internet address"}
    out = {"key": ip, "network": net.label, "networkKind": net.kind}
    if net.kind in _SHARED_NETWORKS:
        return {**out, "reach": SHARED, "why": f"{KIND_LABEL[net.kind]}: strangers use its addresses, together or one after the other"}
    return {**out, "reach": LIMITED, "why": "an address can stand for many people and change hands"}


def _file(value: str) -> dict[str, Any]:
    h = value.strip().lower()
    if not _HASH.match(h) or h in _EMPTY:
        return {"key": h, "reach": OUT, "why": "an empty file" if h in _EMPTY else "not a file's hash"}
    return {"key": h, "reach": OWN, "why": "the same file, byte for byte"}


def _app(value: str) -> dict[str, Any]:
    g = guid(value)
    if not g:
        return {"key": value.strip().lower(), "reach": OUT, "why": "not an application id"}
    if g in KIT_APPS or g in _MICROSOFT_APPS or _FIRST_PARTY.match(g):
        return {"key": g, "reach": SHARED, "why": "Microsoft's own application, which every tenant has"}
    return {"key": g, "reach": LIMITED, "why": "an application its publisher may offer to anyone"}


def _agent(value: str) -> dict[str, Any]:
    v = " ".join(value.split())[:200]
    if not v or v.lower().startswith("mozilla/"):
        return {"key": v, "reach": OUT, "why": "a browser's ordinary name"}
    if _TOOL_UA.match(v):
        return {"key": v.lower(), "reach": SHARED, "why": "a library many programs are written with"}
    return {"key": v.lower(), "reach": LIMITED, "why": "a client's name, which it chooses itself"}


_ASSESS = {"ip": _address, "domain": _domain, "hash": _file, "app": _app, "agent": _agent}


def assess(values: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Each {kind, value} with the key it is compared by, its reach and why."""
    return [{"kind": v["kind"], "value": v["value"], **_ASSESS[v["kind"]](v["value"])} for v in values]


def recall(store: Any, values: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Which of these keys (addresses, domains, hashes) the store's indicators hold, with how often and when."""
    wanted = {k: {v["value"] for v in values if v["kind"] == k} for k in ("ip", "domain", "hash")}
    if not any(wanted.values()):
        return []
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, key: str, count: int, first: int | None, last: int | None) -> None:
        cur = found.setdefault((kind, key), {"kind": kind, "value": key, "count": 0, "first": None, "last": None})
        cur["count"] += int(count)
        if first is not None:
            cur["first"] = first if cur["first"] is None else min(cur["first"], first)
        if last is not None:
            cur["last"] = last if cur["last"] is None else max(cur["last"], last)

    con = store.cursor()
    cols = 'value, sum(count), min("firstSeen"), max("lastSeen")'
    for kind in ("ip", "hash"):
        if wanted[kind]:
            rows = con.execute(f"SELECT {cols} FROM iocs WHERE kind = ? AND value IN (SELECT unnest(?)) GROUP BY value", [kind, sorted(wanted[kind])])
            for value, *seen in rows.fetchall():
                add(kind, value, *seen)
    if wanted["domain"]:
        # a link's host is its own indicator only in mail: an event's stays in the link. A mail link gives
        # both, so domains are read first and a link only adds a domain no other indicator named
        for kind in ("domain", "url"):
            before = {k for k in found if k[0] == "domain"}
            for value, *seen in con.execute(f"SELECT {cols} FROM iocs WHERE kind = ? GROUP BY value", [kind]).fetchall():
                key = _under(host_of(value), wanted["domain"])
                if key and (kind == "domain" or ("domain", key) not in before):
                    add("domain", key, *seen)
    return list(found.values())
