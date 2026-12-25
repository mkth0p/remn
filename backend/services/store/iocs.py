"""The indicators a row names (addresses, domains, hashes, links), gathered by kind and value.

Apart from the store's writers so that a parse process can gather them without loading the engine."""

from __future__ import annotations

import re
from typing import Any

from services.common import is_public_ip

_IPV4 = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
# a URL's scheme, its authority (credentials and host) and the rest
_URL_PARTS = re.compile(r"^((?:[a-z][a-z0-9+.-]*:)?//)?([^/?#]*)(.*)$", re.I | re.S)


def ioc_value(kind: str, value: Any) -> str:
    """The stored form of an indicator, as the browser store keeps it (iocValue in
    frontend/src/util/format.ts). Only a URL's scheme and host are case-insensitive: its path and
    query name another resource when their case changes, so they keep it. Every other kind folds."""
    v = str(value).strip()[:2048]
    if kind != "url":
        return v.lower()
    m = _URL_PARTS.match(v)
    scheme, authority, rest = (m.group(1) or "", m.group(2), m.group(3)) if m else ("", "", v)
    # credentials before the host keep their case
    at = authority.rfind("@")
    return scheme.lower() + authority[: at + 1] + authority[at + 1 :].lower() + rest


class IocBatch:
    def __init__(self, evidence_id: int) -> None:
        self.evidence_id = evidence_id
        self.map: dict[tuple[str, str], dict[str, Any]] = {}

    def add(self, kind: str, value: Any, source: str, ts: int | None) -> None:
        if not value:
            return
        v = ioc_value(kind, value)
        if not v:
            return
        key = (kind, v)
        cur = self.map.get(key)
        if cur:
            cur["count"] += 1
            if source not in cur["sources"] and len(cur["sources"]) < 8:
                cur["sources"].append(source)
            if ts is not None:
                cur["firstSeen"] = ts if cur["firstSeen"] is None else min(cur["firstSeen"], ts)
                cur["lastSeen"] = ts if cur["lastSeen"] is None else max(cur["lastSeen"], ts)
        elif len(self.map) < 200000:
            self.map[key] = {"kind": kind, "value": v, "evidenceId": self.evidence_id, "count": 1, "firstSeen": ts, "lastSeen": ts, "sources": [source]}

    def merge(self, other: dict[str, Any]) -> None:
        """Add what another batch gathered of one indicator, as if its rows had been added here."""
        kind, value, count, sources = other.get("kind"), other.get("value"), other.get("count"), other.get("sources")
        if not isinstance(kind, str) or not isinstance(value, str) or not isinstance(count, int) or not isinstance(sources, list) or not value:
            return
        first, last = ((t if isinstance(t, int) else None) for t in (other.get("firstSeen"), other.get("lastSeen")))
        cur = self.map.get((kind, value))
        if cur is None:
            self.map[(kind, value)] = {
                "kind": kind,
                "value": value,
                "evidenceId": self.evidence_id,
                "count": count,
                "firstSeen": first,
                "lastSeen": last,
                "sources": [str(s) for s in sources[:8]],
            }
            return
        cur["count"] += count
        cur["sources"] += [str(s) for s in sources if s not in cur["sources"]][: max(0, 8 - len(cur["sources"]))]
        if first is not None:
            cur["firstSeen"] = first if cur["firstSeen"] is None else min(cur["firstSeen"], first)
        if last is not None:
            cur["lastSeen"] = last if cur["lastSeen"] is None else max(cur["lastSeen"], last)

    def drain(self) -> list[dict[str, Any]]:
        rows = list(self.map.values())
        self.map = {}
        return rows


def _hashes_from_sysmon(h: Any) -> list[str]:
    if not isinstance(h, str):
        return []
    out = []
    for part in h.split(","):
        k, _, v = part.partition("=")
        if k.strip().upper() in ("SHA256", "MD5", "SHA1") and v.strip():
            out.append(v.strip())
    return out


def event_iocs(row: dict[str, Any], batch: IocBatch) -> None:
    ts = row.get("ts") if isinstance(row.get("ts"), int) else None
    src = f"event:{row.get('eventId')}"
    for f in ("ipAddress", "destinationIp", "sourceIp"):
        v = row.get(f)
        if isinstance(v, str) and is_public_ip(v):
            batch.add("ip", v, src, ts)
    if isinstance(row.get("query"), str) and "." in row["query"]:
        batch.add("domain", row["query"], "sysmon-dns", ts)
    if isinstance(row.get("destinationHostname"), str) and "." in row["destinationHostname"]:
        batch.add("domain", row["destinationHostname"], "sysmon-net", ts)
    for h in _hashes_from_sysmon(row.get("hashes")):
        batch.add("hash", h, f"sysmon:{row.get('eventId')}", ts)
    u = row.get("url")
    if isinstance(u, str) and re.match(r"^https?://(?![+*]|localhost|127\.)[a-z0-9.-]+(?::\d+)?(?:/|$)", u, re.I):
        batch.add("url", u, str(row.get("provider") or "event"), ts)


def mail_iocs(row: dict[str, Any], batch: IocBatch) -> None:
    ts = row.get("date") if isinstance(row.get("date"), int) else None
    if row.get("originIp") and is_public_ip(row["originIp"]):
        batch.add("ip", row["originIp"], "mail-origin", ts)
    if row.get("fromAddr"):
        batch.add("email", row["fromAddr"], "mail-from", ts)
    if row.get("fromRegistrable"):
        batch.add("domain", row["fromRegistrable"], "mail-from", ts)
    for u in row.get("urls") or []:
        scheme = u.get("scheme")
        if scheme in ("http", "https", None, ""):
            batch.add("url", u.get("normalized") or u.get("url"), "mail-url", ts)
            dom = u.get("domain")
            if dom and not _IPV4.match(dom):
                batch.add("domain", dom, "mail-url", ts)
            elif dom and is_public_ip(dom):
                batch.add("ip", dom, "mail-url", ts)
    for a in row.get("attachments") or []:
        if a.get("sha256"):
            batch.add("hash", a["sha256"], "attachment", ts)
