"""What a collection script written by REMN says of each thing it was asked for.

The script (frontend/src/data/requests/) writes it in the package's collection-manifest.json, under
"request": for every item, whether it was collected, and if not why. "The log was looked for on
this host and does not exist" is a fact the files of the package cannot carry, and what lets the
coverage map stop asking. The manifest is a claim like any other file of a package: it is kept to
known values and short texts, and no finding rests on it.
"""

from __future__ import annotations

import re
from typing import Any

OUTCOMES = frozenset({"collected", "partial", "empty", "absent", "off", "locked", "failed"})
MAX_ITEMS = 100
MAX_SPANS = 50
MAX_AUDIT = 200
_ID = re.compile(r"r[0-9]{8}-[0-9a-f]{6}")
_SOURCE = re.compile(r"[a-z0-9-]{1,40}")
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z")
_GUID = re.compile(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}")
_ONLY = re.compile(r"[A-Za-z0-9 ._,-]{1,500}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def _match(pattern: re.Pattern[str], value: Any) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _spans(value: Any) -> list[list[str]]:
    """Pairs of times, "" for an open end. A pair that cannot be read is left out: it covers nothing."""
    out = []
    for pair in value[:MAX_SPANS] if isinstance(value, list) else []:
        if isinstance(pair, list) and len(pair) == 2 and all(p == "" or _match(_TIME, p) for p in pair):
            out.append(pair)
    return out


def _item(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    source, outcome = _match(_SOURCE, value.get("source")), value.get("outcome")
    if not source or not isinstance(outcome, str) or outcome not in OUTCOMES:
        return None
    out: dict[str, Any] = {"source": source, "outcome": outcome, "spans": _spans(value.get("spans"))}
    if isinstance(detail := value.get("detail"), str) and detail:
        out["detail"] = _CONTROL.sub(" ", detail)[:300].strip()
    if oldest := _match(_TIME, value.get("oldest")):
        out["oldest"] = oldest
    if only := _match(_ONLY, value.get("only")):
        out["only"] = only
    if value.get("narrowed") is True:
        out["narrowed"] = True
    return out


def _settings(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    out: dict[str, Any] = {k: value[k] for k in ("commandLine", "scriptBlocks", "unifiedAudit") if isinstance(value.get(k), bool)}
    if isinstance(audit := value.get("audit"), dict):
        kept = {k: v for k, v in list(audit.items())[:MAX_AUDIT] if _match(_GUID, k) and type(v) is int and 0 <= v <= 4}
        if kept:
            out["audit"] = kept
    return out


def read(manifest: dict[str, Any], context: dict[str, Any]) -> dict[str, Any] | None:
    """The answer a manifest carries, or None when it is not one of these scripts'."""
    request = manifest.get("request")
    if not isinstance(request, dict) or not (rid := _match(_ID, request.get("id"))):
        return None
    items = [item for raw in (request.get("items") or [])[:MAX_ITEMS] if (item := _item(raw))] if isinstance(request.get("items"), list) else []
    return {
        "id": rid,
        "host": context.get("host"),
        "collectedAt": context.get("collectedAt"),
        "items": items,
        "settings": _settings(request.get("settings")),
    }
