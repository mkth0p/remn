"""What `systeminfo` prints, as one record: the computer's name, Windows version, last start and installed updates.

A Defender for Endpoint investigation package carries it as `System Information/SystemInformation.txt`.
The command writes in the language and date format of the host. The host name, the version and the update
numbers are recognised in any language; the last start is the second of the two dates it prints (the first
is the installation). That date has no zone and may not say its day and month order, so the record gives
every reading the text allows with the margin each one has, and never picks one it cannot settle.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

MAX_LINES = 2000
MAX_TEXT = 256 * 1024
# a label at the start of the line, then the value in its column; French puts a no-break space before the colon
_ANY_FIELD = re.compile(r"^[^\s:][^:]{0,60}:(.*)$")
_PRODUCT = re.compile(r"^[0-9]{5}-[0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]{5}$")
# what Windows writes when no one gave a name, and the maker's own line when the two fields are not printed
_NO_NAME = re.compile(r"windows|^n/a$|^microsoft|^workgroup$", re.I)
_FIELD = re.compile(r"^(?P<label>[^\s:][^:]{0,60}):\s{1,60}(?P<value>\S.*)$")
_UPDATE = re.compile(r"^\s*\[\d{1,4}\]\s*:\s*(KB\d{6,8})\b", re.I)
_VERSION = re.compile(r"\b(\d{1,2}\.\d)\.(\d{4,5})\b")
_DATE = re.compile(r"^(\d{1,4})([/.\-])(\d{1,2})\2(\d{1,4}),?\s+(\d{1,2})[:.](\d{2})[:.](\d{2})\s*([AaPp]\.?\s?[Mm]\.?)?$")
_ZONE = re.compile(r"\((?:UTC|GMT)\s*(?:([+-])(\d{1,2}):(\d{2}))?\)", re.I)
_LOCALE = re.compile(r"^([a-z]{2,3}-[a-z]{2,4}|[a-z]{2});", re.I)

# The zone systeminfo prints is the standard offset: a time in summer may be an hour off it.
SUMMER_MINUTES = 60
# With no zone at all the time is somewhere on Earth.
NO_ZONE_MINUTES = 14 * 60


def looks_like(text: str) -> bool:
    """systeminfo's output, whatever its language: a column of labels, a Windows version and its build."""
    lines = text.splitlines()[:60]
    return sum(1 for line in lines if _FIELD.match(line)) >= 8 and any("Build" in line and _VERSION.search(line) for line in lines)


def _readings(value: str, day_first: bool | None) -> list[datetime]:
    match = _DATE.match(value.strip())
    if not match:
        return []
    a, _sep, b, c, hour, minute, second, half = match.groups()
    hours = int(hour)
    if half:
        if not 1 <= hours <= 12:
            return []
        hours = hours % 12 + (12 if half[0].lower() == "p" else 0)
    if len(a) == 4:
        orders = [(int(a), int(b), int(c))]
    elif len(c) == 4:
        day_month, month_day = (int(c), int(b), int(a)), (int(c), int(a), int(b))
        orders = [day_month] if day_first is True else [month_day] if day_first is False else [day_month, month_day]
    else:
        return []
    out = []
    for year, month, day in orders:
        try:
            moment = datetime(year, month, day, hours, int(minute), int(second), tzinfo=UTC)
        except ValueError:
            continue
        if moment not in out:
            out.append(moment)
    return out


def _day_first(dates: list[str], locale: str | None) -> bool | None:
    """The order of the day and the month, when the text settles it: a number above 12 in either
    date, or a date style and a Windows language that agree on it."""
    first = second = False
    half = False
    for value in dates:
        match = _DATE.match(value.strip())
        if not match or len(match.group(1)) == 4:
            continue
        first = first or int(match.group(1)) > 12
        second = second or int(match.group(3)) > 12
        half = half or bool(match.group(8))
    if first != second:
        return first
    american = locale in ("en-us", "en")
    if locale and american and half:
        return False
    if locale and not american and not half:
        return True
    return None


def _names(lines: list[str]) -> dict[str, str]:
    """Who the computer belongs to, as fields of their own. In a sentence of the text they would be
    names nothing knows as names, and pass in clear to a model or into an anonymized bundle. The
    labels change with the language and the order does not: the owner and the organisation are the
    seventh and eighth lines, before the product number, and the domain comes before the logon server."""
    said = [m.group(1).strip() for line in lines if (m := _ANY_FIELD.match(line))]
    out: dict[str, str] = {}
    if len(said) > 8 and _PRODUCT.match(said[8]):
        out["RegisteredOwner"], out["RegisteredOrganization"] = said[6], said[7]
    server = next((i for i, value in enumerate(said) if value.startswith("\\\\")), 0)
    if server:
        out["DomainName"], out["LogonServer"] = said[server - 1], said[server].lstrip("\\")
    return {k: v for k, v in out.items() if v and not _NO_NAME.search(v)}


def parse(lines: Iterable[str]) -> dict[str, Any] | None:
    """The record, or None when the text is not systeminfo's."""
    kept: list[str] = []
    size = 0
    for line in lines:
        line = line.rstrip("\r\n")
        size += len(line)
        if len(kept) >= MAX_LINES or size > MAX_TEXT:
            break
        kept.append(line)
    text = "\n".join(kept)
    if not looks_like(text):
        return None
    fields = [(m.group("label").strip(), m.group("value").strip()) for line in kept if (m := _FIELD.match(line))]
    out: dict[str, Any] = {"HostName": fields[0][1]}
    if len(fields) > 1:
        out["OSName"] = fields[1][1]
    for _label, value in fields:
        if "Build" in value and (version := _VERSION.search(value)):
            out["OSVersion"] = value
            out["OSBuild"] = int(version.group(2))
            break
    out.update(_names(kept))
    dates = [(label, value) for label, value in fields if _DATE.match(value)]
    locale = next((m.group(1).lower() for _label, value in fields if (m := _LOCALE.match(value))), None)
    zone = next((m for _label, value in fields if (m := _ZONE.search(value))), None)
    if zone:
        out["TimeZone"] = next(value for _label, value in fields if _ZONE.search(value))
    if dates:
        out["InstallDate"] = dates[0][1]
    # a single date could be either of the two, so it is not read as the last start
    if len(dates) >= 2:
        value = dates[1][1]
        out["BootTime"] = value
        offset = timedelta()
        tolerance = NO_ZONE_MINUTES
        if zone:
            sign, hours, minutes = zone.groups()
            offset = timedelta(hours=int(hours or 0), minutes=int(minutes or 0)) * (-1 if sign == "-" else 1)
            tolerance = SUMMER_MINUTES if sign else 0
        readings = _readings(value, _day_first([v for _label, v in dates[:2]], locale))
        out["BootTimeReadings"] = [(moment - offset).isoformat().replace("+00:00", "Z") for moment in readings]
        out["BootTimeToleranceMinutes"] = tolerance
    updates = [m.group(1).upper() for line in kept if (m := _UPDATE.match(line))]
    # no list at all and an empty one are different answers: without a list, "not installed" cannot be said
    out["UpdatesListed"] = bool(updates)
    out["Updates"] = list(dict.fromkeys(updates))
    out["Text"] = text
    return out


def summary(record: dict[str, Any]) -> str:
    parts = [str(record.get("HostName") or "host"), str(record.get("OSName") or "")]
    if record.get("BootTime"):
        parts.append(f"last start {record['BootTime']} (host time)")
    parts.append(f"{len(record['Updates'])} updates listed" if record.get("UpdatesListed") else "no update list")
    return "system: " + ", ".join(p for p in parts if p)
