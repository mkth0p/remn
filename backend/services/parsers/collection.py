"""Collection export adapters. Snapshots are observations, never synthetic Windows events."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from collections import deque
from collections.abc import Iterator
from datetime import UTC, datetime
from itertools import chain, islice
from pathlib import PurePosixPath
from typing import Any

VERSION = "collection/1"
CATEGORIES = {
    "autoruns": "autorun",
    "installedprograms": "program",
    "networkconnections": "connection",
    "prefetchfiles": "prefetch",
    "processes": "process",
    "scheduledtasks": "task",
    "services": "service",
    "smbsession": "smb-session",
    "systeminformation": "system",
    "tempdirectories": "file",
    "usersandgroups": "account",
    "wdsupportlogs": "defender",
    "registry": "registry",
    "deception": "deception",
}


def key(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


# --- exports written by other tools ---------------------------------------------------------
# Velociraptor names a result file after the artifact that produced it; KAPE's module output
# lands in directories named by category; DFIR-ORC names each CSV after the tool that wrote it.
VELOCIRAPTOR: tuple[tuple[str, str], ...] = (
    ("windowseventlogs", "event-export"),
    ("windowssystemservices", "service"),
    ("windowssysprograms", "program"),
    ("windowsforensicsprefetch", "prefetch"),
    ("windowsnetworknetstat", "connection"),
    ("windowsnetworkarpcache", "connection"),
    ("windowssystemdns", "connection"),
    ("windowssystemtaskscheduler", "task"),
    ("windowssysinternalsautoruns", "autorun"),
    ("windowssystempslist", "process"),
    ("windowssysusers", "account"),
    ("windowsforensicsamcache", "amcache"),
    ("windowsregistryuserassist", "userassist"),
    ("windowsregistryappcompatcache", "shimcache"),
    ("windowsforensicsbam", "bam"),
    ("windowsforensicsshellbags", "shellbag"),
    ("windowsforensicssrum", "sru"),
    ("windowsforensicslnk", "file"),
    ("windowsforensicsrecentdocs", "file"),
    ("windowsforensicsusn", "file"),
    ("windowsntfsmft", "mft"),
    ("windowsforensicstimeline", "file"),
    ("windowsapplicationschromehistory", "browser-history"),
    ("windowsapplicationsedgehistory", "browser-history"),
    ("windowsapplicationsfirefoxhistory", "browser-history"),
    ("windowssystempowershell", "powershell-history"),
)
KAPE_MODULES: dict[str, str] = {
    "eventlogs": "event-export",
    "programexecution": "amcache",
    "filefolderaccess": "file",
    "filesystem": "file",
    "srum": "sru",
    "lnk": "file",
    "jumplists": "file",
    "recyclebin": "file",
    "amcache": "amcache",
    "windowstimeline": "activity",
    "antivirus": "defender",
}
ORC_TOOLS: tuple[tuple[str, str], ...] = (
    ("ntfsinfo", "file"),
    ("usninfo", "file"),
    ("getthis", "file"),
    ("fatinfo", "file"),
    ("getsamples", "file"),
    ("reginfo", "registry"),
    ("jobstatistics", "system"),
    ("processstatistics", "system"),
)
# Eric Zimmerman's parsers write CSV with stable, distinctive headers, and KAPE's module output
# is made of them. The header decides the artifact whatever directory the file sits in.
EZ_SIGNATURES: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"eventrecordid", "mapdescription", "timecreated"}), "event-export"),
    (frozenset({"executablename", "runcount", "lastrun"}), "prefetch"),
    (frozenset({"programid", "fullpath", "sha1"}), "amcache"),
    (frozenset({"programid", "installdate", "publisher"}), "program"),
    (frozenset({"cacheentryposition", "lastmodifiedtimeutc"}), "shimcache"),
    # MFTECmd: the $MFT (one row per entry, $STANDARD_INFORMATION and $FILE_NAME times) and the
    # $J change journal (one row per update, with the reasons it was written)
    (frozenset({"entrynumber", "parentpath", "created0x10"}), "mft"),
    (frozenset({"updatetimestamp", "updatereasons", "updatesequencenumber"}), "usn"),
    (frozenset({"hivepath", "keypath", "valuename", "valuedata"}), "registry"),
    (frozenset({"absolutepath", "shelltype", "lastwritetime"}), "shellbag"),
    (frozenset({"targetidabsolutepath"}), "file"),
    (frozenset({"appid", "appiddescription"}), "file"),
    (frozenset({"exeinfo", "bytessent", "bytesreceived"}), "sru"),
)


def _ez_kind(fields: dict[str, Any]) -> str | None:
    present = set(fields)
    for needed, kind in EZ_SIGNATURES:
        if needed <= present:
            return kind
    return None


# the DHCP server's audit logs, one per weekday: DhcpSrvLog-Mon.log, DhcpV6SrvLog-Mon.log
DHCP_PREFIXES = ("dhcpsrvlog", "dhcpv6srvlog")
_DHCP_HEADER = re.compile(r"^\s*ID,\s*Date,\s*Time,\s*Description,\s*IP(?:V6)? Address", re.I)
# what the audit log's event ids mean (the log's own legend); 10 and 11 give an address to a host
DHCP_EVENTS = {
    "10": "new lease",
    "11": "renewed",
    "12": "released",
    "13": "address in use",
    "14": "pool exhausted",
    "15": "lease denied",
    "16": "lease deleted",
    "17": "lease expired and deleted",
    "18": "lease expired",
    "20": "BOOTP address leased",
    "21": "dynamic BOOTP address leased",
    "24": "cleanup started",
    "25": "cleanup statistics",
    "30": "DNS update request",
    "31": "DNS update failed",
    "32": "DNS update successful",
}


# IIS logs in the W3C extended format: u_ex261207.log under LogFiles\W3SVC1, a #Fields header
# naming the columns, one request per line, its date and time in UTC.
_IIS_NAME = re.compile(r"^(?:u_)?(?:ex|in|nc)\d{6,8}(?:_x)?$")
_IIS_FIELDS = re.compile(r"^#Fields:\s*(.+)$", re.M)
# a log is longer than the hundred thousand lines kept of a text file: a busy site writes that
# much in a morning, and a day cut short is the day that went unread
IIS_MAX_LINES = 2_000_000
# where a column of the log goes on the event row
IIS_COLUMNS = {
    "c-ip": "ipAddress",
    "s-ip": "destinationIp",
    "s-port": "destinationPort",
    "s-computername": "computer",
    "cs-method": "operation",
    "cs-uri-stem": "path",
    "cs-username": "user",
    "sc-status": "status",
    "sc-substatus": "subStatus",
}


def _ez_header_kind(head: bytes) -> str | None:
    """The artifact a Zimmerman parser's output holds, from its first line: the CSV header, or the
    keys of the first object of its --json output."""
    # decoded as the file is, not as UTF-8: a UTF-16 line read as UTF-8 keeps its CR between NULs,
    # on which the CSV reader raises
    first = head.decode(_text_encoding(io.BytesIO(head)), "replace").lstrip().split("\n", 1)[0].strip()
    if first.startswith("{"):
        try:
            record = json.loads(first)
        except ValueError:
            return None
        names = list(record) if isinstance(record, dict) else []
    else:
        names = next(csv.reader([first]), [])
    return _ez_kind(dict.fromkeys(key(n) for n in names)) if names else None


def sniff_category(name: str, head: bytes) -> str | None:
    """A category the file's first lines show when its name does not: a DHCP audit log renamed, or
    the output of a Zimmerman parser in a directory KAPE's module list does not name, or none."""
    text = head[:4096].decode("utf-8", "replace")
    if "Microsoft DHCP Service Activity Log" in text or any(_DHCP_HEADER.match(line) for line in text.splitlines()[:80]):
        return "dhcp"
    if "#Software: Microsoft Internet Information Services" in text or (
        (fields := _IIS_FIELDS.search(text)) and {"cs-uri-stem", "date", "time"} <= set(fields.group(1).split())
    ):
        return "iis"
    return _ez_header_kind(head)


def category(name: str) -> str | None:
    parts = name.replace("\\", "/").split("/")
    for part in parts:
        k = key(part.rsplit(".", 1)[0])
        if k in CATEGORIES:
            return CATEGORIES[k]
        if k in KAPE_MODULES:
            return KAPE_MODULES[k]
    if "forensicscollectionsummary" in key(name):
        return "collection-summary"
    stem = key(parts[-1].rsplit(".", 1)[0]) if parts else ""
    if stem.startswith(DHCP_PREFIXES) or any(key(part) == "dhcp" for part in parts[:-1]):
        return "dhcp"
    if (
        parts
        and parts[-1].lower().endswith(".log")
        and (_IIS_NAME.match(parts[-1].rsplit(".", 1)[0].lower()) or any(key(part) == "iis" or key(part).startswith("w3svc") for part in parts[:-1]))
    ):
        return "iis"
    for prefix, kind in VELOCIRAPTOR:
        if stem.startswith(prefix):
            return kind
    for prefix, kind in ORC_TOOLS:
        if stem.startswith(prefix):
            return kind
    return None


def supported(name: str) -> bool:
    return category(name) is not None and name.lower().endswith((".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".txt", ".log", ".xml"))


def timestamp(value: Any) -> int | None:
    """Only explicit, timezone-bearing timestamps; never guess local collection time."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000) if dt.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


_FRACTION = re.compile(r"(\.\d{6})\d+")
# A date written with numbers in the order of a locale: DFIR-ORC's 08/19/2026 01:34:26.000, or a
# Zimmerman CSV saved again from a spreadsheet as 19/08/2026 01:34 or 8/19/2026 1:34 PM.
_NUMERIC_DATE = re.compile(r"^(\d{1,2})([/.])(\d{1,2})\2(\d{4})[ T]+(\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?\s*([AaPp][Mm])?$")
_SLASH_DATE = re.compile(r"(?<![\d/])(\d{1,2})/(\d{1,2})/\d{4}(?![\d/])")


def date_order(text: str) -> bool | None:
    """Whether the numeric dates in an export's text are day-first (True), month-first (False), or
    cannot tell (None). An export is written in one locale, so one date with a day above 12 settles
    the order of all of them."""
    day_first = month_first = False
    for match in _SLASH_DATE.finditer(text):
        day_first = day_first or int(match.group(1)) > 12
        month_first = month_first or int(match.group(2)) > 12
    return None if day_first == month_first else day_first


def ambiguous_date(value: Any) -> bool:
    """A numeric date that reads as a valid day-first and a valid month-first date alike."""
    match = _NUMERIC_DATE.match(value.strip()) if isinstance(value, str) else None
    return bool(match) and match.group(2) == "/" and int(match.group(1)) <= 12 and int(match.group(3)) <= 12 and match.group(1) != match.group(3)


def timestamp_utc(value: Any, day_first: bool | None = None) -> int | None:
    """Timestamps from tools whose documentation fixes the zone as UTC without writing it: the
    Zimmerman parsers, DFIR-ORC and Velociraptor. Anything a zone is written on goes through
    timestamp(); this only fills in for the formats those tools are known to write.

    A numeric date is read in the order day_first gives, which the caller takes from the export's
    own dates. Without it, a date that reads both ways (03/04/2026) has no time: guessing put a
    day-first export a month or more away from where it happened, without a word."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    parsed = timestamp(text)
    if parsed is not None:
        return parsed
    text = _FRACTION.sub(r"\1", text)  # seven fractional digits is more than strptime takes
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return int(datetime.strptime(text, fmt).replace(tzinfo=UTC).timestamp() * 1000)
        except ValueError:
            continue
    match = _NUMERIC_DATE.match(text)
    if not match:
        return None
    first, separator, second, year, hour, minute, seconds, fraction, half = match.groups()
    a, b = int(first), int(second)
    if separator == "." or a > 12 or (a == b):
        day, month = a, b
    elif b > 12:
        day, month = b, a
    elif day_first is None:
        return None
    else:
        day, month = (a, b) if day_first else (b, a)
    hours = int(hour)
    if half:
        if not 1 <= hours <= 12:
            return None
        hours = hours % 12 + (12 if half.lower() == "pm" else 0)
    try:
        moment = datetime(int(year), month, day, hours, int(minute), int(seconds or 0), int((fraction or "0")[:6].ljust(6, "0")), tzinfo=UTC)
    except ValueError:
        return None
    return int(moment.timestamp() * 1000)


def _flatten(raw: dict[str, Any]) -> dict[str, Any]:
    """One level of nesting folded into dotted keys, so Laddr.IP is a column like any other."""
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(v, dict) and v and all(isinstance(sub, str) for sub in v):
            for sub, value in v.items():
                if not isinstance(value, (dict, list)):
                    out[f"{k}.{sub}"] = value
        out[k] = v
    return out


# Fields the event's own System block gives an exported row: the EventData mapping must not
# override them with the empty values it computes without one.
_SYSTEM_FIELDS = frozenset(
    {
        "recordId",
        "ts",
        "tsIso",
        "eventId",
        "qualifiers",
        "version",
        "level",
        "levelName",
        "task",
        "opcode",
        "keywords",
        "provider",
        "providerGuid",
        "channel",
        "computer",
        "userSid",
        "processId",
        "threadId",
        "activityId",
        "data",
        "raw",
    }
)


def _unxml(value: Any) -> Any:
    """An element as Json.NET serialises XML ({"@Attr": .., "#text": ..}) without its namespace
    declarations, which say nothing about the event."""
    if isinstance(value, dict):
        return {k: _unxml(v) for k, v in value.items() if not k.startswith("@xmlns")}
    if isinstance(value, list):
        return [_unxml(v) for v in value]
    return value


def _evtxecmd_payload(text: str | None) -> dict[str, Any] | None:
    """EvtxECmd's Payload column: the record's EventData (or UserData) as JSON, each <Data Name="X">
    written as {"@Name": "X", "#text": value}. Returned shaped like the native parser's record, so
    the same mapping reads it."""
    if not text or not text.lstrip().startswith("{"):
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    out: dict[str, Any] = {}
    event_data = doc.get("EventData")
    if isinstance(event_data, dict):
        fields: dict[str, Any] = {}
        unnamed: list[Any] = []
        items = event_data.get("Data")
        for item in items if isinstance(items, list) else [items] if items is not None else []:
            if isinstance(item, dict) and "@Name" in item:
                fields[str(item["@Name"])] = item.get("#text")
            elif isinstance(item, dict):
                unnamed.append(item.get("#text"))
            else:
                unnamed.append(item)
        if unnamed:
            fields["Data"] = unnamed if len(unnamed) > 1 else unnamed[0]
        for k, v in event_data.items():
            if k != "Data" and not k.startswith("@"):
                fields[k] = _unxml(v)
        out["EventData"] = fields
    if isinstance(doc.get("UserData"), dict):
        out["UserData"] = _unxml(doc["UserData"])
    return out or None


def _event_data_fields(event_id: Any, provider: Any, sections: dict[str, Any]) -> dict[str, Any]:
    """The columns the native EVTX parser fills from a record's EventData or UserData, by the same
    code (evtx_parser.flatten), so an exported record meets the rules on the same fields."""
    from services.parsers import evtx_parser

    event = {"System": {"EventID": event_id, "Provider": {"#attributes": {"Name": str(provider)}} if provider else None}, **sections}
    flat = evtx_parser.flatten(event, include_raw=False)
    fields = {k: v for k, v in flat.items() if k not in _SYSTEM_FIELDS and v not in (None, "")}
    fields["_eventData"] = flat.get("data") or {}
    return fields


def _long_text(value: Any) -> str | None:
    """An exported event's message, kept to the length the native parser keeps of the text rules
    search, and marked where it is cut; the whole value stays in data."""
    from services.parsers.evtx_parser import LONG_LIMIT

    text = str(value) if value else ""
    return (text if len(text) <= LONG_LIMIT else text[:LONG_LIMIT] + "…") or None


_EPOCH = re.compile(r"^\d{9,12}(?:\.\d+)?$")


def _event_time(value: Any, utc=timestamp_utc) -> int | None:
    """An exported event's time: a string with or without its zone (the tools that write none
    write UTC), or seconds since 1970, which is what Velociraptor's parse_evtx() writes in
    TimeCreated.SystemTime."""
    if isinstance(value, str) and _EPOCH.match(value.strip()):
        value = float(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return round(value * 1000)
        except (OverflowError, ValueError):
            return None
    return utc(value) if isinstance(value, str) else None


def _event_export(
    raw: dict[str, Any], fields: dict[str, Any], kind: str | None, name: str, index: int, context: dict[str, Any], utc=timestamp_utc
) -> dict[str, Any] | None:
    """Event log records another tool exported become event rows, not observations.

    EvtxECmd writes one flat CSV row per record, with the whole EventData as JSON in its Payload
    column; Velociraptor writes the record's System and EventData objects as JSON, or, in its
    Windows.EventLogs artifacts, flat columns (EventTime, Channel, EventID ...) beside an EventData
    object. All carry the same identity: channel, record id, event id, time. The EventData goes
    through the native parser's own mapping, so a command line, a logon type or a source address
    lands in the same column it would have had if the .evtx itself had been read.
    """
    system = raw.get("System") if isinstance(raw.get("System"), dict) else None
    if system is None and kind != "event-export":
        return None

    def get(*names: str) -> str | None:
        for n in names:
            v = fields.get(key(n))
            if v is not None and str(v).strip() and not isinstance(v, (dict, list)):
                return str(v).strip()
        return None

    sections: dict[str, Any] | None = None
    if system is not None:
        event_id = system.get("EventID")
        if isinstance(event_id, dict):
            event_id = event_id.get("Value")
        provider = system.get("Provider")
        if isinstance(provider, dict):
            provider = provider.get("Name")
        created = system.get("TimeCreated")
        when = created.get("SystemTime") if isinstance(created, dict) else created
        channel, computer, record_id = system.get("Channel"), system.get("Computer"), system.get("EventRecordID")
        message = raw.get("Message")
        user = None
        payload = raw.get("EventData") if isinstance(raw.get("EventData"), dict) else {}
        if isinstance(payload, dict):
            user = payload.get("TargetUserName") or payload.get("SubjectUserName")
        sections = {k: raw[k] for k in ("EventData", "UserData") if isinstance(raw.get(k), dict)} or None
        execution = system.get("Execution") if isinstance(system.get("Execution"), dict) else {}
        process_id, thread_id = execution.get("ProcessID"), execution.get("ThreadID")
        security = system.get("Security") if isinstance(system.get("Security"), dict) else {}
        user_sid = security.get("UserID")
    else:
        event_id, provider, when = get("EventId", "EventID", "EventID.Value"), get("Provider", "Provider.Name"), get("TimeCreated", "EventTime")
        channel, computer, record_id = get("Channel"), get("Computer"), get("EventRecordId", "RecordNumber")
        message = get("MapDescription", "Message")
        user = get("UserName", "TargetUserName")
        payload = " ".join(v for v in (get(f"PayloadData{i}") for i in range(1, 7)) if v)
        if payload:
            message = f"{message}: {payload}" if message else payload
        # Velociraptor's flat rows carry the EventData as an object, EvtxECmd's as JSON text
        sections = {k: raw[k] for k in ("EventData", "UserData") if isinstance(raw.get(k), dict)} or _evtxecmd_payload(get("Payload"))
        if not sections and "Payload" not in raw:
            # Velociraptor's Windows.EventLogs artifacts that pick their fields, Kerberoasting
            # among them, write the EventData fields they keep as columns of the row itself
            sections = {"EventData": {k: v for k, v in raw.items() if not isinstance(v, (dict, list))}}
        process_id, thread_id, user_sid = get("ProcessId"), get("ThreadId"), get("UserId", "UserSID")
    event_number = int(event_id) if str(event_id or "").strip().isdigit() else None
    row: dict[str, Any] = {
        "recordKind": "event",
        "artifactType": "event-export",
        "eventId": event_number,
        "ts": _event_time(when, utc),
        "observedAt": timestamp(context.get("collectedAt")) if context.get("collectedAt") else None,
        "sourceIndex": index,
        "parserVersion": VERSION,
        "provider": str(provider) if provider else None,
        "channel": str(channel) if channel else None,
        "computer": (str(computer) if computer else None) or context.get("host"),
        "recordId": int(record_id) if str(record_id or "").strip().isdigit() else None,
        "processId": int(process_id) if str(process_id or "").strip().isdigit() else None,
        "threadId": int(thread_id) if str(thread_id or "").strip().isdigit() else None,
        "userSid": str(user_sid) if user_sid else None,
        "category": "collection:event-export",
        "targetUser": str(user) if user else None,
        "message": _long_text(message),
        "data": raw,
    }
    label = f"{row['provider'] or row['channel'] or 'event'} {row['eventId'] or ''}".strip()
    row["summary"] = f"{label}: {row['message'] or ''}".strip(": ")[:2000]
    if sections:
        mapped = _event_data_fields(event_number, row["provider"], sections)
        event_data = mapped.pop("_eventData")
        # the export's own message (EvtxECmd's map description and payload digest) is kept; the
        # native parser only fills one from unnamed Data
        if row["message"]:
            mapped.pop("message", None)
        if not mapped.get("description"):
            # an event the reference does not describe keeps the export's category and summary
            mapped.pop("category", None)
            mapped.pop("summary", None)
        row.update(mapped)
        # EventData by name, as the native parser keeps it, beside the export's own columns
        row["data"] = {**raw, **{k: v for k, v in event_data.items() if k not in raw}}
    return row


def _xml_records(path: str, name: str) -> Iterator[dict[str, Any]]:
    """Scheduled-task and CLIXML members, streamed.

    Every other branch of records() streams; building the whole document here instead cost about
    sixteen times the file size in the web process, which is the one parser with no subprocess
    memory ceiling in front of it. Only the container elements are cleared, and only once they
    have been read, so their subtrees are released while the element being parsed stays intact.
    """
    from defusedxml.ElementTree import iterparse

    def local(tag: str) -> str:
        return tag.split("}")[-1]

    root = None
    schema = None
    depth = 0
    task_fields: dict[str, Any] = {}
    commands: list[dict[str, Any]] = []
    for event, element in iterparse(path, events=("start", "end")):
        if event == "start":
            if root is None:
                root = element
                schema = local(element.tag)
                if schema not in ("Task", "Objs"):
                    raise ValueError("unsupported XML schema (expected scheduled task or PowerShell CLIXML)")
            depth += 1
            continue
        depth -= 1
        tag = local(element.tag)
        if schema == "Task":
            if element is not root and element.text and element.text.strip():
                task_fields.setdefault(tag, element.text)
            if tag == "Exec":
                commands.append({local(child.tag): child.text for child in element})
                element.clear()
        elif schema == "Objs" and tag == "Obj" and depth == 1:
            # depth 1 is a direct child of <Objs>; clearing a nested Obj would empty its parent
            values = {el.attrib["N"]: el.text for el in element.iter() if "N" in el.attrib and len(el) == 0}
            if values:
                yield values
            element.clear()
    if schema == "Task":
        if not commands:
            raise ValueError("scheduled task has no supported Exec action")
        for command in commands:
            yield {
                "TaskName": task_fields.get("URI", name),
                "Execute": command.get("Command"),
                "CommandLine": " ".join(x for x in (command.get("Command"), command.get("Arguments")) if x),
                "UserName": task_fields.get("UserId"),
                "RunLevel": task_fields.get("RunLevel"),
                "Enabled": task_fields.get("Enabled"),
            }


# Bytes a text export may be parsed from. Enforced while reading, not on the file size, so the
# records parsed before the ceiling survive and the member is reported as partial.
MAX_PARSE_BYTES = 64 * 1024**2
# A delimited or JSON export is read one record at a time and each record leaves as soon as it is
# normalised, so its size costs time, not memory. MFTECmd's $MFT and $J output and Velociraptor's
# event log, MFT and USN results run to gigabytes, and cutting them at 64 MiB kept the first few
# percent of the volume and lost the rest. They are read to the package's own per-member ceiling.
MAX_STREAM_BYTES = 4 * 1024**3
# How much of an export its date order is read from.
DATE_SAMPLE_BYTES = 1024**2
# What one JSON record may hold in memory while it is parsed. Larger than any record a collector
# writes; past it the member stops, with the records before it kept.
MAX_RECORD_CHARS = 64 * 1024**2


class _ByteBudget(io.RawIOBase):
    """Passes bytes through and stops the parse once the budget is spent.

    Rejecting an oversized export up front made a 200 MB file listing contribute nothing but a
    hash, while every other limit here raises during iteration and keeps what it read. This makes
    the byte ceiling behave the same way.
    """

    def __init__(self, raw: Any, limit: int) -> None:
        self._raw = raw
        self._limit = limit
        self._read = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return self._raw.seekable()

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        # Sniffing a CSV dialect rewinds; the budget counts bytes actually read, so a rewind of a
        # few kilobytes is simply counted twice and does not distort a 64 MiB ceiling.
        return self._raw.seek(offset, whence)

    def tell(self) -> int:
        return self._raw.tell()

    def readinto(self, buffer: Any) -> int:
        n = self._raw.readinto(buffer) or 0
        self._read += n
        if self._read > self._limit:
            raise ValueError(f"structured export exceeded the {self._limit // 1024**2:,} MiB parse limit; records beyond it were not read")
        return n


# Collection exports are written by whatever produced them, and some write CSV badly. Two
# breakages show up in real service and process exports: a run of columns arrives joined into a
# single cell as 'a','b','c' because the writer quoted the group instead of its members, and a
# stray quote in a free-text description swallows a delimiter. Neither justifies discarding the
# file. A services list is evidence, and the rows that survive are worth more than an empty table
# with an error beside it.
MAX_TEXT_LINES = 100_000


# Where a Defender log names what it found. Threat names have a fixed shape, Category:Platform/Name,
# so they can be lifted out of a free-text line without knowing which log it came from.
THREAT_NAME = re.compile(r"(?<![\w/])(?!(?i:lowfi|file|https?|ftp|urn):)([A-Za-z]{3,}:[A-Za-z0-9]+/[A-Za-z0-9._!#-]+)")

# `reg query /s` output: a key on its own line, its values indented beneath it in three columns
# separated by runs of spaces. Collectors dump the autostart keys this way and call it Autoruns.
REG_KEY = re.compile(r"^HKEY_[A-Z_]+\\")
# A name ends where a run of spaces starts (the shortest name always does), or is one blank when the
# line holds no name text, as before; the run before the type is taken whole. Ending the name at every
# blank and taking the runs back one space at a time made a line of spaces cubic.
REG_VALUE = re.compile(r"^\s{2,}(?P<name>\S.*?(?<!\s)|\s(?=\s\s\S))\s{2,}+(?P<type>REG_[A-Z_]+)(?:\s{2,}(?P<data>.*))?$")
LAUNCHABLE = re.compile(r"\.(exe|dll|cmd|bat|ps1|vbs|vbe|js|jse|wsf|hta|scr|com|msi|lnk|cpl)\b", re.I)


def _looks_like_reg_query(lines: list[str]) -> bool:
    return any(REG_KEY.match(line) for line in lines) and any(REG_VALUE.match(line.rstrip()) for line in lines)


def _reg_query_records(lines, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """One record per registry value, under the key it was listed beneath."""
    key = None
    for index, raw_line in enumerate(lines):
        if index >= MAX_TEXT_LINES:
            notes["truncatedAtLine"] = MAX_TEXT_LINES
            break
        line = raw_line.rstrip()
        if not line.strip():
            continue
        if REG_KEY.match(line):
            key = line.strip()
            continue
        match = REG_VALUE.match(line) if key else None
        if match:
            yield {
                "Key": key,
                "ValueName": match.group("name").strip(),
                "Type": match.group("type"),
                "Data": (match.group("data") or "").strip(),
                "LineNumber": index + 1,
            }
        else:
            # what reg query says when a key is absent, in whatever language the host speaks
            yield {"Message": line.strip(), "LineNumber": index + 1}


def _launch_image(value: str | None) -> str | None:
    """A registry value that launches something, as opposed to a flag or a resource reference."""
    if not value or len(value) > 4096 or value.startswith("@"):
        return None
    if "\\" in value or LAUNCHABLE.search(value):
        return value
    return None


def _first_token(command: str | None) -> str | None:
    """The executable of a command line: the quoted first token, or up to the first space."""
    if not command:
        return None
    command = command.strip()
    if command.startswith('"'):
        end = command.find('"', 1)
        return command[1:end] if end > 0 else command[1:]
    return command.split(" ", 1)[0] or None


def _prefetch_image(name: str | None, referenced) -> str | None:
    """The executable's own path among the files a prefetch entry references."""
    if not name:
        return None
    want = str(name).upper()
    for entry in referenced or ():
        if not isinstance(entry, str):
            continue
        leaf = entry.upper().rsplit("\\", 1)[-1]
        # the header keeps 29 characters of a longer name, so a cut name matches the start of one
        if leaf == want or (len(want) == 29 and leaf.startswith(want)):
            return entry
    return None


def _text_encoding(raw) -> str:
    """Work out how a text export is encoded rather than trusting it to say so.

    Windows Defender writes several of its support logs as UTF-16 with no byte order mark. Read as
    UTF-8 some of those decode without raising at all, and every character comes back with a NUL
    after it: mojibake, handed to the analyst as evidence. The rest raise, and a strict decode
    discarded a nine-megabyte operational log over it. Neither outcome is acceptable, so the shape
    of the bytes decides, and an encoding that cannot be identified degrades instead of failing.
    """
    position = raw.tell()
    sample = raw.read(65536)
    raw.seek(position)
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if len(sample) > 16:
        # In UTF-16 text that is mostly ASCII, half the bytes are NUL, and which half says which
        # byte order it is.
        if sum(1 for i in range(1, len(sample), 2) if sample[i] == 0) > len(sample) * 0.4:
            return "utf-16-le"
        if sum(1 for i in range(0, len(sample), 2) if sample[i] == 0) > len(sample) * 0.4:
            return "utf-16-be"
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character cut in half by the end of the sample is not a failed decode.
        if exc.start < len(sample) - 4:
            return "cp1252"
    return "utf-8-sig"


_GROUPED_CELL = re.compile(r"^'[^']*'(?:,'[^']*')+$")
SPILL_KEY = "_unmappedValues"
PARTIAL_KEY = "_partialRow"
REPAIRED_KEY = "_repairedRow"
# A row with more values than its header used to abort the member. Keeping it must not mean
# building one unbounded string out of however many delimiters the file happened to contain.
MAX_SPILL_VALUES = 64
MAX_SPILL_CHARS = 4096


def _ungroup(row: list[str]) -> list[str]:
    out: list[str] = []
    for cell in row:
        value = cell.strip()
        if _GROUPED_CELL.match(value):
            out.extend(value[1:-1].split("','"))
        else:
            out.append(cell)
    return out


# A Defender support cab carries a quarter of a million lines of engine logging. One row per line
# buries the few hundred that name a threat, a quarantine, an exclusion or a change of protection
# state under the scan bookkeeping around them, and duplicates the operational event log, which
# arrives in the same cab as a .evtx and is parsed properly there. Small files are state dumps
# where every line is content, so they are kept whole. Larger ones are reduced to their signal,
# and the member says how many lines were read to find it.
# A Defender support cab carries a quarter of a million lines of engine logging. One row per line
# buries the few hundred that name a threat under the scan bookkeeping around them, and duplicates
# the operational event log, which arrives in the same cab as a .evtx and is parsed properly there.
#
# A matching line alone is not enough, though. In a resource-scan block it is the NEIGHBOURING
# lines that carry the path of the file and the name of the process, so a match brings its
# surroundings with it. Files that are state dumps rather than engine logs are kept whole however
# long they are, because in those every line is a fact about how the machine was configured.
DEFENDER_WHOLE_FILE_LINES = 500
DEFENDER_CONTEXT = 4
DEFENDER_KEEP_WHOLE = re.compile(
    r"(mpdetection|mpstateinfo|mpregistry|wdatpinfo|networkprotectionstate|wsc(info|registry)|mpsupporteffectiveconfig|securityhealth)",
    re.I,
)
# Cheap substring gate in front of the precise test. The same bytes used to take a branch that ran
# at 45 MiB/s and this one runs at 1.6, which on a public instance is an amplifier by itself.
DEFENDER_TERMS = (
    "threat",
    "detect",
    "quarantin",
    "remediat",
    "cleaned",
    "removed",
    "blocked",
    "exclusion",
    "lowfi",
    "malware",
    "trojan",
    "backdoor",
    "ransom",
    "hacktool",
    "riskware",
    "pua:",
    "unwanted",
    "tamper",
    "time protection",
    "scan result",
    "scan finished",
    "scan started",
    # switching protection off is the move an attacker makes before the rest, so it is evidence
    "removedefinitions",
    "disableantispyware",
    "disablerealtime",
    "disablebehavior",
    "disableioav",
    "disablescriptscanning",
)


# The time MPLog starts each line with, in UTC, written with or without its zone. A line of another
# Defender log that starts with one is dated only when it says its zone.
DEFENDER_LINE_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?)(Z|[+-]\d{2}:\d{2})?(?!\S)")


def _defender_signal(line: str) -> bool:
    low = line.lower()
    return any(term in low for term in DEFENDER_TERMS)


def _defender_filtered(pairs, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Lines that say something, each with the lines around it that qualify it."""
    recent: deque[tuple[int, str]] = deque(maxlen=DEFENDER_CONTEXT)
    after = 0
    last = -1
    kept = 0
    for index, line in pairs:
        if _defender_signal(line):
            for held_index, held_line in recent:
                if held_index > last:
                    kept += 1
                    last = held_index
                    yield {"Message": held_line, "LineNumber": held_index + 1}
            recent.clear()
            after = DEFENDER_CONTEXT
        elif after:
            after -= 1
        else:
            recent.append((index, line))
            continue
        if index > last:
            kept += 1
            last = index
            yield {"Message": line, "LineNumber": index + 1}
    notes["defenderKept"] = kept


def _defender_records(fh, name: str, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    def pairs():
        for index, raw_line in enumerate(fh):
            if index >= MAX_TEXT_LINES:
                notes["truncatedAtLine"] = MAX_TEXT_LINES
                return
            line = raw_line.strip()
            if line:
                yield index, line

    stream = pairs()
    head = list(islice(stream, DEFENDER_WHOLE_FILE_LINES + 1))
    if len(head) <= DEFENDER_WHOLE_FILE_LINES or DEFENDER_KEEP_WHOLE.search(name):
        for index, line in chain(head, stream):
            yield {"Message": line, "LineNumber": index + 1}
        return

    counted = {"scanned": 0}

    def counting():
        for pair in chain(head, stream):
            counted["scanned"] += 1
            yield pair

    yield from _defender_filtered(counting(), notes)
    notes["defenderScanned"] = counted["scanned"]


def _mark(out: dict[str, Any], header: list[str], key: str, value: str) -> None:
    """Record a parser marker without overwriting a column the export genuinely has."""
    while key in header:
        key += "_"
    out[key] = value


def _row_to_dict(row: list[str], header: list[str], notes: dict[str, Any]) -> dict[str, Any]:
    width = len(header)
    original = row
    if len(row) < width:
        repaired = _ungroup(row)
        # Trust the repair only when ONE cell was grouped and splitting that cell alone closes the
        # whole gap. Accepting any combination that happens to reach the header width lets a row
        # short for one reason and groupable for another be filed confidently under wrong columns.
        if len(repaired) == width and sum(1 for c in row if _GROUPED_CELL.match(c.strip())) == 1:
            row = repaired
            notes["repairedRows"] = notes.get("repairedRows", 0) + 1
    if len(row) == width:
        out = dict(zip(header, row))
        if row is not original:
            # Stamped on the row, not only counted on the member, so a row seen anywhere else
            # still says it was reassembled rather than read.
            _mark(out, header, REPAIRED_KEY, f"{len(original)} cells split to {width}")
        return out
    out = dict(zip(header, row))
    notes["malformedRows"] = notes.get("malformedRows", 0) + 1
    if len(row) < width:
        for column in header[len(row) :]:
            out[column] = ""
        _mark(out, header, PARTIAL_KEY, f"{len(row)} of {width} values")
    else:
        # Surplus values keep their content instead of being dropped: an unquoted delimiter inside
        # a command line is exactly what an analyst needs to see. Bounded, because a row of nothing
        # but delimiters used to abort the member and now becomes one enormous value instead.
        surplus = row[width:]
        spill = " | ".join(surplus[:MAX_SPILL_VALUES])[:MAX_SPILL_CHARS]
        if len(surplus) > MAX_SPILL_VALUES:
            spill += f" ... and {len(surplus) - MAX_SPILL_VALUES} more"
        _mark(out, header, SPILL_KEY, spill)
    return out


def records(path: str, name: str, notes: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
    if notes is None:
        notes = {}
    if name.lower().endswith(".xml"):
        yield from _xml_records(path, name)
        return
    with open(path, "rb") as raw:
        encoding = _text_encoding(raw)
        if encoding != "utf-8-sig":
            notes["encoding"] = encoding
        # The order of the numeric dates is the export's, read from its first megabyte before any
        # row is: the rows themselves are normalised one at a time and cannot look ahead.
        sample = raw.read(DATE_SAMPLE_BYTES)
        raw.seek(0)
        if (order := date_order(sample.decode(encoding, "replace"))) is not None:
            notes["dayFirst"] = order
        # Lenient because the encoding above is chosen, not guessed at random: what "replace"
        # covers here is a corrupt byte in one line, and losing the file over that helps nobody.
        budget = MAX_STREAM_BYTES if name.lower().endswith((".csv", ".tsv", ".json", ".jsonl", ".ndjson")) else MAX_PARSE_BYTES
        with io.TextIOWrapper(io.BufferedReader(_ByteBudget(raw, budget)), encoding=encoding, errors="replace", newline="") as fh:
            if category(name) == "defender" and name.lower().endswith((".txt", ".log")):
                yield from _defender_records(fh, name, notes)
            elif category(name) == "dhcp":
                yield from _dhcp_records(fh, notes)
            elif category(name) == "iis":
                yield from _iis_records(fh, notes)
            elif name.lower().endswith((".txt", ".log")):
                head = list(islice(fh, 200))
                if _looks_like_reg_query(head):
                    yield from _reg_query_records(chain(head, fh), notes)
                    return
                record = {}
                for index, line in enumerate(chain(head, fh)):
                    if index >= MAX_TEXT_LINES:
                        # Stop, rather than throw away the lines already read. A ten-megabyte
                        # engine log is exactly where the first hundred thousand lines are worth
                        # keeping and the file being absent is worth nothing.
                        notes["truncatedAtLine"] = MAX_TEXT_LINES
                        break
                    line = line.strip()
                    if category(name) == "connection" and (net := re.match(r"^(TCP|UDP)\s+(\S+)\s+(\S+)(?:\s+(\S+))?\s+(\d+)$", line, re.I)):
                        proto, local_ep, remote_ep, state, pid = net.groups()

                        def endpoint(value):
                            address, _, port = value.rpartition(":")
                            return address.strip("[]"), port

                        local_ip, local_port = endpoint(local_ep)
                        remote_ip, remote_port = endpoint(remote_ep)
                        yield {
                            "Protocol": proto,
                            "LocalAddress": local_ip,
                            "LocalPort": local_port,
                            "RemoteAddress": remote_ip,
                            "RemotePort": remote_port,
                            "State": state,
                            "PID": pid,
                        }
                        continue
                    match = re.match(r"^([A-Za-z][A-Za-z0-9 _-]{0,60})\s+:\s*(.*)$", line)
                    if match and category(name) != "defender":
                        k, v = match.groups()
                        k = k.strip()
                        if k in record:
                            yield record
                            record = {}
                        record[k] = v
                    elif not line and record:
                        yield record
                        record = {}
                    elif line:
                        if record:
                            yield record
                            record = {}
                        yield {"Message": line, "LineNumber": index + 1}
                if record:
                    yield record
            elif name.lower().endswith((".json", ".jsonl", ".ndjson")):
                yield from _json_records(fh, notes)
            else:
                sample = fh.read(8192)
                fh.seek(0)
                # PowerShell exports may start with a #TYPE declaration.
                if sample.startswith("#TYPE "):
                    fh.readline()
                    sample = sample.split("\n", 1)[-1]
                try:
                    dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
                except csv.Error:
                    dialect = csv.excel_tab if name.lower().endswith(".tsv") else csv.excel
                reader = csv.reader(fh, dialect=dialect)
                header = next(reader, None)
                if not header or len(set(header)) != len(header):
                    raise ValueError("missing or duplicate column names")
                for row in reader:
                    if row:
                        yield _row_to_dict(row, header, notes)


class _JsonText:
    """JSON values read one at a time from a text stream, with only the value being parsed (and
    the rest of the chunk it arrived in) held in memory."""

    CHUNK = 1024**2

    def __init__(self, fh) -> None:
        self.fh = fh
        self.buf = ""
        self.pos = 0
        self.eof = False
        self.decoder = json.JSONDecoder()

    def _more(self, size: int) -> bool:
        if self.eof:
            return False
        chunk = self.fh.read(size)
        if not chunk:
            self.eof = True
            return False
        self.buf = self.buf[self.pos :] + chunk
        self.pos = 0
        return True

    def peek(self) -> str:
        """The next character that is not whitespace, without consuming it; "" at the end."""
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in " \t\r\n":
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self._more(self.CHUNK):
                return ""

    def take(self, text: str) -> bool:
        """Consume text if it comes next (after whitespace)."""
        self.peek()
        while len(self.buf) - self.pos < len(text) and self._more(self.CHUNK):
            pass
        if self.buf.startswith(text, self.pos):
            self.pos += len(text)
            return True
        return False

    def value(self) -> Any:
        """The next value. A value cut by the end of the chunk is retried with more text, the read
        doubling each time so a large record costs one parse per doubling, not one per chunk."""
        self.peek()
        size = self.CHUNK
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buf, self.pos)
            except json.JSONDecodeError as exc:
                # A value the chunk cut short fails at the end of the text, or inside a string that
                # is still open; anything else is a damaged record, and more text will not mend it.
                cut = exc.pos >= len(self.buf) - 1 or exc.msg.startswith("Unterminated string")
                if not cut:
                    raise ValueError(f"JSON is malformed ({exc.msg}); records beyond it were not read") from None
                if len(self.buf) - self.pos > MAX_RECORD_CHARS:
                    raise ValueError(f"a JSON record is larger than {MAX_RECORD_CHARS // 1024**2:,} MiB; records beyond it were not read") from None
                if not self._more(size):
                    raise ValueError("JSON ends inside a record; records beyond it were not read") from None
                size *= 2
                continue
            # a number or a literal at the very end of the chunk may continue in the next one
            if end == len(self.buf) and not isinstance(value, (dict, list, str)) and self._more(size):
                continue
            self.pos = end
            return value


def _json_records(fh, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """The records of a JSON export, one at a time: an array of objects, a {"records": [...]}
    document, a single object (indented or not), or one object per line as Velociraptor writes its
    results/<Artifact>.json and the Zimmerman parsers their --json output.

    The whole file used to be read and parsed at once, so a result file past the parse ceiling gave
    no row at all, and one line that did not parse failed every line around it. A line or array item
    that is not an object, and a line that does not parse, is counted in notes["unreadableRecords"]
    and passed over; a document that breaks off ends the member, with the records before it kept.
    """
    reader = _JsonText(fh)

    def unreadable() -> None:
        notes["unreadableRecords"] = notes.get("unreadableRecords", 0) + 1

    def array() -> Iterator[dict[str, Any]]:
        if reader.take("]"):
            return
        while True:
            item = reader.value()
            if isinstance(item, dict):
                yield item
            else:
                unreadable()
            if reader.take(","):
                continue
            if reader.take("]"):
                return
            raise ValueError("JSON array is malformed between two records; records beyond it were not read")

    first = reader.peek()
    if first == "[":
        reader.take("[")
        yield from array()
        if reader.peek():
            raise ValueError("text follows the JSON array and was not read")
    elif first == "{" and reader.take("{") and reader.take('"records"') and reader.take(":") and reader.take("["):
        yield from array()
        if not reader.take("}") or reader.peek():
            raise ValueError("a records document holds more than its records array; what follows it was not read")
    elif first == "{":
        # One record per line is the common case and the one that can pass over a damaged line.
        # An object indented over several lines opens with a line holding only its brace.
        fh.seek(0)
        lines = iter(lambda: fh.readline(MAX_RECORD_CHARS + 1), "")
        opening = next((line for line in lines if line.strip()), "")
        fh.seek(0)
        reader = _JsonText(fh)
        if opening.strip() == "{":
            while reader.peek():
                record = reader.value()
                if isinstance(record, dict):
                    yield record
                else:
                    unreadable()
            return
        for line in iter(lambda: fh.readline(MAX_RECORD_CHARS + 1), ""):
            if len(line) > MAX_RECORD_CHARS and not line.endswith("\n"):
                unreadable()
                # the rest of an oversized line is read past, never held
                while (rest := fh.readline(MAX_RECORD_CHARS)) and not rest.endswith("\n"):
                    pass
                continue
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                unreadable()
                continue
            if isinstance(record, dict):
                yield record
            else:
                unreadable()
    elif first:
        raise ValueError("expected an object, an array of objects, a records array or one object per line")


def _dhcp_records(fh, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """The lines of a DHCP server audit log: a legend, then a CSV header and one line per record."""
    header: list[str] | None = None
    for index, line in enumerate(fh):
        if index >= MAX_TEXT_LINES:
            notes["truncatedAtLine"] = MAX_TEXT_LINES
            break
        line = line.strip()
        if not line:
            continue
        if header is None:
            if _DHCP_HEADER.match(line):
                header = [h.strip().rstrip(".") for h in line.split(",")]
            continue
        cells = next(csv.reader([line]), [])
        if not cells or not cells[0].strip().isdigit():
            continue
        row = {(header[i] if i < len(header) else f"Column{i + 1}"): c.strip() for i, c in enumerate(cells)}
        row["LineNumber"] = index + 1
        yield row


def _dhcp_row(raw: dict[str, Any], index: int, context: dict[str, Any]) -> dict[str, Any]:
    """A DHCP audit record. Its date and time are the server's local time, written without the zone,
    so it has no time on the case's timeline: it says which host had an address, not exactly when."""
    ip = str(raw.get("IP Address") or raw.get("IPV6 Address") or "").strip() or None
    host = str(raw.get("Host Name") or "").strip() or None
    mac = str(raw.get("MAC Address") or "").strip() or None
    rid = str(raw.get("ID") or "").strip()
    what = DHCP_EVENTS.get(rid) or str(raw.get("Description") or "").strip() or "record"
    local = f"{raw.get('Date') or ''} {raw.get('Time') or ''}".strip()
    return {
        "recordKind": "observation",
        "artifactType": "dhcp",
        "eventId": None,
        "ts": None,
        "observedAt": None,
        "sourceIndex": index,
        "parserVersion": VERSION,
        "provider": "Microsoft-Windows-DHCP-Server",
        "channel": "DHCP audit log",
        "category": "collection:dhcp",
        "computer": context.get("host"),
        "ipAddress": ip,
        "workstation": host,
        "summary": (
            f"DHCP {rid} {what}: {ip or '?'}" + (f" to {host}" if host else "") + (f" ({mac})" if mac else "") + (f", {local} server time" if local else "")
        )[:2000],
        "data": raw,
    }


def _iis_records(fh, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """The requests of an IIS log in the W3C extended format. The columns are those of the last
    #Fields line, which IIS writes again whenever the site restarts or its logging changes.

    IIS writes a space in the user agent and the referrer as "+", but a URI stem as it came, so a
    request whose path holds spaces (the shape of the NemesIIS exploit, among others) has more
    values than the header has names: the values on either side of the stem are taken from the
    ends of the line, and what is left between them is the stem."""
    fields: list[str] | None = None
    software = None
    for index, line in enumerate(fh):
        if index >= IIS_MAX_LINES:
            notes["truncatedAtLine"] = IIS_MAX_LINES
            break
        line = line.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = line[len("#Fields:") :].split()
            elif line.startswith("#Software:"):
                software = line[len("#Software:") :].strip()
            continue
        if not fields:
            continue
        values = line.split(" ")
        if len(values) > len(fields) and "cs-uri-stem" in fields:
            at = fields.index("cs-uri-stem")
            after = len(fields) - at - 1
            values = [*values[:at], " ".join(values[at : len(values) - after]), *values[len(values) - after :]]
            notes["iisSpacedPaths"] = notes.get("iisSpacedPaths", 0) + 1
        row: dict[str, Any] = {}
        for i, value in enumerate(values):
            name = fields[i] if i < len(fields) else f"Column{i + 1}"
            row[name] = None if value == "-" else value
        if len(values) < len(fields):
            notes["malformedRows"] = notes.get("malformedRows", 0) + 1
            row[PARTIAL_KEY] = True
        if software:
            row["#Software"] = software
        row["LineNumber"] = index + 1
        yield row


def _iis_row(raw: dict[str, Any], index: int, context: dict[str, Any]) -> dict[str, Any]:
    """One request an IIS site answered. W3C logs write the date and time in UTC."""

    def get(name: str) -> str | None:
        value = raw.get(name)
        return str(value) if value not in (None, "") else None

    when = f"{get('date') or ''}T{get('time') or ''}Z"
    try:
        ts = int(datetime.fromisoformat(when.replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        ts = None
    stem = get("cs-uri-stem") or ""
    query = get("cs-uri-query")
    url = stem + (f"?{query}" if query else "")
    row: dict[str, Any] = {
        "recordKind": "event" if ts is not None else "observation",
        "artifactType": "iis",
        "eventId": None,
        "ts": ts,
        "observedAt": None,
        "sourceIndex": index,
        "parserVersion": VERSION,
        "provider": "Microsoft-Windows-IIS-Logging",
        "channel": "IIS W3C log",
        "category": "collection:iis",
        "computer": context.get("host"),
        "url": url or None,
        "query": query,
        "data": raw,
    }
    for column, field in IIS_COLUMNS.items():
        if (value := get(column)) is not None:
            row[field] = value
    method = row.get("operation") or "?"
    status = row.get("status") or "?"
    client = f" from {row['ipAddress']}" if row.get("ipAddress") else ""
    agent = get("cs(User-Agent)")
    row["summary"] = f"IIS {method} {url or '/'} -> {status}{client}{f' ({agent})' if agent else ''}"[:2000]
    return row


# The four times NTFS keeps per attribute, in MACB order: the letter, what it records, and the
# stem of MFTECmd's column for it (0x10 = $STANDARD_INFORMATION, 0x30 = $FILE_NAME).
MACB = (("M", "modified", "LastModified"), ("A", "accessed", "LastAccess"), ("C", "changed", "LastRecordChange"), ("B", "created", "Created"))
_MACB_NAME = {letter: what for letter, what, _stem in MACB}
_ZERO_FRACTION = re.compile(r"\.0+$")


def macb_times(values: dict[str, dict[str, int | None]]) -> list[tuple[int, str, str]]:
    """One (time, meaning, MACB) per distinct time of an MFT entry.

    Every distinct $STANDARD_INFORMATION time is a row; a $FILE_NAME time is one only where it
    differs from the $SI time of the same kind, since that difference is the point of reading it.
    Times that coincide share a row, marked the way super-timelines do: "SI M..B" is the entry's
    $SI modified and created time. The $SI row that holds the creation time comes first.
    """
    out: list[tuple[int, str, str]] = []
    for attr in ("SI", "FN"):
        groups: dict[int, list[str]] = {}
        for letter, _what, _stem in MACB:
            ms = values.get(attr, {}).get(letter)
            if ms is None or (attr == "FN" and values.get("SI", {}).get(letter) == ms):
                continue
            groups.setdefault(ms, []).append(letter)
        ordered = sorted(groups.items(), key=lambda item: ("B" not in item[1], item[0]))
        for ms, letters in ordered:
            meaning = f"{attr} " + ", ".join(_MACB_NAME[x] for x in "BMCA" if x in letters)
            out.append((ms, meaning, f"{attr} " + "".join(x if x in letters else "." for x in "MACB")))
    return out


def timestomp_hints(si_created: int | None, fn_created: int | None, si_text: list[str | None], flags: tuple[bool, bool] = (False, False)) -> list[str]:
    """What an MFT entry shows of its $SI times having been set by hand, as statements.

    Tools that set file times write $STANDARD_INFORMATION through the documented API and cannot
    reach $FILE_NAME, so a creation time earlier in $SI than in $FN is the classic sign; a $SI
    time with no sub-second part at all is the other, since NTFS keeps 100 ns. Both have innocent
    causes (archive extraction, some installers), so these are leads, not findings.
    """
    hints = []
    if flags[0] or (si_created is not None and fn_created is not None and si_created < fn_created):
        hints.append("$SI created is earlier than $FN created")
    if flags[1] or any(t and _ZERO_FRACTION.search(t.strip()) for t in si_text):
        hints.append("$SI times have no sub-second part")
    return hints


def normalize(raw: dict[str, Any], name: str, index: int, context: dict[str, Any], notes: dict[str, Any] | None = None) -> dict[str, Any]:
    """The record as one row: for an artifact with several times, the row of its first."""
    return _normalize(raw, name, index, context, notes)[0]


def normalize_rows(raw: dict[str, Any], name: str, index: int, context: dict[str, Any], notes: dict[str, Any] | None = None) -> Iterator[dict[str, Any]]:
    """The record as rows, one per moment it records: an MFT entry's distinct MACB times, a
    prefetch file's last and earlier runs. Every row is the same record (same source index and
    data); only the time and what that time means differ. notes is the one records() filled for
    the same export: it gives the order of its numeric dates and counts the rows left untimed."""
    row, more = _normalize(raw, name, index, context, notes)
    yield row
    for extra in more:
        yield {**row, **extra}


def _normalize(
    raw: dict[str, Any], name: str, index: int, context: dict[str, Any], notes: dict[str, Any] | None = None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if category(name) == "dhcp":
        return _dhcp_row(raw, index, context), []
    if category(name) == "iis":
        return _iis_row(raw, index, context), []
    if category(name) == "deception":
        from services.parsers.deception import normalize as normalize_deception

        return normalize_deception(raw, index, context), []
    notes = {} if notes is None else notes
    # DFIR-ORC documents its dates as month-first; any other export shows its order in its dates
    day_first = notes.get("dayFirst", False if any(key(PurePosixPath(name.replace("\\", "/")).stem).startswith(p) for p, _kind in ORC_TOOLS) else None)
    undated = False

    def utc(value: Any) -> int | None:
        nonlocal undated
        ms = timestamp_utc(value, day_first)
        if ms is None and day_first is None and ambiguous_date(value):
            undated = True
        return ms

    raw = _flatten(raw)
    fields = {key(k): v for k, v in raw.items()}
    exported = _event_export(raw, fields, _ez_kind(fields) or category(name), name, index, context, utc)
    if exported is not None:
        if undated:
            notes["undatedRows"] = notes.get("undatedRows", 0) + 1
        return exported, []
    more: list[dict[str, Any]] = []

    def get(*names: str) -> str | None:
        for n in names:
            v = fields.get(key(n))
            if v is not None and str(v).strip() and not isinstance(v, (dict, list)):
                return str(v).strip()
        return None

    kind = _ez_kind(fields) or category(name) or "unknown"
    observed_text = get("CollectedAt", "CollectionTime", "CollectionTimestamp", "ObservedAt") or context.get("collectedAt")
    row: dict[str, Any] = {
        "recordKind": "observation",
        "artifactType": kind,
        "eventId": None,
        "ts": None,
        "observedAt": timestamp(observed_text),
        "sourceIndex": index,
        "parserVersion": VERSION,
        "provider": "REMN Collection",
        "category": f"collection:{kind}",
        "computer": get("ComputerName", "Computer", "HostName", "PSComputerName", "MachineName") or context.get("host"),
        "data": raw,
    }
    mappings = {
        "targetUser": ("UserName", "User", "AccountName", "Account", "RunAsUser", "ClientUserName", "Exécuter en tant qu'utilisateur"),
        "targetDomain": ("Domain", "DomainName"),
        "targetSid": ("SID", "UserSid"),
        "image": ("ExecutablePath", "ImagePath", "Image", "ProcessPath"),
        "commandLine": ("CommandLine", "Command", "Task To Run", "Tâche à exécuter"),
        "processGuid": ("ProcessGuid",),
        "parentProcessGuid": ("ParentProcessGuid",),
        "processId": ("ProcessId", "PID", "OwningProcess", "Id"),
        "parentProcessId": ("ParentProcessId", "PPID"),
        "destinationIp": ("RemoteAddress", "RemoteIP", "DestinationIp", "Raddr.IP"),
        "destinationPort": ("RemotePort", "DestinationPort", "Raddr.Port"),
        "sourceIp": ("LocalAddress", "LocalIP", "SourceIp", "Laddr.IP"),
        "sourcePort": ("LocalPort", "SourcePort", "Laddr.Port"),
        "protocol": ("Protocol",),
        "status": ("State", "Status"),
        "query": ("DomainName", "QueryName") if kind == "connection" else (),
        "serviceAccount": ("StartName", "ServiceAccount"),
        "groupName": ("GroupName", "Group"),
        "shareName": ("ShareName", "Share"),
        "destinationHostname": ("RemoteHost", "DestinationHostname", "ClientComputerName"),
        "processStart": ("CreationDate", "StartTime", "ProcessStartTime"),
        "processEnd": ("EndTime", "ProcessEndTime", "ExitTime"),
        "bootId": ("BootId", "BootIdentifier"),
        "logonGuid": ("LogonGuid",),
        "targetLogonId": ("TargetLogonId", "LogonId"),
    }
    for target, aliases in mappings.items():
        if (v := get(*aliases)) is not None:
            row[target] = v
    for n in ("processId", "sourcePort", "destinationPort"):
        try:
            v = row.get(n)
            row[n] = int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v) if v is not None else None
        except (ValueError, TypeError):
            row[n] = None
    if kind == "process":
        row["processName"] = get("ProcessName", "Name") or row.get("image")
    row["name"] = get("Name", "DisplayName", "Entry", "EntryName", "ValueName", "Nom de la tâche")
    row["message"] = get("Message")
    if kind == "defender" and row["message"]:
        found = THREAT_NAME.search(row["message"])
        if found:
            row["threatName"] = found.group(1)
        stamped = DEFENDER_LINE_TIME.match(row["message"])
        if stamped and stamped.group(2):
            row["ts"] = timestamp(stamped.group(0))
        elif stamped and PurePosixPath(name.replace("\\", "/")).name.lower().startswith("mplog"):
            row["ts"] = timestamp_utc(stamped.group(1))
        if row["ts"] is not None:
            row["recordKind"] = "event"
    if kind == "account":
        row["targetUser"] = row.get("targetUser") or get("Name")
        row["memberName"] = get("MemberName", "Member")
    if kind == "program":
        row["company"] = get("Publisher", "Vendor", "Company")
        row["path"] = get("InstallLocation", "InstallSource")
    if kind == "service":
        row["serviceName"] = get("ServiceName", "Name", "DisplayName")
        row["serviceFile"] = get("PathName", "BinaryPathName", "ImagePath")
    if kind == "task":
        row["taskName"] = get("TaskName", "TaskPath", "Name", "Nom de la tâche")
        row["image"] = row.get("image") or get("Execute", "Executable") or _first_token(row.get("commandLine"))
    if kind in ("file", "prefetch", "autorun"):
        row["path"] = get("FullName", "Path", "ImagePath", "FilePath")
    if kind == "autorun":
        row["image"] = row.get("image") or get("LaunchString") or _launch_image(get("Data"))
        row["targetObject"] = get("Key", "KeyPath", "RegistryKey", "Entry Location")
    if kind == "program":
        row["path"] = row.get("path") or get("RootDirPath")
    if kind in (
        "amcache",
        "shimcache",
        "userassist",
        "bam",
        "shellbag",
        "sru",
        "activity",
        "browser-history",
        "browser-download",
        "powershell-history",
        "registry",
        "file",
        "mft",
        "usn",
    ):
        candidate = get("FullPath", "Path", "AbsolutePath", "LocalPath", "TargetIDAbsolutePath", "FullName", "ExeInfo", "ImagePath", "FilePath")
        if kind == "mft" and not candidate:
            # Velociraptor's MFT artifact names the entry's path OSPath; in its other artifacts
            # OSPath can be the file the rows were read from, so only here is it the entry's own
            candidate = get("OSPath")
        leaf = get("FileName") if kind != "usn" else get("Name")
        if kind in ("file", "mft", "usn") and not candidate and leaf:
            # MFTECmd writes the parent path apart, and leaves it empty in a $J read without the $MFT
            parent = get("ParentPath")
            candidate = parent.rstrip("\\") + "\\" + leaf if parent else leaf
        row["path"] = row.get("path") or candidate
        if kind in ("amcache", "shimcache", "userassist", "bam", "sru"):
            row["image"] = row.get("image") or candidate
        if kind == "registry":
            row["targetObject"] = get("KeyPath", "Key")
            row["name"] = row.get("name") or get("ValueName")
            row["image"] = row.get("image") or _launch_image(get("ValueData", "Data"))
        if kind == "file":
            row["commandLine"] = row.get("commandLine") or get("Arguments")
            row["url"] = get("URL", "Url")
        if kind in ("browser-history", "browser-download"):
            row["url"] = get("URL", "Url", "VisitURL")
        # A link file's own times are when the user opened the target (SourceModified: last opened);
        # TargetModified is the target file's time, not an action of the user's, so it comes after.
        when = get(
            "LastRun",
            "Timestamp",
            "TimeStamp",
            "FileKeyLastWriteTimestamp",
            "LastWriteTimestamp",
            "LastWriteTime",
            "SourceModified",
            "SourceCreated",
            "TargetModified",
            "Created0x10",
            "LastModificationDate",
            "LinkDate",
            "LastVisitedTime",
            "VisitTime",
        )
        # A registry last-write time stays metadata, as it does for hives decoded natively. ShimCache
        # holds the file's own modification time and PowerShell history no time per line, so neither
        # is an event; the other exports carry a moment something happened.
        if kind not in ("registry", "shimcache", "powershell-history", "mft", "usn"):
            row["ts"] = row.get("ts") or utc(when)
        if kind == "usn":
            # when the change was journaled, and what the change was: the reasons are the
            # operation, as a UAL record's is ("FileCreate|Close", "DataExtend|DataOverwrite")
            row["ts"] = utc(get("UpdateTimestamp"))
            row["name"] = row.get("name") or get("Name")
            row["operation"] = get("UpdateReasons")
            row["description"] = f"USN {row['operation'] or 'update'}"
        if kind == "mft":
            text = {attr: {letter: get(f"{stem}{code}") for letter, _what, stem in MACB} for attr, code in (("SI", "0x10"), ("FN", "0x30"))}
            values = {attr: {letter: utc(v) for letter, v in times.items()} for attr, times in text.items()}
            times = macb_times(values)
            hints = timestomp_hints(
                values["SI"]["B"],
                values["FN"]["B"],
                [text["SI"]["B"], text["SI"]["M"]],
                ((get("SI<FN") or "").lower() == "true", (get("uSecZeros") or "").lower() == "true"),
            )
            row["name"] = row.get("name") or get("FileName")
            if hints:
                # stamped on the record, so a rule or a search can find it as well as a reader
                _mark(raw, list(raw), "_timestompHints", "; ".join(hints))
            row["_timestomp"] = f"; possible timestomping: {'; '.join(hints)}" if hints else ""
            rows = [{"ts": ms, "description": meaning, "_macb": macb} for ms, meaning, macb in times]
            if rows:
                row.update(rows[0])
                more.extend(rows[1:])
        if row["ts"] is not None:
            row["recordKind"] = "event"
    hashes = []
    for algorithm, length in (("SHA256", 64), ("SHA1", 40), ("MD5", 32)):
        v = get(algorithm)
        if v and re.fullmatch(rf"[a-fA-F0-9]{{{length}}}", v):
            hashes.append(f"{algorithm}={v.lower()}")
    row["hashes"] = ",".join(hashes) or None
    # Collection timestamps and file timestamps remain raw unless explicitly identified.
    # Prefetch exports can provide an execution timestamp; it is not a collection time.
    if kind == "prefetch":
        row["processName"] = row.get("processName") or get("ExecutableName", "Executable", "Name")
        loaded = get("FilesLoaded")
        if loaded and not row.get("image"):
            row["image"] = row["path"] = _prefetch_image(row.get("processName"), [p.strip() for p in loaded.split(",")])
        row["ts"] = timestamp(get("LastRunTime", "LastExecutionTime")) or utc(get("LastRun"))
        if row["ts"] is not None:
            row["recordKind"] = "event"
            # PECmd writes the last run and up to seven before it; each is an execution
            earlier = sorted({ms for i in range(8) if (ms := utc(get(f"PreviousRun{i}"))) is not None and ms != row["ts"]}, reverse=True)
            row["description"] = "prefetch last run" if get("LastRun") and not get("LastRunTime", "LastExecutionTime") else "prefetch run"
            more.extend({"ts": ms, "description": "prefetch earlier run"} for ms in earlier)
    label = row.get("taskName") or row.get("serviceName") or row.get("image") or row.get("path") or get("Name", "DisplayName", "UserName") or kind
    row["summary"] = f"{kind}: {label}"[:2000]
    if kind == "autorun" and row.get("targetObject"):
        launches = f" -> {row['image']}" if row.get("image") else ""
        row["summary"] = f"autorun: {row['targetObject']}\\{row.get('name') or ''}{launches}"[:2000]
    if row.get("message"):
        row["summary"] = f"{kind}: {row['message']}"[:2000]
    if kind == "usn":
        row["summary"] = f"usn: {row.get('path') or row.get('name') or 'entry'} ({row['operation'] or 'update'})"[:2000]
    if undated:
        # kept as written in data, and counted on the member so the gap on the timeline is said
        notes["undatedRows"] = notes.get("undatedRows", 0) + 1
    if kind == "mft":
        # which of the entry's times this row is, on the line the timeline shows
        label = row.get("path") or row.get("name") or "entry"
        lead = row.pop("_timestomp", "")
        for each in (row, *more):
            macb = each.pop("_macb", None)
            each["summary"] = (f"mft: {label} ({macb}){lead}" if macb else f"mft: {label}{lead}")[:2000]
    return row, more


def native_records(kind: str, path: str, name: str, context: dict, tmp_dir: str):
    from services.parsers import native

    yield from native_rows(kind, native.records(kind, path, tmp_dir), name, context)


def native_rows(kind: str, raw_records, name: str, context: dict):
    """Normalize records a decoder produced. How they were decoded is the caller's business, so
    one artifact at a time and a whole group in one worker share this."""
    for i, raw in enumerate(raw_records):
        row = normalize(raw, f"{'Prefetch Files' if kind == 'prefetch' else 'Registry'}/{name}", i, context)
        row["parserVersion"] = f"dissect-{kind}/1"
        if kind == "prefetch":
            row["processName"] = raw.get("Name")
            executable = _prefetch_image(raw.get("Name"), raw.get("ReferencedFiles")) or raw.get("ExecutablePath")
            if executable:
                row["image"] = executable
                row["path"] = executable
        else:
            row["targetObject"] = raw["KeyPath"]
            row["data"]["keyLastWriteTime"] = raw.get("LastWriteTime")
            values = raw.get("Values") or {}
            if re.search(r"\\Services\\[^\\]+$", raw["KeyPath"], re.I) and "ImagePath" in values:
                row.update(
                    artifactType="service",
                    category="collection:service",
                    serviceName=raw["KeyPath"].rsplit("\\", 1)[-1],
                    serviceFile=values["ImagePath"],
                    serviceAccount=values.get("ObjectName"),
                )
            elif re.search(r"\\Run(?:Once)?$", raw["KeyPath"], re.I):
                for value_name, value in values.items():
                    yield {
                        **row,
                        "artifactType": "autorun",
                        "category": "collection:autorun",
                        "name": value_name,
                        "image": value if isinstance(value, str) else None,
                        "commandLine": value if isinstance(value, str) else None,
                        "summary": f"autorun: {value_name} → {value}"[:2000],
                    }
                continue
        yield row
