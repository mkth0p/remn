"""
Microsoft Defender for Endpoint device timeline -> event rows.

Defender for Endpoint keeps its own record of what happened on a device: processes started,
network connections, files written, registry values set, DNS answers, logons, images loaded. The
portal exports a device's timeline as CSV (Devices > a device > Timeline > Export, columns "Event
Time", "Machine Id", "Computer Name", "Action Type" ...), and an Advanced Hunting query over the
Device*Events tables exports the same records under the tables' own names ("Timestamp",
"DeviceId", "DeviceName", "ActionType" ...). Both are read here.

A record whose ActionType has a Sysmon or Security equivalent is written as that event, so the
rules, stories and graph read it as they read a host's own logs:

    ProcessCreated                         Sysmon 1   process creation
    ConnectionSuccess / ConnectionAttempt
    / InboundConnectionAccepted            Sysmon 3   network connection
    ImageLoaded                            Sysmon 7   image loaded
    CreateRemoteThreadApiCall              Sysmon 8   remote thread
    OpenProcessApiCall                     Sysmon 10  process access
    FileCreated                            Sysmon 11  file created
    RegistryKeyCreated / RegistryKeyDeleted
    / RegistryValueDeleted                 Sysmon 12  registry object added or deleted
    RegistryValueSet                       Sysmon 13  registry value set
    RegistryKeyRenamed                     Sysmon 14  registry object renamed
    NamedPipeEvent                         Sysmon 17  pipe created
    DnsQueryResponse                       Sysmon 22  DNS query
    FileDeleted                            Sysmon 23  file deleted
    LogonSuccess / LogonFailed             Security 4624 / 4625

Its provider says where it came from ("Microsoft-Windows-Sysmon via Defender for Endpoint"), and
its channel is the channel of the event it stands for, which is what the rules select on. Every
other record (antivirus detections, scheduled task and service changes, USB mounts, ASR and
exploit-guard events ...) is kept as a row of provider "Microsoft Defender for Endpoint" with its
ActionType as the operation, to search and filter; no Windows rule reads it. A record Defender
links to an alert keeps the alert ids, severities and categories.

Defender for Endpoint samples and caps what it records, so a timeline holds fewer events than the
device's own logs, and none of what the Security log holds besides logons.

The times have no zone ("2026-12-01T08:03:15.633"): they are read in the zone set for the
evidence, else as UTC, and the file's entry says which.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from typing import Any

from services.parsers import evtx_parser

FORMAT = "mde-timeline-csv"
PROVIDER = "Microsoft Defender for Endpoint"
CHANNEL = "Defender for Endpoint timeline"
_SYSMON_PROVIDER = "Microsoft-Windows-Sysmon via Defender for Endpoint"
_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_SECURITY_PROVIDER = "Microsoft-Windows-Security-Auditing via Defender for Endpoint"

# The portal's column names, written as Advanced Hunting writes them. The other columns of the
# portal export are the Advanced Hunting names with spaces ("Initiating Process File Name").
_PORTAL_NAMES = {
    "eventtime": "Timestamp",
    "machineid": "DeviceId",
    "computername": "DeviceName",
    "remotecomputername": "RemoteDeviceName",
}

# Advanced Hunting's columns, by their name without case, spaces or underscores
_NAMES = {
    re.sub(r"[^a-z0-9]", "", n.lower()): n
    for n in (
        "Timestamp DeviceId DeviceName ActionType FileName FolderPath SHA1 SHA256 MD5 ProcessCommandLine AccountDomain "
        "AccountName AccountSid LogonId ProcessId ProcessCreationTime ProcessTokenElevation RegistryKey RegistryValueName "
        "RegistryValueData RemoteUrl RemoteDeviceName RemoteIP RemotePort LocalIP LocalPort FileOriginUrl FileOriginIP "
        "InitiatingProcessSHA1 InitiatingProcessSHA256 InitiatingProcessFileName InitiatingProcessFolderPath "
        "InitiatingProcessId InitiatingProcessCommandLine InitiatingProcessCreationTime InitiatingProcessIntegrityLevel "
        "InitiatingProcessTokenElevation InitiatingProcessParentId InitiatingProcessParentFileName "
        "InitiatingProcessParentCreationTime InitiatingProcessMD5 InitiatingProcessAccountDomain "
        "InitiatingProcessAccountName InitiatingProcessAccountSid InitiatingProcessAccountUpn "
        "InitiatingProcessLogonId InitiatingProcessVersionInfoOriginalFileName ReportId AdditionalFields TypedDetails "
        "AppGuardContainerId Protocol LogonType ProcessIntegrityLevel RegistryValueType PreviousRegistryValueName "
        "PreviousRegistryValueData PreviousRegistryKey FileOriginReferrerUrl SensitivityLabel SensitivitySubLabel "
        "IsEndpointDlpApplied IsAzureInfoProtectionApplied AlertIds Categories Severities IsMarked DataType "
        "RemoteIPType LocalIPType FailureReason IsLocalAdmin RemoteDeviceName"
    ).split()
}

# Columns kept in the row's data under another name: under their own, the event-log reader would
# take them for the Windows field of that name (AccountName is a service account there, ProcessId
# the process that wrote the record).
_DATA_RENAMED = {"AccountName": "MdeAccountName", "ProcessId": "MdeProcessId", "Protocol": "MdeProtocol", "LogonType": "MdeLogonType"}

_LOGON_TYPES = {
    "interactive": 2,
    "network": 3,
    "batch": 4,
    "service": 5,
    "unlock": 7,
    "networkcleartext": 8,
    "newcredentials": 9,
    "remoteinteractive": 10,
    "cachedinteractive": 11,
    "cachedremoteinteractive": 12,
    "cachedunlock": 13,
}

# the hive names Defender writes in full, as Sysmon writes them
_HIVES = (
    ("HKEY_LOCAL_MACHINE", "HKLM"),
    ("HKEY_CURRENT_USER", "HKU"),
    ("HKEY_USERS", "HKU"),
    ("HKEY_CLASSES_ROOT", "HKCR"),
    ("HKEY_CURRENT_CONFIG", "HKLM\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current"),
)

_SEVERITY_LEVEL = {"high": 2, "critical": 1, "medium": 3, "low": 4, "informational": 4}


def _key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def column(name: Any) -> str | None:
    """The Advanced Hunting name of a column of either export, or None."""
    k = _key(name)
    return _PORTAL_NAMES.get(k) or _NAMES.get(k)


def is_timeline(columns: Iterable[Any]) -> bool:
    """Whether a CSV header is a device timeline's: a time, a device and an action type."""
    names = {column(c) for c in columns}
    return {"Timestamp", "DeviceName", "ActionType"} <= names and bool(names & {"DeviceId", "ReportId", "InitiatingProcessFileName"})


def detect(columns: Iterable[Any]) -> str | None:
    return FORMAT if is_timeline(columns) else None


def _path(folder: str, name: str) -> str:
    """The full path of a file: Defender's FolderPath holds the file name for most action types,
    and only the folder for some."""
    if not folder:
        return name
    if not name or folder.lower().endswith(name.lower()):
        return folder
    return folder.rstrip("\\/") + "\\" + name


def _user(domain: str, name: str) -> str:
    return f"{domain}\\{name}" if domain and name else name or ""


def _hashes(sha1: str, md5: str, sha256: str) -> str:
    return ",".join(f"{k}={v.upper()}" for k, v in (("SHA1", sha1), ("MD5", md5), ("SHA256", sha256)) if v)


def _hex(v: Any) -> str:
    try:
        return hex(int(str(v).strip()))
    except (TypeError, ValueError):
        return str(v or "")


def _registry_key(key: str) -> str:
    """A key as Sysmon writes it: HKLM\\..., and a user's hive as HKU\\<SID>\\..."""
    if key.upper().startswith("HKEY_CURRENT_USER") and not re.match(r"^HKEY_CURRENT_USER\\S-1-", key, re.IGNORECASE):
        return "HKCU" + key[len("HKEY_CURRENT_USER") :]
    for long, short in _HIVES:
        if key.upper().startswith(long):
            return short + key[len(long) :]
    return key


def _registry_details(value: str, kind: str) -> str:
    """A value's data as Sysmon writes it: a DWORD as "DWORD (0x00000001)"."""
    k = kind.strip().lower()
    if k == "dword":
        try:
            return f"DWORD (0x{int(value, 0) & 0xFFFFFFFF:08x})"
        except ValueError:
            return value
    if k == "qword":
        try:
            n = int(value, 0) & 0xFFFFFFFFFFFFFFFF
            return f"QWORD (0x{n >> 32:08x}-0x{n & 0xFFFFFFFF:08x})"
        except ValueError:
            return value
    if k == "binary":
        return "Binary Data"
    return value


def _additional(value: str) -> dict[str, Any]:
    if not value or value.lstrip()[:1] != "{":
        return {}
    try:
        out = json.loads(value)
    except ValueError:
        return {}
    return out if isinstance(out, dict) else {}


def _dns_results(af: dict[str, Any]) -> str:
    results = af.get("DnsQueryResult")
    if isinstance(results, str):
        try:
            results = json.loads(results)
        except ValueError:
            return results
    if isinstance(results, list):
        parts = []
        for r in results:
            if isinstance(r, dict):
                v = r.get("IpAddress") or r.get("CName") or r.get("Data") or r.get("Name")
                if v:
                    parts.append(str(v))
            elif r:
                parts.append(str(r))
        return ";".join(parts)
    return ""


def _initiator(r: dict[str, str]) -> dict[str, str]:
    """The Sysmon fields that name the process that acted."""
    return {
        "Image": _path(r.get("InitiatingProcessFolderPath", ""), r.get("InitiatingProcessFileName", "")),
        "ProcessId": r.get("InitiatingProcessId", ""),
        "User": _user(r.get("InitiatingProcessAccountDomain", ""), r.get("InitiatingProcessAccountName", "")),
    }


def _sysmon(action: str, r: dict[str, str], af: dict[str, Any]) -> tuple[int, dict[str, str]] | None:
    """The Sysmon event id and EventData of a record, or None when it has no Sysmon equivalent."""
    target = _path(r.get("FolderPath", ""), r.get("FileName", ""))
    if action == "ProcessCreated":
        return 1, {
            "Image": target,
            "OriginalFileName": af.get("OriginalFileName") or "",
            "CommandLine": r.get("ProcessCommandLine", ""),
            "User": _user(r.get("AccountDomain", ""), r.get("AccountName", "")),
            "ProcessId": r.get("ProcessId", ""),
            "LogonId": _hex(r["LogonId"]) if r.get("LogonId") else "",
            "IntegrityLevel": r.get("ProcessIntegrityLevel", ""),
            "Hashes": _hashes(r.get("SHA1", ""), r.get("MD5", ""), r.get("SHA256", "")),
            "ParentImage": _path(r.get("InitiatingProcessFolderPath", ""), r.get("InitiatingProcessFileName", "")),
            "ParentCommandLine": r.get("InitiatingProcessCommandLine", ""),
            "ParentProcessId": r.get("InitiatingProcessId", ""),
            "ParentUser": _user(r.get("InitiatingProcessAccountDomain", ""), r.get("InitiatingProcessAccountName", "")),
        }
    if action in ("ConnectionSuccess", "ConnectionAttempt", "InboundConnectionAccepted"):
        inbound = action == "InboundConnectionAccepted"
        local = (r.get("LocalIP", ""), r.get("LocalPort", ""))
        remote = (r.get("RemoteIP", ""), r.get("RemotePort", ""))
        src, dst = (remote, local) if inbound else (local, remote)
        return 3, {
            **_initiator(r),
            "Protocol": r.get("Protocol", "").lower(),
            "Initiated": "false" if inbound else "true",
            "SourceIp": src[0],
            "SourcePort": src[1],
            "DestinationIp": dst[0],
            "DestinationPort": dst[1],
            "DestinationHostname": "" if inbound else r.get("RemoteUrl", ""),
        }
    if action == "ImageLoaded":
        return 7, {**_initiator(r), "ImageLoaded": target, "Hashes": _hashes(r.get("SHA1", ""), r.get("MD5", ""), r.get("SHA256", ""))}
    if action in ("CreateRemoteThreadApiCall", "OpenProcessApiCall"):
        data = {
            "SourceImage": _path(r.get("InitiatingProcessFolderPath", ""), r.get("InitiatingProcessFileName", "")),
            "SourceProcessId": r.get("InitiatingProcessId", ""),
            "SourceUser": _user(r.get("InitiatingProcessAccountDomain", ""), r.get("InitiatingProcessAccountName", "")),
            "TargetImage": target,
            "TargetProcessId": r.get("ProcessId", ""),
        }
        if action == "OpenProcessApiCall":
            data["GrantedAccess"] = _hex(af["DesiredAccess"]) if af.get("DesiredAccess") not in (None, "") else ""
            return 10, data
        return 8, data
    if action in ("FileCreated", "FileDeleted"):
        return (11 if action == "FileCreated" else 23), {**_initiator(r), "TargetFilename": target}
    if action.startswith("Registry"):
        key = _registry_key(r.get("RegistryKey", ""))
        name = r.get("RegistryValueName", "")
        obj = f"{key}\\{name}" if name and action in ("RegistryValueSet", "RegistryValueDeleted") else key
        base = {**_initiator(r), "TargetObject": obj}
        if action == "RegistryValueSet":
            return 13, {**base, "EventType": "SetValue", "Details": _registry_details(r.get("RegistryValueData", ""), r.get("RegistryValueType", ""))}
        if action == "RegistryKeyCreated":
            return 12, {**base, "EventType": "CreateKey"}
        if action == "RegistryKeyDeleted":
            return 12, {**base, "EventType": "DeleteKey"}
        if action == "RegistryValueDeleted":
            return 12, {**base, "EventType": "DeleteValue"}
        if action == "RegistryKeyRenamed":
            return 14, {**base, "EventType": "RenameKey", "NewName": _registry_key(r.get("PreviousRegistryKey", ""))}
        return None
    if action == "NamedPipeEvent":
        pipe = af.get("PipeName")
        return (17, {**_initiator(r), "PipeName": str(pipe)}) if pipe else None
    if action in ("DnsQueryResponse", "DnsQuery"):
        query = af.get("DnsQueryString") or af.get("QueryName")
        if not query:
            return None
        return 22, {**_initiator(r), "QueryName": str(query), "QueryResults": _dns_results(af)}
    return None


def _security(action: str, r: dict[str, str], af: dict[str, Any]) -> tuple[int, dict[str, Any]] | None:
    if action not in ("LogonSuccess", "LogonFailed"):
        return None
    logon_type = _LOGON_TYPES.get(_key(r.get("LogonType")))
    return (4624 if action == "LogonSuccess" else 4625), {
        "TargetUserName": r.get("AccountName", ""),
        "TargetDomainName": r.get("AccountDomain", ""),
        "TargetUserSid": r.get("AccountSid", ""),
        "TargetLogonId": _hex(r["LogonId"]) if r.get("LogonId") else "",
        "LogonType": logon_type if logon_type is not None else "",
        "IpAddress": r.get("RemoteIP", ""),
        "IpPort": r.get("RemotePort", ""),
        "WorkstationName": r.get("RemoteDeviceName", ""),
        "ProcessName": _path(r.get("InitiatingProcessFolderPath", ""), r.get("InitiatingProcessFileName", "")),
        "FailureReason": r.get("FailureReason") or af.get("FailureReason") or "",
    }


def record_key(r: dict[str, str], ts: int | None = None) -> str | None:
    """A record's identity: the device, its report id, its time and action. A timeline exported
    twice, or a portal export and a hunting export over the same hours, give each record once."""
    report = r.get("ReportId", "")
    if not report:
        return None
    when = str(ts) if ts is not None else r.get("Timestamp", "")
    parts = (r.get("DeviceId") or r.get("DeviceName", "").lower(), report, when, r.get("ActionType", ""))
    return "mde:" + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def row(rec: dict[str, Any]) -> dict[str, Any]:
    """The event row of one timeline record, its columns already under their Advanced Hunting names.
    The caller sets its time, then its key (record_key), which is of the time read."""
    r = {k: str(v).strip() for k, v in rec.items() if v not in (None, "")}
    action = r.get("ActionType", "")
    af = _additional(r.get("AdditionalFields", ""))
    extra = {_DATA_RENAMED.get(k, k): v for k, v in r.items()}
    mapped = _sysmon(action, r, af)
    if mapped is not None:
        provider, channel = _SYSMON_PROVIDER, _SYSMON_CHANNEL
    else:
        mapped = _security(action, r, af)
        provider, channel = (_SECURITY_PROVIDER, "Security") if mapped is not None else (PROVIDER, CHANNEL)
    event_id, fields = mapped if mapped is not None else (None, {})
    data = {**extra, **{k: v for k, v in fields.items() if v not in (None, "")}}
    event = {
        "System": {
            "Provider": {"#attributes": {"Name": provider}},
            "EventID": event_id,
            "Channel": channel,
            "Computer": r.get("DeviceName"),
        },
        "EventData": data,
    }
    out = evtx_parser.flatten(event, include_raw=False)
    out["level"], out["levelName"] = 4, evtx_parser.LEVELS[4]
    out["operation"] = action or None
    if mapped is None:
        out["category"] = out.get("category") or "Defender for Endpoint"
        out["description"] = out.get("description") or action or None
        out["subjectUser"] = out.get("subjectUser") or r.get("InitiatingProcessAccountName") or None
        out["subjectDomain"] = out.get("subjectDomain") or r.get("InitiatingProcessAccountDomain") or None
        out["image"] = out.get("image") or _path(r.get("InitiatingProcessFolderPath", ""), r.get("InitiatingProcessFileName", "")) or None
        out["commandLine"] = out.get("commandLine") or r.get("InitiatingProcessCommandLine") or None
        out["summary"] = " ".join(x for x in (action, r.get("FileName") or r.get("RemoteUrl") or r.get("RegistryKey") or "") if x) or out.get("summary")
    if r.get("AlertIds"):
        severity = r.get("Severities", "")
        out["severityName"] = severity or None
        out["categoryName"] = r.get("Categories") or None
        out["detectionSource"] = PROVIDER
        level = min((_SEVERITY_LEVEL.get(s.strip().lower(), 4) for s in re.split(r"[,;|\[\]\"]+", severity) if s.strip()), default=None)
        if level is not None:
            out["level"] = level
            out["levelName"] = evtx_parser.LEVELS.get(level)
    return out


def named(rec: dict[str, Any]) -> dict[str, Any]:
    """A CSV row with its columns under their Advanced Hunting names; an unknown column keeps its own."""
    return {column(k) or re.sub(r"\s+", "", str(k)): v for k, v in rec.items() if k is not None}
