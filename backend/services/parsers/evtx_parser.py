"""
EVTX parsing with pyevtx-rs: yields flattened, typed rows ready for IndexedDB. The same records
exported as XML (wevtutil, Event Viewer, Get-WinEvent, a SIEM's XmlWinEventLog) give the same rows.

Row shape (all keys optional except recordId/eventId/ts):
  recordId, ts (epoch ms UTC), tsIso, eventId, version, level, levelName, task, opcode,
  keywords, provider, providerGuid, channel, computer, userSid, processId, threadId,
  activityId, + mapped EventData/UserData fields (targetUser, ipAddress, logonType...),
  data (flattened EventData dict), summary, category, raw (compact JSON, optional).
"""

from __future__ import annotations

import bisect
import codecs
import json
import logging
import os
import re
import struct
import zlib
from collections import Counter, OrderedDict
from collections.abc import Iterator
from typing import Any

from services.common import normalize_ip, parse_timestamp
from services.reference import eventids

log = logging.getLogger(__name__)

LEVELS = {0: "LogAlways", 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose"}

# EventData / UserData field name -> row key
FIELD_MAP: dict[str, str] = {
    "TargetUserName": "targetUser",
    "TargetDomainName": "targetDomain",
    "TargetUserSid": "targetSid",
    "TargetSid": "targetSid",
    "TargetLogonId": "targetLogonId",
    "TargetServerName": "targetServer",
    "TargetInfo": "targetInfo",
    "TargetLinkedLogonId": "targetLinkedLogonId",
    "TargetOutboundUserName": "targetOutboundUser",
    "TargetOutboundDomainName": "targetOutboundDomain",
    "SubjectUserName": "subjectUser",
    "SubjectDomainName": "subjectDomain",
    "SubjectUserSid": "subjectSid",
    "SubjectLogonId": "subjectLogonId",
    "LogonType": "logonType",
    "LogonProcessName": "logonProcess",
    "AuthenticationPackageName": "authPackage",
    "LmPackageName": "lmPackage",
    "ElevatedToken": "elevatedToken",
    "ImpersonationLevel": "impersonationLevel",
    "KeyLength": "keyLength",
    "RestrictedAdminMode": "restrictedAdminMode",
    "VirtualAccount": "virtualAccount",
    "IpAddress": "ipAddress",
    "IpPort": "ipPort",
    "WorkstationName": "workstation",
    "ClientAddress": "ipAddress",
    "ClientName": "workstation",
    "Workstation": "workstation",
    "Address": "ipAddress",
    "SourceNetworkAddress": "ipAddress",
    "SourceAddress": "sourceIp",
    "SourcePort": "sourcePort",
    "DestAddress": "destinationIp",
    "DestPort": "destinationPort",
    "Status": "status",
    "SubStatus": "subStatus",
    "FailureReason": "failureReason",
    "FailureCode": "status",
    "ProcessName": "processName",
    "NewProcessName": "processName",
    "NewProcessId": "newProcessId",
    "ProcessId": "callerProcessId",
    "CommandLine": "commandLine",
    "ParentProcessName": "parentProcessName",
    "ParentProcessId": "parentProcessId",
    "TokenElevationType": "tokenElevationType",
    "MandatoryLabel": "mandatoryLabel",
    "ServiceName": "serviceName",
    "ServiceFileName": "serviceFile",
    "ImagePath": "serviceFile",
    "ServiceType": "serviceType",
    "StartType": "serviceStartType",
    "AccountName": "serviceAccount",
    "ServiceAccount": "serviceAccount",
    "TaskName": "taskName",
    "TaskContent": "taskContent",
    "TaskContentNew": "taskContent",
    "MemberName": "memberName",
    "MemberSid": "memberSid",
    "PrivilegeList": "privilegeList",
    "ShareName": "shareName",
    "ShareLocalPath": "shareLocalPath",
    "RelativeTargetName": "relativeTargetName",
    "ObjectName": "objectName",
    "ObjectType": "objectType",
    "ObjectServer": "objectServer",
    "AccessMask": "accessMask",
    "AccessList": "accessList",
    "ObjectValueName": "objectValueName",
    "NewValue": "newValue",
    "OldValue": "oldValue",
    "ObjectDN": "objectDn",
    "ObjectClass": "objectClass",
    "AttributeLDAPDisplayName": "attributeName",
    "AttributeValue": "attributeValue",
    "OperationType": "operationType",
    "TicketEncryptionType": "ticketEncryption",
    "TicketOptions": "ticketOptions",
    "PreAuthType": "preAuthType",
    "TransmittedServices": "transmittedServices",
    "ServiceSid": "serviceSid",
    "ScriptBlockText": "scriptBlockText",
    "ScriptBlockId": "scriptBlockId",
    "MessageNumber": "messageNumber",
    "MessageTotal": "messageTotal",
    "Payload": "payload",
    "ContextInfo": "contextInfo",
    "DeviceDescription": "deviceDescription",
    "DeviceId": "deviceId",
    "ClassName": "className",
    "ClassId": "classId",
    "VendorIds": "vendorIds",
    "CompatibleIds": "compatibleIds",
    "LocationInformation": "locationInformation",
    "PreviousTime": "previousTime",
    "NewTime": "newTime",
    "SubcategoryGuid": "subcategoryGuid",
    "SubcategoryId": "subcategoryId",
    "AuditPolicyChanges": "auditPolicyChanges",
    "CategoryId": "categoryId",
    "Channel": "channelCleared",
    "BackupPath": "backupPath",
    "SamAccountName": "samAccountName",
    "DisplayName": "displayName",
    "UserPrincipalName": "upn",
    "HomeDirectory": "homeDirectory",
    "ScriptPath": "scriptPath",
    "UserAccountControl": "userAccountControl",
    "AllowedToDelegateTo": "allowedToDelegateTo",
    "SidHistory": "sidHistory",
    "PasswordLastSet": "passwordLastSet",
    "AccountExpires": "accountExpires",
    "PrimaryGroupId": "primaryGroupId",
    "OldTargetUserName": "oldTargetUser",
    "NewTargetUserName": "newTargetUser",
    "SessionID": "sessionId",
    "SessionName": "sessionName",
    "User": "user",
    "Reason": "reason",
    "Param1": "param1",
    "Param2": "param2",
    "Param3": "param3",
    "Param4": "param4",
    "param1": "param1",
    "param2": "param2",
    "param3": "param3",
    "param4": "param4",
    # Sysmon
    "Image": "image",
    "ParentImage": "parentImage",
    "ParentCommandLine": "parentCommandLine",
    "OriginalFileName": "originalFileName",
    "Hashes": "hashes",
    "CurrentDirectory": "currentDirectory",
    "IntegrityLevel": "integrityLevel",
    "LogonGuid": "logonGuid",
    "TerminalSessionId": "terminalSessionId",
    "ProcessGuid": "processGuid",
    "ParentProcessGuid": "parentProcessGuid",
    "DestinationIp": "destinationIp",
    "DestinationPort": "destinationPort",
    "DestinationHostname": "destinationHostname",
    "SourceIp": "sourceIp",
    "SourceHostname": "sourceHostname",
    "Protocol": "protocol",
    "Initiated": "initiated",
    "QueryName": "query",
    "QueryResults": "queryResults",
    "QueryStatus": "queryStatus",
    "TargetFilename": "targetFilename",
    "TargetObject": "targetObject",
    "Details": "details",
    "EventType": "eventType",
    "ImageLoaded": "imageLoaded",
    "Signed": "signed",
    "Signature": "signature",
    "SignatureStatus": "signatureStatus",
    "SourceImage": "sourceImage",
    "TargetImage": "targetImage",
    "GrantedAccess": "grantedAccess",
    "CallTrace": "callTrace",
    "SourceProcessId": "sourceProcessId",
    "TargetProcessId": "targetProcessId",
    "StartAddress": "startAddress",
    "StartModule": "startModule",
    "StartFunction": "startFunction",
    "PipeName": "pipeName",
    "Device": "device",
    "UtcTime": "utcTime",
    "CreationUtcTime": "creationUtcTime",
    "PreviousCreationUtcTime": "previousCreationUtcTime",
    "Company": "company",
    # "Description" (the PE file description in Sysmon 1/6/7, the error text in Sysmon 255) is
    # deliberately not a column: "description" holds REMN's name for the event type, which
    # overwrote it, so no rule on the real value could match. It stays whole in data.Description,
    # which is where the Sigma converter sends the field.
    "Product": "product",
    "FileVersion": "fileVersion",
    "Consumer": "wmiConsumer",
    "Filter": "wmiFilter",
    "Query": "wmiQuery",
    "Name": "name",
    # Sysmon 25 "Image is replaced" / "Image is locked for access". Not "type": the ingest stream
    # marks every row with type=event, which overwrote it, so no rule on it could ever match.
    "Type": "typeName",
    "Contents": "contents",
    "Archived": "archived",
    "IsExecutable": "isExecutable",
    # Defender
    "Threat Name": "threatName",
    "Threat ID": "threatId",
    "Severity Name": "severityName",
    "Category Name": "categoryName",
    "Process Name": "processName",
    "Detection User": "subjectUser",
    "Action Name": "actionName",
    "Origin Name": "originName",
    "Source Name": "sourceName",
    "Detection Source": "detectionSource",
    "Old Value": "oldValue",
    "New Value": "newValue",
    "Detection ID": "detectionId",
    "Path": "path",
    # RDP / WinRM / others
    "ClientIP": "ipAddress",
    "Client IP": "ipAddress",
    "ClientIPAddress": "ipAddress",
    "IPString": "ipAddress",
    "Username": "targetUser",
    "UserName": "targetUser",
    "Domain": "targetDomain",
    "DomainName": "targetDomain",
    "SourceName": "sourceName",
    "Destination": "destination",
    "url": "url",
    "Url": "url",
    "URL": "url",
    "ConnectionName": "connectionName",
    "ConnectionType": "connectionType",
    "TargetIPAddress": "destinationIp",
    "TargetPort": "destinationPort",
    "RuleId": "ruleId",
    "RuleName": "ruleName",
    "ApplicationPath": "applicationPath",
    "ModifyingApplication": "modifyingApplication",
    "ModifyingUser": "subjectUser",
    "Direction": "direction",
    "Action": "action",
    "Profiles": "profiles",
    "LocalPorts": "localPorts",
    "RemotePorts": "remotePorts",
    "RemoteAddresses": "remoteAddresses",
    "LocalAddresses": "localAddresses",
    "FilePath": "path",
    "FileHash": "hashes",
    "Fqbn": "fqbn",
    "PolicyName": "policyName",
    "TargetUser": "targetUser",
    "TargetProcessName": "processName",
    "ClientProcessId": "callerProcessId",
    "Operation": "operation",
    "ResultCode": "status",
    "Application": "application",
    "Layer": "layer",
    "FilterRTID": "filterId",
    "LayerRTID": "layerId",
    "RemoteMachineID": "remoteMachineId",
    "RemoteUserID": "remoteUserId",
    "Data": "dataList",
}
_GROUP_EVENTS = {4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, 4754, 4755, 4756, 4757, 4758, 4764}
_INT_FIELDS = {"logonType", "ipPort", "sourcePort", "destinationPort", "messageNumber", "messageTotal", "sessionId", "keyLength"}


def _scalar(value: Any) -> Any:
    """Collapse pyevtx-rs JSON structures ({'#text':..., '#attributes':...}) into scalars."""
    if isinstance(value, dict):
        if "#text" in value:
            return _scalar(value["#text"])
        attrs = value.get("#attributes")
        rest = {k: v for k, v in value.items() if k != "#attributes"}
        if not rest and attrs:
            return {k: _scalar(v) for k, v in attrs.items()}
        return {k: _scalar(v) for k, v in rest.items()}
    if isinstance(value, list):
        return [_scalar(v) for v in value]
    return value


# The text rules search whole: a command line (Windows allows 32,767 characters), a script
# block, a task definition, a WMI consumer, and the message joined from a classic event's unnamed
# Data (a PowerShell 400's HostApplication). Cut at 4,000 characters, an indicator placed after
# the cut escaped every rule, and padding a command is trivial. Other columns keep the short cut;
# every value stays whole in data.
_LONG_FIELDS = frozenset(
    {"commandLine", "parentCommandLine", "scriptBlockText", "taskContent", "payload", "contextInfo", "details", "wmiConsumer", "destination"}
)
LONG_LIMIT = 65_536


def _str(value: Any, limit: int = 4000) -> str | None:
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        s = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    else:
        s = str(value)
    s = s.strip()
    if not s or s == "-":
        return None
    return s if len(s) <= limit else s[:limit] + "…"


# The rights an object-access event lists (4656, 4663, 5145 ...) arrive as message codes.
# Windows renders them as names in the event viewer, and rules are written against the names
# ("AccessList contains WriteData"), so the names are appended to the codes: both spellings match.
_ACCESS_NAMES = {
    "1537": "DELETE",
    "1538": "READ_CONTROL",
    "1539": "WRITE_DAC",
    "1540": "WRITE_OWNER",
    "1541": "SYNCHRONIZE",
    "1542": "ACCESS_SYS_SEC",
    "4416": "ReadData (or ListDirectory)",
    "4417": "WriteData (or AddFile)",
    "4418": "AppendData (or AddSubdirectory or CreatePipeInstance)",
    "4419": "ReadEA",
    "4420": "WriteEA",
    "4421": "Execute/Traverse",
    "4422": "DeleteChild",
    "4423": "ReadAttributes",
    "4424": "WriteAttributes",
    "4432": "Query key value",
    "4433": "Set key value",
    "4434": "Create sub-key",
    "4435": "Enumerate sub-keys",
    "4436": "Notify about changes to keys",
    "4437": "Create Link",
}
_ACCESS_CODE_RE = re.compile(r"%%(\d+)")


def render_access_list(value: str | None) -> str | None:
    """'%%4416 %%4417' -> the codes, then a line with their names."""
    if not value or "%%" not in value:
        return value
    names = [_ACCESS_NAMES[c] for c in _ACCESS_CODE_RE.findall(value) if c in _ACCESS_NAMES]
    return f"{value}\n{' '.join(names)}" if names else value


def _int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        s = str(value).strip()
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s)
    except (TypeError, ValueError):
        return None


# SQL Server audit (33205) writes the whole audit record as "name:value" lines in one string.
_SQL_AUDIT_LOGIN = re.compile(r"Login failed for user '([^']*)'")
_SQL_AUDIT_ADDRESS = re.compile(r"<address>([^<]+)</address>")
# sshd's lines name the account and the client: "Invalid user x from 10.0.0.9 port 60096",
# "Failed password for x from ...", "Connection closed by authenticating user x 10.0.0.9 port ...".
_SSHD_LINE = re.compile(
    r"(?:Invalid user|Failed \S+ for(?: invalid user)?|Accepted \S+ for|authenticating user|invalid user) (\S*) (?:from )?([0-9A-Fa-f.:]+) port ([0-9]+)"
)


def _sql_audit(row: dict[str, Any]) -> None:
    """Lift who did what to which object out of a SQL Server audit record (33205)."""
    fields: dict[str, str] = {}
    for line in str(row["message"]).split("\n"):
        name, sep, value = line.partition(":")
        if sep and name not in fields:
            fields[name] = value.strip()
    row["eventType"] = fields.get("action_id") or None
    row["objectType"] = fields.get("class_type") or None
    row["objectName"] = _str(fields.get("object_name") or None)
    principal = fields.get("server_principal_name") or fields.get("session_server_principal_name")
    if principal and not row.get("subjectUser"):
        if "\\" in principal:
            row["subjectDomain"], row["subjectUser"] = (_str(x) for x in principal.split("\\", 1))
        else:
            row["subjectUser"] = _str(principal)
    target = fields.get("target_server_principal_name") or fields.get("target_database_principal_name")
    login = _SQL_AUDIT_LOGIN.search(fields.get("statement") or "")
    if not target and login:
        target = login.group(1)
    if target and not row.get("targetUser"):
        row["targetUser"] = _str(target)
    address = fields.get("client_ip") or ""
    found = _SQL_AUDIT_ADDRESS.search(fields.get("additional_information") or "")
    if not address and found:
        address = found.group(1)
    if address and not row.get("ipAddress") and address not in ("local machine", "<local machine>"):
        row["ipAddress"] = normalize_ip(address) or _str(address, 100)


def _sshd(row: dict[str, Any], payload: str) -> None:
    """The account and client address an sshd line names (OpenSSH/Operational 4)."""
    m = _SSHD_LINE.search(payload)
    if not m:
        return
    if m.group(1) and not row.get("targetUser"):
        row["targetUser"] = _str(m.group(1))
    if not row.get("ipAddress"):
        row["ipAddress"] = normalize_ip(m.group(2)) or _str(m.group(2), 100)
    if row.get("ipPort") is None:
        row["ipPort"] = _int(m.group(3))


def flatten(event: dict[str, Any], record: dict[str, Any] | None = None, include_raw: bool = True) -> dict[str, Any]:
    ev = event.get("Event", event)
    system = ev.get("System", {}) or {}
    provider = _scalar(system.get("Provider")) or {}
    if isinstance(provider, dict):
        provider_name = provider.get("Name") or provider.get("EventSourceName")
        provider_guid = provider.get("Guid")
    else:
        provider_name, provider_guid = _str(provider), None
    event_id_raw = system.get("EventID")
    event_id = _int(_scalar(event_id_raw))
    qualifiers = None
    if isinstance(event_id_raw, dict):
        qualifiers = _int((event_id_raw.get("#attributes") or {}).get("Qualifiers"))
    time_created = _scalar(system.get("TimeCreated")) or {}
    system_time = time_created.get("SystemTime") if isinstance(time_created, dict) else time_created
    ts, ts_iso = parse_timestamp(system_time)
    if ts is None and record is not None:
        ts, ts_iso = parse_timestamp(header_time(record))
    execution = _scalar(system.get("Execution")) or {}
    security = _scalar(system.get("Security")) or {}
    correlation = _scalar(system.get("Correlation")) or {}
    level = _int(_scalar(system.get("Level")))

    row: dict[str, Any] = {
        "recordId": _int(_scalar(system.get("EventRecordID"))) or (record or {}).get("event_record_id"),
        "ts": ts,
        "tsIso": ts_iso,
        "eventId": event_id,
        "qualifiers": qualifiers,
        "version": _int(_scalar(system.get("Version"))),
        "level": level,
        "levelName": LEVELS.get(level, str(level) if level is not None else None),
        "task": _int(_scalar(system.get("Task"))),
        "opcode": _int(_scalar(system.get("Opcode"))),
        "keywords": _str(_scalar(system.get("Keywords"))),
        "provider": _str(provider_name, 200),
        "providerGuid": _str(provider_guid, 64),
        "channel": _str(_scalar(system.get("Channel")), 200),
        "computer": _str(_scalar(system.get("Computer")), 200),
        "userSid": _str(security.get("UserID") if isinstance(security, dict) else security, 100),
        "processId": _int(execution.get("ProcessID")) if isinstance(execution, dict) else None,
        "threadId": _int(execution.get("ThreadID")) if isinstance(execution, dict) else None,
        "activityId": _str(correlation.get("ActivityID") if isinstance(correlation, dict) else None, 64),
    }

    data: dict[str, Any] = {}
    for section in ("EventData", "UserData"):
        payload = ev.get(section)
        if payload is None:
            continue
        payload = _scalar(payload)
        if isinstance(payload, dict):
            # UserData wraps content in one named element (EventXML, LogFileCleared, ...)
            if section == "UserData" and len(payload) == 1 and isinstance(next(iter(payload.values())), dict):
                inner_name, inner = next(iter(payload.items()))
                data["_userDataType"] = inner_name
                payload = inner
            for k, v in payload.items():
                if k == "#attributes":
                    if isinstance(v, dict):
                        data.update({f"@{ak}": _scalar(av) for ak, av in v.items()})
                    continue
                data[k] = v
        elif isinstance(payload, list):
            data["Data"] = payload
        elif payload is not None:
            data["Data"] = payload

    for k, v in data.items():
        key = FIELD_MAP.get(k)
        if key is None:
            continue
        if key in ("ipAddress", "sourceIp", "destinationIp"):
            row[key] = normalize_ip(v) or (_str(v, 100) if v not in (None, "-", "::", "0.0.0.0") else None)
            continue
        if key in _INT_FIELDS:
            row[key] = _int(v)
            continue
        if key == "dataList":
            if isinstance(v, list):
                row["message"] = _str("\n".join(str(_scalar(x)) for x in v if x is not None), LONG_LIMIT)
            else:
                row["message"] = _str(v, LONG_LIMIT)
            continue
        if key in row and row[key] not in (None, ""):
            continue  # first mapping wins
        row[key] = _str(v, LONG_LIMIT if key in _LONG_FIELDS else 4000)

    # Event-specific fix-ups
    if row.get("accessList"):
        row["accessList"] = render_access_list(row["accessList"])
    if event_id in _GROUP_EVENTS and row.get("targetUser"):
        row["groupName"] = row["targetUser"]
        row["groupDomain"] = row.get("targetDomain")
    if event_id == 1149 and data.get("Param1"):
        row["targetUser"] = _str(data.get("Param1"))
        row["targetDomain"] = _str(data.get("Param2"))
        row["ipAddress"] = normalize_ip(data.get("Param3")) or _str(data.get("Param3"), 100)
    if event_id in (7036, 7040, 7035, 7000, 7031, 7034, 7023, 7024) and data.get("param1"):
        row["serviceName"] = _str(data.get("param1"))
        row["serviceState"] = _str(data.get("param2"))
    if event_id in (21, 22, 23, 24, 25, 39, 40) and data.get("User") and not row.get("targetUser"):
        row["targetUser"] = _str(data.get("User"))
    provider_l = (row.get("provider") or "").lower()
    if event_id == 4103 and "powershell" in provider_l and data.get("Payload"):
        _ps_command(row, str(_scalar(data.get("Payload"))), str(_scalar(data.get("ContextInfo")) or ""), None)
    elif event_id == 800 and row.get("channel") == "Windows PowerShell" and isinstance(data.get("Data"), list) and len(data["Data"]) >= 3:
        typed, context, payload = (str(_scalar(x)) if x is not None else "" for x in data["Data"][:3])
        _ps_command(row, payload, context, typed)
    if row.get("user") and not row.get("subjectUser") and "sysmon" in (row.get("provider") or "").lower():
        u = row["user"]
        if "\\" in u:
            row["subjectDomain"], row["subjectUser"] = u.split("\\", 1)
        else:
            row["subjectUser"] = u
    if event_id == 33205 and "mssql" in (row.get("provider") or "").lower() and row.get("message"):
        _sql_audit(row)
    if event_id == 4 and row.get("channel") == "OpenSSH/Operational" and data.get("payload"):
        _sshd(row, str(data.get("payload")))
    if row.get("logonType") is None and data.get("LogonType") is not None:
        row["logonType"] = _int(data.get("LogonType"))

    desc = eventids.describe(row["provider"], event_id)
    row["category"] = desc[1] if desc else None
    row["description"] = desc[0] if desc else None
    if row.get("logonType") is not None:
        row["logonTypeName"] = eventids.logon_type_name(row["logonType"])
    if row.get("subStatus") or row.get("status"):
        reason = eventids.status_text(row.get("subStatus")) or eventids.status_text(row.get("status"))
        if reason:
            row["statusText"] = reason
        elif event_id in (4768, 4769, 4771, 4772, 4773):
            k = eventids.kerberos_failure_text(row.get("status"))
            if k:
                row["statusText"] = k
    row["summary"] = eventids.summarize(row)
    row["data"] = {k: _scalar(v) for k, v in data.items()}
    if include_raw:
        row["raw"] = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
    return row


# PowerShell module logging (4103) and pipeline execution details (800) log each command of a
# pipeline as CommandInvocation(name) followed by one ParameterBinding(name) line per parameter.
_PS_INVOCATION = re.compile(r'^CommandInvocation\(([^)]*)\): "')
_PS_ERROR = re.compile(r"^(?:Non)?TerminatingError\(")
_PS_BINDING = re.compile(r'^ParameterBinding\(([^)]*)\): name="([^"]*)"; value="(.*)$')
# what the host adds to every interactive pipeline, not what the user ran
_PS_HOST_COMMANDS = frozenset({"out-default", "psconsolehostreadline"})


def ps_pipeline(payload: str) -> str | None:
    """The commands a 4103 / 800 payload records, written back as PowerShell: Get-ADGroupMember -Identity 'Administrators'."""
    commands: list[tuple[str, list[list[str]]]] = []
    in_value = False  # inside a parameter value that goes on over several lines
    for raw in payload.split("\n"):
        line = raw.rstrip("\r")
        inv = _PS_INVOCATION.match(line)
        if inv:
            commands.append((inv.group(1), []))
            in_value = False
            continue
        bind = _PS_BINDING.match(line)
        if bind and commands:
            value = bind.group(3)
            in_value = not value.endswith('"')  # the closing quote ends the value
            commands[-1][1].append([bind.group(2), value if in_value else value[:-1]])
        elif _PS_ERROR.match(line):
            in_value = False
        elif in_value and commands and commands[-1][1]:
            in_value = not line.endswith('"')
            commands[-1][1][-1][1] += "\n" + (line if in_value else line[:-1])
    parts = []
    for name, bindings in commands:
        if name.lower() in _PS_HOST_COMMANDS:
            continue
        words = [name]
        for pname, value in bindings:
            if pname and value == "True":
                words.append(f"-{pname}")
            elif pname:
                words.append(f"-{pname} '" + value.replace("'", "''") + "'")
            else:
                words.append("'" + value.replace("'", "''") + "'")
        parts.append(" ".join(words))
    return " | ".join(parts) or None


def _ps_command(row: dict[str, Any], payload: str, context: str, typed: str | None) -> None:
    """The command a 4103 / 800 event records (as typed when 800 has it, else rebuilt), who ran it and from which script."""
    fields: dict[str, str] = {}
    for line in context.split("\n"):
        name, sep, value = line.partition("=")
        name = name.strip().replace(" ", "").lower()
        if sep and name not in fields:
            fields[name] = value.strip()
    command = (typed or "").strip() or ps_pipeline(payload)
    if command and not row.get("commandLine"):
        row["commandLine"] = _str(command, LONG_LIMIT)
    user = fields.get("user") or fields.get("userid") or ""
    if user and not row.get("subjectUser"):
        if "\\" in user:
            row["subjectDomain"], row["subjectUser"] = (_str(x) for x in user.split("\\", 1))
        else:
            row["subjectUser"] = _str(user)
    script = fields.get("scriptname") or ""
    if script and not row.get("path"):
        row["path"] = _str(script)


def header_time(record: dict[str, Any] | None) -> str | None:
    """The record header's write time as pyevtx-rs gives it ('2019-04-27T15:57:27.0876132Z UTC'),
    without the trailing ' UTC' that parse_timestamp does not read. None for the zero FILETIME
    (1601-01-01), which filtered exports write in place of a time."""
    value = (record or {}).get("timestamp")
    if isinstance(value, str) and value.endswith(" UTC"):
        value = value[:-4]
    if isinstance(value, str) and value.startswith("1601-01-01T00:00:00"):
        return None
    return value


EVTX_CHUNK = 65536


def chunk_checksums(src: Any) -> dict[str, Any] | None:
    """
    The CRC32 checks the EVTX format defines: the file header over its first 120 bytes, each
    chunk header over bytes 0-120 and 128-512, and each chunk's records from byte 512 to its
    free-space offset. A chunk that fails was changed after Windows wrote it, or damaged; the
    parser reads its records all the same, so this is where that is said. None when src is not
    an EVTX file that can be read a second time. A stream is left where it was.
    """
    if isinstance(src, (str, os.PathLike)):
        fh, start = open(src, "rb"), None  # noqa: SIM115 - closed in finally
    elif hasattr(src, "seek") and hasattr(src, "read"):
        fh, start = src, src.tell()
        src.seek(0)
    else:
        return None
    try:
        head = fh.read(4096)
        if len(head) < 128 or head[:8] != b"ElfFile\x00":
            return None
        out: dict[str, Any] = {
            "chunks": 0,
            "fileHeader": zlib.crc32(head[:120]) == struct.unpack_from("<I", head, 124)[0],
            # written while Windows still had the log open (a live copy): not a fault
            "dirty": bool(struct.unpack_from("<I", head, 120)[0] & 1),
        }
        bad_header: list[int] = []
        bad_data: list[int] = []
        index = 0
        while True:
            chunk = fh.read(EVTX_CHUNK)
            if len(chunk) < EVTX_CHUNK:
                break
            if chunk[:8] == b"ElfChnk\x00":
                out["chunks"] += 1
                if zlib.crc32(chunk[:120] + chunk[128:512]) != struct.unpack_from("<I", chunk, 124)[0]:
                    bad_header.append(index)
                free = struct.unpack_from("<I", chunk, 48)[0]
                if not 512 <= free <= EVTX_CHUNK or zlib.crc32(chunk[512:free]) != struct.unpack_from("<I", chunk, 52)[0]:
                    bad_data.append(index)
            index += 1
        if bad_header:
            out["badHeader"] = bad_header[:50]
            out["badHeaderCount"] = len(bad_header)
        if bad_data:
            out["badData"] = bad_data[:50]
            out["badDataCount"] = len(bad_data)
        return out
    except OSError:
        return None
    finally:
        if start is None:
            fh.close()
        else:
            fh.seek(start)


class FileSequence:
    """
    One EVTX file's records in the order the file numbers them: the record header's id and write
    time, which the file assigns itself, rather than the EventRecordID and TimeCreated inside the
    event, which a forwarded log copies from the machine that wrote them. A hole in the ids is
    records that are no longer in the file (deleted, or in a chunk that could not be read). A write
    time earlier than the record before it is a clock set back, events buffered while Windows
    started and written once the log service ran, or a record put in later: each step keeps both
    times, for the case's clock changes and log service starts to tell them apart.
    """

    # covered id ranges followed before a file is too fragmented to follow
    MAX_SPANS = 100_000
    # holes and backward steps listed in the stats; the counts stay exact
    LISTED = 50
    # computer names listed (a machine renamed during setup logs under both)
    NAMES = 20
    # clock changes and event log service starts listed
    MARKS = 500
    # the event ids mark() reads
    MARK_EVENT_IDS = (1, 4616, 6005)
    # EvtxECmd's default: a step back of more than a second
    BACKWARD_MS = 1000

    def __init__(self, name: str) -> None:
        self.name = name
        self.count = 0
        # sorted, disjoint [first, last] ranges of the ids read
        self.spans: list[list[int]] = []
        self.overflow = False
        self.channels: Counter[str] = Counter()
        self.computers: Counter[str] = Counter()
        self.first_ts: int | None = None
        self.last_ts: int | None = None
        self.prev_id: int | None = None
        self.prev_written: int | None = None
        self.backwards = 0
        self.backwards_max = 0
        # [record id, write time of the record before, its own write time]
        self.steps: list[list[int]] = []
        # what explains a step: the clock set (Kernel-General 1, Security 4616) and the event log
        # service started (System 6005), when records buffered meanwhile are written
        self.clock_changes: list[dict[str, Any]] = []
        self.log_starts: list[dict[str, Any]] = []
        self.checksums: dict[str, Any] | None = None

    def add(self, record_id: Any, written: int | None, row: dict[str, Any] | None = None) -> None:
        if row is not None:
            if row.get("channel"):
                self.channels[row["channel"]] += 1
            if row.get("computer"):
                self.computers[row["computer"]] += 1
            ts = row.get("ts")
            if ts is not None:
                self.first_ts = ts if self.first_ts is None else min(self.first_ts, ts)
                self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)
            if row.get("eventId") in self.MARK_EVENT_IDS:
                self.mark(row)
        self.number(record_id, written)

    def number(self, record_id: Any, written: int | None) -> None:
        """Count one record of the file and follow its id and write time."""
        self.count += 1
        if not isinstance(record_id, int) or isinstance(record_id, bool) or record_id < 1:
            return
        if self.prev_id is not None and record_id == self.prev_id + 1 and written is not None and self.prev_written is not None:
            step = self.prev_written - written
            if step > self.BACKWARD_MS:
                self.backwards += 1
                self.backwards_max = max(self.backwards_max, step)
                if len(self.steps) < self.LISTED:
                    self.steps.append([record_id, self.prev_written, written])
        self.prev_id, self.prev_written = record_id, written
        self._cover(record_id)

    def mark(self, row: dict[str, Any]) -> None:
        eid, provider = row.get("eventId"), row.get("provider")
        if eid == 6005 and provider == "EventLog":
            if row.get("ts") is not None and len(self.log_starts) < self.MARKS:
                self.log_starts.append({"computer": row.get("computer"), "ts": row["ts"]})
            return
        if eid == 1 and provider == "Microsoft-Windows-Kernel-General":
            data = row.get("data") or {}
            old, new = data.get("OldTime"), data.get("NewTime")
        elif eid == 4616 and provider == "Microsoft-Windows-Security-Auditing":
            old, new = row.get("previousTime"), row.get("newTime")
        else:
            return
        old_ms, new_ms = parse_timestamp(old)[0], parse_timestamp(new)[0]
        # the time service corrects the clock by fractions of a second all day
        if old_ms is None or new_ms is None or abs(new_ms - old_ms) <= self.BACKWARD_MS:
            return
        if len(self.clock_changes) < self.MARKS:
            self.clock_changes.append({"computer": row.get("computer"), "old": old_ms, "new": new_ms})

    def _cover(self, rid: int) -> None:
        spans = self.spans
        if spans and spans[-1][1] + 1 == rid:
            spans[-1][1] = rid
            return
        if self.overflow:
            return
        # the first span that starts after rid
        i = bisect.bisect_right(spans, rid, key=lambda s: s[0])
        if i and spans[i - 1][1] >= rid:
            return
        joins_prev = i > 0 and spans[i - 1][1] + 1 == rid
        joins_next = i < len(spans) and spans[i][0] - 1 == rid
        if joins_prev and joins_next:
            spans[i - 1][1] = spans[i][1]
            del spans[i]
        elif joins_prev:
            spans[i - 1][1] = rid
        elif joins_next:
            spans[i][0] = rid
        else:
            spans.insert(i, [rid, rid])
            if len(spans) > self.MAX_SPANS:
                self.overflow = True

    def holes(self) -> list[tuple[int, int]]:
        return [(a[1] + 1, b[0] - 1) for a, b in zip(self.spans, self.spans[1:], strict=False)]

    def to_dict(self) -> dict[str, Any]:
        holes = self.holes()
        out: dict[str, Any] = {"file": self.name, "count": self.count}
        if self.channels:
            out["channel"] = self.channels.most_common(1)[0][0]
            out["channels"] = len(self.channels)
        if self.computers:
            out["computer"] = self.computers.most_common(1)[0][0]
            out["computers"] = len(self.computers)
            out["computerNames"] = [c for c, _ in self.computers.most_common(self.NAMES)]
        if self.spans:
            out.update(first=self.spans[0][0], last=self.spans[-1][1])
            out["missing"] = sum(b - a + 1 for a, b in holes)
            if holes:
                out["holes"] = [list(h) for h in holes[: self.LISTED]]
                out["holeCount"] = len(holes)
        out.update(firstTs=self.first_ts, lastTs=self.last_ts)
        if self.backwards:
            out.update(backwards=self.backwards, backwardsMaxMs=self.backwards_max, steps=self.steps)
        if self.clock_changes:
            out["clockChanges"] = self.clock_changes
        if self.log_starts:
            out["logStarts"] = self.log_starts
        if self.overflow:
            # too fragmented to follow every hole: the ones listed and counted are a floor
            out["overflow"] = True
        if self.checksums is not None:
            out["checksums"] = self.checksums
        return out


class Stats:
    def __init__(self) -> None:
        self.count = 0
        self.errors = 0
        # records dropped because the same record (one key) was already read: cloud exports only
        self.duplicates = 0
        # records exported as XML that were read once what their exporter left unescaped was escaped
        self.repaired = 0
        # cloud exports only: records with a value cut at its length limit, records without a
        # time, records whose numeric date was read month-first without the file showing it, and
        # records read once the ids held to find repeats were full
        self.cut = 0
        self.undated = 0
        self.date_order_guessed = 0
        self.repeats_unchecked = 0
        # cloud exports only: records of a recognised export that are not of its kind (a directory
        # audit in a sign-in file), counted among the errors too
        self.not_read = 0
        # cloud exports only: files whose last Graph page links to a next one that was not downloaded
        self.next_page = 0
        # cloud exports read with the date order and time zone the analyst set for the evidence
        # (dates): records dated in that order, records whose date cannot be read in it but can
        # the other way, and records whose time says no zone, read in the zone set or as UTC
        self.dates: dict[str, str] = {}
        self.date_order_set = 0
        self.date_order_contradicted = 0
        self.zone_set = 0
        self.zone_assumed = 0
        # one per EVTX file read: its record numbering and chunk checksums, for the statement of
        # what the evidence cannot show
        self.sequences: list[FileSequence] = []
        self.first_ts: int | None = None
        self.last_ts: int | None = None
        self.event_ids: Counter[int] = Counter()
        self.channels: Counter[str] = Counter()
        self.providers: Counter[str] = Counter()
        self.computers: Counter[str] = Counter()
        self.levels: Counter[str] = Counter()

    def add(self, row: dict[str, Any]) -> None:
        self.count += 1
        ts = row.get("ts")
        if ts is not None:
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts
        if row.get("eventId") is not None:
            self.event_ids[row["eventId"]] += 1
        if row.get("channel"):
            self.channels[row["channel"]] += 1
        if row.get("provider"):
            self.providers[row["provider"]] += 1
        if row.get("computer"):
            self.computers[row["computer"]] += 1
        if row.get("levelName"):
            self.levels[row["levelName"]] += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "errors": self.errors,
            "firstTs": self.first_ts,
            "lastTs": self.last_ts,
            "eventIds": dict(self.event_ids.most_common(500)),
            "channels": dict(self.channels.most_common(100)),
            "providers": dict(self.providers.most_common(200)),
            "computers": dict(self.computers.most_common(200)),
            "levels": dict(self.levels),
            **({"duplicates": self.duplicates} if self.duplicates else {}),
            **({"repaired": self.repaired} if self.repaired else {}),
            **({"cut": self.cut} if self.cut else {}),
            **({"undated": self.undated} if self.undated else {}),
            **({"dateOrderGuessed": self.date_order_guessed} if self.date_order_guessed else {}),
            **({"repeatsUnchecked": self.repeats_unchecked} if self.repeats_unchecked else {}),
            **({"notRead": self.not_read} if self.not_read else {}),
            **({"nextPage": self.next_page} if self.next_page else {}),
            **({"dates": dict(self.dates)} if self.dates else {}),
            **({"dateOrderSet": self.date_order_set} if self.date_order_set else {}),
            **({"dateOrderContradicted": self.date_order_contradicted} if self.date_order_contradicted else {}),
            **({"zoneSet": self.zone_set} if self.zone_set else {}),
            **({"zoneAssumed": self.zone_assumed} if self.zone_assumed else {}),
            **self.coverage(),
        }

    def begin_file(self, name: str) -> FileSequence:
        seq = FileSequence(name)
        self.sequences.append(seq)
        return seq

    def coverage(self) -> dict[str, Any]:
        """The EVTX files' record numbering and checksums, when any EVTX file was read."""
        return {"sequences": [s.to_dict() for s in self.sequences[:500]]} if self.sequences else {}


class Lineage:
    """Fills in what an older log leaves out about a process's parent, from the parent's own event
    in the same log: the parent's account on a Sysmon 1 written before Sysmon had ParentUser, and
    the parent's image on a 4688 written before Windows logged ParentProcessName. Rules on "a
    SYSTEM child of a service account" or "a child of WmiPrvSE" then work on those logs.

    It also gives a Sysmon 8 or 10 the code signer of its source process (`sourceSigner`): the
    valid signature Sysmon recorded on that process's own executable when it loaded it (Sysmon 7),
    as long as every image the log shows the process loading before was signed as well; a signed
    program that has loaded an unsigned DLL is no longer vouched for by its signature. What was
    filled in is named in the row's `enriched` field; the record itself (raw) is unchanged."""

    MAX = 200_000
    # what apply() reads of a row and of its data: part() keeps these and no more
    FIELDS = (
        "eventId", "provider", "channel", "computer", "ts", "processGuid", "parentProcessGuid", "newProcessId", "callerProcessId",
        "processName", "parentProcessName", "signed", "imageLoaded", "image", "signatureStatus", "signature",
    )  # fmt: skip
    DATA = ("User", "ParentUser", "ProcessGuid", "Signed", "Image", "SignatureStatus", "Signature", "SourceProcessGUID", "SourceProcessGuid")

    @classmethod
    def part(cls, row: dict[str, Any]) -> dict[str, Any] | None:
        """What apply() needs of a row, when it is one apply() reads: enough for a process that holds
        the log's order to apply it to rows another process decoded. filled() says what it filled in."""
        eid = row.get("eventId")
        if eid not in (1, 7, 8, 10, 4688) or (eid != 4688 and "sysmon" not in str(row.get("provider") or "").lower()):
            return None
        out = {k: v for k in cls.FIELDS if (v := row.get(k)) is not None}
        if isinstance(data := row.get("data"), dict):
            out["data"] = {k: v for k in cls.DATA if (v := data.get(k)) is not None}
        return out

    def filled(self, part: dict[str, Any]) -> dict[str, Any]:
        """Apply the lineage to a row's part() and return what it filled in, a field of data as "data.<name>"."""
        self.apply(part)
        if "enriched" not in part:
            return {}
        out = {k: part[k] for k in ("enriched", "sourceSigner") if k in part}
        if part["eventId"] == 4688:
            out["parentProcessName"] = part["parentProcessName"]
        elif part["eventId"] == 1:
            out["data.ParentUser"] = part["data"]["ParentUser"]
        return out

    def __init__(self) -> None:
        self.users: OrderedDict[str, str] = OrderedDict()
        self.images: OrderedDict[tuple[str, str], tuple[str, int]] = OrderedDict()
        # a Sysmon process's signer by its GUID; None once it has loaded an unsigned image
        self.signers: OrderedDict[str, str | None] = OrderedDict()

    def _keep(self, table: OrderedDict, key: Any, value: Any) -> None:
        table[key] = value
        table.move_to_end(key)
        if len(table) > self.MAX:
            table.popitem(last=False)

    def apply(self, row: dict[str, Any]) -> None:
        eid = row.get("eventId")
        data = row.get("data") if isinstance(row.get("data"), dict) else None
        if eid in (7, 8, 10) and data is not None and "sysmon" in str(row.get("provider") or "").lower():
            self._signer(row, eid, data)
            return
        if eid == 1 and data is not None and "sysmon" in str(row.get("provider") or "").lower():
            guid = str(row.get("processGuid") or "").lower()
            if guid and data.get("User"):
                self._keep(self.users, guid, str(data["User"]))
            parent = str(row.get("parentProcessGuid") or "").lower()
            if not data.get("ParentUser") and parent in self.users:
                data["ParentUser"] = self.users[parent]
                row["enriched"] = _enriched(row, "data.ParentUser from the parent's process creation event")
        elif eid == 4688 and str(row.get("channel") or "") == "Security":
            computer = str(row.get("computer") or "").lower()
            pid = str(row.get("newProcessId") or "").lower()
            if pid and row.get("processName"):
                self._keep(self.images, (computer, pid), (str(row["processName"]), int(row.get("ts") or 0)))
            creator = str(row.get("callerProcessId") or "").lower()
            if not row.get("parentProcessName") and creator:
                hit = self.images.get((computer, creator))
                # the latest creation of that process id before this one, within a week (ids are reused)
                if hit and 0 <= int(row.get("ts") or 0) - hit[1] <= 7 * 86_400_000:
                    row["parentProcessName"] = hit[0]
                    row["enriched"] = _enriched(row, "parentProcessName from the 4688 that created the parent process id")

    def _signer(self, row: dict[str, Any], eid: int, data: dict[str, Any]) -> None:
        if eid == 7:
            guid = str(row.get("processGuid") or data.get("ProcessGuid") or "").strip("{}").lower()
            if not guid:
                return
            signed = str(row.get("signed") or data.get("Signed") or "").lower() == "true"
            if not signed:
                self._keep(self.signers, guid, None)
                return
            loaded, image = str(row.get("imageLoaded") or "").lower(), str(row.get("image") or data.get("Image") or "").lower()
            status = str(row.get("signatureStatus") or data.get("SignatureStatus") or "").lower()
            signature = str(row.get("signature") or data.get("Signature") or "").strip()
            if loaded and loaded == image and status == "valid" and signature and self.signers.get(guid, "") is not None:
                self._keep(self.signers, guid, signature)
            return
        source = str(data.get("SourceProcessGUID") or data.get("SourceProcessGuid") or "").strip("{}").lower()
        signer = self.signers.get(source) if source else None
        if signer:
            row["sourceSigner"] = signer
            row["enriched"] = _enriched(row, "sourceSigner from the source process's own image load (Sysmon 7)")


def _enriched(row: dict[str, Any], note: str) -> str:
    return f"{row['enriched']}; {note}" if row.get("enriched") else note


DECODER_STOPPED = "the EVTX decoder stopped part-way through the file; records after that point were not read"


def _panicked(exc: BaseException) -> bool:
    """A panic in the Rust decoder, which pyo3 raises as PanicException. That class derives from
    BaseException, so no except Exception clause sees it, and the module it is defined in cannot be
    imported to name it."""
    return type(exc).__name__ == "PanicException"


def decode_records(
    path_or_file: Any, include_raw: bool = True, stats: Stats | None = None, number_of_threads: int = 0
) -> Iterator[tuple[Any, int | None, dict[str, Any] | None]]:
    """The records of an EVTX file (or of a run of its chunks behind a file header), in its order:
    each one's record id, write time and row. The row is None when its content could not be read.
    Errors are counted in ``stats.errors``."""
    from evtx import PyEvtxParser

    try:
        try:
            parser = PyEvtxParser(path_or_file, number_of_threads=number_of_threads, indent=False)
        except TypeError:
            parser = PyEvtxParser(path_or_file, number_of_threads)
        iterator = parser.records_json()
    except BaseException as exc:
        if _panicked(exc):
            raise ValueError(DECODER_STOPPED) from None
        raise
    while True:
        try:
            rec = next(iterator)
        except StopIteration:
            break
        except RuntimeError as exc:
            if stats is not None:
                stats.errors += 1
            log.debug("bad record: %s", exc)
            continue
        except BaseException as exc:
            # The decoder's state after a panic is unknown, so it is not asked for another record:
            # the rows read so far stand, and the file is reported as cut where it stopped.
            if _panicked(exc):
                raise ValueError(DECODER_STOPPED) from None
            raise
        if rec is None:
            continue
        if isinstance(rec, RuntimeError):
            if stats is not None:
                stats.errors += 1
            continue
        try:
            payload = rec.get("data") if isinstance(rec, dict) else None
            event = json.loads(payload) if isinstance(payload, str) else (payload or {})
            row = flatten(event, rec, include_raw=include_raw)
        except Exception as exc:  # noqa: BLE001
            if stats is not None:
                stats.errors += 1
            log.debug("flatten failed: %s", exc)
            # the record is in the file even though its content could not be read
            if isinstance(rec, dict):
                yield rec.get("event_record_id"), parse_timestamp(header_time(rec))[0], None
            continue
        yield rec.get("event_record_id"), parse_timestamp(header_time(rec))[0], row


def iter_events(
    path_or_file: Any, include_raw: bool = True, stats: Stats | None = None, number_of_threads: int = 0, source_file: str | None = None
) -> Iterator[dict[str, Any]]:
    """
    Yield flattened rows from an EVTX file path (str/Path) or file-like object.
    Invalid records are counted in ``stats.errors`` and skipped. With ``stats``, the file's record
    numbering and chunk checksums are kept in ``stats.sequences`` under ``source_file``.
    """
    seq = stats.begin_file(source_file or "") if stats is not None else None
    if seq is not None:
        seq.checksums = chunk_checksums(path_or_file)
    lineage = Lineage()
    for record_id, written, row in decode_records(path_or_file, include_raw, stats, number_of_threads):
        if seq is not None:
            seq.add(record_id, written, row)
        if row is None:
            continue
        lineage.apply(row)
        if stats is not None:
            stats.add(row)
        yield row


# ---------------------------------------------------------------------------
# Event records exported as XML
# ---------------------------------------------------------------------------
# wevtutil qe /f:xml, Event Viewer's "Save All Events As" XML, Get-WinEvent's ToXml() and a SIEM's
# XmlWinEventLog export write each record's XML, one <Event> after another (Event Viewer inside an
# <Events> root). Each is read into the shape pyevtx-rs gives the same record in an .evtx, so the
# rows, and every rule on them, are those of the .evtx. What an export cannot keep: the file's own
# record numbering (an export holds what its query selected, so a missing id is no deleted record),
# the event types the XML leaves as text, and a record's rendered message.
XML_FORMAT = "event-xml"
_XML_CHUNK = 1 << 20
# one record's XML; an EVTX record is at most a 64 KiB chunk of binary XML, which grows as text
_XML_MAX_EVENT = 4 << 20
_XML_EVENT = re.compile(r"<Event[\s>]")
_XML_END = "</Event>"
_XML_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
# what some exporters leave unescaped: an ampersand that starts no reference, and markup inside a
# value (a PowerShell block comment "<#", a task's own XML in TaskContent)
_XML_AMP = re.compile(r"&(?!(?:[A-Za-z][A-Za-z0-9]*|#[0-9]+|#x[0-9A-Fa-f]+);)")
# a Data tag searched from each opening stops at the next opening, so an unclosed one is not rescanned
_XML_DATA = re.compile(r"(<Data(?:\s(?:(?!<Data)[^>])*)?(?<!/)>)(.*?)(</Data>)", re.S)
# a comment ends at its first "-->": with .*? one comment could also run on to a later one, and a
# head of many comments was split every way before failing (exponential)
_XML_HEAD = re.compile(r"^(?:\s|<\?xml[^>]*\?>|<!--(?:[^-]|-(?!->))*-->)*<Events?[\s>]", re.S)


def _xml_encoding(head: bytes) -> str:
    if head.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if head.startswith(codecs.BOM_UTF16_LE):
        return "utf-16-le"
    if head.startswith(codecs.BOM_UTF16_BE):
        return "utf-16-be"
    if head[:4] in (b"<\x00?\x00", b"<\x00E\x00"):
        return "utf-16-le"
    if head[:4] in (b"\x00<\x00?", b"\x00<\x00E"):
        return "utf-16-be"
    return "utf-8"


def looks_like_event_xml(head: bytes) -> bool:
    """Event records exported as XML: the file opens on <Event> or on Event Viewer's <Events> root."""
    encoding = _xml_encoding(head)
    size = len(head) - len(head) % 2 if encoding.startswith("utf-16") else len(head)
    text = head[:size].decode(encoding, "replace").lstrip("\ufeff")
    return bool(_XML_HEAD.match(text))


def _xml_text(element: Any) -> str | None:
    text = element.text
    # an empty element pretty-printed across lines ("<Security>\n</Security>") holds no value
    return text if text is not None and text.strip() else None


def _xml_value(element: Any) -> str:
    """A Data value: its own whitespace is part of it, a pretty-printer's line and indent are not."""
    text = element.text or ""
    return "" if "\n" in text and not text.strip() else text


def _xml_local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_node(element: Any) -> Any:
    """An element as pyevtx-rs writes it: its text, its attributes under #attributes (with the text
    under #text), its children by name (a repeated name as a list), or None when it holds nothing."""
    attrs = {_xml_local(k): v for k, v in element.attrib.items()}
    children: dict[str, list[Any]] = {}
    for child in element:
        children.setdefault(_xml_local(child.tag), []).append(_xml_node(child))
    text = _xml_text(element)
    if not attrs and not children:
        return text
    out: dict[str, Any] = {}
    if attrs:
        out["#attributes"] = attrs
    out.update({k: v[0] if len(v) == 1 else v for k, v in children.items()})
    if text is not None:
        out["#text"] = text
    return out


def _xml_event_data(element: Any) -> Any:
    """EventData: <Data Name="X">v</Data> as X: v, unnamed Data as Data: {"#text": ...}, as pyevtx-rs has them."""
    out: dict[str, Any] = {}
    unnamed: list[str] = []
    for child in element:
        name = _xml_local(child.tag)
        if name == "Data" and "Name" in child.attrib:
            out[child.attrib["Name"]] = _xml_value(child)
        elif name == "Data":
            unnamed.append(_xml_value(child))
        else:
            out[name] = _xml_node(child)
    if unnamed:
        out["Data"] = {"#text": unnamed if len(unnamed) > 1 else unnamed[0]}
    if element.attrib:
        out["#attributes"] = {_xml_local(k): v for k, v in element.attrib.items()}
    return out or None


def _xml_repaired(text: str) -> str:
    """A record as its exporter should have written it: control characters XML 1.0 does not allow
    replaced, and an ampersand or markup inside a value escaped."""
    text = _XML_AMP.sub("&amp;", _XML_INVALID.sub("\ufffd", text))
    # a Data opened after the last closing tag is never closed: leaving that tail out keeps a record of
    # many unclosed tags from being rescanned to its end once per tag
    cut = text.rfind("</Data>") + len("</Data>") if "</Data>" in text else 0
    return _XML_DATA.sub(lambda m: m.group(1) + m.group(2).replace("<", "&lt;").replace(">", "&gt;") + m.group(3), text[:cut]) + text[cut:]


def event_from_xml(text: str, stats: Stats | None = None) -> dict[str, Any]:
    """One <Event> element's XML as the record pyevtx-rs gives for it. A record its exporter left
    malformed is read once repaired (counted in ``stats.repaired``); one still malformed raises."""
    from defusedxml.ElementTree import ParseError, fromstring

    try:
        root = fromstring(text)
    except ParseError:
        root = fromstring(_xml_repaired(text))
        if stats is not None:
            stats.repaired += 1
    if _xml_local(root.tag) != "Event":
        raise ValueError("not an event record")
    event: dict[str, Any] = {}
    for section in root:
        name = _xml_local(section.tag)
        if name == "EventData":
            event[name] = _xml_event_data(section)
        elif name != "RenderingInfo":
            event[name] = _xml_node(section)
    return {"Event": event}


def _xml_records(fh: Any, encoding: str, stats: Stats | None) -> Iterator[str]:
    """Each <Event>...</Event> in the stream, read a chunk at a time."""
    decoder = codecs.getincrementaldecoder(encoding)("replace")
    buf, pos = "", 0
    while True:
        chunk = fh.read(_XML_CHUNK)
        buf = buf[pos:] + decoder.decode(chunk, final=not chunk)
        pos = 0
        while True:
            start = _XML_EVENT.search(buf, pos)
            if start is None:
                # keep what could be the start of a tag cut by the chunk
                pos = max(pos, len(buf) - len("<Event "))
                break
            end = buf.find(_XML_END, start.end())
            if end < 0:
                pos = start.start()
                if len(buf) - pos > _XML_MAX_EVENT:
                    # no end in sight: counted as a record not read, and read on from the next start
                    if stats is not None:
                        stats.errors += 1
                    pos = start.end()
                    continue
                break
            yield buf[start.start() : end + len(_XML_END)]
            pos = end + len(_XML_END)
        if not chunk:
            return


def iter_xml_events(path_or_file: Any, include_raw: bool = True, stats: Stats | None = None) -> Iterator[dict[str, Any]]:
    """Rows from event records exported as XML (see XML_FORMAT), path or binary file object."""
    fh = open(path_or_file, "rb") if isinstance(path_or_file, (str, os.PathLike)) else path_or_file
    try:
        head = fh.read(4096)
        encoding = _xml_encoding(head)
        fh.seek(0)
        lineage = Lineage()
        for text in _xml_records(fh, encoding, stats):
            try:
                row = flatten(event_from_xml(text, stats), None, include_raw=include_raw)
            except Exception as exc:  # noqa: BLE001
                if stats is not None:
                    stats.errors += 1
                log.debug("event XML not read: %s", exc)
                continue
            lineage.apply(row)
            if stats is not None:
                stats.add(row)
            yield row
    finally:
        if fh is not path_or_file:
            fh.close()
