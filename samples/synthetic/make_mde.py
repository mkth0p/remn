"""Defender for Endpoint device timeline exports for the tests. Every device, account, address and
hash here is invented."""

from __future__ import annotations

import csv
import io
import json

# the portal's device timeline export, column for column
PORTAL_COLUMNS = [
    "Event Time",
    "Machine Id",
    "Computer Name",
    "Action Type",
    "File Name",
    "Folder Path",
    "Sha1",
    "Sha256",
    "MD5",
    "Process Command Line",
    "Account Domain",
    "Account Name",
    "Account Sid",
    "Logon Id",
    "Process Id",
    "Process Creation Time",
    "Process Token Elevation",
    "Registry Key",
    "Registry Value Name",
    "Registry Value Data",
    "Remote Url",
    "Remote Computer Name",
    "Remote IP",
    "Remote Port",
    "Local IP",
    "Local Port",
    "File Origin Url",
    "File Origin IP",
    "Initiating Process SHA1",
    "Initiating Process SHA256",
    "Initiating Process File Name",
    "Initiating Process Folder Path",
    "Initiating Process Id",
    "Initiating Process Command Line",
    "Initiating Process Creation Time",
    "Initiating Process Integrity Level",
    "Initiating Process Token Elevation",
    "Initiating Process Parent Id",
    "Initiating Process Parent File Name",
    "Initiating Process Parent Creation Time",
    "Initiating Process MD5",
    "Initiating Process Account Domain",
    "Initiating Process Account Name",
    "Initiating Process Account Sid",
    "Initiating Process Logon Id",
    "Report Id",
    "Additional Fields",
    "Typed Details",
    "App Guard Container Id",
    "Protocol",
    "Logon Type",
    "Process Integrity Level",
    "Registry Value Type",
    "Previous Registry Value Name",
    "Previous Registry Value Data",
    "Previous Registry Key",
    "File Origin Referrer Url",
    "Sensitivity Label",
    "Sensitivity Sub Label",
    "Is Endpoint Dlp Applied",
    "Is Azure Info Protection Applied",
    "Alert Ids",
    "Categories",
    "Severities",
    "Is Marked",
    "Data Type",
]

DEVICE = {"Machine Id": "0f" * 20, "Computer Name": "ws-lab-01.example.test", "Data Type": "Events"}
WORD = {
    "Initiating Process File Name": "WINWORD.EXE",
    "Initiating Process Folder Path": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "Initiating Process Id": "5120",
    "Initiating Process Command Line": '"WINWORD.EXE" /n "C:\\Users\\jdoe\\Downloads\\invoice.docm"',
    "Initiating Process Account Domain": "lab",
    "Initiating Process Account Name": "jdoe",
}
POWERSHELL = {
    "Initiating Process File Name": "powershell.exe",
    "Initiating Process Folder Path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "Initiating Process Id": "6244",
    "Initiating Process Command Line": "powershell.exe -nop -w hidden -enc SQBFAFgA",
    "Initiating Process Account Domain": "lab",
    "Initiating Process Account Name": "jdoe",
}


def scenario() -> list[dict[str, str]]:
    """A Word macro that starts PowerShell, which connects out, sets a Run key and looks a name up;
    then a remote logon, an image load, an access to lsass and an antivirus detection tied to an alert."""
    return [
        {
            **DEVICE,
            **WORD,
            "Event Time": "2026-11-30T09:00:01.100",
            "Action Type": "ProcessCreated",
            "Report Id": "101",
            "File Name": "powershell.exe",
            "Folder Path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "Process Command Line": "powershell.exe -nop -w hidden -enc SQBFAFgA",
            "Account Domain": "lab",
            "Account Name": "jdoe",
            "Process Id": "6244",
            "Logon Id": "999",
            "Process Integrity Level": "Medium",
            "Sha1": "a" * 40,
            "Sha256": "b" * 64,
            "MD5": "c" * 32,
        },
        {
            **DEVICE,
            **POWERSHELL,
            "Event Time": "2026-11-30T09:00:02.200",
            "Action Type": "ConnectionSuccess",
            "Report Id": "102",
            "Remote IP": "198.51.100.7",
            "Remote Port": "443",
            "Remote Url": "cdn.bad.example",
            "Local IP": "192.0.2.10",
            "Local Port": "50311",
            "Protocol": "Tcp",
        },
        {
            **DEVICE,
            **POWERSHELL,
            "Event Time": "2026-11-30T09:00:03.300",
            "Action Type": "RegistryValueSet",
            "Report Id": "103",
            "Registry Key": "HKEY_CURRENT_USER\\S-1-5-21-1000-2000-3000-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Registry Value Name": "OneDriveUpdate",
            "Registry Value Data": "C:\\Users\\jdoe\\AppData\\Roaming\\odu.exe",
            "Registry Value Type": "String",
        },
        {
            **DEVICE,
            **POWERSHELL,
            "Event Time": "2026-11-30T09:00:04.400",
            "Action Type": "DnsQueryResponse",
            "Report Id": "104",
            "Additional Fields": json.dumps({"DnsQueryString": "cdn.bad.example", "DnsQueryResult": [{"DnsQueryType": "A", "IpAddress": "198.51.100.7"}]}),
            "Typed Details": "DNS responder:192.0.2.53",
        },
        {
            **DEVICE,
            "Event Time": "2026-11-30T09:05:00.000",
            "Action Type": "LogonSuccess",
            "Report Id": "105",
            "Account Domain": "lab",
            "Account Name": "svc-backup",
            "Account Sid": "S-1-5-21-1000-2000-3000-1200",
            "Logon Type": "Network",
            "Remote IP": "192.0.2.77",
            "Remote Port": "51515",
            "Remote Computer Name": "srv-lab-02",
            "Logon Id": "31337",
            "Initiating Process File Name": "lsass.exe",
            "Initiating Process Folder Path": "C:\\Windows\\System32\\lsass.exe",
        },
        {
            **DEVICE,
            **POWERSHELL,
            "Event Time": "2026-11-30T09:06:00.000",
            "Action Type": "ImageLoaded",
            "Report Id": "106",
            "File Name": "System.Management.Automation.dll",
            "Folder Path": "C:\\Windows\\assembly\\NativeImages\\System.Management.Automation.dll",
        },
        {
            **DEVICE,
            **POWERSHELL,
            "Event Time": "2026-11-30T09:07:00.000",
            "Action Type": "OpenProcessApiCall",
            "Report Id": "107",
            "File Name": "lsass.exe",
            "Folder Path": "C:\\Windows\\System32\\lsass.exe",
            "Process Id": "700",
            "Additional Fields": json.dumps({"DesiredAccess": 4112}),
        },
        {
            **DEVICE,
            **POWERSHELL,
            "Event Time": "2026-11-30T09:08:00.000",
            "Action Type": "AntivirusDetection",
            "Report Id": "108",
            "File Name": "odu.exe",
            "Folder Path": "C:\\Users\\jdoe\\AppData\\Roaming\\odu.exe",
            "Additional Fields": json.dumps({"ThreatName": "Trojan:Win32/Example.A", "WasRemediated": True}),
            "Alert Ids": '["da638000000000000000_1"]',
            "Categories": '["Malware"]',
            "Severities": '["High"]',
        },
    ]


def portal_csv(rows: list[dict[str, str]]) -> str:
    out = io.StringIO()
    w = csv.DictWriter(out, PORTAL_COLUMNS, extrasaction="raise")
    w.writeheader()
    for r in rows:
        w.writerow({c: r.get(c, "") for c in PORTAL_COLUMNS})
    return out.getvalue()


def hunting_csv(rows: list[dict[str, str]]) -> str:
    """The same records as an Advanced Hunting query exports them, under the tables' own names."""
    names = {"Event Time": "Timestamp", "Machine Id": "DeviceId", "Computer Name": "DeviceName", "Remote Computer Name": "RemoteDeviceName"}
    columns = [names.get(c) or c.replace(" ", "") for c in PORTAL_COLUMNS if c != "Data Type"]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(columns)
    for r in rows:
        w.writerow([(r.get(c, "") + ("Z" if c == "Event Time" and r.get(c) else "")) for c in PORTAL_COLUMNS if c != "Data Type"])
    return out.getvalue()
