"""Synthetic Defender for Endpoint investigation packages of a small fleet, with what a host check should say of each.

Every host, account, address and date is invented. `fleet.json` beside the packages holds the expected status per check.
Two of the hosts come together in one archive, as a set zipped up for sending would.
"""

from __future__ import annotations

import argparse
import io
import json
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

from evtx_writer import EvtxWriter, event_node

NEMESIIS, BYPASS, IIS2BLEED = "nemesiis-cve-2026-142748", "iis-cve-2026-105519", "iis2bleed-cve-2026-145705"
VERSIONS = {
    2012: ("Microsoft Windows Server 2012 R2 Standard", "6.3.9600"),
    2016: ("Microsoft Windows Server 2016 Standard", "10.0.14393"),
    2019: ("Microsoft Windows Server 2019 Standard", "10.0.17763"),
    2022: ("Microsoft Windows Server 2022 Standard", "10.0.20348"),
}
IIS_SERVICES = [
    ("W3SVC", "World Wide Web Publishing Service", "Running", "C:\\Windows\\system32\\svchost.exe -k iissvcs"),
    ("WAS", "Windows Process Activation Service", "Running", "C:\\Windows\\system32\\svchost.exe -k iissvcs"),
]
SERVICES = [
    ("WinDefend", "Microsoft Defender Antivirus Service", "Running", "C:\\Program Files\\Windows Defender\\MsMpEng.exe"),
    ("Dnscache", "DNS Client", "Running", "C:\\Windows\\system32\\svchost.exe -k NetworkService"),
]
WORKER = (4100, 700, "w3wp.exe", "C:\\Windows\\System32\\inetsrv\\w3wp.exe")
PROCESSES = [
    (4, 0, "System", ""),
    (700, 4, "svchost.exe", "C:\\Windows\\System32\\svchost.exe"),
    (900, 4, "sqlservr.exe", "C:\\Program Files\\Example\\sqlservr.exe"),
]


def ms(stamp: str) -> int:
    return int(datetime.fromisoformat(stamp).timestamp() * 1000)


def systeminfo(host: str, year: int, boot: str, updates: list[str], french: bool = False) -> str:
    name, version = VERSIONS[year]
    build = version.rsplit(".", 1)[1]
    if french:
        rows = [
            ("Nom de l'hôte", host),
            ("Nom du système d'exploitation", name),
            ("Version du système", f"{version} N/A Build {build}"),
            ("Fabricant du système d'exploitation", "Microsoft Corporation"),
            ("Configuration du système d'exploitation", "Serveur membre"),
            ("Identificateur de produit", "00429-00000-00001-AA000"),
            ("Date d'installation originale", "14/03/2025, 09:12:44"),
            ("Heure de démarrage du système", boot),
            ("Option régionale du système", "fr;Français (France)"),
            ("Fuseau horaire", "(UTC+01:00) Bruxelles, Copenhague, Madrid, Paris"),
            ("Correctif(s)", f"{len(updates)} Corrections installées."),
        ]
    else:
        rows = [
            ("Host Name", host),
            ("OS Name", name),
            ("OS Version", f"{version} N/A Build {build}"),
            ("OS Manufacturer", "Microsoft Corporation"),
            ("OS Configuration", "Member Server"),
            ("Product ID", "00454-00000-00001-AA000"),
            ("Original Install Date", "3/14/2025, 9:12:44 AM"),
            ("System Boot Time", boot),
            ("System Locale", "en-us;English (United States)"),
            ("Time Zone", "(UTC) Coordinated Universal Time"),
            ("Hotfix(s)", f"{len(updates)} Hotfix(s) Installed."),
        ]
    lines = [f"{label + ':':<44}{value}" for label, value in rows]
    return "\r\n".join(["", *lines, *(f"{'':<44}[{i:02}]: {kb}" for i, kb in enumerate(updates, 1)), ""])


def log(channel: str, provider: str, host: str, events: list[tuple[str, int, dict]]) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "log.evtx"
        with EvtxWriter(path) as writer:
            for i, (stamp, event_id, data) in enumerate(events, 1):
                writer.add(event_node(i, stamp, provider, channel, host, event_id, data), ms(stamp))
        return path.read_bytes()


def package(
    host: str,
    *,
    year: int = 2022,
    boot: str = "12/11/2026, 2:05:11 PM",
    updates: tuple[str, ...] = (),
    iis: bool = True,
    french: bool = False,
    system: bool = True,
    services: str = "whole",
    children: tuple[tuple[int, str, str], ...] = (),
    security: tuple[tuple[str, int, dict], ...] = (),
    system_log: tuple[tuple[str, int, dict], ...] = (),
    log_from: str = "2026-12-05T06:00:00Z",
    log_to: str = "2026-12-12T15:00:00Z",
    temp: tuple[str, ...] = (),
    excluded: tuple[str, ...] = (),
) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        processes = [*PROCESSES, *([WORKER] if iis else []), *((pid, WORKER[0], name, path) for pid, name, path in children)]
        z.writestr("Processes/Processes.csv", "ProcessId,ParentProcessId,Name,ExecutablePath\n" + "".join(f"{a},{b},{c},{d}\n" for a, b, c, d in processes))
        listed = [*SERVICES, *(IIS_SERVICES if iis else [])]
        # a header that names a column twice cannot be read as a table, which is how a damaged export looks
        header = "Name,DisplayName,State,PathName\n" if services == "whole" else "Name,Name,State,PathName\n"
        if services != "absent":
            z.writestr("Services/Services.csv", header + "".join(f"{a},{b},{c},{d}\n" for a, b, c, d in listed))
        z.writestr("Scheduled Tasks/Tasks.csv", "TaskName,Execute\n\\Microsoft\\Windows\\Defrag\\ScheduledDefrag,C:\\Windows\\System32\\defrag.exe\n")
        z.writestr("Network Connections/ActiveNetConnections.txt", "  TCP    192.0.2.10:443    198.51.100.7:51000    ESTABLISHED    4100\r\n")
        z.writestr(
            "Temp Directories/SYSTEM.txt", "\r\n".join(["12/09/2026  10:14 AM    1,024 setup.log", *(f"12/09/2026  10:14 AM      312 {name}" for name in temp)])
        )
        if system:
            z.writestr("System Information/SystemInformation.txt", systeminfo(host, year, boot, list(updates), french).encode("utf-16" if french else "utf-8"))
        logon = {"TargetUserName": "svc-monitor", "TargetDomainName": "NORTHSTAR", "LogonType": "3", "IpAddress": "192.0.2.50"}
        events = sorted([(log_from, 4624, logon), *security, (log_to, 4624, logon)])
        z.writestr("Security event log/Security.evtx", log("Security", "Microsoft-Windows-Security-Auditing", host, events))
        if system_log:
            z.writestr("Security event log/System.evtx", log("System", "Microsoft-Windows-WindowsUpdateClient", host, list(system_log)))
        registry = [
            "[Exclusions\\Processes]",
            *(f"    {name} [REG_DWORD] : 0" for name in excluded),
            "[Real-Time Protection]",
            "    DisableRealtimeMonitoring [REG_DWORD] : 0",
        ]
        z.writestr("WdSupportLogs/MPRegistry.txt", "\r\n".join(registry))
    return out.getvalue()


def created(stamp: str, parent: str, child: str, command: str) -> tuple[str, int, dict]:
    return (
        stamp,
        4688,
        {"NewProcessName": child, "ParentProcessName": parent, "CommandLine": command, "SubjectUserName": "DefaultAppPool", "NewProcessId": "0x2000"},
    )


SHELL = "C:\\Windows\\System32\\cmd.exe"
AUDITED = created("2026-12-10T08:00:00Z", "C:\\Windows\\System32\\services.exe", "C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs")

# host: what its package holds, then the status each check should give it
FLEET: dict[str, tuple[dict, dict[str, str]]] = {
    "SRV-WEB01": (
        # installed, and started before the fix existed
        {"boot": "12/6/2026, 3:31:10 PM", "updates": ("KB5137287", "KB5143584"), "children": ((4200, "conhost.exe", "C:\\Windows\\System32\\conhost.exe"),)},
        {NEMESIIS: "exposed", BYPASS: "exposed", IIS2BLEED: "exposed"},
    ),
    "SRV-WEB02": (
        # nothing from December, and Defender told to leave the site alone; no fix is listed for 2016 by the third check
        {"year": 2016, "updates": ("KB5000001",), "excluded": ("w3wp.exe",)},
        {NEMESIIS: "exposed", BYPASS: "exposed", IIS2BLEED: "unknown"},
    ),
    "SRV-WEB03": (
        # installed and restarted since, in an order the package does not show; its log starts after the fix
        {"year": 2019, "updates": ("KB5137289", "KB5143582"), "log_from": "2026-12-11T09:00:00Z"},
        {NEMESIIS: "confirm", BYPASS: "confirm", IIS2BLEED: "confirm"},
    ),
    "SRV-WEB04": (
        # the System log dates the installation before the last start
        {
            "updates": ("KB5137287", "KB5143584"),
            "security": (AUDITED,),
            "system_log": (
                ("2026-12-11T12:00:00Z", 19, {"updateTitle": "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8 (KB5137287)"}),
                ("2026-12-11T12:20:00Z", 19, {"updateTitle": "2026-12 Cumulative Update for Microsoft server operating system (KB5143584)"}),
            ),
        },
        {NEMESIIS: "fixed", BYPASS: "fixed", IIS2BLEED: "fixed"},
    ),
    "SRV-WEB05": (
        # the Windows update fixes the older .NET versions only, and the package does not give the version
        {"year": 2016, "updates": ("KB5143581",)},
        {NEMESIIS: "confirm", BYPASS: "confirm", IIS2BLEED: "unknown"},
    ),
    "SRV-WEB06": (
        # fixed by now, and attacked before
        {
            "updates": ("KB5137287", "KB5143584"),
            "children": ((4300, "powershell.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),),
            "security": (AUDITED, created("2026-12-10T10:14:00Z", WORKER[3], SHELL, "cmd.exe /c whoami > C:\\Windows\\TEMP\\o_a1b2c3.txt 2>&1")),
            "temp": ("o_a1b2c3.txt",),
        },
        {NEMESIIS: "traces", BYPASS: "traces", IIS2BLEED: "traces"},
    ),
    "SRV-SQL01": ({"iis": False}, {NEMESIIS: "not-concerned", BYPASS: "not-concerned", IIS2BLEED: "not-concerned"}),
    # no worker is running and there is no service list: the role may still be there
    "SRV-GAP01": ({"iis": False, "services": "absent"}, {NEMESIIS: "unknown", BYPASS: "unknown", IIS2BLEED: "unknown"}),
    "SRV-GAP02": ({"system": False}, {NEMESIIS: "unknown", BYPASS: "unknown", IIS2BLEED: "unknown"}),
    "SRV-GAP03": ({"iis": False, "services": "damaged"}, {NEMESIIS: "unknown", BYPASS: "unknown", IIS2BLEED: "unknown"}),
    "SRV-OLD01": (
        # collected before any of the fixes came out
        {"boot": "11/28/2026, 6:00:00 AM", "updates": ("KB5000001",), "log_from": "2026-11-28T06:00:00Z", "log_to": "2026-12-05T15:00:00Z"},
        {NEMESIIS: "unknown", BYPASS: "unknown", IIS2BLEED: "unknown"},
    ),
    "SRV-APP01": (
        # the Windows update without the .NET one, which reads as patched at a glance
        {"year": 2019, "boot": "11/12/2026, 15:05:11", "updates": ("KB5143582",), "french": True},
        {NEMESIIS: "exposed", BYPASS: "confirm", IIS2BLEED: "confirm"},
    ),
    "SRV-APP02": ({"year": 2012, "updates": ("KB5000001",)}, {NEMESIIS: "exposed", BYPASS: "exposed", IIS2BLEED: "unknown"}),
}
TOGETHER = ("SRV-APP01", "SRV-APP02")


def generate(target: Path) -> list[Path]:
    target.mkdir(parents=True, exist_ok=True)
    files = []
    both = io.BytesIO()
    with zipfile.ZipFile(both, "w") as outer:
        for host, (contents, _expected) in FLEET.items():
            data = package(host, **contents)
            if host in TOGETHER:
                outer.writestr(f"{host}.zip", data)
                continue
            files.append(target / f"{host}.zip")
            files[-1].write_bytes(data)
    files.append(target / "two-more-hosts.zip")
    files[-1].write_bytes(both.getvalue())
    (target / "fleet.json").write_text(json.dumps({host: expected for host, (_contents, expected) in FLEET.items()}, indent=1), encoding="utf-8")
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("samples/generated/fleet"))
    args = parser.parse_args()
    for path in generate(args.out):
        print(path)
