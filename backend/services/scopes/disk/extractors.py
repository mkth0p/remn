"""What is read of a disk image, and how its records become rows.

Each extractor is one entry of the coverage table. Those of Windows are the functions of the triage
pass (services/parsers/triage.py) under caps sized for a whole disk; those of Linux are here. The
event logs and the prefetch files are copied out and read by the parsers that read them in a
collection, so a log gives the same rows whether it was exported by hand or read from the image.
"""

from __future__ import annotations

from typing import Any

from services.parsers import triage
from services.parsers.collection import timestamp

VERSION = "remn-disk/1"
# a whole disk holds more than a triage collection: each cap of the triage pass is raised by this
MORE = 5
# seconds one extractor may take. The two that read the file system's own journal go through every
# record of the volume.
SECONDS = 600.0
JOURNAL_SECONDS = 3600.0

# (name, folders, suffix, artifact type): files copied out and read by their own parser
WINDOWS_FILES = (
    ("event logs", ("/Windows/System32/winevt/Logs", "/Windows.old/Windows/System32/winevt/Logs"), (".evtx",), None),
    ("prefetch", ("/Windows/Prefetch", "/Windows.old/Windows/Prefetch"), (".pf",), "prefetch"),
)
WINDOWS = tuple((name, artifact, cap * MORE) for name, artifact, cap in triage.FUNCTIONS) + (
    ("recyclebin", "recycle-bin", 100_000),
    ("users", "account", 10_000),
)
WINDOWS_JOURNALS = triage.FILESYSTEM_FUNCTIONS
LINUX = (
    ("users", "account", 50_000),
    ("commandhistory", "shell-history", 200_000),
    ("ssh.authorized_keys", "ssh-key", 20_000),
    ("ssh.known_hosts", "ssh-host", 20_000),
    ("cronjobs", "scheduled-job", 20_000),
    ("services", "service", 50_000),
    ("wtmp", "logon", 500_000),
    ("btmp", "failed-logon", 500_000),
    ("lastlog", "logon", 50_000),
    ("authlog", "auth-log", 1_000_000),
    ("messages", "syslog", 1_000_000),
)


def plan(system: str | None, journals: bool) -> tuple[tuple[str, str, int], ...]:
    """The functions to run for an operating system, the most telling first."""
    if system == "windows":
        return WINDOWS + (WINDOWS_JOURNALS if journals else ())
    return LINUX if system else ()


def to_row(function: str, artifact: str, rec: dict[str, Any], index: int, context: dict[str, Any]) -> dict[str, Any] | None:
    """One record as a row: the triage mapping, with what it does not know of filled in here."""
    row = triage.to_row(function, artifact, rec, index, context)
    if row is None:
        return None
    row.update(parserVersion=VERSION, provider="REMN Disk", category=f"disk:{artifact}")
    kind = str(rec.get("_type") or "")
    said = None

    def text(*names: str) -> str | None:
        for n in names:
            if rec.get(n) not in (None, "", [], {}):
                return str(rec[n])
        return None

    if kind in ("unix/user", "windows/user"):
        row.update(targetUser=text("name"), name=text("name"), path=text("home"))
        said = f"account {text('name')} (home {text('home') or 'none'}{', shell ' + str(rec['shell']) if rec.get('shell') else ''})"
    elif kind == "unix/history":
        row.update(commandLine=text("command"), image=text("shell"), order=rec.get("order"), path=text("source"))
        said = f"{text('shell') or 'shell'} history of {text('username') or '?'}: {text('command')}"
    elif kind == "unix/cronjob":
        when = " ".join(str(rec.get(k) or "*") for k in ("minute", "hour", "day", "month", "weekday"))
        row.update(commandLine=text("command"), taskName=text("source"), path=text("source"))
        said = f"cron {when}: {text('command')}"
    elif kind == "unix/environmentvariable":
        return None
    elif kind.startswith("linux/service"):
        command = next((str(v) for k, v in rec.items() if k.lower().endswith("execstart") and v), None)
        row.update(serviceName=text("name"), name=text("name"), path=text("source"), serviceFile=command, commandLine=command)
        # the time is that of the unit file, not of a start of the service
        row.update(ts=None, recordKind="observation")
        said = f"service {text('name')}{': ' + command if command else ''}"
    elif kind.startswith("linux/log/") and kind.rsplit("/", 1)[-1] in ("wtmp", "btmp", "lastlog"):
        leaf = kind.rsplit("/", 1)[-1]
        source = text("ut_addr", "ut_host")
        source = None if source in ("0.0.0.0", "::") else source
        row.update(targetUser=text("ut_user"), ipAddress=source, workstation=text("ut_host"))
        what = "failed logon" if leaf == "btmp" else "last logon" if leaf == "lastlog" else str(rec.get("ut_type") or "logon").lower().replace("_", " ")
        said = f"{what}: {text('ut_user') or '-'} on {text('ut_line', 'ut_tty') or '-'}{' from ' + source if source else ''}"
    elif kind.startswith("linux/log/"):
        row.update(message=text("message"), processName=text("service"), ipAddress=text("remote_ip"), targetUser=text("user"), path=None)
        said = f"{text('service') or 'log'}: {text('message')}"
    elif kind.startswith("application/openssh/"):
        said = f"{kind.rsplit('/', 1)[-1].replace('_', ' ')}: {text('key_type') or ''} {text('comment', 'host') or ''} for {text('username') or '?'} in {text('path') or '?'}"
        row.update(ts=None, recordKind="observation")
    elif kind == "windows/filesystem/recyclebin":
        said = f"deleted to the recycle bin: {text('path')}"
        row["operation"] = "deleted"
    if row["ts"] is None and kind == "unix/history" and rec.get("ts"):
        row["ts"] = timestamp(str(rec["ts"]))
        row["recordKind"] = "event"
    if said:
        row["summary"] = said[:2000]
    return row
