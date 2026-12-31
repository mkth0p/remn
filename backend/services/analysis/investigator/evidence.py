"""The case as an investigation reads it: rows, findings, lineage, and which logs were recording what and when."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from services.analysis.lineage import Lineage, build_lineage, host_key

SYSMON = "Microsoft-Windows-Sysmon/Operational"
SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MINUTE = 60_000
HOUR = 3_600_000
DAY = 24 * HOUR

# what records each occurrence of a thing: (source id of the coverage registry, its channels, the event
# ids). The ids of aspects and sources are those of frontend/src/data/coverage/registry.ts (a test checks).
RECORDERS: dict[str, list[tuple[str, tuple[str, ...], tuple[int, ...]]]] = {
    "logons": [("security", ("Security",), (4624, 4625))],
    "programs": [("security", ("Security",), (4688,)), ("sysmon", (SYSMON,), (1,))],
    "network": [("sysmon", (SYSMON,), (3,)), ("security", ("Security",), (5156,))],
    "services": [("system", ("System",), (7045,)), ("security", ("Security",), (4697,))],
    "tasks": [("task-scheduler", ("Microsoft-Windows-TaskScheduler/Operational",), (106, 140, 141)), ("security", ("Security",), (4698,))],
}
CHANNELS = sorted({ch for found in RECORDERS.values() for _, channels, _ in found for ch in channels})
# what to collect when nothing recorded it, best first
COLLECT: dict[str, list[str]] = {
    "logons": ["security", "rdp", "mde"],
    "programs": ["sysmon", "security", "mde", "prefetch", "amcache", "shimcache", "srum"],
    "network": ["sysmon", "mde", "srum", "dns-client"],
    "services": ["system", "services"],
    "tasks": ["task-scheduler", "tasks"],
    "web": ["web"],
    "mail-sent": ["message-trace", "mailbox"],
    "signins": ["entra-signin", "ual-entra"],
    "directory": ["entra-audit", "ual-entra"],
}
LOG_NAME = {"security": "Security log", "sysmon": "Sysmon log", "system": "System log", "task-scheduler": "Task Scheduler log"}


def num(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def data_of(row: dict[str, Any]) -> dict[str, Any]:
    d = row.get("data")
    return d if isinstance(d, dict) else {}


def base(path: Any) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].strip().strip('"').lower()


def is_sysmon(row: dict[str, Any]) -> bool:
    return "sysmon" in f"{row.get('provider') or ''} {row.get('channel') or ''}".lower()


class Evidence:
    def __init__(
        self,
        events: list[dict[str, Any]],
        mails: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        settings: dict[str, Any],
        coverage: dict[str, Any] | None = None,
        measures: dict[str, Any] | None = None,
        sessions: dict[str, Any] | None = None,
        answers: dict[str, Any] | None = None,
        scope: Iterable[Any] | None = None,
    ):
        self.settings = settings
        self.rows = {num(e["id"]): e for e in events if e.get("id") is not None}
        self.mails = mails
        self.measures = measures or {}
        self.sessions = sessions or {}
        self.answers = answers or {}
        self.lineage: Lineage = build_lineage(events, settings)
        # the records in question: those of the story, or every record of the case
        self.scope = {num(i) for i in scope} if scope is not None else None
        self.findings = [f for f in findings if f.get("status") != "false_positive" and f.get("source", "events") == "events"]
        self.by_ref: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for f in self.findings:
            if SEVERITY.get(str(f.get("severityOverride") or f.get("severity")), 0) < 2:
                continue
            for r in f.get("refs") or []:
                if num(r) in self.rows and (self.scope is None or num(r) in self.scope):
                    self.by_ref[num(r)].append(f)
        self.log = self._logs(coverage, events)

    def host(self, row: dict[str, Any]) -> str:
        return self.lineage.host_key(row.get("computer"))

    @staticmethod
    def ts(row: dict[str, Any]) -> int:
        return num(row.get("ts"))

    def _logs(self, coverage: dict[str, Any] | None, events: list[dict[str, Any]]) -> dict[tuple[str, str, int], dict[str, Any]]:
        """For each host, channel and event id: how many rows, from when to when, over the whole case when its coverage was read."""
        out: dict[tuple[str, str, int], dict[str, Any]] = {}

        def add(host: str, channel: str, eid: int, n: int, first: int, last: int) -> None:
            e = out.setdefault((host, channel, eid), {"count": 0, "first": first, "last": last})
            e["count"] += n
            e["first"], e["last"] = min(e["first"], first), max(e["last"], last)

        if coverage and coverage.get("events"):
            for r in coverage["events"]:
                if r.get("first") is None:
                    continue
                # Windows records its own start whatever the policy: that is not an audit of programs
                n = num(r.get("beyond")) if num(r.get("eventId")) == 4688 else num(r.get("count"))
                if n:
                    add(self.lineage.host_key(r.get("host")), str(r.get("source")), num(r["eventId"]), n, num(r["first"]), num(r["last"]))
            # any row at all of a log says the log is in the case
            for r in coverage.get("logs") or []:
                if r.get("host") and r.get("first") is not None:
                    add(self.lineage.host_key(r["host"]), str(r.get("source")), 0, num(r.get("count")), num(r["first"]), num(r["last"]))
            return out
        for e in events:
            if e.get("computer") and self.ts(e):
                h, c, t = self.host(e), str(e.get("channel") or ""), self.ts(e)
                add(h, c, num(e.get("eventId")), 1, t, t)
                add(h, c, 0, 1, t, t)
        return out

    def recorded(self, aspect: str, host: str, start: int, end: int, slack: int = 5 * MINUTE) -> tuple[str, list[dict[str, Any]]]:
        """("yes", what recorded it) when a log held each occurrence over the period, else why not: absent, outside or not-recorded."""
        why = "absent"
        for source, channels, ids in RECORDERS.get(aspect, []):
            for ch in channels:
                got = [self.log[k] for i in ids if (k := (host, ch, i)) in self.log]
                if got:
                    first, last = min(g["first"] for g in got), max(g["last"] for g in got)
                    if first <= start + slack and last >= end - slack:
                        return "yes", [
                            {
                                "source": source,
                                "log": LOG_NAME.get(source, source),
                                "host": host,
                                "from": first,
                                "to": last,
                                "count": sum(g["count"] for g in got),
                            }
                        ]
                    why = "outside"
                elif (host, ch, 0) in self.log and why == "absent":
                    why = "not-recorded"
        return why, []

    # a process and those that led to it
    def process(self, row: dict[str, Any]) -> dict[str, Any] | None:
        lin = self.lineage
        d = data_of(row)
        return lin.process_of(f"event:{row.get('id')}") or lin.process_of_guid(row.get("processGuid") or d.get("ProcessGuid") or d.get("SourceProcessGUID"))

    def chain(self, row: dict[str, Any]) -> list[dict[str, Any]]:
        """The programs that led to a record, the nearest first. The last one's parent may be known by name only (stated)."""
        p = self.process(row)
        out: list[dict[str, Any]] = []
        while p and len(out) < 12 and p not in out:
            out.append(p)
            p = self.lineage.processes.get(p.get("parent") or "")
        return out

    def images(self, row: dict[str, Any]) -> list[str]:
        """The full paths of the programs that led to a record, the nearest first, the last parent by its stated name."""
        ch = self.chain(row)
        out = [str(p.get("image") or "") for p in ch]
        if ch:
            if ch[-1].get("parentImage"):
                out.append(str(ch[-1]["parentImage"]))
        else:
            d = data_of(row)
            out = [
                str(v)
                for v in (row.get("image") or row.get("processName") or d.get("SourceImage"), row.get("parentImage") or row.get("parentProcessName"))
                if v
            ]
        return [i for i in out if i and i not in ("?", "-")]


def host_name(ev: Evidence, key: str) -> str:
    return str(ev.lineage.hosts.get(key, {}).get("name") or key).split(".", 1)[0].upper() if key else "an unnamed host"


__all__ = ["CHANNELS", "COLLECT", "DAY", "HOUR", "MINUTE", "RECORDERS", "SEVERITY", "Evidence", "base", "data_of", "host_key", "host_name", "is_sysmon", "num"]
