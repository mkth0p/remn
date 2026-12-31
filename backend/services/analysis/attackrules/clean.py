"""
What clean Windows machines log, for a rule to be tried on: every distinct record of the seven
installations the shipped rules are measured on, reduced to the fields a proposed rule may read
(backend/services/reference/clean_windows.parquet, written by tools/clean_reference.py).

Records that differ only by a number, a GUID, a SID or a user's folder are one row, with how many
there were, on which machine, and the hours they were written in. The hours let a sequence be tried:
steps that never fall within its time on one machine cannot be that sequence there.
"""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

import duckdb

from services.store.casestore import q
from services.store.sqlfilter import RE_VALUE_MAX, Ctx, FilterError, compile_cond

PATH = Path(__file__).resolve().parents[2] / "reference" / "clean_windows.parquet"
WORDS = PATH.with_name("clean_words.txt")
WORD_FIELDS = ("commandLine", "image", "processName", "serviceFile", "targetObject", "taskName", "scriptBlockText", "pipeName")
# the characters of a long value (a script block, a task's XML) the reference keeps
VALUE_MAX = 4000
TEXT_FIELDS = (
    "provider", "channel", "image", "processName", "parentImage", "parentProcessName", "commandLine", "parentCommandLine", "originalFileName",
    "serviceName", "serviceFile", "taskName", "taskContent", "targetObject", "details", "targetFilename", "scriptBlockText", "payload",
    "pipeName", "imageLoaded", "sourceImage", "targetImage", "grantedAccess", "shareName", "relativeTargetName", "wmiConsumer", "wmiQuery",
    "attributeName", "objectName", "objectType", "accessMask", "signed", "newValue", "objectValueName",
)  # fmt: skip
NUMBER_FIELDS = ("eventId", "destinationPort")
FIELDS = frozenset(TEXT_FIELDS + NUMBER_FIELDS)

_lock = threading.Lock()
_con: duckdb.DuckDBPyConnection | None = None
_summary: dict[str, Any] | None = None


def _connection() -> duckdb.DuckDBPyConnection | None:
    """The reference, read from its file as it is asked (a column at a time, in milliseconds); None in a build without it."""
    global _con, _summary
    with _lock:
        if _con is None and PATH.is_file():
            con = duckdb.connect(":memory:")
            path = str(PATH).replace("'", "''")
            con.execute(f"SET allowed_paths = ['{path}']")
            con.execute("SET enable_external_access = false")
            con.execute(f"CREATE VIEW clean AS SELECT * FROM read_parquet('{path}')")
            machines, records, rows = con.execute("SELECT count(DISTINCT machine), sum(n), count(*) FROM clean").fetchone()
            _summary = {"machines": int(machines), "records": int(records), "rows": int(rows)}
            _con = con
        return _con.cursor() if _con is not None else None


def summary() -> dict[str, Any] | None:
    _connection()
    return dict(_summary) if _summary else None


def fields_of(cond: Any) -> set[str]:
    """The fields a condition reads."""
    out: set[str] = set()
    if isinstance(cond, list):
        for c in cond:
            out |= fields_of(c)
    elif isinstance(cond, dict):
        for k, v in cond.items():
            if re.match(r"^(any_of|all_of)(_\d+)?$", k) or k == "not":
                out |= fields_of(v)
            else:
                out.add(k.partition("|")[0])
    return out


def _sql(cond: dict[str, Any]) -> tuple[str, list[Any]]:
    ctx = Ctx(source="events", re_max=RE_VALUE_MAX)
    return compile_cond(cond, ctx), ctx.params


def readable(cond: dict[str, Any]) -> bool:
    return fields_of(cond) <= FIELDS


def scope(base: dict[str, Any], needs: list[str]) -> dict[str, int]:
    """The clean records a rule could have matched: those of its event ids holding one of the fields it reads."""
    con = _connection()
    if con is None or not readable(base):
        return {"records": 0, "machines": 0}
    sql, params = _sql(base)
    held = [f"{q(f)} IS NOT NULL" for f in needs if f in FIELDS]
    if held:
        sql = f"({sql}) AND ({' OR '.join(held)})"
    n, machines = con.execute(f"SELECT coalesce(sum(n), 0), count(DISTINCT machine) FROM clean WHERE {sql}", params).fetchone()
    return {"records": int(n), "machines": int(machines)}


def masks(base: dict[str, Any], conds: list[dict[str, Any]]) -> dict[int, tuple[int, int]]:
    """Which of these conditions the clean records of `base` meet together: {bits of the conditions met: (records, machines)}."""
    con = _connection()
    if con is None or not conds:
        return {}
    bits, params = [], []
    for i, c in enumerate(conds):
        sql, p = _sql(c)
        bits.append(f"(CASE WHEN {sql} THEN {1 << i} ELSE 0 END)")
        params += p
    where, p = _sql(base)
    rows = con.execute(f"SELECT {' + '.join(bits)} AS m, sum(n), count(DISTINCT machine) FROM clean WHERE {where} GROUP BY m", params + p).fetchall()
    return {int(m): (int(n), int(k)) for m, n, k in rows}


def matches(cond: dict[str, Any], limit: int = 3) -> dict[str, Any]:
    """The clean records a condition matches: how many, on how many machines, and what a few of them say."""
    con = _connection()
    if con is None:
        return {"records": 0, "machines": 0, "examples": []}
    sql, params = _sql(cond)
    n, machines = con.execute(f"SELECT coalesce(sum(n), 0), count(DISTINCT machine) FROM clean WHERE {sql}", params).fetchone()
    examples = []
    if n:
        shown = ", ".join(
            q(f) for f in ("commandLine", "scriptBlockText", "serviceFile", "targetObject", "targetFilename", "image", "processName", "objectName", "channel")
        )
        for (text,) in con.execute(f"SELECT left(coalesce({shown}), 200) FROM clean WHERE {sql} ORDER BY n DESC LIMIT {int(limit)}", params).fetchall():
            examples.append(text)
    return {"records": int(n), "machines": int(machines), "examples": [e for e in examples if e]}


def together(conds: list[dict[str, Any]], within_ms: int, needed: int, ordered: bool) -> dict[str, Any]:
    """
    On how many clean machines `needed` of these steps fall within a sequence's time of each other.
    Records are kept by the hour, so the answer errs towards saying a sequence could happen: a
    machine counted may not hold the sequence, one not counted cannot.
    """
    con = _connection()
    if con is None:
        return {"machines": 0, "steps": []}
    hours: list[dict[str, set[int]]] = []
    steps = []
    for c in conds:
        sql, params = _sql(c)
        found: dict[str, set[int]] = {}
        total = 0
        for machine, n, at in con.execute(
            f"SELECT machine, sum(n), list_distinct(flatten(list(hours))) FROM clean WHERE {sql} GROUP BY machine", params
        ).fetchall():
            found[machine] = set(at or [])
            total += int(n)
        hours.append(found)
        steps.append({"records": total, "machines": len(found)})
    span = -(-within_ms // 3_600_000)  # hours, rounded up
    hit = set()
    for machine in set().union(*hours) if hours else set():
        starts = sorted(set().union(*(h.get(machine, set()) for h in hours)))
        for start in starts:
            if ordered:
                at, done = start, 0
                for h in hours:
                    later = [x for x in h.get(machine, ()) if at <= x <= start + span]
                    if not later:
                        break
                    at, done = min(later), done + 1
            else:
                done = sum(any(start <= x <= start + span for x in h.get(machine, ())) for h in hours)
            if done >= needed:
                hit.add(machine)
                break
    return {"machines": len(hit), "steps": steps}


def words() -> set[str]:
    """The words of command lines, scripts, paths and keys that two of the clean machines or more hold: Windows' own.
    tools/clean_reference.py writes the list beside the reference."""
    return set(WORDS.read_text(encoding="utf-8").split()) if WORDS.is_file() else set()


__all__ = ["FIELDS", "FilterError", "PATH", "WORDS", "fields_of", "masks", "matches", "readable", "scope", "summary", "together", "words"]
