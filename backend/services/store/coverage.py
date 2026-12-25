"""What a case's rows cover: for each host and log, how many rows, over which period and with which
silences; the event ids of the logs whose auditing can be off; the records that say a log was cleared,
its auditing changed or the machine stopped; and, for cloud exports, what each account has.

The interface turns this into the evidence coverage map (frontend/src/data/coverage/). The browser store
reads the same from its own rows (frontend/src/data/coverage/scan.ts); tests/fixtures/parity/coverage.json,
written by tools/parity_fixture.py, holds both to one result.
"""

from __future__ import annotations

import json
from typing import Any

from services.store.casestore import CaseStore, rows_to_dicts
from services.store.queries import _STACK_HOST

HOUR_MS = 3_600_000
# a silence shorter than this does not end a run of activity
RUN_GAP_MS = 6 * HOUR_MS
# a log keeps its longest silences: past this many runs the shortest silences are closed
MAX_RUNS = 200
MAX_LOGS = 20_000
MAX_ACCOUNTS = 200
MAX_MARKS = 5_000
MDE_SOURCE = "Defender for Endpoint timeline"

# Records about the logs themselves, the most telling first: logs cleared, lost or full (0), audit
# policy changed (1), the machine or its log service starting and stopping, and sleeping (2).
MARKS: dict[int, int] = {
    1102: 0,
    104: 0,
    1101: 0,
    1104: 0,
    4719: 1,
    1100: 2,
    6005: 2,
    6006: 2,
    6008: 2,
    12: 2,
    13: 2,
    41: 2,
    42: 2,
    107: 2,
}
MARK_CHANNELS = ("Security", "System")
# Windows writes a 4688 for these while it starts, whether or not process creation is audited
BOOT_PROCESSES = ("registry", "smss.exe", "autochk.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "setupcl.exe")

_MDE = "coalesce(\"provider\", '') LIKE '%via Defender for Endpoint'"
_SOURCE = f"CASE WHEN {_MDE} THEN '{MDE_SOURCE}' ELSE coalesce(\"channel\", '') END"
# the category of a Windows event follows from its id; that of any other row says what the row is
_CATEGORY = f"CASE WHEN \"eventId\" IS NULL AND coalesce(\"channel\", '') <> '{MDE_SOURCE}' THEN nullif(\"category\", '') END"
_ACCOUNT = "lower(coalesce(nullif(\"upn\", ''), nullif(\"subjectUser\", '')))"
_ROWS = f'SELECT {_STACK_HOST} AS host, {_SOURCE} AS source, {_CATEGORY} AS category, ts, "observedAt" AS observed FROM events'


def merge_runs(runs: list[list[int]], limit: int = MAX_RUNS) -> list[list[int]]:
    """The runs with only the longest silences between them kept (the earliest first among equals)."""
    if len(runs) <= limit:
        return runs
    gaps = sorted(range(1, len(runs)), key=lambda i: (runs[i - 1][1] - runs[i][0], i))
    keep = set(gaps[: limit - 1])
    out: list[list[int]] = []
    for i, r in enumerate(runs):
        if i == 0 or i in keep:
            out.append(list(r))
        else:
            out[-1][1] = r[1]
            out[-1][2] += r[2]
    return out


def _runs(cur, sources: list[str]) -> dict[tuple[str | None, str, str | None], list[list[int]]]:
    """The runs of activity of the named sources and of every cloud source, and of each host over all its logs (source '*')."""
    # a host's rows are counted twice over: under their own source, and under '*'
    cur.execute(
        f"""
        WITH e AS (SELECT host, source, category, ts FROM ({_ROWS}) WHERE ts IS NOT NULL),
        b AS (
            SELECT host, source, category, ts // {HOUR_MS} AS hour, min(ts) AS a, max(ts) AS z, count(*) AS n
            FROM e WHERE host IS NULL OR list_contains(?::VARCHAR[], source) GROUP BY ALL
            UNION ALL
            SELECT host, '*', NULL, ts // {HOUR_MS}, min(ts), max(ts), count(*) FROM e WHERE host IS NOT NULL GROUP BY ALL
        ),
        s AS (SELECT *, CASE WHEN a - lag(z) OVER (PARTITION BY host, source, category ORDER BY hour) >= {RUN_GAP_MS} THEN 1 ELSE 0 END AS starts FROM b),
        g AS (SELECT *, sum(starts) OVER (PARTITION BY host, source, category ORDER BY hour) AS run FROM s)
        SELECT host, source, category, min(a), max(z), CAST(sum(n) AS BIGINT) FROM g GROUP BY host, source, category, run
        ORDER BY host, source, category, 4
        """,
        [sources],
    )
    out: dict[tuple[str | None, str, str | None], list[list[int]]] = {}
    for host, source, category, a, z, n in cur.fetchall():
        out.setdefault((host, source, category), []).append([int(a), int(z), int(n)])
    return {k: merge_runs(v) for k, v in out.items()}


def coverage(store: CaseStore, sources: list[str], audited: list[str], operations: list[str], accounts: list[str]) -> dict[str, Any]:
    """`sources`: the channels whose runs are wanted. `audited`: the channels counted by event id.
    `operations`: the cloud operations counted for each account. `accounts`: accounts to describe
    whatever their number of rows (those of the findings), beside the ones with the most."""
    cur = store.cursor()
    runs = _runs(cur, sources)
    cur.execute(
        f"SELECT host, source, category, count(*) AS count, count(*) FILTER (WHERE ts IS NULL) AS undated, min(ts) AS first, max(ts) AS last, "
        f"max(observed) AS observed FROM ({_ROWS}) GROUP BY ALL ORDER BY host NULLS LAST, source, category NULLS FIRST LIMIT {MAX_LOGS + 1}"
    )
    logs = rows_to_dicts(cur)
    truncated = len(logs) > MAX_LOGS
    logs = logs[:MAX_LOGS]
    for r in logs:
        r["runs"] = runs.get((r["host"], r["source"], r["category"]), [])
    cur.execute(f'SELECT {_STACK_HOST} AS host, min("computer") AS name FROM events GROUP BY 1 HAVING host IS NOT NULL ORDER BY 1')
    hosts = [{"host": h, "name": name, "runs": runs.get((h, "*", None), [])} for h, name in cur.fetchall()]

    boot = ", ".join(f"'{p}'" for p in BOOT_PROCESSES)
    # the name after the last separator, of either kind
    base = "lower(regexp_extract(coalesce(\"processName\", ''), '[^\\\\/]*$'))"
    # the period leaves out what Windows records whatever the policy: the processes of its own start, and the
    # script blocks PowerShell finds suspicious
    told = f'("eventId" <> 4688 OR {base} NOT IN ({boot})) AND ("eventId" <> 4104 OR level IS DISTINCT FROM 3)'
    cur.execute(
        f'SELECT {_STACK_HOST} AS host, {_SOURCE} AS source, "eventId", count(*) AS count, '
        f"min(ts) FILTER (WHERE {told}) AS first, max(ts) FILTER (WHERE {told}) AS last, "
        "count(*) FILTER (WHERE nullif(\"commandLine\", '') IS NOT NULL) AS commands, "
        "count(*) FILTER (WHERE level = 3) AS warnings, "
        f"count(*) FILTER (WHERE {base} NOT IN ({boot})) AS beyond "
        f'FROM events WHERE "eventId" IS NOT NULL AND list_contains(?::VARCHAR[], "channel") GROUP BY ALL ORDER BY host NULLS LAST, source, "eventId"',
        [audited],
    )
    events = rows_to_dicts(cur)

    ids = ", ".join(str(i) for i in MARKS)
    order = " ".join(f"WHEN {i} THEN {p}" for i, p in MARKS.items())
    cur.execute(
        f'SELECT id, {_STACK_HOST} AS host, "channel", "eventId", provider, ts, "subjectUser", data FROM events '
        f'WHERE "eventId" IN ({ids}) AND "channel" IN ({", ".join(repr(c) for c in MARK_CHANNELS)}) AND ts IS NOT NULL AND NOT ({_MDE}) '
        f'ORDER BY CASE "eventId" {order} END, ts, id LIMIT {MAX_MARKS + 1}'
    )
    marks = rows_to_dicts(cur)
    marks_cut = len(marks) > MAX_MARKS
    marks = [_mark(r) for r in marks[:MAX_MARKS]]

    named = [a.lower() for a in accounts[:MAX_ACCOUNTS] if a]
    cur.execute(
        f"""
        WITH c AS (
            SELECT {_ACCOUNT} AS account, {_SOURCE} AS source, {_CATEGORY} AS category,
                   CASE WHEN list_contains(?::VARCHAR[], operation) THEN operation END AS operation, ts
            FROM events WHERE "eventId" IS NULL AND coalesce("computer", '') = '' AND coalesce("recordKind", 'event') <> 'observation'
        ),
        top AS (SELECT account FROM c WHERE account IS NOT NULL GROUP BY account ORDER BY count(*) DESC, account LIMIT {MAX_ACCOUNTS})
        SELECT account, source, category, operation, count(*) AS count, min(ts) AS first, max(ts) AS last FROM c
        WHERE account IN (SELECT account FROM top) OR list_contains(?::VARCHAR[], account)
        GROUP BY ALL ORDER BY account, source, category NULLS FIRST, operation NULLS FIRST
        """,
        [operations, named],
    )
    per_account = rows_to_dicts(cur)
    total = cur.execute(
        f"SELECT count(DISTINCT {_ACCOUNT}) FROM events WHERE \"eventId\" IS NULL AND coalesce(\"computer\", '') = '' "
        "AND coalesce(\"recordKind\", 'event') <> 'observation'"
    ).fetchone()
    return {
        "logs": logs,
        "hosts": hosts,
        "events": events,
        "marks": marks,
        "accounts": per_account,
        "accountsTotal": int(total[0]) if total else 0,
        "truncated": truncated or marks_cut,
    }


def _mark(r: dict[str, Any]) -> dict[str, Any]:
    """A record about the logs, with the two things its data adds: the log cleared (104), or what became of which audit subcategory (4719)."""
    data = r.pop("data", None)
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            data = None
    data = data if isinstance(data, dict) else {}
    if r["eventId"] == 104 and data.get("Channel"):
        r["cleared"] = str(data["Channel"])
    if r["eventId"] == 4719:
        r["subcategory"] = str(data.get("SubcategoryGuid") or "")
        r["changes"] = str(data.get("AuditPolicyChanges") or "")
    return r
