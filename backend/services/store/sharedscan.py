"""Rules evaluated together, many in one scan of the store.

Each rule on its own reads the events once or twice, and a run holds some three thousand of them,
nearly all of which match nothing. The rules that read the same event ids are put in one query
instead, which counts for each the rows its conditions keep: a rule that keeps none is done, with
the numbers that say why, and one that keeps few is then run on those rows alone. The rule engine
(rules.py) still makes every finding, from the same conditions, so what a run finds is the same.

Before that, a large group of rules is tried on the distinct values of the columns that hold few:
a million processes started are a few thousand pairs of program and parent, and most rules name a
program that is not among them. Those keep no row, and need not see the rows.

A rule left out of the answer (its query failed or ran past the limit) is run on its own as before.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import duckdb

from services.store.casestore import CaseStore, q

# rules in one query: enough to share the scan, few enough to plan and to stop quickly
BATCH = 64
# a rule keeping at most this many rows is run on them by id
MAX_IDS = 20_000
# an expression this many conditions of a query read is worked out once, for every row
SHARED = 3
# a group of at least this many rules, over at least this many rows, is first tried on distinct values
SIFT_RULES = 32
SIFT_ROWS = 50_000
# a column is taken for that when it holds at most this many values and this part of the rules read it
SIFT_VALUES = 2_000
SIFT_USED = 0.05
# and the combinations of them must be this many times fewer than the rows
SIFT_GAIN = 8
# a name in double quotes, once the strings are taken out of the SQL
_NAME = re.compile(r"\"(\w+)\"")
_STRING = re.compile(r"'(?:[^']|'')*'")
# text put in lower case, and values read out of the data column: what the conditions repeat most
_LOWER = re.compile(
    r"lower\((?:\"\w+\"|json_extract_string\(\"data\", '(?:[^']|'')*'\))\)"
    r"|json_extract_string\(\"data\", '(?:[^']|'')*'\)"
)


@dataclass
class Tally:
    """The rows of one rule: those its where keeps, those left by its exclude, those left by its
    time condition; and the ids of these last when they are few."""

    where: int
    kept: int
    timed: int
    ids: list[int] | None = None


# a condition as SQL, with its parameters
Condition = tuple[str, list[Any]]


@dataclass
class Stages:
    """A rule's conditions as SQL, in the order they are looked at, each with its parameters. A
    row counts for a stage when every condition of it and of the stages before holds."""

    where: list[Condition]
    exclude: list[Condition] = field(default_factory=list)
    time: list[Condition] = field(default_factory=list)
    event_ids: list[int] | None = None


def _cost(sql: str) -> int:
    """How dear a condition is, so that a row is dropped by the cheapest it fails."""
    return (0 if '"eventId"' in sql and len(sql) < 400 else 1) * 1_000 + len(sql) + 5_000 * sql.count("regexp_") + 3_000 * sql.count("json_")


def _nest(conditions: list[Condition], then: str, params: list[Any], otherwise: int) -> tuple[str, list[Any]]:
    """`then` for a row that meets every condition, else `otherwise`. A CASE stops at the first
    condition a row fails, where AND in a select list works out all of them for every row."""
    for sql, values in reversed(conditions):
        then, params = f"CASE WHEN {sql} THEN {then} ELSE {otherwise} END", [*values, *params]
    return then, params


def _same(c: Condition) -> tuple[str, str]:
    """What tells a condition from another: its SQL and its values, 1 apart from "1"."""
    return c[0], repr(c[1])


def _query(batch: list[Stages], what: str, table: str = "events") -> tuple[str, list[Any]]:
    """`what`, an aggregate of how far each row goes in a rule ("{r}": 0 for not at all, 1 past its where, 2 past
    its exclude, 3 past its time condition too), for every rule of the batch in one scan."""
    uses: dict[tuple[str, str], int] = {}
    for s in batch:
        for key in {_same(c) for c in (*s.where, *s.exclude, *s.time)}:
            uses[key] = uses.get(key, 0) + 1
    # what every rule asks of a row chooses the rows read; what several ask is worked out once
    everyone = {_same(c): c for c in batch[0].where if all(any(_same(c) == _same(d) for d in s.where) for s in batch)}
    several = {k: f"_c{i}" for i, k in enumerate(k for k, n in uses.items() if n >= SHARED and k not in everyone)}
    asked: dict[str, Condition] = {}

    def once(conditions: list[Condition]) -> list[Condition]:
        out: list[Condition] = []
        for c in conditions:
            name = several.get(_same(c))
            if name:
                asked[name] = c
                out.append((name, []))
            elif _same(c) not in everyone:
                out.append(c)
        return out

    levels, params = [], []
    for i, s in enumerate(batch):
        sql, values = _nest(once(s.time), "3", [], 2)
        sql, values = _nest(once(s.exclude), sql, values, 1)
        sql, values = _nest(sorted(once(s.where), key=lambda c: _cost(c[0])), sql, values, 0)
        levels.append(f"{sql} AS _r{i}")
        params += values
    # the values the conditions read most are worked out once as well, below them
    middle = "".join(f", {sql} AS {name}" for name, (sql, _) in asked.items())
    params += [v for _, values in asked.values() for v in values]
    texts: dict[str, int] = {}
    for sql in (*levels, middle):
        for text in _LOWER.findall(sql):
            texts[text] = texts.get(text, 0) + 1
    values_read = {text: f"_x{i}" for i, text in enumerate(t for t, n in texts.items() if n >= SHARED)}

    def read(sql: str) -> str:
        return _LOWER.sub(lambda m: values_read.get(m.group(0), m.group(0)), sql)

    keep = [sql for sql, _ in everyone.values()]
    params += [v for _, values in everyone.values() for v in values]
    if all(s.event_ids for s in batch):
        ids = sorted({i for s in batch for i in s.event_ids or []})
        keep.insert(0, f'"eventId" IN ({", ".join(str(i) for i in ids)})')
    inner = f"SELECT *{''.join(f', {text} AS {name}' for text, name in values_read.items())} FROM {table}{' WHERE ' + ' AND '.join(keep) if keep else ''}"
    columns = ", ".join(what.replace("{r}", f"_r{i}") for i in range(len(batch)))
    return (
        f"SELECT {columns} FROM (SELECT {'id, ' if table == 'events' else ''}{', '.join(read(x) for x in levels)} FROM (SELECT *{read(middle)} FROM ({inner})))",
        params,
    )


def _first(s: Stages) -> tuple[str, str]:
    """The condition looked at first of a rule's rows: the channel, most often."""
    return min((_same(c) for c in s.where), key=lambda k: (_cost(k[0]), k), default=("", ""))


def groups(stages: dict[int, Stages]) -> list[list[int]]:
    """The rules that read the same event ids and ask the same first of a row, the smaller of these
    groups put together with those that read neighbouring event ids."""
    alike: dict[tuple[bool, tuple[int, ...], tuple[str, str]], list[int]] = {}
    for i, s in stages.items():
        alike.setdefault((s.event_ids is None, tuple(s.event_ids or ()), _first(s)), []).append(i)
    out: list[list[int]] = []
    rest: list[int] = []
    for (everything, _, _), members in sorted(alike.items()):
        if len(members) >= BATCH // 4:
            out.append(members)
            continue
        # rules reading every row are not mixed with those reading a few event ids
        if rest and (len(rest) + len(members) > BATCH or everything != (stages[rest[-1]].event_ids is None)):
            out.append(rest)
            rest = []
        rest = rest + members
    return [*out, rest] if rest else out


def _cut(members: list[int]) -> list[list[int]]:
    """A group in queries of about equal sizes."""
    size = max(1, -(-len(members) // -(-len(members) // BATCH))) if members else 1
    return [members[i : i + size] for i in range(0, len(members), size)]


def _columns(sql: str) -> set[str]:
    return set(_NAME.findall(_STRING.sub("", sql)))


COUNTS = "count(*) FILTER (WHERE {r} >= 1), count(*) FILTER (WHERE {r} >= 2), count(*) FILTER (WHERE {r} = 3)"
IDS = "list(id) FILTER (WHERE {r} = 3)"


def _run(store: CaseStore, batch: list[Stages], what: str, limited: Callable[[], Any]) -> tuple[Any, ...]:
    sql, params = _query(batch, what)
    with limited():
        return store.cursor().execute(sql, params).fetchall()[0]


def tally(store: CaseStore, stages: dict[int, Stages], limited: Callable[[], Any]) -> dict[int, Tally]:
    """The tallies of a batch of rules, by its keys. A query the engine refuses is tried again on
    each half, so that one rule it cannot run does not cost the others their shared scan.
    `limited` gives the time limit one query runs under; its exception is the caller's."""
    order = list(stages)
    ids: dict[int, list[int]] = {}
    try:
        row = _run(store, [stages[i] for i in order], COUNTS, limited)
        # the few rules that keep rows, but not many, are read once more for which rows
        few = [i for n, i in enumerate(order) if 0 < row[3 * n + 2] <= MAX_IDS]
        if few:
            ids = dict(zip(few, _run(store, [stages[i] for i in few], IDS, limited), strict=True))
    except duckdb.InterruptException:
        raise
    except duckdb.Error:
        if len(order) == 1:
            return {}
        half = len(order) // 2
        return {
            **tally(store, {i: stages[i] for i in order[:half]}, limited),
            **tally(store, {i: stages[i] for i in order[half:]}, limited),
        }
    out = {}
    for n, i in enumerate(order):
        where, kept, timed = row[3 * n : 3 * n + 3]
        out[i] = Tally(where, kept, timed, [] if not timed else sorted(ids[i] or []) if i in ids else None)
    return out


def sift(store: CaseStore, stages: dict[int, Stages], limited: Callable[[], Any]) -> set[int]:
    """The rules of a group that keep no row, told from the distinct values of the columns that hold few."""
    if len(stages) < SIFT_RULES or not all(s.event_ids for s in stages.values()):
        return set()
    batch = list(stages.values())
    used: dict[str, int] = {}
    for s in batch:
        for name in {n for sql, _ in s.where for n in _columns(sql)} - {"data", "raw"}:
            used[name] = used.get(name, 0) + 1
    names = sorted(n for n, k in used.items() if k >= SIFT_USED * len(batch))
    if not names:
        return set()
    ids = ", ".join(str(i) for i in sorted({i for s in batch for i in s.event_ids or []}))
    source = f'FROM events WHERE "eventId" IN ({ids})'
    cur = store.cursor()
    with limited():
        rows, *held = cur.execute(f"SELECT count(*), {', '.join(f'approx_count_distinct({q(n)})' for n in names)} {source}").fetchall()[0]
    if rows < SIFT_ROWS:
        return set()
    few = [n for n, k in sorted(zip(names, held, strict=True), key=lambda x: x[1]) if k <= SIFT_VALUES]
    # what a rule asks of these columns alone; a rule that asks nothing of them cannot be told
    asked: dict[int, Stages] = {}
    for i, s in stages.items():
        where = [c for c in s.where if _columns(c[0]) and _columns(c[0]) <= {*few, "eventId"}]
        if where:
            asked[i] = Stages(where=where)
    if not asked:
        return set()
    # a table of this connection only, gone with it
    with limited():
        cur.execute(
            f"CREATE TEMP TABLE _distinct AS SELECT DISTINCT {', '.join(q(n) for n in dict.fromkeys(['eventId', *few]))} {source} LIMIT {rows // SIFT_GAIN + 1}"
        )
    if cur.execute("SELECT count(*) FROM _distinct").fetchall()[0][0] > rows // SIFT_GAIN:
        return set()
    none: set[int] = set()
    for members in _cut(list(asked)):
        sql, params = _query([asked[i] for i in members], "bool_or({r} > 0)", "_distinct")
        with limited():
            hit = cur.execute(sql, params).fetchall()[0]
        none |= {i for i, h in zip(members, hit, strict=True) if not h}
    return none


class SharedScans:
    """The scans a run's rules share. Each is made when the run first asks for one of its rules."""

    def __init__(self, store: CaseStore, stages: dict[int, Stages], limited: Callable[[], Any]) -> None:
        self._store = store
        self._limited = limited
        self._done: dict[int, Tally] = {}
        # the group, then the query, a rule still waits for
        self._groups: dict[int, dict[int, Stages]] = {}
        self._queries: dict[int, dict[int, Stages]] = {}
        for members in groups(stages):
            self._groups.update(dict.fromkeys(members, {i: stages[i] for i in members}))

    def tally(self, i: int) -> Tally | None:
        """What the scans say of a rule, or None when it is to be run on its own. A scan stopped at
        the time limit raises what the limit raises, and its rules are then run on their own."""
        if i in self._groups:
            group = self._groups[i]
            for j in group:
                del self._groups[j]
            try:
                none = sift(self._store, group, self._limited)
            except duckdb.InterruptException:
                raise
            except duckdb.Error:
                none = set()
            self._done.update({j: Tally(0, 0, 0, []) for j in none})
            for members in _cut([j for j in group if j not in none]):
                self._queries.update(dict.fromkeys(members, {j: group[j] for j in members}))
        if i in self._queries:
            query = self._queries[i]
            for j in query:
                del self._queries[j]
            self._done.update(tally(self._store, query, self._limited))
        return self._done.pop(i, None)
