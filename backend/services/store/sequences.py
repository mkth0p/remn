"""
Rules that match several steps, in order or not, within a time window (`sequence:` in a rule).
The steps are read with SQL; the matching below is the one of frontend/src/rules/sequence.ts,
line for line, so that both engines give the same findings.

How an ordered sequence is matched, in each group of rows sharing the `by` values:
- the rows of a step are its events; a step with a `count` has one event per row that completes the
  count, made of the fewest latest rows that reach it;
- an event continues the latest chain of the previous step that ended no later than it began (rows of
  the same time may follow each other either way), that it is linked to, and that is recent enough.
  The latest chain has the latest start too, so no other could fit where it does not;
- a row is one step of a chain only. Among rows of the very same time that also meet several steps, a
  chain may take a row that a later step needed, and that sequence is missed;
- a chain that reaches the last step is a match, and matches of a group no further apart than
  `within` are one finding, which cites the rows of each of its steps.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from services.store.casestore import q
from services.store.sqlfilter import RE_VALUE_MAX, Ctx, compile_cond, resolve

# what a sequence replaces: these keys count or follow the rows of one condition
_NOT_WITH = ("group_by", "threshold", "window", "distinct", "any_in_group", "then", "then_flags", "time", "collapse_after")
_STEP_KEYS = {"name", "where", "exclude", "by", "link", "count", "distinct", "window", "within"}
_SEQUENCE_KEYS = {"by", "within", "ordered", "min_steps", "steps"}
_NEW_ROWS = 20000


def is_sequence(rule: dict[str, Any]) -> bool:
    return rule.get("sequence") is not None


def steps_of(rule: dict[str, Any]) -> list[dict[str, Any]]:
    seq = rule.get("sequence")
    steps = seq.get("steps") if isinstance(seq, dict) else None
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _step_where(rule: dict[str, Any], step: dict[str, Any]) -> dict[str, Any]:
    """The rows of a step: its own condition and the rule's, which holds for every step."""
    return {"all_of": [rule["where"], step.get("where") or {}]} if rule.get("where") else step.get("where") or {}


def scope(rule: dict[str, Any]) -> dict[str, Any] | None:
    """The condition a row meets to be read by the rule: its where, or that of any step of a sequence."""
    if not is_sequence(rule):
        return rule.get("where")
    any_step = {"any_of": [s.get("where") or {} for s in steps_of(rule)]}
    return {"all_of": [rule["where"], any_step]} if rule.get("where") else any_step


def needed(rule: dict[str, Any]) -> int:
    """How many of its steps a sequence needs."""
    seq = rule["sequence"]
    n = seq.get("min_steps")
    return int(n) if seq.get("ordered") is False and n else len(steps_of(rule))


def _whole(v: Any, least: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= least


def _texts(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)


def problem(rule: dict[str, Any], parse_duration: Callable[[Any], int | None]) -> str | None:
    """Why neither engine would run the sequence as written, or None. Mirrors sequenceProblem in rules/sequence.ts."""
    seq = rule.get("sequence")
    if not isinstance(seq, dict):
        return "sequence must be a mapping with steps and within"
    clash = [k for k in _NOT_WITH if rule.get(k)]
    if clash:
        return f"sequence cannot be combined with {', '.join(clash)}"
    unknown = sorted(set(seq) - _SEQUENCE_KEYS)
    if unknown:
        return f"unknown key in sequence: {', '.join(unknown)}"
    if not parse_duration(seq.get("within")):
        return "sequence needs within: the time from its first step to its last"
    steps = seq.get("steps")
    if not isinstance(steps, list) or len(steps) < 2 or not all(isinstance(s, dict) for s in steps):
        return "sequence needs at least two steps"
    by = seq.get("by") or []
    if not _texts(by):
        return "by must be a list of fields"
    ordered = seq.get("ordered") is not False
    if seq.get("min_steps") is not None and (ordered or not _whole(seq["min_steps"], 2) or seq["min_steps"] > len(steps)):
        return "min_steps is for ordered: false, from 2 to the number of steps"
    if not ordered and not by:
        return "ordered: false needs by"
    names: set[str] = set()
    for i, s in enumerate(steps, 1):
        unknown = sorted(set(s) - _STEP_KEYS)
        if unknown:
            return f"unknown key in step {i}: {', '.join(unknown)}"
        name = s.get("name")
        if not isinstance(name, str) or not name.strip() or name in names:
            return f"step {i} needs a name of its own"
        names.add(name)
        if not isinstance(s.get("where"), dict) or not s["where"]:
            return f"step {i} needs a where"
        if s.get("by") is not None and (not _texts(s["by"]) or len(s["by"]) != len(by)):
            return f"step {i}: by names one field for each field of the sequence's by"
        if s.get("link") is not None:
            if not _texts(s["link"]) or not s["link"]:
                return f"step {i}: link must be a list of fields"
            if i == 1 or not ordered:
                return f"step {i}: link is for the steps after the first of an ordered sequence"
        elif i > 1 and not by:
            return f"step {i} needs a link, as the sequence has no by"
        if s.get("count") is not None and not _whole(s["count"], 1):
            return f"step {i}: count must be a whole number"
        if (s.get("distinct") or s.get("window")) and not s.get("count"):
            return f"step {i}: distinct and window need a count"
        if s.get("window") is not None and not parse_duration(s["window"]):
            return f"step {i}: invalid window"
        if s.get("within") is not None and (i == 1 or not ordered or not parse_duration(s["within"])):
            return f"step {i}: within is the longest time since the step before it"
    return None


# --- matching --------------------------------------------------------------------------------------


@dataclass(slots=True)
class Row:
    id: int
    ts: int
    step: int
    into: str | None  # what links it to the step before it
    out: str | None  # what the step after it is linked to
    value: str | None  # what a distinct count counts


@dataclass(slots=True)
class Event:
    step: int
    start: int
    end: int
    rows: list[Row]


@dataclass(slots=True)
class Chain:
    event: Event
    before: Chain | None
    start: int


@dataclass(slots=True)
class Match:
    start: int
    end: int
    steps: list[dict[int, Row]] = field(default_factory=list)


@dataclass(slots=True)
class Plan:
    """The timings of a sequence, read once."""

    ordered: bool
    need: int
    within: int
    linked: list[bool]
    count: list[int]
    distinct: list[bool]
    window: list[int]
    gap: list[int | None]


def plan(rule: dict[str, Any], parse_duration: Callable[[Any], int | None]) -> Plan:
    seq = rule["sequence"]
    steps = steps_of(rule)
    within = parse_duration(seq["within"]) or 0
    return Plan(
        ordered=seq.get("ordered") is not False,
        need=needed(rule),
        within=within,
        linked=[bool(s.get("link")) for s in steps],
        count=[int(s.get("count") or 1) for s in steps],
        distinct=[bool(s.get("distinct")) for s in steps],
        window=[parse_duration(s.get("window")) or within for s in steps],
        gap=[parse_duration(s.get("within")) for s in steps],
    )


def _events(rows: list[Row], p: Plan) -> list[Event]:
    """The events of a group's rows (in the order of time, step and id)."""
    out: list[Event] = []
    held: dict[tuple[int, str], list[Row]] = {}
    for r in rows:
        n = p.count[r.step]
        if n <= 1:
            out.append(Event(r.step, r.ts, r.ts, [r]))
            continue
        if p.distinct[r.step] and not r.value:
            continue
        win = held.setdefault((r.step, r.into or ""), [])
        if p.distinct[r.step]:
            # a value seen again counts at its latest row
            win[:] = [x for x in win if x.value != r.value]
        win.append(r)
        while r.ts - win[0].ts > p.window[r.step] or len(win) > n:
            win.pop(0)
        if len(win) == n:
            out.append(Event(r.step, win[0].ts, r.ts, list(win)))
    return out


def _holds(chain: Chain | None, rows: list[Row]) -> bool:
    ids = {r.id for r in rows}
    while chain:
        if any(r.id in ids for r in chain.event.rows):
            return True
        chain = chain.before
    return False


def _ordered(events: list[Event], p: Plan) -> Iterator[list[Event]]:
    last = len(p.count) - 1
    chains: list[dict[str, list[Chain]]] = [{} for _ in p.count]
    for e in events:
        before: Chain | None = None
        start = e.start
        if e.step:
            linked = p.linked[e.step]
            for c in reversed(chains[e.step - 1].get((e.rows[0].into or "") if linked else "", [])):
                if c.event.end > e.start:
                    continue
                gap = p.gap[e.step]
                if e.end - c.start > p.within or (gap is not None and e.start - c.event.end > gap):
                    break
                if not _holds(c, e.rows):
                    before = c
                    break
            if before is None:
                continue
            start = before.start
        chain = Chain(e, before, start)
        if e.step == last:
            found = []
            node: Chain | None = chain
            while node:
                found.append(node.event)
                node = node.before
            yield found[::-1]
            continue
        if e.end - e.start > p.within:
            continue
        key = ""
        if p.linked[e.step + 1]:
            key = e.rows[-1].out or ""
            if not key:
                continue
        chains[e.step].setdefault(key, []).append(chain)


def _any_order(events: list[Event], p: Plan) -> Iterator[list[Event]]:
    latest: dict[int, Event] = {}
    for e in events:
        latest[e.step] = e
        near = [latest[s] for s in sorted(latest) if e.end - latest[s].start <= p.within]
        if e in near and len(near) >= p.need:
            yield near


def matches(rows: list[Row], p: Plan) -> list[Match]:
    """The findings of one group: its matches, those no further apart than `within` taken together."""
    if not p.ordered:
        # a row stands for one step only: the first it meets
        seen: set[int] = set()
        first = []
        for r in rows:
            if r.id not in seen:
                seen.add(r.id)
                first.append(r)
        rows = first
    out: list[Match] = []
    events = _events(rows, p)
    for found in _ordered(events, p) if p.ordered else _any_order(events, p):
        start = min(e.start for e in found)
        end = max(e.end for e in found)
        m = out[-1] if out else None
        if m is None or start - m.end > p.within:
            m = Match(start, end, [{} for _ in p.count])
            out.append(m)
        m.start = min(m.start, start)
        m.end = max(m.end, end)
        for e in found:
            for r in e.rows:
                m.steps[e.step][r.id] = r
    return out


# --- reading the steps -----------------------------------------------------------------------------


def _pairs(step: dict[str, Any]) -> list[tuple[str, str]]:
    """A step's links: (the field of the step before it, its own)."""
    out = []
    for text in step.get("link") or []:
        a, _, b = text.partition("=")
        out.append((a.strip(), (b or a).strip()))
    return out


def _joined(fields: list[str], ctx: Ctx) -> str:
    """The values of the fields as one text, lower case; NULL when one of them is empty."""
    if not fields:
        return "CAST(NULL AS VARCHAR)"
    parts = [f"nullif(lower(CAST({resolve(f, ctx).sql} AS VARCHAR)), '')" for f in fields]
    return " || chr(1) || ".join(parts)


def _step_sql(rule: dict[str, Any], i: int, ctx: Ctx, ts_field: str) -> str:
    steps = steps_of(rule)
    s = steps[i]
    by = s.get("by") or rule["sequence"].get("by") or []
    after = _pairs(steps[i + 1]) if i + 1 < len(steps) else []
    cols = [
        "id",
        f"{q(ts_field)} AS t",
        f"{i} AS step",
        f"{_joined(by, ctx) if by else chr(39) * 2} AS k",
        f"{_joined([b for _, b in _pairs(s)], ctx)} AS into_",
        f"{_joined([a for a, _ in after], ctx)} AS out_",
        f"{_joined([s['distinct']] if s.get('distinct') else [], ctx)} AS v",
    ]
    where = compile_cond(_step_where(rule, s), ctx)
    for cond in (rule.get("exclude"), s.get("exclude")):
        if cond:
            where += f" AND NOT ({compile_cond(cond, ctx)})"
    where = f"({where}) AND {q(ts_field)} IS NOT NULL"
    text = f"SELECT {', '.join(cols)} FROM {rule['source']} WHERE {where}"  # noqa: S608 - the source is checked, values are bound
    return f"SELECT * FROM ({text}) WHERE k IS NOT NULL" + (" AND into_ IS NOT NULL" if s.get("link") else "")


def _groups(cur, rule: dict[str, Any], settings: dict[str, Any], ts_field: str) -> Iterator[tuple[str, list[Row]]]:
    ctx = Ctx(source=rule["source"], settings=settings, re_max=RE_VALUE_MAX)
    steps = [_step_sql(rule, i, ctx, ts_field) for i in range(len(steps_of(rule)))]
    # a group that lacks a step has no match, and is left out before it is read
    cur.execute(
        f"WITH s AS ({' UNION ALL '.join(steps)}), g AS (SELECT k FROM s GROUP BY k HAVING count(DISTINCT step) >= {needed(rule)}) "  # noqa: S608
        "SELECT k, id, t, step, into_, out_, v FROM s WHERE k IN (SELECT k FROM g) ORDER BY k, t, step, id",
        ctx.params,
    )
    key: str | None = None
    rows: list[Row] = []
    while batch := cur.fetchmany(_NEW_ROWS):
        for k, rid, ts, step, into, out, value in batch:
            if k != key:
                if rows:
                    yield key or "", rows
                key, rows = k, []
            rows.append(Row(int(rid), int(ts), step, into, out, value))
    if rows:
        yield key or "", rows


def run(
    store: Any,
    rule: dict[str, Any],
    settings: dict[str, Any],
    base: dict[str, Any],
    cap: int,
    max_refs: int,
    parse_duration: Callable[[Any], int | None],
    note_cut: Callable[[int, str], None],
) -> list[dict[str, Any]]:
    """The findings of a sequence rule, in the order of the shared fields, then in time."""
    p = plan(rule, parse_duration)
    steps = steps_of(rule)
    ts_field = "date" if rule["source"] == "mails" else "ts"
    cur = store.cursor()
    kept: list[tuple[str, Match]] = []
    found = 0
    for key, rows in _groups(cur, rule, settings, ts_field):
        for m in matches(rows, p):
            found += 1
            if len(kept) < cap:
                kept.append((key, m))
    if found > cap:
        note_cut(found, f"kept the first {cap:,} sequences in the order of the shared fields")
    if not kept:
        return []
    # every step keeps some of the rows a finding cites, however many another step has
    room = max(1, max_refs // len(steps))
    cited = [[sorted(s.values(), key=lambda r: (r.ts, r.id)) for s in m.steps] for _, m in kept]
    fields = list(rule.get("entities") or rule["sequence"].get("by") or ["computer"])
    ctx = Ctx(source=rule["source"], settings=settings, re_max=RE_VALUE_MAX)
    exprs = ", ".join(f"CAST({resolve(f, ctx).sql} AS VARCHAR)" for f in fields)
    firsts = sorted({s[0].id for c in cited for s in c if s})
    values: dict[int, tuple] = {}
    for i in range(0, len(firsts), 5000):
        ids = ", ".join(str(x) for x in firsts[i : i + 5000])
        for rec in cur.execute(f"SELECT id, {exprs} FROM {rule['source']} WHERE id IN ({ids})", ctx.params).fetchall():  # noqa: S608
            values[int(rec[0])] = rec[1:]
    findings = []
    for (key, m), rows_of in zip(kept, cited, strict=True):
        entities: dict[str, str] = {}
        for n, f in enumerate(fields):
            # a value is the first step's that has one, read on that step's first row
            value = next((v for s in rows_of if s and (v := values[s[0].id][n]) not in (None, "", "[]")), None)
            if value is not None:
                entities[f] = str(value)[:200]
        findings.append(
            {
                **base,
                "key": f"{rule['id']}|{key}|{m.start // 60000}",
                "ts": m.start,
                "tsEnd": m.end,
                "entities": entities,
                "count": len({r.id for s in rows_of for r in s}),
                # the rows step after step: `steps` says how many of them are each step's
                "refs": [r.id for s in rows_of for r in s[:room]],
                "steps": [{"name": st["name"], "rows": min(len(s), room), "ts": s[0].ts} for st, s in zip(steps, rows_of, strict=True) if s],
            }
        )
    return findings


def diagnose(store: Any, rule: dict[str, Any], settings: dict[str, Any]) -> dict[str, Any]:
    """Why a sequence found nothing: the first step no row meets, or that its steps never line up."""
    ts_field = "date" if rule["source"] == "mails" else "ts"
    cur = store.cursor()
    total = 0
    absent: list[str] = []
    for i, s in enumerate(steps_of(rule)):
        ctx = Ctx(source=rule["source"], settings=settings, re_max=RE_VALUE_MAX)
        n = int(cur.execute(f"SELECT count(*) FROM ({_step_sql(rule, i, ctx, ts_field)})", ctx.params).fetchone()[0])  # noqa: S608
        total += n
        if not n:
            absent.append(s["name"])
    out = {"ruleId": rule["id"], "matched": total, "afterExclude": total, "afterTime": total}
    if len(steps_of(rule)) - len(absent) < needed(rule):
        return {**out, "reason": "no_selector_match", "detail": f"no row for: {', '.join(absent)}"}
    order = "in this order " if rule["sequence"].get("ordered") is not False else ""
    return {**out, "reason": "below_threshold", "detail": f"rows matched its steps, but never {order}for the same values within {rule['sequence']['within']}"}


def not_applicable(rule: dict[str, Any], why: Callable[[dict[str, Any]], str | None]) -> str | None:
    """Why too few steps can match in this evidence, or None: `why` answers for a condition alone."""
    reasons = [w for s in steps_of(rule) if (w := why(_step_where(rule, s)))]
    return reasons[0] if len(steps_of(rule)) - len(reasons) < needed(rule) else None

