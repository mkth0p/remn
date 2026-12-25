"""
Server-side rule engine over a case store. Same YAML DSL and finding shape as
frontend/src/rules/engine.ts, executed with SQL (aggregates) plus a streaming
burst detector for windowed rules.
"""

from __future__ import annotations

import contextlib
import re
import time
from collections.abc import Callable
from typing import Any

from services.store import sequences, sharedscan
from services.store.casestore import CaseStore, QueryStopped, TimeLimit, q
from services.store.sqlfilter import RE_VALUE_MAX, Ctx, FilterError, _setting, compile_cond, long_value_condition, resolve

SEVERITIES = ["info", "low", "medium", "high", "critical"]
# the spaces after an optional unit or comparator belong to it: two runs of spaces side by side
# with nothing between them were split every way before a value that does not match
_DUR = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(?:(ms|s|m|h|d|w)\s*)?$", re.I)
_THR = re.compile(r"^\s*(?:(>=|<=|==|=|>|<|!=)\s*)?(\d+)\s*$")
MAX_FINDINGS = 2000  # findings a rule keeps when it sets no max_findings; mirrors rules/engine.ts MAX_FINDINGS
MAX_REFS = 5000  # mirrors rules/engine.ts MAX_REFS
COLLAPSE_AFTER = 200
# Entity fields that make sense as a collapse key (avoid grouping by free text such as subject/commandLine).
_GROUPABLE = {
    "events": [
        "computer",
        "targetUser",
        "subjectUser",
        "ipAddress",
        "processName",
        "serviceName",
        "memberName",
        "groupName",
        "shareName",
        "image",
        "destinationIp",
        "query",
    ],
    "mails": ["fromAddr", "fromDomain", "fromRegistrable", "fromNameNorm", "originIp", "replyToDomain", "folder"],
}


# The tables a rule may read. The source is written into the SQL text, so anything else is refused
# before a query is built: a stacked statement there rewrote the evidence rows.
RULE_SOURCES = ("events", "mails")
# what a rule stopped at its time limit says, in the run's errors
RULE_STOPPED = "stopped after {seconds} s, the most FORENSIC_STORE_RULE_MAX_S allows one rule on a server store; it has no findings in this run"


def rule_source(rule: dict[str, Any]) -> str:
    source = rule.get("source")
    if source not in RULE_SOURCES:
        raise FilterError("source must be events or mails")
    return source


def finding_cap(rule: dict[str, Any]) -> int:
    """The findings a rule keeps: its max_findings when that is a positive whole number, else MAX_FINDINGS (both engines)."""
    n = rule.get("max_findings")
    if isinstance(n, (int, float)) and not isinstance(n, bool) and n > 0 and float(n).is_integer():
        return int(n)
    return MAX_FINDINGS


def sev_rank(s: Any) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def parse_duration(v: Any) -> int | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return int(v * 1000)
    m = _DUR.match(str(v))
    if not m:
        return None
    n = float(m.group(1))
    unit = (m.group(2) or "s").lower()
    return int(n * {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000, "w": 604_800_000}[unit])


def parse_threshold(v: Any) -> tuple[str, int] | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return (">=", int(v))
    m = _THR.match(str(v))
    if not m:
        return None
    return (m.group(1) or ">=", int(m.group(2)))


def _cmp(op: str, n: int, v: int) -> bool:
    return {">=": n >= v, ">": n > v, "<=": n <= v, "<": n < v, "==": n == v, "=": n == v, "!=": n != v}[op]


def _default_entities(rule: dict[str, Any]) -> list[str]:
    if rule.get("entities"):
        return list(rule["entities"])
    if rule.get("group_by"):
        return list(rule["group_by"])
    return (
        ["fromAddr", "fromDomain", "subject", "originIp"]
        if rule["source"] == "mails"
        else ["computer", "targetUser", "subjectUser", "ipAddress", "processName", "serviceName"]
    )


def _time_sql(rule: dict[str, Any], settings: dict[str, Any], ctx: Ctx, ts_field: str) -> str | None:
    t = rule.get("time")
    if not t or not (t.get("outside_business_hours") or t.get("weekend") or t.get("hours")):
        return None
    bh = settings.get("businessHours") or {"start": 8, "end": 19, "tz": "UTC"}
    start, end = (t.get("hours") or [bh.get("start", 8), bh.get("end", 19)])[:2]
    weekend = settings.get("weekendDays") or [0, 6]
    field = t.get("field") or ts_field
    tz = str(bh.get("tz") or "UTC")

    def local() -> str:  # one placeholder per use
        return f"timezone({ctx.p(tz)}, to_timestamp({q(field)} / 1000.0))"

    start, end = int(start), int(end)
    parts = []
    if t.get("outside_business_hours") or (not t.get("weekend") and t.get("hours")):
        if start < end:
            parts.append(f"NOT (hour({local()}) BETWEEN {start} AND {end - 1})")
        elif start == end:
            parts.append("FALSE")
        else:
            parts.append(f"(hour({local()}) BETWEEN {end} AND {start - 1})")
    if t.get("weekend"):
        parts.append(f"dayofweek({local()}) IN ({', '.join(str(int(d)) for d in weekend)})" if weekend else "FALSE")
    return f"({q(field)} IS NOT NULL AND (" + " OR ".join(parts) + "))"


def _entity_exprs(fields: list[str], ctx: Ctx) -> list[tuple[str, str]]:
    out = []
    for f in fields:
        try:
            out.append((f, f"CAST({resolve(f, ctx).sql} AS VARCHAR)"))
        except FilterError:
            continue
    return out


def _clean_entities(pairs: list[tuple[str, Any]]) -> dict[str, str]:
    return {k: str(v)[:200] for k, v in pairs if v not in (None, "", "[]")}


def _where_sql(rule: dict[str, Any], settings: dict[str, Any], ctx: Ctx, ts_field: str) -> str:
    where = compile_cond(rule.get("where"), ctx)
    if rule.get("exclude"):
        where += f" AND NOT ({compile_cond(rule['exclude'], ctx)})"
    tsql = _time_sql(rule, settings, ctx, ts_field)
    if tsql:
        where += f" AND {tsql}"
    return where


def _stages(rule: dict[str, Any], settings: dict[str, Any]) -> sharedscan.Stages:
    """The conditions of _where_sql one by one, for a scan shared with other rules."""

    def compiled(cond: dict[str, Any]) -> tuple[str, list[Any]]:
        ctx = Ctx(source="events", settings=settings, re_max=RE_VALUE_MAX)
        return compile_cond(cond, ctx), ctx.params

    out = sharedscan.Stages(where=[compiled({k: v}) for k, v in (rule.get("where") or {}).items()])
    if rule.get("exclude"):
        sql, params = compiled(rule["exclude"])
        out.exclude = [(f"NOT ({sql})", params)]
    ctx = Ctx(source="events", settings=settings, re_max=RE_VALUE_MAX)
    if tsql := _time_sql(rule, settings, ctx, "ts"):
        out.time = [(tsql, ctx.params)]
    out.event_ids = _rule_event_ids(rule.get("where"))
    return out


def _finds_nothing(rule: dict[str, Any]) -> bool:
    """Whether a rule none of whose rows are left has no finding: all but one that counts, over
    the whole case, up to a threshold that nought meets."""
    threshold = parse_threshold(rule.get("threshold"))
    return bool(rule.get("group_by")) or not threshold or not _cmp(threshold[0], 0, threshold[1])


def rule_problem(rule: dict[str, Any]) -> str | None:
    """Why neither engine would run a rule as written, or None. A key the engines would skip
    without a word is refused instead, so the author learns the rule does less than it says.
    Mirrors validateRule in frontend/src/rules/engine.ts."""
    if sequences.is_sequence(rule):
        return sequences.problem(rule, parse_duration)
    if not rule.get("group_by") and not parse_threshold(rule.get("threshold")):
        unused = [k for k in ("then", "window", "distinct", "any_in_group") if rule.get(k)]
        if unused:
            return f"{', '.join(unused)} need group_by or threshold: without them the rule gives one finding per row"
    then = rule.get("then")
    if then is not None and not (isinstance(then, dict) and then.get("where")):
        return "then needs a where: the follow-up to look for"
    if rule.get("then_flags") and rule.get("source") != "mails":
        return "then_flags applies to mail rules only: events carry no flags"
    return None


def regex_fields(rule: dict[str, Any]) -> list[str]:
    """The fields a rule's regular expressions (re, not_re, re_cs) read in its where, exclude and any_in_group.
    Mirrors regexFields in frontend/src/rules/engine.ts."""
    out: list[str] = []

    def walk(c: Any) -> None:
        if isinstance(c, list):
            for x in c:
                walk(x)
        elif isinstance(c, dict):
            for k, v in c.items():
                if re.match(r"^(any_of|all_of)(_\d+)?$", k) or k == "not":
                    walk(v)
                elif re.search(r"\|(re|not_re|re_cs)$", k) and k.split("|")[0] not in out:
                    out.append(k.split("|")[0])

    for c in (rule.get("where"), rule.get("exclude"), rule.get("any_in_group")):
        walk(c)
    for step in sequences.steps_of(rule):
        walk(step.get("where"))
        walk(step.get("exclude"))
    return out


def long_value_rows(store: CaseStore, rule: dict[str, Any], settings: dict[str, Any]) -> int:
    """The rows of a rule (those of its event ids, or every row of its source) holding a value longer than
    RE_VALUE_MAX characters in a field its regular expressions read, which they read the start of.
    The browser engine counts the same rows (longRegexValue in frontend/src/rules/engine.ts)."""
    fields = regex_fields(rule)
    if not fields:
        return 0
    source = rule_source(rule)
    ctx = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
    long = " OR ".join(long_value_condition(f, ctx) for f in fields)
    ids = _rule_event_ids(sequences.scope(rule)) if source == "events" else None
    pinned = f'"eventId" IN ({", ".join(str(int(i)) for i in ids)}) AND ' if ids else ""
    return int(store.cursor().execute(f"SELECT count(*) FROM {source} WHERE {pinned}({long})", ctx.params).fetchone()[0])


def fields_with_long_values(store: CaseStore, source: str, fields: list[str], settings: dict[str, Any]) -> set[str] | None:
    """The fields in which some row of the source holds a value longer than RE_VALUE_MAX characters, in one
    scan for every rule of a run: a rule reading none of them has no row to count. None when it cannot tell."""
    ctx = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
    known, counts = [], []
    for f in fields:
        try:
            counts.append(f"count(*) FILTER (WHERE {long_value_condition(f, ctx)})")
            known.append(f)
        except FilterError:
            # a field the store does not have: the rule that reads it fails on its own
            continue
    if not known:
        return set()
    try:
        cur = store.cursor()
        if source == "events":
            # a value is no longer than the text of its column, whose length in bytes is known without
            # reading it: when no column holds a text that long, no field does (a path into data included)
            types = cur.execute("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'events'").fetchall()
            texts = [c for c, t in types if t in ("VARCHAR", "JSON")]
            longest = cur.execute("SELECT " + ", ".join(f"coalesce(max(strlen(CAST({q(c)} AS VARCHAR))), 0)" for c in texts) + " FROM events").fetchone()
            if all(n <= RE_VALUE_MAX for n in longest):
                return set()
        row = cur.execute(f"SELECT {', '.join(counts)} FROM {source}", ctx.params).fetchone()
    except Exception:  # noqa: BLE001
        return None
    return {f for f, n in zip(known, row, strict=True) if n}


def values_cut_detail(rows: int) -> str:
    """What a rule says when its regular expressions read some of its rows only in part (rules/engine.ts writes the same)."""
    return (
        f"{rows:,} row(s) held a value longer than {RE_VALUE_MAX:,} characters in a field its regular expressions read: "
        f"they read its first {RE_VALUE_MAX:,} characters, and a match past them is not found"
    )


def run_rule(
    store: CaseStore,
    rule: dict[str, Any],
    settings: dict[str, Any],
    notes: dict[str, Any] | None = None,
    *,
    long_fields: set[str] | None = None,
    tally: sharedscan.Tally | None = None,
) -> list[dict[str, Any]]:
    """The findings of one rule. With notes, what the run says of it (the findings left out, the rows its regular
    expressions read in part); long_fields, when given, are the only fields in which a row can hold a long value;
    tally, when given, is what a scan shared with other rules counted of its rows."""
    problem = rule_problem(rule)
    if problem:
        raise FilterError(problem)
    source = rule_source(rule)
    ts_field = "date" if source == "mails" else "ts"
    ctx = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
    req = rule.get("require_setting")
    if req:
        camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), req)
        if not (settings.get(req) or settings.get(camel)):
            return []
    # never silent: the rows whose values its regular expressions read only the start of (once, not
    # again for the collapsed form of the rule, which reads the same rows)
    if notes is not None and not rule.get("_collapsed") and (long_fields is None or set(regex_fields(rule)) & long_fields):
        cut = long_value_rows(store, rule, settings)
        if cut:
            notes["longValues"] = cut
    if tally is not None and not tally.timed and _finds_nothing(rule):
        return []
    base = {
        "ruleId": rule["id"],
        "title": rule.get("title") or rule["id"],
        "description": rule.get("description"),
        "severity": rule.get("severity", "medium"),
        "source": source,
        "attack": list(rule.get("attack") or []),
        "tags": list(rule.get("tags") or []),
    }
    if rule.get("confidence"):
        base["confidence"] = rule["confidence"]
    if sequences.is_sequence(rule):
        kept = finding_cap(rule)
        return sequences.run(store, rule, settings, base, kept, MAX_REFS, parse_duration, lambda found, how: _note_cut(notes, kept, found, how))

    def rows_sql(ctx: Ctx) -> str:
        """The condition on the rule's rows: their ids when a shared scan listed them, else its own conditions."""
        if tally is not None and tally.ids is not None:
            return f"id IN (SELECT unnest({ctx.p(tally.ids)}::BIGINT[]))"
        return _where_sql(rule, settings, ctx, ts_field)

    where = rows_sql(ctx)
    entity_fields = _default_entities(rule)
    group_by = list(rule.get("group_by") or [])
    threshold = parse_threshold(rule.get("threshold"))
    window = parse_duration(rule.get("window"))
    then_flags = [(k, v) for o in (rule.get("then_flags") or []) for k, v in dict(o).items()]
    cap = finding_cap(rule)
    cur = store.cursor()
    findings: list[dict[str, Any]] = []

    if not group_by and not threshold:
        # Per-row rules that match thousands of rows are collapsed into one finding per entity combination
        # (e.g. "logon outside business hours: user X on host Y, 154 times") instead of 2000 identical alerts.
        collapse_after = int(rule.get("collapse_after") or COLLAPSE_AFTER)
        total = tally.timed if tally is not None else int(cur.execute(f"SELECT count(*) FROM {source} WHERE {where}", ctx.params).fetchone()[0])
        if total > collapse_after:
            grouped = dict(rule)
            grouped["group_by"] = [f for f in entity_fields if f in _GROUPABLE.get(source, entity_fields)] or entity_fields[:2]
            grouped["threshold"] = ">= 1"
            grouped["_collapsed"] = True
            out = run_rule(store, grouped, settings, notes, tally=tally)
            for f in out:
                f["escalation"] = (f.get("escalation") or "") or f"collapsed: {total:,} matching rows"
            return out
        ents = _entity_exprs(entity_fields, ctx)
        cols = ", ".join(["id", q(ts_field)] + [f"{e} AS e{i}" for i, (_, e) in enumerate(ents)] + (["flags"] if source == "mails" else []))
        cur.execute(f"SELECT {cols} FROM {source} WHERE {where} ORDER BY {q(ts_field)} NULLS LAST, id LIMIT {cap + 1}", ctx.params)
        recs = cur.fetchall()
        if len(recs) > cap:
            recs = recs[:cap]
            _note_cut(notes, cap, total, f"kept the first {cap:,} matching rows in time order")
        for rec in recs:
            rid, ts = rec[0], rec[1]
            ev = _clean_entities([(ents[i][0], rec[2 + i]) for i in range(len(ents))])
            sev = base["severity"]
            esc = None
            if then_flags and source == "mails":
                flags = rec[2 + len(ents)] or []
                for flag, s in then_flags:
                    if flag in flags and sev_rank(s) > sev_rank(sev):
                        sev, esc = s, flag
            findings.append({**base, "severity": sev, "key": f"{rule['id']}|{rid}", "ts": ts, "entities": ev, "count": 1, "refs": [rid], "escalation": esc})
        return findings

    # DuckDB binds "?" placeholders in textual order. The any_in_group condition sits in the SELECT
    # list (before WHERE) and again in HAVING, so the grouped query is compiled into a fresh context
    # in exactly that order; compiling it once and reusing the text left placeholders unbound
    # (the internal-name-on-external-domain rule failed on every store).
    ctx = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
    gexprs = _entity_exprs(group_by, ctx) if group_by else []
    gkeys = [f"lower(coalesce({e}, ''))" for _, e in gexprs]
    dexpr = f"lower(CAST({resolve(rule['distinct'], ctx).sql} AS VARCHAR))" if rule.get("distinct") else None
    any_sql = compile_cond(rule["any_in_group"], ctx) if rule.get("any_in_group") else None
    extra_ents = [f for f in entity_fields if f not in group_by]
    eexprs = _entity_exprs(extra_ents, ctx)
    where = rows_sql(ctx)

    if not window:
        # a group cites its rows in time order, rows of the same time by id and rows without a time
        # last, as the browser engine does: the order is what a folded finding keeps of them
        select = (
            gkeys
            + [f"any_value({e})" for _, e in gexprs]
            + [
                "count(*)",
                f"count(DISTINCT {dexpr})" if dexpr else "count(*)",
                f"min({q(ts_field)})",
                f"max({q(ts_field)})",
                f"list(id ORDER BY {q(ts_field)} NULLS LAST, id)[1:{MAX_REFS}]",
                f"list_distinct(list({dexpr}))[1:8]" if dexpr else "[]",
                f"bool_or({any_sql})" if any_sql else "TRUE",
            ]
            + [f"any_value({e})" for _, e in eexprs]
        )
        if then_flags and source == "mails":
            select.append("list_distinct(flatten(list(flags)))")
            # Keep a reference to the strongest evidence even when refs are capped.
            cases = " ".join(
                "WHEN list_contains(flags, '" + flag.replace("'", "''") + "') THEN " + str(sev_rank(severity) * (len(then_flags) + 1) + len(then_flags) - i)
                for i, (flag, severity) in enumerate(sorted(then_flags, key=lambda item: sev_rank(item[1]), reverse=True))
            )
            select.append(f"arg_max(id, CASE {cases} ELSE 0 END)")
        having = []
        if threshold:
            having.append(f"{'count(DISTINCT ' + dexpr + ')' if dexpr else 'count(*)'} {threshold[0].replace('==', '=')} {threshold[1]}")
        if any_sql:
            having.append(f"bool_or({compile_cond(rule['any_in_group'], ctx)})")  # bound after WHERE, in SQL order
        if gkeys:
            having.append("NOT (" + " AND ".join(f"{k} = ''" for k in gkeys) + ")")
        gb = f"GROUP BY {', '.join(gkeys)}" if gkeys else ""
        hv = f"HAVING {' AND '.join(having)}" if having else ""
        # Past the cap, which groups to keep: a rule counting up to a threshold (a burst, a spray) is
        # about its biggest groups, anything else about its rarest, the ones a hunt is after. The last
        # column counts every group, so that the cut can say how many were left out.
        biggest = bool(threshold) and ((threshold[0] == ">=" and threshold[1] > 1) or (threshold[0] == ">" and threshold[1] >= 1))
        order = f"count(*) {'DESC' if biggest else 'ASC'}" + (f", {', '.join(gkeys)}" if gkeys else "")
        cur.execute(f"SELECT {', '.join(select)}, count(*) OVER () FROM {source} WHERE {where} {gb} {hv} ORDER BY {order} LIMIT {cap + 1}", ctx.params)
        ng = len(gexprs)
        recs = cur.fetchall()
        groups = int(recs[0][-1]) if recs else 0
        recs = [rec[:-1] for rec in recs]
        if len(recs) > cap:
            recs = recs[:cap]
            _note_cut(notes, cap, groups, f"kept the {cap:,} {'largest' if biggest else 'rarest'} groups")
        for rec in recs:
            keyvals = rec[:ng]
            disp = rec[ng : 2 * ng]
            n, d, first, last, ids, dvals, _anyok = rec[2 * ng : 2 * ng + 7]
            ents = _clean_entities([(gexprs[i][0], disp[i]) for i in range(ng)])
            ents.update(_clean_entities([(eexprs[i][0], rec[2 * ng + 7 + i]) for i in range(len(eexprs))]))
            if dexpr:  # the distinct values are the point of the finding: never let any_value() overwrite them
                ents[rule["distinct"]] = ", ".join(str(x) for x in (dvals or []) if x)
            escalation = {}
            refs = list(ids or [])
            if then_flags and source == "mails":
                for flag, severity in then_flags:
                    if flag in (rec[-2] or []) and sev_rank(severity) > sev_rank(escalation.get("severity", base["severity"])):
                        escalation = {"severity": severity, "escalation": flag}
                if escalation and rec[-1] not in refs:
                    refs = refs[: MAX_REFS - 1] + [rec[-1]]
            findings.append(
                {
                    **base,
                    **escalation,
                    "key": f"{rule['id']}|{chr(1).join(str(k) for k in keyvals)}",
                    "ts": first,
                    "tsEnd": last,
                    "entities": ents,
                    "count": int(d if dexpr else n),
                    "refs": refs,
                }
            )
    else:
        # streaming burst detection per group
        select = ["id", q(ts_field)] + gkeys + [e for _, e in gexprs] + ([dexpr] if dexpr else []) + ([any_sql] if any_sql else []) + [e for _, e in eexprs]
        if then_flags and source == "mails":
            select.append("flags")
        # rows of the same time by id, so that a burst cites its rows in the browser engine's order
        order = ", ".join(gkeys + [q(ts_field), "id"])
        cur.execute(f"SELECT {', '.join(select)} FROM {source} WHERE {where} AND {q(ts_field)} IS NOT NULL ORDER BY {order}", ctx.params)
        ng = len(gexprs)
        thr = threshold or (">=", 1)
        cur_key: tuple | None = None
        win: list[tuple[int, int, Any, list[str]]] = []
        open_burst: dict[str, Any] | None = None
        group_any = False
        buffered: list[dict[str, Any]] = []
        over = 0  # bursts of the current group past the cap: counted, not built
        dropped = 0
        first_disp: tuple = ()
        first_extra: tuple = ()

        def distinct_count(items: list[tuple[int, int, Any, list[str]]]) -> int:
            return len({x[2] for x in items if x[2] not in (None, "")}) if dexpr else len(items)

        def close_burst() -> None:
            nonlocal open_burst, over
            if open_burst is None:
                return
            b = open_burst
            open_burst = None
            if len(findings) + len(buffered) >= cap:
                over += 1
                return
            ents = _clean_entities([(gexprs[i][0], first_disp[i]) for i in range(ng)])
            if dexpr:
                seen: list[str] = []
                for _, _, dv, _ in b["rows"]:
                    if dv not in (None, "") and dv not in seen:
                        seen.append(dv)
                ents[rule["distinct"]] = ", ".join(seen[:8])
            ents.update(_clean_entities([(eexprs[i][0], first_extra[i]) for i in range(len(eexprs))]))
            escalation = {}
            flags = {f for r in b["rows"] for f in r[3]}
            for flag, severity in then_flags:
                if flag in flags and sev_rank(severity) > sev_rank(escalation.get("severity", base["severity"])):
                    escalation = {"severity": severity, "escalation": flag}
            refs = [r[0] for r in b["rows"][:MAX_REFS]]
            if escalation:
                supporting = next(r[0] for r in b["rows"] if escalation["escalation"] in r[3])
                if supporting not in refs:
                    refs = refs[: MAX_REFS - 1] + [supporting]
            buffered.append(
                {
                    **base,
                    **escalation,
                    "key": f"{rule['id']}|{chr(1).join(str(k) for k in (cur_key or ()))}|{b['start'] // 60000}",
                    "ts": b["start"],
                    "tsEnd": b["last"],
                    "entities": ents,
                    "count": len(b["rows"]),
                    "refs": refs,
                }
            )

        def flush_group() -> None:
            nonlocal win, open_burst, group_any, over, dropped
            close_burst()
            if group_any or not any_sql:
                findings.extend(buffered)
                dropped += over
            buffered.clear()
            over = 0
            win = []
            group_any = False

        while True:
            batch = cur.fetchmany(20000)
            if not batch:
                break
            for rec in batch:
                rid, ts = rec[0], int(rec[1])
                key = tuple(rec[2 : 2 + ng])
                pos = 2 + ng
                disp = tuple(rec[pos : pos + ng])
                pos += ng
                dv = rec[pos] if dexpr else None
                pos += 1 if dexpr else 0
                anyv = rec[pos] if any_sql else True
                pos += 1 if any_sql else 0
                extra = tuple(rec[pos : pos + len(eexprs)])
                flags = (rec[-1] or []) if then_flags and source == "mails" else []
                if key != cur_key:
                    if cur_key is not None:
                        flush_group()
                    cur_key = key
                    first_disp, first_extra = disp, extra
                    if ng and all(k == "" for k in key):
                        continue
                if ng and all(k == "" for k in key):
                    continue
                if anyv:
                    group_any = True
                win.append((rid, ts, dv, flags))
                while win and ts - win[0][1] > window:
                    win.pop(0)
                if open_burst is not None:
                    if ts - open_burst["last"] <= window:
                        open_burst["rows"].append((rid, ts, dv, flags))
                        open_burst["last"] = ts
                        continue
                    close_burst()
                if _cmp(thr[0], distinct_count(win), thr[1]):
                    open_burst = {"rows": list(win), "start": win[0][1], "last": ts}
                    first_disp, first_extra = disp, extra
        # the stream is read to its end past the cap, so that the kept bursts are whole and the cut
        # can say how many were left out
        if cur_key is not None:
            flush_group()
        if dropped:
            _note_cut(notes, cap, len(findings) + dropped, f"kept the first {cap:,} bursts in the order of the grouped fields")

    # follow-up ("then")
    then = rule.get("then") or {}
    if then.get("where") and findings:
        within = parse_duration(then.get("within")) or 0
        join = list(then.get("join") or group_by)
        for f in findings:
            tctx = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
            cond = compile_cond(then["where"], tctx)
            end = f.get("tsEnd") or f.get("ts") or 0
            parts = [cond, f"{q(ts_field)} >= {tctx.p(f.get('ts') or 0)}", f"{q(ts_field)} <= {tctx.p(end + within)}"]
            ok = True
            for j in join:
                a, b = j.split("=", 1) if "=" in j else (j, j)
                want = f["entities"].get(a)
                if not want:
                    ok = False
                    break
                try:
                    parts.append(f"lower(CAST({resolve(b, tctx).sql} AS VARCHAR)) = {tctx.p(want.lower())}")
                except FilterError:
                    ok = False
                    break
            if not ok:
                continue
            cur.execute(f"SELECT id, {q(ts_field)} FROM {source} WHERE {' AND '.join(parts)} ORDER BY {q(ts_field)} LIMIT 1", tctx.params)
            hit = cur.fetchone()
            if hit:
                if sev_rank(then.get("severity")) > sev_rank(f["severity"]):
                    f["severity"] = then["severity"]
                f["escalation"] = then.get("title") or "follow-up matched"
                if then.get("title"):
                    f["title"] = f"{base['title']} → {then['title']}"
                f["refs"] = list(f["refs"]) + [hit[0]]
                f["tsEnd"] = max(end, int(hit[1] or 0))
    return findings


def _note_cut(notes: dict[str, Any] | None, cap: int, found: int, how: str) -> None:
    """Record that a rule found more than it keeps: how many it left out, and which ones it kept.
    rules/engine.ts writes the same words."""
    if notes is not None:
        notes["truncated"] = f"{found - cap:,} of {found:,} findings left out past the cap of {cap:,}; {how}"
        notes["dropped"] = found - cap


def _rule_event_ids(cond: dict[str, Any] | None) -> list[int] | None:
    """Event ids a rule's where clause pins down (None when it does not)."""
    if not cond:
        return None
    direct: list[int] = []
    for k, v in cond.items():
        if k in ("eventId", "eventId|eq", "eventId|in"):
            for x in v if isinstance(v, list) else [v]:
                try:
                    direct.append(int(x))
                except (TypeError, ValueError):
                    pass
    if direct:
        return sorted(set(direct))
    for k, v in cond.items():
        if re.match(r"^any_of(_\d+)?$", k) and isinstance(v, list):
            all_ids: list[int] = []
            for alt in v:
                ids = _rule_event_ids(alt if isinstance(alt, dict) else None)
                if not ids:
                    return None
                all_ids += ids
            if all_ids:
                return sorted(set(all_ids))
    # all_of: every member must hold, so any member that pins ids bounds the rule (intersect when several do)
    for k, v in cond.items():
        if re.match(r"^all_of(_\d+)?$", k) and isinstance(v, list):
            pinned = [set(ids) for ids in (_rule_event_ids(m if isinstance(m, dict) else None) for m in v) if ids]
            if pinned:
                inter = set.intersection(*pinned)
                return sorted(inter or pinned[0])
    return None


def _rule_channels(cond: dict[str, Any] | None) -> list[tuple[str, bool]] | None:
    """Channel selectors (value, is_contains) a rule's where clause pins down, mirroring rules/engine.ts ruleChannels."""
    if not cond:
        return None
    direct: list[tuple[str, bool]] = []
    for k, v in cond.items():
        field, _, op = k.partition("|")
        if field != "channel":
            continue
        vals = v if isinstance(v, list) else [v]
        if op in ("", "eq", "in"):
            direct += [(str(x).lower(), False) for x in vals]
        elif op in ("contains", "contains_any"):
            direct += [(str(x).lower(), True) for x in vals]
    if direct:
        return direct
    for k, v in cond.items():
        if re.match(r"^any_of(_\d+)?$", k) and isinstance(v, list):
            all_c: list[tuple[str, bool]] = []
            for alt in v:
                c = _rule_channels(alt if isinstance(alt, dict) else None)
                if not c:
                    return None
                all_c += c
            if all_c:
                return all_c
    for k, v in cond.items():
        if re.match(r"^all_of(_\d+)?$", k) and isinstance(v, list):
            for m in v:
                c = _rule_channels(m if isinstance(m, dict) else None)
                if c:
                    return c
    return None


def rule_not_applicable(rule: dict[str, Any], event_ids: set[int], channels: set[str]) -> str | None:
    """Why an event rule cannot match this store (pinned event ids / channels absent), or None when it can."""
    if rule.get("source") != "events":
        return None
    if sequences.is_sequence(rule):
        return sequences.not_applicable(rule, lambda cond: rule_not_applicable({"source": "events", "where": cond}, event_ids, channels))
    ids = _rule_event_ids(rule.get("where"))
    if ids and not any(i in event_ids for i in ids):
        shown = ", ".join(str(i) for i in ids[:6]) + ("…" if len(ids) > 6 else "")
        return f"no event id{'s' if len(ids) > 1 else ''} {shown} in this evidence"
    chans = _rule_channels(rule.get("where"))
    if chans and not any((val in ch) if contains else (ch == val) for val, contains in chans for ch in channels):
        return f'no "{chans[0][0]}" channel in this evidence'
    return None


def present_selectors(store: CaseStore) -> tuple[set[int], set[str]]:
    """Distinct event ids and channel names of the store (one scan each; lower-cased channels)."""
    # a cursor of its own, so that a time limit can stop the scan
    cur = store.cursor()
    ids = {int(r[0]) for r in cur.execute('SELECT DISTINCT "eventId" FROM events WHERE "eventId" IS NOT NULL').fetchall()}
    chans = {str(r[0]).lower() for r in cur.execute("SELECT DISTINCT channel FROM events WHERE channel IS NOT NULL").fetchall()}
    return ids, chans


def _setting_empty(settings: dict[str, Any], name: str) -> bool:
    return not _setting(settings, name)  # case setting, else a built-in reference list (tranco_10k)


def _empty_positive_settings(cond: dict[str, Any] | None, settings: dict[str, Any], acc: list[str] | None = None) -> list[str]:
    """Setting names used by AND-position `in_setting` conditions whose lists are empty."""
    acc = [] if acc is None else acc
    if not cond:
        return acc
    for k, v in cond.items():
        if re.match(r"^any_of(_\d+)?$", k) or k == "not":
            continue
        if re.match(r"^all_of(_\d+)?$", k):
            for alt in v if isinstance(v, list) else [v]:
                if isinstance(alt, dict):
                    _empty_positive_settings(alt, settings, acc)
            continue
        _, _, op = k.partition("|")
        if op == "in_setting" and _setting_empty(settings, str(v)) and str(v) not in acc:
            acc.append(str(v))
    return acc


def diagnose_zero(store: CaseStore, rule: dict[str, Any], settings: dict[str, Any], tally: sharedscan.Tally | None = None) -> dict[str, Any]:
    """Explain why a rule produced zero findings (funnel: settings -> where -> exclude -> time -> threshold).
    The rows left at each step are counted, unless a shared scan has counted them (tally)."""
    source = rule_source(rule)
    ts_field = "date" if source == "mails" else "ts"
    base = {"ruleId": rule["id"], "matched": 0, "afterExclude": 0, "afterTime": 0}
    req = rule.get("require_setting")
    if req and _setting_empty(settings, req):
        return {**base, "reason": "missing_setting", "detail": f'setting "{req}" is empty'}
    if sequences.is_sequence(rule):
        return sequences.diagnose(store, rule, settings)
    missing = _empty_positive_settings(rule.get("where"), settings)
    cur = store.cursor()
    ctx = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
    where = compile_cond(rule.get("where"), ctx)
    n_where = tally.where if tally is not None else int(cur.execute(f"SELECT count(*) FROM {source} WHERE {where}", ctx.params).fetchone()[0])
    if n_where == 0:
        if missing:
            return {**base, "reason": "missing_setting", "detail": f"empty setting(s): {', '.join(missing)}"}
        detail = None
        ids = _rule_event_ids(rule.get("where"))
        # a run that shares scans has already set aside the rules none of whose event ids are here
        if ids and source == "events" and tally is None:
            present = int(cur.execute(f'SELECT count(*) FROM events WHERE "eventId" IN ({", ".join(str(i) for i in ids)})').fetchone()[0])
            if present == 0:
                detail = f"event id(s) {', '.join(map(str, ids))} absent from this case (channel not collected?)"
        return {**base, "reason": "no_selector_match", "detail": detail}
    ctx2 = Ctx(source=source, settings=settings, re_max=RE_VALUE_MAX)
    w2 = compile_cond(rule.get("where"), ctx2)
    if rule.get("exclude"):
        w2 += f" AND NOT ({compile_cond(rule['exclude'], ctx2)})"
    n_ex = tally.kept if tally is not None else int(cur.execute(f"SELECT count(*) FROM {source} WHERE {w2}", ctx2.params).fetchone()[0])
    if n_ex == 0:
        return {**base, "matched": n_where, "reason": "all_excluded", "detail": "every matching row is on a whitelist (exclude clause)"}
    tsql = _time_sql(rule, settings, ctx2, ts_field)
    n_t = n_ex
    if tsql:
        n_t = tally.timed if tally is not None else int(cur.execute(f"SELECT count(*) FROM {source} WHERE {w2} AND {tsql}", ctx2.params).fetchone()[0])
        if n_t == 0:
            return {
                **base,
                "matched": n_where,
                "afterExclude": n_ex,
                "reason": "outside_time_window",
                "detail": "matching rows exist but none inside the rule's time condition",
            }
    detail = f"{n_t} row(s) matched but no group met {rule.get('threshold') or 'the threshold'}"
    if rule.get("window"):
        detail += f" within {rule['window']}"
    return {**base, "matched": n_where, "afterExclude": n_ex, "afterTime": n_t, "reason": "below_threshold", "detail": detail}


def _shared_stages(rules: list[dict[str, Any]], settings: dict[str, Any], present: tuple[set[int], set[str]]) -> dict[int, sharedscan.Stages]:
    """The conditions of the event rules that can share a scan, by the rule's place in the run."""
    out: dict[int, sharedscan.Stages] = {}
    for i, rule in enumerate(rules):
        # a sequence reads the rows of each of its steps, which its own condition alone does not tell
        if rule.get("enabled") is False or rule.get("source") != "events" or sequences.is_sequence(rule):
            continue
        try:
            if not rule_not_applicable(rule, *present) and not rule_problem(rule):
                out[i] = _stages(rule, settings)
        except Exception:  # noqa: BLE001
            # a rule that does not compile says so when it is run
            continue
    return out


def run_rules(
    store: CaseStore,
    rules: list[dict[str, Any]],
    settings: dict[str, Any],
    progress: Callable[[dict[str, Any]], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
    diagnose: bool = True,
    rule_max_s: float = 0,
) -> dict[str, Any]:
    """Every enabled rule on the store. diagnose=False leaves out why a rule found nothing (a second scan per such rule), for a caller that only wants the findings.
    rule_max_s stops a rule that runs longer (0: no limit); the run says so in its errors and goes on with the next rule.
    A cancel stops the rule that is running, which is then neither counted nor listed; notRun is the number of enabled rules that did not run."""
    all_findings: list[dict[str, Any]] = []
    by_rule: dict[str, int] = {}
    errors: list[dict[str, str]] = []
    diagnostics: list[dict[str, Any]] = []
    present: tuple[set[int], set[str]] | None = None
    if any(r.get("source") == "events" for r in rules):
        try:
            with TimeLimit(rule_max_s, RULE_STOPPED, cancelled):
                present = present_selectors(store)
        except Exception:  # noqa: BLE001
            # without the list every rule is run, which finds the same and costs more
            present = None
    # the fields some row holds a long value in, by source: most cases have none, and then no rule counts its rows
    long_fields: dict[str, set[str] | None] = {}
    for source in {r.get("source") for r in rules if r.get("enabled") is not False and r.get("source") in RULE_SOURCES}:
        fields = sorted({f for r in rules if r.get("enabled") is not False and r.get("source") == source for f in regex_fields(r)})
        # held to a rule's limit and stopped by a cancel, as the rules are: a stopped scan cannot tell (None)
        with TimeLimit(rule_max_s, RULE_STOPPED, cancelled):
            long_fields[source] = fields_with_long_values(store, source, fields, settings) if fields else set()
    # the scans the event rules share, each made when the run reaches the first of its rules
    scans = sharedscan.SharedScans(
        store, _shared_stages(rules, settings, present) if present is not None else {}, lambda: TimeLimit(rule_max_s, RULE_STOPPED, cancelled)
    )
    no_mails = False
    if any(r.get("source") == "mails" for r in rules):
        # stopped by a cancel like every read of a run: the loop then ends at its first rule
        with contextlib.suppress(QueryStopped), TimeLimit(rule_max_s, RULE_STOPPED, cancelled):
            no_mails = not store.cursor().execute("SELECT id FROM mails LIMIT 1").fetchall()
    # where a cancel stopped the run: the rule from which on the enabled rules did not run
    stopped_at = len(rules)
    for i, rule in enumerate(rules):
        if cancelled and cancelled():
            stopped_at = i
            break
        if rule.get("enabled") is False:
            continue
        t0 = time.time()
        failed = False
        if present is not None:
            why = rule_not_applicable(rule, *present)
            if why:
                by_rule[rule.get("id", "?")] = 0
                diagnostics.append({"ruleId": rule.get("id", "?"), "reason": "not_applicable", "detail": why, "matched": 0, "afterExclude": 0, "afterTime": 0})
                if progress:
                    progress({"index": i + 1, "total": len(rules), "ruleId": rule.get("id"), "findings": 0, "ms": 0})
                continue
        tally = sharedscan.Tally(0, 0, 0, []) if no_mails and rule.get("source") == "mails" else None
        if tally is None:
            try:
                tally = scans.tally(i)
            except QueryStopped:
                # past the limit together: each is run on its own, under the limit of one rule
                if cancelled and cancelled():
                    stopped_at = i
                    break
            t0 = time.time()
        notes: dict[str, Any] = {}
        try:
            with TimeLimit(rule_max_s, RULE_STOPPED, cancelled):
                found = run_rule(store, rule, settings, notes, long_fields=long_fields.get(rule.get("source")), tally=tally)
        except QueryStopped as exc:
            if cancelled and cancelled():
                # stopped by the cancel, not by the limit: the rule did not finish and is not counted
                stopped_at = i
                break
            errors.append({"ruleId": rule.get("id", "?"), "error": str(exc)})
            found = []
            failed = True
        except Exception as exc:  # noqa: BLE001
            errors.append({"ruleId": rule.get("id", "?"), "error": str(exc)[:300]})
            found = []
            failed = True
        by_rule[rule.get("id", "?")] = len(found)
        all_findings.extend(found)
        if notes.get("longValues"):
            diagnostics.append(
                {
                    "ruleId": rule.get("id", "?"),
                    "reason": "values_cut",
                    "detail": values_cut_detail(notes["longValues"]),
                    "longValues": notes["longValues"],
                    "matched": len(found),
                    "afterExclude": len(found),
                    "afterTime": len(found),
                }
            )
        if notes.get("truncated"):
            diagnostics.append(
                {
                    "ruleId": rule.get("id", "?"),
                    "reason": "truncated",
                    "detail": notes["truncated"],
                    "dropped": notes["dropped"],
                    "matched": len(found),
                    "afterExclude": len(found),
                    "afterTime": len(found),
                }
            )
        if not found and not failed and diagnose:
            try:
                with TimeLimit(rule_max_s, RULE_STOPPED, cancelled):
                    diagnostics.append(diagnose_zero(store, rule, settings, tally))
            except Exception as exc:  # noqa: BLE001
                if cancelled and cancelled():
                    # the rule ran and is counted; only the reason it found nothing was not looked for
                    stopped_at = i + 1
                    break
                diagnostics.append(
                    {
                        "ruleId": rule.get("id", "?"),
                        "reason": "no_selector_match",
                        "detail": f"diagnostic failed: {exc}"[:200],
                        "matched": 0,
                        "afterExclude": 0,
                        "afterTime": 0,
                    }
                )
        if progress:
            progress({"index": i + 1, "total": len(rules), "ruleId": rule.get("id"), "findings": len(found), "ms": int((time.time() - t0) * 1000)})
    not_run = sum(1 for r in rules[stopped_at:] if r.get("enabled") is not False)
    return {"findings": all_findings, "byRule": by_rule, "errors": errors, "diagnostics": diagnostics, "total": len(all_findings), "notRun": not_run}
