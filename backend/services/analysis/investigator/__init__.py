"""
The investigator: rival explanations of what a case's records show, each one put to the test
(docs/investigator.md).

For each matter it finds in the evidence (flagged activity on a host, failed logons, a session used
from an unusual place) it states every explanation, looks for the records that contradict each, and
keeps the one that is left. When two are left, or the last stands on nothing, the matter is not
settled, and the questions that would settle it are listed with the logs that answer them.

No model takes part: the same evidence always gives the same answer.
"""

from __future__ import annotations

from typing import Any

from . import activity, logons, signins
from .evidence import CHANNELS, SEVERITY, Evidence
from .model import ANSWERED, UNSETTLED

VERSION = 1
MAX_MATTERS = 60


def investigate(
    events: list[dict[str, Any]],
    mails: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    settings: dict[str, Any] | None = None,
    **with_: Any,
) -> dict[str, Any]:
    """The matters of a case, or of one story when `scope` lists its records, with their verdicts and the open questions.

    with_: coverage (services/store/coverage.py), measures (rules/measures.json), sessions
    (services/analysis/sessions.py), answers (what the analyst answered, by question id, and the checks they set aside, by check id), scope."""
    ev = Evidence(events, mails, findings, settings or {}, **with_)
    matters = []
    found = [activity.who(ev, host, refs) for host, refs in activity.activities(ev)]
    for m in found:
        m.set_aside(ev.answers)
    # an intruder's activity that begins the first on its host raises how it began
    first: dict[str, Any] = {}
    for m in sorted(found, key=lambda m: m.start):
        if m.settle()[1] == activity.INTRUDER and m.host not in first:
            first[str(m.host)] = m
    matters += [activity.started(ev, m) for m in first.values()]
    matters += logons.matters(ev)
    matters += signins.matters(ev)
    for m in matters:
        m.set_aside(ev.answers)
    matters += found
    out = [m.to_dict() for m in matters]
    weight = {m.id: max((SEVERITY.get(str(f.get("severity")), 0) for r in m.refs for f in ev.by_ref.get(r, [])), default=0) for m in matters}
    # what an intruder did first, then what is not settled, then what has another explanation
    out.sort(key=lambda m: (-_rank(m), -weight[m["id"]], m["start"]))
    kept = out[:MAX_MATTERS]
    return {
        "version": VERSION,
        "matters": kept,
        "questions": [q for m in kept for q in m["questions"]],
        "stats": {
            "matters": len(out),
            "answered": sum(m["outcome"] == ANSWERED for m in out),
            "unsettled": sum(m["outcome"] == UNSETTLED for m in out),
            "cut": len(out) - len(kept),
            "records": len(ev.rows),
        },
    }


def investigate_for_store(
    store: Any,
    settings: dict[str, Any] | None,
    findings: list[dict[str, Any]] | None,
    answers: dict[str, Any] | None = None,
    scope: list[Any] | None = None,
) -> dict[str, Any]:
    """The same for a server case: its flagged records and what surrounds them, read by SQL as a story build reads them."""
    from services.analysis.sessions import sessions_for_store
    from services.analysis.stories import rule_measures, select_for_store
    from services.store.coverage import coverage

    settings = settings or {}
    findings = [f for f in findings or [] if f.get("status") != "false_positive" and f.get("ruleId") != "chain"]
    events, mails, truncated = select_for_store(store, settings, findings)
    result = investigate(
        list(events.values()),
        list(mails.values()),
        findings,
        settings,
        coverage=coverage(store, CHANNELS, CHANNELS, [], []),
        measures=rule_measures(),
        sessions=sessions_for_store(store, settings),
        answers=answers,
        scope=scope,
    )
    result["stats"]["truncated"] = sorted(truncated)
    return result


def _rank(m: dict[str, Any]) -> int:
    if m["survivor"] in (activity.STAFF, activity.SOFTWARE, "stale", "owner", "typo"):
        return 0
    return 2 if m["outcome"] == ANSWERED else 1


__all__ = ["VERSION", "investigate", "investigate_for_store"]
