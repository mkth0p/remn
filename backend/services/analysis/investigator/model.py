"""
What an investigation is made of: a matter to explain, its rival explanations, the checks each one
went through, and the questions the evidence leaves open.

A verdict is reached by elimination. An explanation falls when a record contradicts it; the one left
is the answer only when it is alone *and* a record speaks for it. Anything else is "not settled": two
or more still stand, or the last one stands on nothing, or none does. There is no score to argue with:
each step of the reasoning is a sentence and the records it rests on.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

# what a check did to its explanation: only "contradicts" removes one
CONTRADICTS = "contradicts"
AGAINST = "against"
FOR = "for"
OPEN = "open"

ANSWERED = "answered"
UNSETTLED = "unsettled"
# the records a check lists; the count says how many there were
CITED = 12


def stable_id(prefix: str, *parts: Any) -> str:
    return f"{prefix}-{hashlib.sha256('|'.join(str(p) for p in parts).encode()).hexdigest()[:12]}"


@dataclass
class Question:
    """What the evidence does not say, and what would (docs/investigator.md; the page's OpenQuestion)."""

    id: str
    ask: str
    aspect: str | None
    sources: list[str]
    reason: str
    host: str | None = None
    account: str | None = None
    start: int = 0
    end: int = 0
    look: dict[str, Any] = field(default_factory=dict)
    if_found: str = ""
    if_not: str = ""
    refs: list[int] = field(default_factory=list)
    scope: str = "host"

    def to_dict(self, matter: str, separates: list[str]) -> dict[str, Any]:
        return {
            "id": self.id,
            "matter": matter,
            "ask": self.ask,
            "separates": separates,
            "aspect": self.aspect,
            "sources": self.sources,
            "scope": self.scope,
            "host": self.host,
            "account": self.account,
            "from": self.start,
            "to": self.end,
            "look": self.look,
            "reason": self.reason,
            "ifFound": self.if_found,
            "ifNot": self.if_not,
            "refs": self.refs[:CITED],
        }


@dataclass
class Rival:
    id: str
    claim: str
    checks: list[dict[str, Any]] = field(default_factory=list)

    def check(self, result: str, text: str, refs: Iterable[Any] = (), covers: list[dict[str, Any]] | None = None, question: str | None = None) -> None:
        """One check: a sentence and what it rests on, records or (for an absence) the logs that would have shown it."""
        ids = list(dict.fromkeys(refs))
        if any(c["result"] == result and c["text"] == text for c in self.checks):
            return
        self.checks.append(
            {"id": "", "result": result, "text": text, "refs": ids[:CITED], "count": len(ids), "covers": covers or [], "question": question, "setAside": None}
        )

    def has(self, result: str) -> bool:
        return any(c["result"] == result and c["setAside"] is None for c in self.checks)

    @property
    def stands(self) -> bool:
        return not self.has(CONTRADICTS)


@dataclass
class Matter:
    id: str
    kind: str
    ask: str
    host: str | None
    account: str | None
    start: int
    end: int
    rivals: list[Rival]
    refs: list[int]
    questions: list[Question] = field(default_factory=list)
    signs: list[dict[str, Any]] = field(default_factory=list)

    def rival(self, rid: str) -> Rival:
        return next(r for r in self.rivals if r.id == rid)

    def set_aside(self, answers: dict[str, Any]) -> None:
        """Checks the analyst does not accept: they stay in sight with the reason and count for nothing."""
        for r in self.rivals:
            for c in r.checks:
                c["id"] = stable_id("c", self.id, r.id, c["result"], c["text"])
                got = answers.get(c["id"]) or {}
                if got.get("value") == "aside":
                    c["setAside"] = str(got.get("note") or "")

    def settle(self) -> tuple[str, str | None, str]:
        """(outcome, the explanation left, why it is or is not the answer)."""
        standing = [r for r in self.rivals if r.stands]
        if len(standing) == 1 and standing[0].has(FOR):
            return ANSWERED, standing[0].id, "The others are contradicted by the records, and the records speak for this one."
        if len(standing) == 1:
            return UNSETTLED, None, "One explanation is left, but only because the others fell: no record speaks for it."
        if not standing:
            return UNSETTLED, None, "Every explanation is contradicted by some record: what happened is something else, or a mix of these."
        return UNSETTLED, None, f"{len(standing)} explanations fit the evidence as it is."

    def to_dict(self) -> dict[str, Any]:
        outcome, survivor, why = self.settle()
        standing = [r.id for r in self.rivals if r.stands]
        # a question is worth asking only while it can still separate explanations
        questions = self.questions if outcome == UNSETTLED else []
        return {
            "id": self.id,
            "kind": self.kind,
            "ask": self.ask,
            "host": self.host,
            "account": self.account,
            "start": self.start,
            "end": self.end,
            "outcome": outcome,
            "survivor": survivor,
            "why": why,
            "rivals": [{"id": r.id, "claim": r.claim, "stands": r.stands, "checks": r.checks} for r in self.rivals],
            "refs": self.refs[:200],
            "records": len(self.refs),
            "questions": [q.to_dict(self.id, standing) for q in questions],
        }
