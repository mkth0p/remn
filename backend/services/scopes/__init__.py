"""The scopes this server knows, in the order the page lists them. A new scope is its folder and
one line here (see base.py)."""

from __future__ import annotations

from typing import Any

from services.scopes.base import Recognised, Scope
from services.scopes.disk import SCOPE as DISK
from services.scopes.evtx import SCOPE as EVTX
from services.scopes.m365 import SCOPE as M365
from services.scopes.mail import SCOPE as MAIL
from services.scopes.package import SCOPE as PACKAGE

SCOPES: dict[str, Scope] = {s.id: s for s in (EVTX, MAIL, M365, PACKAGE, DISK)}


def get(scope_id: str) -> Scope | None:
    return SCOPES.get(scope_id)


def readable(transport: str) -> dict[str, Scope]:
    """The scopes whose evidence arrives this way and is ingested under their own id."""
    return {s.id: s for s in SCOPES.values() if transport in s.transports and not s.through}


def recognise(name: str, head: bytes, size: int) -> tuple[Scope, Recognised] | None:
    """The scope surest of this file, and what it says it is. None when no scope knows it: the
    caller says so to the analyst rather than guessing."""
    best: tuple[Scope, Recognised] | None = None
    for scope in SCOPES.values():
        said = scope.recognise(name, head, size)
        if said is not None and (best is None or said.confidence > best[1].confidence):
            best = (scope, said)
    return best


def describe() -> list[dict[str, Any]]:
    return [s.describe() for s in SCOPES.values()]
