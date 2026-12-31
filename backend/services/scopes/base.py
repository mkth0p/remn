"""What an analysis scope declares.

A scope is one kind of evidence REMN reads: event logs, mail, collections, disk images. It is a
folder under services/scopes/ that defines one Scope, and a line in the registry (__init__.py).
The rest of the server asks the scope instead of naming kinds: what it recognises, how the evidence
arrives, which class reads it in the parse process, which tables its rows go to, and what evidence
of this kind can never show. /api/meta lists the scopes, and the page reads that list.

Nothing here imports a parser. A scope names its reader as "module:Class", and only the parse
process that needs it imports it, so an engine under another licence stays in that process and a
parse of event logs does not pay for the import of the mail parsers.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# how the evidence arrives: sent by the browser, or read in place from a folder of the server
TRANSPORTS = ("upload", "path")
# where its rows can be kept: the browser's IndexedDB, or the case's DuckDB file on the server
STORES = ("browser", "server")
# the tables its rows go to
ROWS = ("event", "mail")


@dataclass(frozen=True)
class Recognised:
    """What a scope says of a file it knows: the format, and how sure it is (0 to 1). A name alone
    is worth less than the first bytes of the file."""

    format: str
    confidence: float


@dataclass(frozen=True)
class ParseRequest:
    """What an ingest knows when it asks a scope for the options of its parse."""

    ctx: Any = None
    include_raw: bool = True
    package_id: str = ""
    filesystem: bool = False
    dates: dict[str, str] | None = None
    # what the page sent, for the options only one scope knows
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Scope:
    id: str
    label: str
    summary: str
    # (name, first bytes, size) -> what it is, or None when this scope does not know it
    recognise: Callable[[str, bytes, int], Recognised | None]
    # "module:Class", a subclass of services.ingest.isolation._Work
    work: str = ""
    # a scope read as part of another one: its files are ingested under that scope's id
    through: str | None = None
    transports: tuple[str, ...] = ("upload",)
    stores: tuple[str, ...] = STORES
    rows: tuple[str, ...] = ("event",)
    extensions: tuple[str, ...] = ()
    artifact_types: tuple[str, ...] = ()
    # fixed sentences on what evidence of this kind can never show
    limits: tuple[str, ...] = ()
    # the licence of its engine, and the requirements file that installs it when it is an extra
    licence: str = "Apache-2.0"
    extra: str | None = None
    options: Callable[[ParseRequest], dict[str, Any]] = lambda request: {}
    # why this server cannot read it, in words for the analyst, or None when it can
    unavailable: Callable[[], str | None] = lambda: None

    def __post_init__(self) -> None:
        for given, known in ((self.transports, TRANSPORTS), (self.stores, STORES), (self.rows, ROWS)):
            if not given or set(given) - set(known):
                raise ValueError(f"scope {self.id}: {given} is not among {known}")
        if bool(self.work) == bool(self.through):
            raise ValueError(f"scope {self.id} names either the class that reads it or the scope it is read through")

    def load_work(self) -> type:
        """The class that reads it. Called in the parse process."""
        module, _, name = self.work.partition(":")
        return getattr(importlib.import_module(module), name)

    def describe(self) -> dict[str, Any]:
        """The scope as /api/meta lists it."""
        return {
            "id": self.id,
            "label": self.label,
            "summary": self.summary,
            "through": self.through,
            "transports": list(self.transports),
            "stores": list(self.stores),
            "rows": list(self.rows),
            "extensions": list(self.extensions),
            "artifactTypes": list(self.artifact_types),
            "limits": list(self.limits),
            "licence": self.licence,
            "extra": self.extra,
            "unavailable": self.unavailable(),
        }
