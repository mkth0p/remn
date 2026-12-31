"""Windows event logs: .evtx files, and event records exported as XML."""

from __future__ import annotations

from typing import Any

from services.scopes.base import ParseRequest, Recognised, Scope


def recognise(name: str, head: bytes, size: int) -> Recognised | None:
    from services.parsers import evtx_parser

    if head.startswith(b"ElfFile\x00"):
        return Recognised("evtx", 1.0)
    if evtx_parser.looks_like_event_xml(head):
        return Recognised(evtx_parser.XML_FORMAT, 0.9)
    return Recognised("evtx", 0.3) if name.lower().endswith(".evtx") else None


def options(request: ParseRequest) -> dict[str, Any]:
    from services.analysis import hayabusa

    return {"include_raw": request.include_raw, "engines": hayabusa.available(), "dates": request.dates}


SCOPE = Scope(
    id="evtx",
    label="Event logs",
    summary="Windows event logs (.evtx) and event records exported as XML",
    recognise=recognise,
    work="services.ingest.isolation:_EvtxWork",
    extensions=(".evtx",),
    options=options,
    limits=("An event log holds only what the audit policy of its machine recorded, for as long as the log kept it.",),
)
