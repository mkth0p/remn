"""Microsoft 365 and Entra exports: the audit log, sign-ins, message trace. They are read by the
package reader, which recognises each file by its content."""

from __future__ import annotations

from services.scopes.base import Recognised, Scope


def recognise(name: str, head: bytes, size: int) -> Recognised | None:
    from services.parsers import m365

    fmt = m365.detect_format(name, head)
    return Recognised(fmt, 0.9) if fmt else None


SCOPE = Scope(
    id="m365",
    label="Microsoft 365 exports",
    summary="Unified audit log, Entra sign-in and audit exports (.csv, .json)",
    recognise=recognise,
    through="package",
    extensions=(".csv", ".json", ".jsonl", ".ndjson"),
    limits=("The audit log holds what the tenant's licence and retention kept: a sign-in or a mail read older than that is not in it.",),
)
