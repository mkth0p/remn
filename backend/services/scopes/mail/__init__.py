"""Mail: single messages, mailbox files, and archives of them."""

from __future__ import annotations

from typing import Any

from services.scopes.base import ParseRequest, Recognised, Scope

EXTENSIONS = (".eml", ".msg", ".mbox", ".mbx", ".pst", ".ost")


def recognise(name: str, head: bytes, size: int) -> Recognised | None:
    from services.ingest.pipeline import detect_archive, detect_mail_format, looks_like_mail

    if detect_archive(name, head):
        return None
    named = name.lower().endswith(EXTENSIONS)
    if head.startswith(b"!BDN"):
        return Recognised("pst", 1.0)
    if looks_like_mail(head):
        return Recognised(detect_mail_format(name, head), 0.8)
    return Recognised(detect_mail_format(name, head), 0.5) if named else None


def options(request: ParseRequest) -> dict[str, Any]:
    return {"ctx": request.ctx}


SCOPE = Scope(
    id="mail",
    label="Mail",
    summary="Messages and mailboxes (.eml, .msg, .mbox, .pst, .ost)",
    recognise=recognise,
    work="services.ingest.isolation:_MailWork",
    rows=("mail",),
    extensions=EXTENSIONS,
    options=options,
    limits=("A mailbox export holds what was in the mailbox when it was exported: a message deleted before is not in it.",),
)
