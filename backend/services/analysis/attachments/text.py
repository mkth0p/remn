"""The text of an attachment, kept beside the message's body so that a count of what a message
exposed can read the payslip and not only the "please find attached" (frontend/src/data/exposure).

Reads what holds text as text: PDF, Office Open XML and OpenDocument, plain text, CSV and HTML. An
image or a scanned page holds none, a legacy .doc or .xls and an encrypted file are not read: the
attachment then has no text here, and the count says how many had none.
"""

from __future__ import annotations

import html
import io
import json
import logging
import re
import time
import zipfile
from typing import Any
from xml.etree.ElementTree import Element

from defusedxml.ElementTree import iterparse

log = logging.getLogger(__name__)

MAX_INPUT = 25 * 1024 * 1024
# characters kept of one attachment, and of all those of one message
MAX_CHARS = 200_000
MAX_MESSAGE_CHARS = 1_000_000
MAX_PDF_PAGES = 40
# seconds one PDF may take: past it, the pages read so far are kept and the text is marked cut
MAX_PDF_S = 5.0
# what one member of a document may unpack to
MAX_PART = 40 * 1024 * 1024

_WORD = re.compile(r"^word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$")
_SLIDE = re.compile(r"^ppt/(?:slides/slide|notesSlides/notesSlide)\d+\.xml$")
_SHEET = re.compile(r"^xl/worksheets/sheet\d+\.xml$")
_TEXT_EXT = frozenset({"txt", "csv", "tsv", "log", "md", "ics", "vcf", "json", "xml"})
_HTML_EXT = frozenset({"html", "htm", "xhtml"})


class _Text:
    """Text gathered up to a limit; full once it is reached."""

    def __init__(self, limit: int) -> None:
        self.parts: list[str] = []
        self.left = limit
        self.cut = False

    def add(self, s: str) -> bool:
        if len(s) > self.left:
            self.cut = True
            s = s[: self.left]
        self.parts.append(s)
        self.left -= len(s)
        return not self.cut


def _local(e: Element) -> str:
    return str(e.tag).rsplit("}", 1)[-1]


def _part(z: zipfile.ZipFile, name: str, out: _Text) -> io.BytesIO | None:
    with z.open(name) as f:
        data = f.read(MAX_PART + 1)
    if len(data) > MAX_PART:
        out.cut = True
        return None
    return io.BytesIO(data)


def _paragraphs(part: io.BytesIO, out: _Text) -> None:
    """The text runs of a Word part or a slide, one line a paragraph."""
    for _event, e in iterparse(part, events=("end",)):
        tag = _local(e)
        if tag == "t" and e.text:
            if not out.add(e.text):
                return
        elif tag == "tab":
            out.add("\t")
        elif tag in ("p", "br", "tr"):
            out.add("\n")
            e.clear()


def _workbook(z: zipfile.ZipFile, names: list[str], out: _Text) -> None:
    """The cells of every sheet, tab between cells and one line a row."""
    shared: list[str] = []
    if "xl/sharedStrings.xml" in names:
        part = _part(z, "xl/sharedStrings.xml", out)
        for _event, e in iterparse(part, events=("end",)) if part else ():
            if _local(e) == "si":
                shared.append("".join(t.text or "" for t in e.iter() if _local(t) == "t"))
                e.clear()
    for name in sorted(n for n in names if _SHEET.match(n)):
        part = _part(z, name, out)
        for _event, e in iterparse(part, events=("end",)) if part else ():
            tag = _local(e)
            if tag == "c":
                value = next((c.text or "" for c in e if _local(c) == "v"), "")
                kind = e.get("t")
                if kind == "s" and value.isdigit() and int(value) < len(shared):
                    value = shared[int(value)]
                elif kind == "inlineStr":
                    value = "".join(t.text or "" for t in e.iter() if _local(t) == "t")
                if value and not out.add(value + "\t"):
                    return
            elif tag == "row":
                out.add("\n")
                e.clear()


def _document(data: bytes, out: _Text) -> bool:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        if any(_SHEET.match(n) for n in names):
            _workbook(z, names, out)
            return True
        parts = sorted(n for n in names if _WORD.match(n) or _SLIDE.match(n))
        for name in parts:
            part = _part(z, name, out)
            if part:
                _paragraphs(part, out)
        if parts:
            return True
        if "content.xml" in names and "mimetype" in names:  # OpenDocument
            part = _part(z, "content.xml", out)
            for _event, e in iterparse(part, events=("end",)) if part else ():
                if _local(e) in ("p", "h"):
                    if not out.add("".join(e.itertext()) + "\t"):
                        break
                elif _local(e) == "table-row":
                    out.add("\n")
                    e.clear()
            return True
    return False


def _pdf(data: bytes, out: _Text) -> bool:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        return False
    started = time.monotonic()
    for i, page in enumerate(reader.pages):
        if i >= MAX_PDF_PAGES or time.monotonic() - started > MAX_PDF_S:
            out.cut = True
            break
        if not out.add((page.extract_text() or "") + "\n"):
            break
    return True


def _decoded(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


# a tag never holds "<": the search stays linear on a run of "<"
_TAG = re.compile(r"<[^<>]*>")


def attachment_text(name: str, data: bytes, real_ext: str = "", limit: int = MAX_CHARS) -> tuple[str, bool] | None:
    """(text, whether it was cut), or None when the file is of a kind not read or holds no text."""
    if not data or len(data) > MAX_INPUT or limit <= 0:
        return None
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    out = _Text(limit)
    try:
        if data[:5] == b"%PDF-" or real_ext == "pdf":
            known = _pdf(data, out)
        elif data[:2] == b"PK":
            known = _document(data, out)
        elif real_ext in _HTML_EXT or ext in _HTML_EXT:
            out.add(html.unescape(_TAG.sub(" ", _decoded(data[: limit * 8]))))
            out.cut = out.cut or len(data) > limit * 8
            known = True
        elif (real_ext in _TEXT_EXT or ext in _TEXT_EXT) and (data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" not in data[:4096]):
            out.add(_decoded(data[: limit * 4]))
            out.cut = out.cut or len(data) > limit * 4
            known = True
        else:
            known = False
    except Exception as exc:  # noqa: BLE001 - a damaged file has no text to give, whatever it raised
        log.debug("no text read from an attachment: %s", exc)
        known = bool(out.parts)
        out.cut = True
    text = "".join(out.parts).replace("\0", "")
    return (text, out.cut) if known and text.strip() else None


def message_attachment_text(attachments: list[Any]) -> str | None:
    """The text of a message's attachments as JSON, [{"name", "text", "cut"?}], or None when none
    holds any. Inline parts (a signature's logo) are left out, as they are from the count."""
    found: list[dict[str, Any]] = []
    left = MAX_MESSAGE_CHARS
    for a in attachments:
        if a.inline or a.unread:
            continue
        got = attachment_text(a.name or "", a.data or b"", limit=min(MAX_CHARS, left))
        if got:
            found.append({"name": (a.name or "(unnamed)")[:300], "text": got[0], **({"cut": True} if got[1] else {})})
            left -= len(got[0])
    return json.dumps(found, ensure_ascii=False) if found else None
