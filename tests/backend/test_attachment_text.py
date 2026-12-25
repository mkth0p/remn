"""The text kept of a message's attachments, which the personal data count reads."""

from __future__ import annotations

import io
import json
import zipfile
from email.message import EmailMessage

import pytest

from services.analysis.attachments import text as T
from services.parsers.mail.common import ParseContext, RawAttachment, parse_message_bytes

W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'


def zipped(**parts: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in parts.items():
            z.writestr(name, body)
    return buf.getvalue()


def docx(*paragraphs: str) -> bytes:
    body = "".join(f"<w:p><w:r><w:t>{p[:4]}</w:t></w:r><w:r><w:t>{p[4:]}</w:t></w:r></w:p>" for p in paragraphs)
    return zipped(**{"[Content_Types].xml": "<Types/>", "word/document.xml": f"<w:document {W}><w:body>{body}</w:body></w:document>"})


def xlsx() -> bytes:
    return zipped(
        **{
            "xl/sharedStrings.xml": f"<sst {S}><si><t>IBAN</t></si><si><r><t>DE89 3704 </t></r><r><t>0044 0532 0130 00</t></r></si></sst>",
            "xl/worksheets/sheet1.xml": f'<worksheet {S}><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
            '<row><c><v>42</v></c><c t="inlineStr"><is><t>net</t></is></c></row></sheetData></worksheet>',
        }
    )


def pdf(line: str) -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({line}) Tj ET".encode()
    objects = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
        b"<</Length %d>>stream\n%s\nendstream" % (len(stream), stream),
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
    ]
    out, offsets = b"%PDF-1.4\n", []
    for i, o in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj%s endobj\n" % (i, o)
    xref = len(out)
    out += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + b"trailer<</Size 6/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % xref


@pytest.mark.parametrize(
    ("name", "data", "expected"),
    [
        ("letter.docx", docx("Bulletin de paie", "Net 2000"), "Bulletin de paie\nNet 2000\n"),
        ("accounts.xlsx", xlsx(), "IBAN\tDE89 3704 0044 0532 0130 00\t\n42\tnet\t\n"),
        ("slip.pdf", pdf("Payslip March"), "Payslip March\n"),
        ("list.csv", "nom;né le\nA;1".encode("cp1252"), "nom;né le\nA;1"),
        ("page.html", b"<p>caf&eacute;</p>", " café "),
    ],
)
def test_text_of_each_kind(name, data, expected):
    assert T.attachment_text(name, data) == (expected, False)


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("scan.jpg", b"\xff\xd8\xff\xe0" + b"\0" * 50),
        ("old.doc", b"\xd0\xcf\x11\xe0" * 9),
        ("broken.docx", b"PK\x03\x04junk"),
        ("blank.pdf", pdf(" ")),
        ("empty.txt", b""),
    ],
)
def test_a_file_without_readable_text_gives_none(name, data):
    assert T.attachment_text(name, data) is None


def test_a_long_text_is_cut_and_says_so():
    assert T.attachment_text("a.txt", b"x" * 50, limit=20) == ("x" * 20, True)
    text, cut = T.attachment_text("a.docx", docx("abcdefghij", "klmnop"), limit=12)
    assert cut and text.startswith("abcdefghij")


def test_an_entity_bomb_is_refused():
    bomb = '<!DOCTYPE a [<!ENTITY b "bbbbbbbb">]><w:document ' + W + "><w:p><w:t>&b;</w:t></w:p></w:document>"
    assert T.attachment_text("a.docx", zipped(**{"word/document.xml": bomb})) is None


def message() -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = "a@example.test", "b@example.test", "s", "<1@example.test>"
    m.set_content("see attached")
    m.add_attachment(docx("Bulletin de paie"), maintype="application", subtype="octet-stream", filename="paie.docx")
    m.add_attachment(b"\xff\xd8\xff\xe0" + b"\0" * 50, maintype="image", subtype="jpeg", filename="cni.jpg")
    return m.as_bytes()


def test_a_message_keeps_the_text_of_the_attachments_that_hold_some():
    row = parse_message_bytes(message(), ParseContext())
    assert json.loads(row["attachmentText"]) == [{"name": "paie.docx", "text": "Bulletin de paie\n"}]


def test_a_message_without_readable_attachments_has_no_such_field():
    assert "attachmentText" not in parse_message_bytes(message(), ParseContext(analyze_attachments=False))
    assert T.message_attachment_text([RawAttachment("logo.txt", b"x", inline=True), RawAttachment("big.txt", b"", unread="too large")]) is None
