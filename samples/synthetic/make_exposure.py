#!/usr/bin/env python3
"""A compromised mailbox with a known answer: what the attacker read, sent, synchronised and had
forwarded, and the personal data planted in those messages.

    .venv/bin/python samples/synthetic/make_exposure.py [out_dir]

Writes UnifiedAuditLog.jsonl, MessageTrace.csv, alice.zip (her mailbox as .eml files in folders) and
answer.json. Record shapes are those the service writes (synchronised folders with the path "Not
Available" and only a name, items without a subject in MailItemsAccessed); every name, address and
number is invented, and the ones with check digits are worked out here or published examples.

contoso.example, October 2026 (UTC). The attacker is 203.0.113.50, with a session of their own, and
also replays Alice's session from that address:
  alice   05 08:00  Alice reads her mail from 198.51.100.7 (not the attacker's reads)
          05 09:00  attacker signs in; reads 6 messages, one of them since deleted from the mailbox,
                    and one item logged without an id
          05 09:20  the same address with Alice's own session id: 2 more messages
          05 09:30  Outlook synchronises the folder Finance (8 messages, 1 of them delivered later)
          05 09:40  sends 2 messages, moves 1 to Deleted Items
          05 09:50  inbox rule forwards messages with "invoice" to drop@mailbox.example;
                    the trace shows 3 delivered there and 1 refused; Alice removes the rule on the 6th
          05 10:30  Alice's own Outlook trips the throttle: reads are not recorded for 24 hours
  bob     05 11:00  attacker signs in; bob's reads are recorded before and after, none is the attacker's
  carol   05 11:10  attacker signs in; no access record exists for her mailbox
"""

from __future__ import annotations

import csv
import io
import json
import sys
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from typing import Any

T0 = datetime(2026, 10, 5, tzinfo=UTC)
ATTACKER_IP, OWNER_IP = "203.0.113.50", "198.51.100.7"
ATTACKER_SESSION, OWNER_SESSION = "5b7c0c5e-6a0e-4a52-9d5c-0a4a6ed3a001", "9f0de1b2-3c44-4a1b-8f77-3be1c5a7b002"
ALICE, BOB, CAROL = "alice@contoso.example", "bob@contoso.example", "carol@contoso.example"
DROP = "drop@mailbox.example"
_NS = uuid.UUID("1a0c39b1-57a4-4c39-8d9e-6d1f9e0f7a10")
OUTLOOK, OWA = "Client=MSExchangeRPC", "Client=OWA;Mozilla/5.0;"


def at(day: int, hour: float) -> datetime:
    return T0 + timedelta(days=day, hours=hour)


def nir(first13: str) -> str:
    return f"{first13} {97 - int(first13) % 97:02d}"


# (key, folder, when, sender, subject, body, attachments)
Mail = tuple[str, str, datetime, str, str, str, list[tuple[str, bytes]]]


def mails() -> list[Mail]:
    m: list[Mail] = [
        ("rib", "Inbox", at(-6, 9), "paul@fournisseur.example", "Nouveau RIB", "Voici notre IBAN : FR14 2004 1010 0505 0001 3M02 606", []),
        ("payslip", "Inbox", at(-5, 9), "rh@contoso.example", "Votre bulletin de paie", f"NIR {nir('1850578006084')}\nSalaire net : voir la piece jointe.", []),
        (
            "sick",
            "Inbox",
            at(-5, 10),
            "marc@contoso.example",
            "Absence",
            "Bonjour, je joins mon arrêt de travail.",
            [("arret.jpg", b"\xff\xd8\xff\xe0" + b"\0" * 64)],
        ),
        ("lunch", "Inbox", at(-4, 9), "marc@contoso.example", "Lunch?", "Friday at noon?", []),
        (
            "staff",
            "Inbox",
            at(-3, 9),
            "rh@contoso.example",
            "Liste du personnel",
            "Ci-joint.",
            [("staff.csv", f"nom;nir\nA;{nir('2900769123456')}\nB;{nir('1850578006084')}\n".encode())],
        ),
        ("phone", "Inbox", at(-3, 10), "lea@client.example", "Contact", "Mon numéro : 06 12 34 56 78", []),
        ("plan", "Inbox", at(-2, 9), "bob@contoso.example", "Q4 plan", "The plan is on the share.", []),
        ("draft", "Inbox", at(-1, 9), "bob@contoso.example", "Draft agenda", "See you Monday.", []),
        ("fraud1", "Sent Items", at(0, 9.67), ALICE, "RE: Nouveau RIB", "Please use DE89 3704 0044 0532 0130 00 from now on.", []),
    ]
    for i in range(8):
        body = "Card 4111 1111 1111 1111" if i == 0 else f"Invoice {i} attached."
        m.append((f"fin{i}", "Finance", at(-9 + i, 14) if i < 7 else at(2, 9), "billing@fournisseur.example", f"Invoice {i}", body, []))
    for i in range(3):
        m.append((f"inv{i}", "Inbox", at(0, 12 + i), "billing@fournisseur.example", f"Your invoice {100 + i}", "né le 12/05/1985" if i == 0 else "Thanks.", []))
    m.append(("news", "Inbox", at(0, 16), "news@letters.example", "Weekly letter", "Nothing personal.", []))
    m.append(("after", "Inbox", at(3, 9), "lea@client.example", "After the rule", "IBAN GB29 NWBK 6016 1331 9268 19", []))
    m += [
        (f"old{i}", "Archive", at(-30 - i, 9), "bob@contoso.example", f"Old note {i}", "Mot de passe : Azerty!2024" if i == 0 else "Old.", [])
        for i in range(12)
    ]
    return m


def mid(key: str) -> str:
    return f"<{key}.{uuid.uuid5(_NS, key).hex[:12]}@contoso.example>"


def eml(m: Mail) -> bytes:
    key, _folder, when, sender, subject, body, files = m
    e = EmailMessage()
    e["From"], e["To"] = sender, (ALICE if sender != ALICE else "paul@fournisseur.example")
    e["Subject"], e["Date"], e["Message-ID"] = subject, when.strftime("%a, %d %b %Y %H:%M:%S +0000"), mid(key)
    e.set_content(body)
    for name, data in files:
        main, sub = ("image", "jpeg") if name.endswith("jpg") else ("application", "octet-stream")
        e.add_attachment(data, maintype=main, subtype=sub, filename=name)
    if files:
        e.set_boundary(f"=={uuid.uuid5(_NS, 'b' + key).hex}==")
    return e.as_bytes()


def mailbox() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i, m in enumerate(mails()):
            info = zipfile.ZipInfo(f"alice/{m[1]}/{i:03d}.eml", (2026, 10, 7, 0, 0, 0))
            info.create_system = 3
            z.writestr(info, eml(m))
    return buf.getvalue()


def record(n: int, op: str, when: datetime, user: str, ip: str, session: str | None, **extra: Any) -> dict[str, Any]:
    r = {
        "CreationTime": when.strftime("%Y-%m-%dT%H:%M:%S"),
        "Id": str(uuid.uuid5(_NS, f"rec{n}")),
        "Operation": op,
        "RecordType": 50 if op == "MailItemsAccessed" else 2,
        "ResultStatus": "Succeeded",
        "UserType": 0,
        "Version": 1,
        "Workload": "Exchange",
        "UserId": user,
        "ClientIPAddress": ip,
        **({"SessionId": session} if session else {}),
    }
    return r | extra


def access(kind: str, throttled: bool = False) -> list[dict[str, str]]:
    return [{"Name": "MailAccessType", "Value": kind}, {"Name": "IsThrottled", "Value": str(throttled)}]


def bind(folder: str, keys: list[str], nameless: int = 0) -> dict[str, Any]:
    items: list[dict[str, Any]] = [{"InternetMessageId": mid(k), "SizeInBytes": 4096} for k in keys]
    items += [{"SizeInBytes": 512} for _ in range(nameless)]
    return {"OperationProperties": access("Bind"), "Folders": [{"Id": "LgAAAAD", "Path": f"\\{folder}", "FolderItems": items}], "OperationCount": len(items)}


def audit() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def add(op: str, when: datetime, user: str, ip: str, session: str | None, **extra: Any) -> None:
        extra.setdefault("MailboxOwnerUPN", user)
        out.append(record(len(out), op, when, user, ip, session, **extra))

    def sign_in(when: datetime, user: str) -> None:
        out.append(record(len(out), "UserLoggedIn", when, user, ATTACKER_IP, ATTACKER_SESSION, Workload="AzureActiveDirectory", RecordType=15))

    for user in (ALICE, BOB):
        for day in (-3, -2, 0, 1, 2):
            add(
                "MailItemsAccessed",
                at(day, 8),
                user,
                OWNER_IP,
                OWNER_SESSION,
                ClientInfoString=OUTLOOK,
                **bind("Inbox", ["plan", "draft"] if user == ALICE else ["bobs"]),
            )
    sign_in(at(0, 9), ALICE)
    add("MailItemsAccessed", at(0, 9.05), ALICE, ATTACKER_IP, ATTACKER_SESSION, ClientInfoString=OWA, **bind("Inbox", ["rib", "payslip", "sick"]))
    # the same message fetched again in another folder view is still one message
    add("MailItemsAccessed", at(0, 9.1), ALICE, ATTACKER_IP, ATTACKER_SESSION, ClientInfoString=OWA, **bind("Inbox", ["rib", "lunch", "gone"], nameless=1))
    add("MailItemsAccessed", at(0, 9.33), ALICE, ATTACKER_IP, OWNER_SESSION, ClientInfoString=OWA, **bind("Inbox", ["staff"]))
    add(
        "MailItemsAccessed",
        at(0, 9.5),
        ALICE,
        ATTACKER_IP,
        ATTACKER_SESSION,
        ClientInfoString=OUTLOOK,
        OperationProperties=access("Sync"),
        Item={"Id": "LgAAAAF", "ParentFolder": {"Id": "LgAAAAF", "Name": "Finance", "Path": "Not Available"}},
    )
    for key, subject in (("fraud1", "RE: Nouveau RIB"), ("fraud2", "Urgent payment")):
        add(
            "Send",
            at(0, 9.67),
            ALICE,
            ATTACKER_IP,
            ATTACKER_SESSION,
            ClientInfoString=OWA,
            Item={"InternetMessageId": mid(key), "Subject": subject, "ParentFolder": {"Path": "\\Drafts"}},
        )
    moved = [{"InternetMessageId": mid("phone"), "Subject": "Contact", "ParentFolder": {"Path": "\\Inbox"}}]
    add("MoveToDeletedItems", at(0, 9.7), ALICE, ATTACKER_IP, ATTACKER_SESSION, ClientInfoString=OWA, AffectedItems=moved, Folder={"Path": "\\Inbox"})
    rule = [{"Name": "Name", "Value": "."}, {"Name": "ForwardTo", "Value": DROP}, {"Name": "SubjectContainsWords", "Value": "invoice"}]
    add("New-InboxRule", at(0, 9.83), ALICE, ATTACKER_IP, ATTACKER_SESSION, Parameters=rule, ObjectId="contoso\\alice\\.")
    add(
        "MailItemsAccessed",
        at(0, 10.5),
        ALICE,
        OWNER_IP,
        OWNER_SESSION,
        ClientInfoString=OUTLOOK,
        **(bind("Archive", ["old1"]) | {"OperationProperties": access("Bind", True)}),
    )
    sign_in(at(0, 11), BOB)
    sign_in(at(0, 11.17), CAROL)
    add("Remove-InboxRule", at(1, 9), ALICE, OWNER_IP, OWNER_SESSION, Parameters=[{"Name": "Identity", "Value": "."}, {"Name": "Name", "Value": "."}])
    return sorted(out, key=lambda r: r["CreationTime"])


def trace() -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["Received", "SenderAddress", "RecipientAddress", "Subject", "Status", "FromIP", "ToIP", "Size", "MessageId", "MessageTraceId"])
    for i in range(3):
        when = at(0, 12 + i).strftime("%Y-%m-%dT%H:%M:%S")
        w.writerow(
            [
                when,
                "billing@fournisseur.example",
                ALICE,
                f"Your invoice {100 + i}",
                "Delivered",
                "192.0.2.4",
                "",
                5000,
                mid(f"inv{i}"),
                uuid.uuid5(_NS, f"t{i}"),
            ]
        )
        w.writerow(
            [
                when,
                "billing@fournisseur.example",
                DROP,
                f"Your invoice {100 + i}",
                "Delivered",
                "192.0.2.4",
                "192.0.2.9",
                5000,
                mid(f"inv{i}"),
                uuid.uuid5(_NS, f"t{i}"),
            ]
        )
    w.writerow([at(0, 17).strftime("%Y-%m-%dT%H:%M:%S"), "x@client.example", DROP, "invoice?", "Failed", "", "", 100, mid("refused"), uuid.uuid5(_NS, "t9")])
    return buf.getvalue()


def answer() -> dict[str, Any]:
    """What a correct reading gives, written down with the plan above and not worked out from the files."""
    return {
        "attacker": {"addresses": [ATTACKER_IP], "sessions": [ATTACKER_SESSION]},
        "owner": {"addresses": [OWNER_IP]},
        "alice": {
            "read": [mid(k) for k in ("rib", "payslip", "sick", "lunch", "gone", "staff")],
            "sent": [mid(k) for k in ("fraud1", "fraud2")],
            "forwarded": [mid(f"inv{i}") for i in range(3)],
            "synced": [mid(f"fin{i}") for i in range(7)],
            "handled": [mid("phone")],
            # delivered while the rule stood, without a trace of its being forwarded
            "in-forward-period": [mid(k) for k in ("inv0", "inv1", "inv2", "news")],
            "notHeld": [mid(k) for k in ("gone", "fraud2")],
            "never": [mid(k) for k in ("plan", "draft", "fin7", "after", "refused", *(f"old{i}" for i in range(12)))],
        },
        "answers": {ALICE: "read", BOB: "none-recorded", CAROL: "unknown"},
        # messages holding it among the established ones, among the possible ones, and distinct values (established, all)
        "personalData": {
            "bank": [2, 0, 2, 2],
            "national-id": [2, 0, 2, 2],
            "card": [0, 1, 0, 1],
            "birth-date": [1, 0, 1, 1],
            "phone": [0, 1, 0, 1],
            "health": [1, 0],
            "pay-tax": [1, 0],
        },
        "attachments": {"total": 2, "unread": 1},
    }


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "UnifiedAuditLog.jsonl").write_text("".join(json.dumps(r) + "\n" for r in audit()), encoding="utf-8")
    (out / "MessageTrace.csv").write_text(trace(), encoding="utf-8")
    (out / "alice.zip").write_bytes(mailbox())
    (out / "answer.json").write_text(json.dumps(answer(), indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "samples/synthetic/out/exposure"))
