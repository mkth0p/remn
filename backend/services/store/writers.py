"""Convert parser rows into store rows (events, mails, attachments, urls, bodies, IOCs) and write them in batches."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pyarrow as pa

from services.store.casestore import (
    ATTACHMENT_COLUMNS,
    EVENT_COLUMNS,
    MAIL_BOOL,
    MAIL_COLUMNS,
    MAIL_INT,
    MAIL_JSON,
    MAIL_LIST,
    URL_COLUMNS,
    CaseStore,
    as_bool,
    columns_table,
)
from services.store.iocs import IocBatch, event_iocs, mail_iocs

if TYPE_CHECKING:
    from services.ingest.blocks import Columns

EVENT_NAMES = [n for n, _ in EVENT_COLUMNS]
MAIL_NAMES = [n for n, _ in MAIL_COLUMNS]
ATT_NAMES = [n for n, _ in ATTACHMENT_COLUMNS]
URL_NAMES = [n for n, _ in URL_COLUMNS]
BATCH = 5000
# rows of the blocks of a long log written at once: a row group of the store, which DuckDB
# compresses and writes to the file as it comes instead of through its log
BLOCK_BATCH = 122_880
# distinct indicators gathered from blocks before they are written
IOC_BATCH = 50_000


def _int(v: Any) -> int | None:
    if v is None or v == "" or isinstance(v, bool):
        return None if v is None or v == "" else int(v)
    try:
        if isinstance(v, str) and v.lower().startswith("0x"):
            return int(v, 16)
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _json(v: Any) -> str | None:
    if v is None:
        return None
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"), default=str)


class EventWriter:
    def __init__(self, store: CaseStore, evidence_id: int, include_raw: bool = True, preserve_ids: bool = False, replaces: int | None = None) -> None:
        self.store = store
        self.evidence_id = evidence_id
        self.include_raw = include_raw
        self.preserve_ids = preserve_ids
        # a file read again is written beside the evidence it replaces, which is removed once the
        # read succeeds: the records of that evidence are not records the case keeps
        self.replaces = replaces
        self.batch: list[dict[str, Any]] = []
        self.iocs = IocBatch(evidence_id)
        self.count = 0
        # rows not written because the case already holds the same record (same recordKey)
        self.duplicates = 0
        # blocks of rows (services/ingest/blocks.py) not written yet, and the rows they hold
        self.tables: list[pa.Table] = []
        self.held = 0
        # rows with a record key keep their indicators until the batch knows it is writing them
        self.keyed: list[dict[str, Any]] = []

    def add(self, row: dict[str, Any]) -> None:
        # Keep the row sparse: the Arrow batch builder only materialises columns that are present.
        # Type coercion happens per column in the batch builder (with a per-value fallback).
        out = dict(row)
        data = out.get("data")
        if data is not None and not isinstance(data, str):
            out["data"] = _json(data)
        if not self.include_raw:
            out.pop("raw", None)
        for k in ("caseId", "type") if self.preserve_ids else ("id", "caseId", "type"):
            out.pop(k, None)
        if self.preserve_ids:
            out["id"] = preserved_id(self.store, "events", row.get("id"))
        out["evidenceId"] = self.evidence_id
        self.batch.append(out)
        if row.get("recordKey"):
            self.keyed.append(row)
        else:
            event_iocs(row, self.iocs)
        if len(self.batch) >= BATCH:
            self.flush()

    def add_block(self, block: Columns) -> None:
        """Rows that come by column, from a log decoded in blocks: written as add() writes the same rows."""
        if self.batch:
            self.flush()
        n = block.n
        start = self.store.reserve_ids("events", n)
        columns = {**block.columns, "id": list(range(start, start + n)), "evidenceId": [self.evidence_id] * n}
        if not self.include_raw:
            columns.pop("raw", None)
        self.tables.append(columns_table("events", n, columns))
        self.held += n
        for ioc in block.iocs:
            self.iocs.merge(ioc)
        if self.held >= BLOCK_BATCH:
            self._write_blocks()
        if len(self.iocs.map) >= IOC_BATCH:
            self._write_iocs()

    def _write_blocks(self) -> None:
        if self.tables:
            tables, self.tables, self.held = self.tables, [], 0
            self.count += self.store.insert_table("events", pa.concat_tables(tables))

    def _write_iocs(self) -> None:
        iocs = self.iocs.drain()
        if iocs:
            self.store.insert_rows("iocs", iocs)

    def flush(self) -> None:
        self._write_blocks()
        if self.keyed:
            have = self.store.existing_record_keys(list({r["recordKey"] for r in self.keyed}), other_than=self.replaces)
            if have:
                kept = [r for r in self.batch if r.get("recordKey") not in have]
                self.duplicates += len(self.batch) - len(kept)
                self.batch = kept
            for row in self.keyed:
                if row["recordKey"] not in have:
                    event_iocs(row, self.iocs)
            self.keyed = []
        if self.batch:
            if not self.preserve_ids:
                start = self.store.reserve_ids("events", len(self.batch))
                for i, r in enumerate(self.batch):
                    r["id"] = start + i
            self.store.insert_rows("events", self.batch)
            self.count += len(self.batch)
            self.batch = []
        self._write_iocs()


def preserved_id(store: CaseStore, table: str, value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value < 2**53:
        raise ValueError("Restored rows require a positive safe integer id")
    with store.lock:
        store._next[table] = max(store._next[table], value + 1)
    return value


class MailWriter:
    def __init__(self, store: CaseStore, evidence_id: int, keep_bodies: bool = True, preserve_ids: bool = False) -> None:
        self.store = store
        self.evidence_id = evidence_id
        self.keep_bodies = keep_bodies
        self.preserve_ids = preserve_ids
        self.mails: list[dict[str, Any]] = []
        self.bodies: list[dict[str, Any]] = []
        self.attachments: list[dict[str, Any]] = []
        self.urls: list[dict[str, Any]] = []
        self.iocs = IocBatch(evidence_id)
        self.count = 0

    def add(self, row: dict[str, Any]) -> None:
        mail_id = preserved_id(self.store, "mails", row.get("id")) if self.preserve_ids else self.store.reserve_ids("mails", 1)
        out: dict[str, Any] = {"id": mail_id, "evidenceId": self.evidence_id}
        auth = row.get("auth") or {}
        reply_to = row.get("replyTo") or []
        for name in MAIL_NAMES:
            if name in ("id", "evidenceId"):
                continue
            if name == "replyToAddr":
                out[name] = reply_to[0].get("addr") if reply_to else None
            elif name == "replyToDomain":
                out[name] = reply_to[0].get("domain") if reply_to else None
            elif name == "replyToList":
                out[name] = [x.get("addr") for x in reply_to if x.get("addr")]
            elif name in ("toList", "ccList", "bccList"):
                out[name] = [x.get("addr") for x in (row.get(name[:-4]) or []) if x.get("addr")]
            elif name == "senderAddr":
                out[name] = (row.get("sender") or {}).get("addr") if isinstance(row.get("sender"), dict) else None
            elif name in ("spf", "dkim", "dmarc", "compauth"):
                out[name] = auth.get(name)
            elif name == "reputationWorst":
                out[name] = (row.get("reputation") or {}).get("worst")
            elif name == "reputationOriginIp":
                out[name] = ((row.get("reputation") or {}).get("originIp") or {}).get("verdict")
            elif name in MAIL_JSON:
                out[name] = _json(row.get(name))
            elif name in MAIL_LIST:
                v = row.get(name)
                out[name] = [str(x) for x in v] if isinstance(v, list) else []
            elif name in MAIL_INT:
                out[name] = _int(row.get(name))
            elif name in MAIL_BOOL:
                out[name] = as_bool(row.get(name))
            else:
                v = row.get(name)
                out[name] = v if (v is None or isinstance(v, str)) else str(v)
        self.mails.append(out)
        if self.keep_bodies:
            self.bodies.append(
                {
                    "mailId": mail_id,
                    "bodyText": row.get("bodyText"),
                    "bodyHtml": row.get("bodyHtml"),
                    "headersText": row.get("headersText"),
                    "visibleText": row.get("visibleText"),
                    "attachmentText": row.get("attachmentText"),
                }
            )
        for a in row.get("attachments") or []:
            self.attachments.append(
                {
                    "id": 0,
                    "mailId": mail_id,
                    "evidenceId": self.evidence_id,
                    "name": a.get("name"),
                    "ext": a.get("ext"),
                    "realExt": a.get("realExt"),
                    "realMime": a.get("realMime"),
                    "size": _int(a.get("size")),
                    "sha256": a.get("sha256"),
                    "md5": a.get("md5"),
                    "risk": _int(a.get("risk")),
                    "flags": list(a.get("flags") or []),
                    "category": a.get("category"),
                    "inline": bool(a.get("inline")),
                    "details": _json(a.get("details")),
                    "date": _int(row.get("date")),
                    "fromAddr": row.get("fromAddr"),
                    "mailSubject": row.get("subject"),
                }
            )
        for u in row.get("urls") or []:
            self.urls.append(
                {
                    "id": 0,
                    "mailId": mail_id,
                    "evidenceId": self.evidence_id,
                    "url": u.get("url"),
                    "normalized": u.get("normalized"),
                    "defanged": u.get("defanged"),
                    "host": u.get("host"),
                    "domain": u.get("domain"),
                    "scheme": u.get("scheme"),
                    "flags": list(u.get("flags") or []),
                    "text": u.get("text"),
                    "source": u.get("source"),
                    "date": _int(row.get("date")),
                }
            )
        mail_iocs(row, self.iocs)
        if len(self.mails) >= 500:
            self.flush()

    def flush(self) -> None:
        if self.mails:
            self.store.insert_rows("mails", self.mails)
            self.count += len(self.mails)
            self.mails = []
        if self.bodies:
            self.store.insert_rows("mail_bodies", self.bodies)
            self.bodies = []
        if self.attachments:
            start = self.store.reserve_ids("attachments", len(self.attachments))
            for i, r in enumerate(self.attachments):
                r["id"] = start + i
            self.store.insert_rows("attachments", self.attachments)
            self.attachments = []
        if self.urls:
            start = self.store.reserve_ids("urls", len(self.urls))
            for i, r in enumerate(self.urls):
                r["id"] = start + i
            self.store.insert_rows("urls", self.urls)
            self.urls = []
        iocs = self.iocs.drain()
        if iocs:
            self.store.insert_rows("iocs", iocs)
