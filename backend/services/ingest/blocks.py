"""One event log decoded on several processors, its rows handed on in blocks of columns.

An .evtx file is a header and a run of 64 KiB chunks, each complete in itself: its strings and
templates are its own. A long log is therefore read as segments of chunks by worker processes,
which the parse process starts and which inherit everything that confines it (its account, its
limits, its want of a network). What depends on the file's order is not left to them: the record
numbering, and what a process's own creation tells of its children (evtx_parser.Lineage), are
worked out here, in the file's order, from the few fields each needs. The rows and the statistics
are those iter_events gives.

A block holds its rows by column. Reading and writing 250 columns of 5,000 rows is then a few
hundred list operations rather than a million dictionary ones, which is what the server that
receives them would otherwise spend its time on. It crosses as JSON, like everything a parse
process sends.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import queue
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from typing import Any

from services.common import json_default
from services.parsers import evtx_parser

# a log shorter than this is read by the parse process alone: starting the workers takes longer
MIN_BYTES = 32 * 1024**2
FILE_HEADER = 4096
# the chunks of one segment: some thousands of records
SEGMENT_CHUNKS = 128
# the most rows, and about the most text, of one block
BLOCK_ROWS = 5_000
BLOCK_BYTES = 8 * 1024**2
# a column filled on fewer than this part of the rows says which rows it is filled on
SPARSE = 0.5
# segments a worker is given ahead of the one being read, and blocks it may finish ahead
AHEAD = 2
BLOCKS_AHEAD = 4
# the memory a worker may take whatever the parse's own limit is divided into
WORKER_MIN_BYTES = 512 * 1024**2
WORKER_ENTRY = "services.ingest.blocks:worker_main"


def dumps(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, default=json_default, separators=(",", ":")).encode("ascii")


class BlockError(ValueError):
    """A block that is not what a worker writes."""


# ---------------------------------------------------------------------------
# a block
# ---------------------------------------------------------------------------
def pack(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Rows as columns: {name: [value per row]}, or {name: {"i": rows, "v": values}} for a column few rows fill."""
    n = len(rows)
    filled: dict[str, int] = {}
    for row in rows:
        for name, value in row.items():
            if value is not None:
                filled[name] = filled.get(name, 0) + 1
    out: dict[str, Any] = {}
    for name, count in filled.items():
        if count >= n * SPARSE:
            out[name] = [row.get(name) for row in rows]
        else:
            at = [i for i, row in enumerate(rows) if row.get(name) is not None]
            out[name] = {"i": at, "v": [rows[i][name] for i in at]}
    return out


@dataclasses.dataclass
class Block:
    """Rows of one event log, by column. `raw` is the columns as the worker wrote them, not decoded
    here; `patch` is what the lineage filled in, by field and row; `set` is what every row says and
    `fill` what a row says when it says nothing itself; `start` numbers the rows for sourceIndex."""

    n: int
    raw: bytes
    patch: dict[str, dict[str, Any]] = dataclasses.field(default_factory=dict)
    set: dict[str, Any] = dataclasses.field(default_factory=dict)
    fill: dict[str, Any] = dataclasses.field(default_factory=dict)
    start: int | None = None
    first_ts: int | None = None
    last_ts: int | None = None

    def encode(self) -> bytes:
        head = dumps({"t": "block", "n": self.n, "patch": self.patch, "set": self.set, "fill": self.fill, "start": self.start})
        return head[:-1] + b',"block":' + self.raw + b"}"


@dataclasses.dataclass
class Columns:
    """A block as the server reads it: a list of `n` values for each column that holds any, and the
    indicators its rows name."""

    n: int
    columns: dict[str, list[Any]]
    iocs: list[dict[str, Any]]


def _count(value: Any, most: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= most


def read_block(message: dict[str, Any]) -> Columns:
    """The block a parse process sent, checked: whoever wrote the evidence may have written this too.
    The values are left to the store, which coerces each to its column's type as it does for a row."""
    n, body = message.get("n"), message.get("block")
    if not _count(n, 10 * BLOCK_ROWS) or not isinstance(body, dict) or not isinstance(body.get("cols"), dict):
        raise BlockError("not a block")
    assert isinstance(n, int)
    columns: dict[str, list[Any]] = {}
    for name, col in body["cols"].items():
        if isinstance(col, dict):
            at, values = col.get("i"), col.get("v")
            if not isinstance(at, list) or not isinstance(values, list) or len(at) != len(values):
                raise BlockError("not a column")
            full: list[Any] = [None] * n
            for i, value in zip(at, values, strict=True):
                if not _count(i, n - 1):
                    raise BlockError("not a row")
                full[i] = value
            col = full
        if not isinstance(col, list) or len(col) != n:
            raise BlockError("not a column")
        columns[name] = col
    for name, values in _mapping(message.get("patch")).items():
        into, _, key = name.partition(".")
        column = columns.setdefault(into, [None] * n)
        for row, value in _mapping(values).items():
            i = int(row) if row.isascii() and row.isdigit() and len(row) < 10 else n
            if i >= n:
                raise BlockError("not a row")
            if key:
                # a field of data, which the rows carry as JSON text
                held = json.loads(column[i]) if isinstance(column[i], str) else {}
                value = json.dumps({**_mapping(held), key: value}, ensure_ascii=False, separators=(",", ":"))
            column[i] = value
    for name, value in _mapping(message.get("fill")).items():
        columns[name] = [v or value for v in columns.get(name) or [None] * n]
    for name, value in _mapping(message.get("set")).items():
        columns[name] = [value] * n
    start = message.get("start")
    if _count(start, 2**53):
        columns["sourceIndex"] = list(range(start, start + n))  # type: ignore[operator]
    iocs = body.get("iocs")
    if not isinstance(iocs, list) or not all(isinstance(x, dict) for x in iocs):
        raise BlockError("not a list of indicators")
    return Columns(n, columns, iocs)


def _mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise BlockError("not a mapping")
    return value


# ---------------------------------------------------------------------------
# the worker
# ---------------------------------------------------------------------------
class _Batch:
    """The rows of a segment gathered for one block, with what the parse process needs of them."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.size = 0
        # record id and write time of every record, those that could not be read included
        self.ids: list[Any] = []
        self.written: list[int | None] = []
        self.marks: list[dict[str, Any]] = []
        self.lineage: list[list[Any]] = []

    def add(self, record_id: Any, written: int | None, row: dict[str, Any] | None) -> None:
        self.ids.append(record_id)
        self.written.append(written)
        if row is None:
            return
        if row.get("eventId") in evtx_parser.FileSequence.MARK_EVENT_IDS:
            data = row.get("data") or {}
            mark = {k: row.get(k) for k in ("eventId", "provider", "computer", "ts", "previousTime", "newTime")}
            self.marks.append({**mark, "data": {k: data.get(k) for k in ("OldTime", "NewTime")}})
        if part := evtx_parser.Lineage.part(row):
            self.lineage.append([len(self.rows), part])
        self.size += len(row.get("raw") or "") + 1_000
        self.rows.append(row)

    def full(self) -> bool:
        return len(self.ids) >= BLOCK_ROWS or self.size >= BLOCK_BYTES

    def send(self, out: Any, errors: int) -> None:
        from services.store.iocs import IocBatch, event_iocs

        stats, iocs = evtx_parser.Stats(), IocBatch(0)
        for row in self.rows:
            stats.add(row)
            event_iocs(row, iocs)
            if not isinstance(row["data"], str):
                row["data"] = json.dumps(row["data"], ensure_ascii=False, separators=(",", ":"), default=str)
        counters = {name: list(getattr(stats, name).items()) for name in COUNTERS}
        head = {
            "n": len(self.rows), "ids": self.ids, "written": self.written, "marks": self.marks, "lineage": self.lineage,
            "first": stats.first_ts, "last": stats.last_ts, "counters": counters, "errors": errors,
        }  # fmt: skip
        out.write(dumps(head) + b"\n" + dumps({"cols": pack(self.rows), "iocs": iocs.drain()}) + b"\n")
        out.flush()


COUNTERS = ("event_ids", "channels", "providers", "computers", "levels")


def _decode_segment(task: dict[str, Any], out: Any) -> None:
    with open(task["path"], "rb") as fh:
        header = bytearray(fh.read(FILE_HEADER))
        fh.seek(FILE_HEADER + task["first"] * evtx_parser.EVTX_CHUNK)
        chunks = fh.read(task["chunks"] * evtx_parser.EVTX_CHUNK)
    # every read and every copy of the segment is bounded by its size; the records come in its order
    stats = evtx_parser.Stats()
    batch = _Batch()
    for record in evtx_parser.decode_records(io.BytesIO(bytes(header) + chunks), bool(task["include_raw"]), stats, 1):
        batch.add(*record)
        if batch.full():
            batch.send(out, stats.errors)
            stats.errors = 0
            batch = _Batch()
    if batch.ids or stats.errors:
        batch.send(out, stats.errors)


def worker_main() -> None:
    """A decoder: one segment a line on standard input, its blocks and then its end on standard output."""
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    if os.name == "nt":
        import msvcrt

        msvcrt.setmode(out.fileno(), os.O_BINARY)
    limits = json.loads(sys.stdin.buffer.readline())
    if limits.get("memory") and sys.platform.startswith("linux"):
        import resource

        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_DATA, (limits["memory"], limits["memory"]))
    for line in sys.stdin.buffer:
        end: dict[str, Any] = {"end": True}
        try:
            _decode_segment(json.loads(line), out)
        except MemoryError:
            end["failure"] = {"type": "MemoryError", "message": ""}
        except Exception as exc:  # noqa: BLE001
            end["failure"] = {"type": type(exc).__name__, "message": str(exc)[:500]}
        out.write(dumps(end) + b"\n")
        out.flush()
    # what the parsers and the decoder hold is the system's to release
    os._exit(0)


# ---------------------------------------------------------------------------
# the parse process
# ---------------------------------------------------------------------------
class _Worker:
    """One decoder process and the lines it writes, read on a thread of its own."""

    def __init__(self, command: list[str], memory: int) -> None:
        kwargs: dict[str, Any] = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kwargs)
        self.lines: queue.Queue[tuple[bytes, bytes] | None] = queue.Queue(BLOCKS_AHEAD)
        self.closed = threading.Event()
        self.give({"memory": memory})
        threading.Thread(target=self._read, name="remn-decode-reader", daemon=True).start()

    def give(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        # a worker that has gone is noticed when its blocks are read
        with contextlib.suppress(OSError, ValueError):
            self.proc.stdin.write(dumps(message) + b"\n")
            self.proc.stdin.flush()

    def _put(self, item: tuple[bytes, bytes] | None) -> None:
        while not self.closed.is_set():
            with contextlib.suppress(queue.Full):
                self.lines.put(item, timeout=0.2)
                return

    def _read(self) -> None:
        assert self.proc.stdout is not None
        with contextlib.suppress(OSError, ValueError):
            while head := self.proc.stdout.readline():
                body = b"" if head.startswith(b'{"end"') else self.proc.stdout.readline()
                self._put((head, body))
        self._put(None)

    def close(self) -> None:
        self.closed.set()
        with contextlib.suppress(OSError):
            self.proc.kill()
        self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout):
            with contextlib.suppress(OSError, ValueError):
                if stream is not None:
                    stream.close()


class Decoder:
    """The decoder processes of one parse, started for its first long log and kept for the next.

    `command` starts one; `stop` is asked while a block is awaited, and says whether the parse is to
    end there (its deadline, a request of the server): the blocks then end, and `stopped` says so."""

    def __init__(self, workers: int, command: list[str], memory: int = 0, stop: Callable[[], bool] | None = None) -> None:
        self.count = workers
        self.stopped = False
        self._command = command
        self._memory = max(WORKER_MIN_BYTES, memory // max(1, workers)) if memory else 0
        self._stop = stop
        self._workers: list[_Worker] = []

    def takes(self, path: str | None) -> bool:
        """Whether a log is worth several processes: it is a file, long enough, and there are some."""
        try:
            return self.count > 1 and path is not None and os.path.getsize(path) >= MIN_BYTES
        except OSError:
            return False

    def close(self) -> None:
        workers, self._workers = self._workers, []
        for worker in workers:
            worker.close()

    def _next(self, worker: _Worker) -> tuple[bytes, bytes] | None:
        while True:
            if self._stop is not None and self._stop():
                self.stopped = True
                return None
            try:
                item = worker.lines.get(timeout=0.25)
            except queue.Empty:
                continue
            if item is None:
                code = worker.proc.wait()
                raise ValueError(f"the decoder ended unexpectedly (exit status {code}); records after that point were not read")
            return item

    def blocks(self, path: str, include_raw: bool, stats: evtx_parser.Stats, source_file: str) -> Iterator[Block]:
        """What iter_events yields for a log, in blocks, with the same statistics."""
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            if fh.read(8) != b"ElfFile\x00":
                raise ValueError("not an EVTX file: its header is missing")
        chunks = max(1, -(-(size - FILE_HEADER) // evtx_parser.EVTX_CHUNK))
        segments = [{"path": path, "first": i, "chunks": SEGMENT_CHUNKS, "include_raw": include_raw} for i in range(0, chunks, SEGMENT_CHUNKS)]
        if not self._workers:
            self._workers = [_Worker(self._command, self._memory) for _ in range(self.count)]
        workers = self._workers
        seq = stats.begin_file(source_file)
        lineage = evtx_parser.Lineage()

        def checksums() -> None:
            seq.checksums = evtx_parser.chunk_checksums(path)

        # reads the file through once more, which takes a processor no Python code holds
        checking = threading.Thread(target=checksums, name="remn-checksums", daemon=True)
        checking.start()
        done = False
        try:
            ahead = AHEAD * len(workers)
            for i, segment in enumerate(segments[:ahead]):
                workers[i % len(workers)].give(segment)
            for i in range(len(segments)):
                worker = workers[i % len(workers)]
                while True:
                    item = self._next(worker)
                    if item is None:
                        return
                    head = json.loads(item[0])
                    if head.get("end"):
                        break
                    if block := self._take(head, item[1], stats, seq, lineage):
                        yield block
                if failure := head.get("failure"):
                    # as when the log is read in one go: what comes after the failure is not read
                    raise MemoryError if failure["type"] == "MemoryError" else ValueError(failure["message"] or failure["type"])
                if i + ahead < len(segments):
                    worker.give(segments[i + ahead])
            checking.join()
            done = True
        finally:
            if not done:
                # the workers still hold segments of this log
                self.close()

    @staticmethod
    def _take(head: dict[str, Any], raw: bytes, stats: evtx_parser.Stats, seq: evtx_parser.FileSequence, lineage: evtx_parser.Lineage) -> Block | None:
        """Account for a block in the file's order and give it what the lineage fills in."""
        stats.errors += head["errors"]
        n = head["n"]
        stats.count += n
        counters = {name: {(k if name != "event_ids" else int(k)): c for k, c in head["counters"][name]} for name in COUNTERS}
        for name, counts in counters.items():
            getattr(stats, name).update(counts)
        seq.channels.update(counters["channels"])
        seq.computers.update(counters["computers"])
        for held in (stats, seq):
            if head["first"] is not None:
                held.first_ts = head["first"] if held.first_ts is None else min(held.first_ts, head["first"])
                held.last_ts = head["last"] if held.last_ts is None else max(held.last_ts, head["last"])
        for mark in head["marks"]:
            seq.mark(mark)
        for record_id, written in zip(head["ids"], head["written"], strict=True):
            seq.number(record_id, written)
        patch: dict[str, dict[str, Any]] = {}
        for row, part in head["lineage"]:
            for name, value in lineage.filled(part).items():
                patch.setdefault(name, {})[str(row)] = value
        return Block(n, raw.rstrip(b"\n"), patch, first_ts=head["first"], last_ts=head["last"]) if n else None


def worker_command(boot: str, backend: str) -> list[str]:
    return [sys.executable, "-I", "-X", "utf8", "-c", boot, WORKER_ENTRY, backend]


def cores() -> int:
    """The processors this process may use."""
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 1


def default_workers() -> int:
    """As many decoders as processors but one, which the server writes the rows with; eight at most."""
    return max(1, min(8, cores() - 1))
