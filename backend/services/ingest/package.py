"""Mixed investigation packages, with a bounded member inventory and explicit coverage."""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import os
import re
import shutil
import tempfile
import time
import zipfile
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any

from forensic.build import VERSION
from services.analysis import hayabusa
from services.analysis.attachments.magic import DANGEROUS_EXT, extension_of
from services.ingest import answers, staging
from services.ingest.blocks import Block, Decoder
from services.ingest.pipeline import (
    REST_OF_ARCHIVE,
    SNIFF_BYTES,
    EvtxSource,
    Expansion,
    ExpansionLimit,
    MailSource,
    Member,
    detect_archive,
    error_text,
    lone_gzip,
    looks_like_mail,
    open_tar,
)
from services.ingest.reconcile import reconcile
from services.ingest.staging import MEMBER_MAX, size_text
from services.parsers import collection, evtx_parser, images, m365, native, systeminfo, triage, weblog
from services.parsers.mail.common import ParseContext

MAX_FILES = 20_000
# Expectations harvested from collection-summary rows. Capped where they are appended, not only
# where they are read: an uncapped list is both unbounded memory and the driver of the
# reconciliation cost, and a summary CSV naming them is attacker-controlled.
MAX_EXPECTATIONS = 10_000
# a manifest that lists every file of a collection with its digest: some 200 bytes a file
MAX_MANIFEST_BYTES = 4 * 1024**2
# the hosts of a fleet, one collection script's package each, zipped together
MAX_ANSWERS = 2_000
# Registry hives and prefetch files are decoded by a worker process bounded to 512 MiB, 64 MiB of
# output and 30 seconds. Nothing bounded HOW MANY, so a package of twenty thousand hives was twenty
# thousand subprocesses on one request. What the first version of that cap got wrong was the size
# of a real collection: prefetch files come in the hundreds, one interpreter start each, and a
# genuine 354-file collection spent its whole allowance on process startup and reported two thirds
# of its prefetch as unsupported. Prefetch is now decoded in groups, which costs one startup per
# sixty-four artifacts, so the allowance can be what a large collection actually needs.
MAX_NATIVE_DECODES = 5_000
MAX_NATIVE_SECONDS = 300.0
# Held-back artifacts wait on disk in the staging area, which on a public instance is RAM. This
# is a ceiling on what one REQUEST holds at once, tracked in the shared budget: when it lived on
# the instance, each nesting level got its own allowance and four levels held four times as much
# as the tmpfs was sized for.
MAX_DEFERRED_BYTES = 256 * 1024**2
# A genuine Defender support cab expands about ten to one. Many CFFILE entries can point at the
# same folder data, so the expanded total counts bytes written rather than bytes allocated, and
# without a ratio a few kilobytes of cabinet can manufacture the whole ceiling.
MAX_CAB_RATIO = 200
ENCODING_LABEL = {
    "utf-16": "UTF-16",
    "utf-16-le": "UTF-16LE, which the file does not declare",
    "utf-16-be": "UTF-16BE, which the file does not declare",
    "cp1252": "Windows-1252",
}
BUDGET_SPENT = f"native decoding budget for this package is spent ({MAX_NATIVE_DECODES} artifacts or {MAX_NATIVE_SECONDS:g}s); inventoried and hashed only"
# the largest member, and the most a package may read out of its archives in all. What one member
# may take is also at most half what the staging area may hold, and what a package holds there at
# once (the member being read at each nesting level, an expanded 7z, a decoded cabinet, the
# artifacts held back for group decoding) at most what the area had free when the parse began:
# the fixed figures alone let one upload expand past a staging area of 4 GiB, or 1 GiB of RAM.
MAX_MEMBER = MEMBER_MAX
MAX_TOTAL = 256 * 1024**3
# what any package may read in all, whatever the staging area's size; past it the total follows
# the area, so that a small instance is not made to read what it could never hold
MIN_TOTAL = 16 * 1024**3
MAX_STRUCTURED = 64 * 1024**2
# how long the listing of one small disk image may take, and the most files copied out of it to read
MAX_IMAGE_SECONDS = 120.0
MAX_IMAGE_COPIES = 5_000
# the files of an image looked into as an attachment would be (macros, scripts, YARA)
MAX_IMAGE_LOOKS = 40


def request_budget(claim: bool = False) -> dict[str, Any]:
    """The allowances one package request shares across its nesting levels, sized from the staging
    area when the request begins. Computed by the server, which sees the whole staging area, and
    handed to the parse wherever it runs. With `claim` the room it may hold is set aside for it
    (staging.parse_room) until staging.release(budget["claim"]), which the server's entry points do."""
    capacity, _ = staging.capacity()
    room, token = staging.parse_room(claim)
    return {
        "bytes": 0,
        "files": 0,
        "decodes": 0,
        "decodeSeconds": 0.0,
        "memberCap": min(MAX_MEMBER, capacity // 2),
        "totalCap": min(MAX_TOTAL, max(MIN_TOTAL, 4 * capacity)),
        "heldCap": room,
        "held": 0,
        "claim": token,
    }


def _unlink(path: str | None) -> None:
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


_WINDOWS = re.compile(r"^(?:windows|winnt)/system32/config/", re.I)


def _look(f: dict[str, Any], folder: str, looks: int) -> tuple[dict[str, Any] | None, int]:
    """What the attachment analysers say of a file of an image that can run something, for the
    first MAX_IMAGE_LOOKS of them, and how many have been looked into."""
    if not f.get("kept") or looks >= MAX_IMAGE_LOOKS or f["size"] > MAX_STRUCTURED:
        return None, looks
    if DANGEROUS_EXT.get(extension_of(f["path"])) in (None, "text", "data", "archive", "disk_image", "mail"):
        with open(os.path.join(folder, str(f["f"])), "rb") as fh:
            if not fh.read(2) == b"MZ":
                return None, looks
    from services.analysis.attachments.analyzer import analyze_attachment

    with open(os.path.join(folder, str(f["f"])), "rb") as fh:
        return analyze_attachment(PurePosixPath(f["path"]).name, fh.read(), None, depth=2), looks + 1


def _image_row(f: dict[str, Any], volume: dict[str, Any], details: dict[str, Any] | None, context: dict[str, Any]) -> dict[str, Any]:
    path = str(f["path"])
    data = {k: f[k] for k in ("path", "size", "modified", "hidden", "kind", "sha256", "md5", "note", "error") if f.get(k) not in (None, False, "")}
    data["volume"] = {k: volume.get(k) for k in ("format", "label", "offset")}
    row: dict[str, Any] = {
        "recordKind": "observation",
        "artifactType": "image-file",
        "eventId": None,
        "ts": None,
        "observedAt": collection.timestamp(context.get("collectedAt")) if context.get("collectedAt") else None,
        "parserVersion": images.VERSION,
        "provider": "REMN Image",
        "category": "collection:image-file",
        "path": path,
        "name": PurePosixPath(path).name,
        "hashes": ",".join(f"{a.upper()}={f[a]}" for a in ("sha256", "md5") if f.get(a)) or None,
        "data": data,
    }
    said = f"image file: {path}"
    if details:
        data.update(realType=details.get("realExt"), risk=details.get("risk"), flags=details.get("flags"))
        lnk = (details.get("details") or {}).get("lnk")
        if lnk and lnk.get("commandLine"):
            data["shortcut"] = {k: v for k, v in lnk.items() if k != "strings"}
            row.update(commandLine=lnk["commandLine"], image=lnk.get("target"))
            said += f" starts {lnk['commandLine']}"
    if f.get("hidden"):
        said += " (hidden)"
    if str(f.get("note") or "").startswith("only in"):
        said += " (a name Windows does not show)"
    row["summary"] = said[:2000]
    return row


class PackageSource:
    def __init__(
        self,
        name: str,
        path: str | None,
        data: bytes | None,
        tmp_dir: str,
        ctx: ParseContext,
        include_raw: bool = True,
        package_id: str = "",
        *,
        budget=None,
        depth=0,
        inherited_context=None,
    ) -> None:
        self.name, self.path, self.data = name, path, data
        self.tmp_dir, self.ctx, self.include_raw = tmp_dir, ctx, include_raw
        self.package_id = package_id
        # the digest of the disk image this package is, for the rows of its files
        self.image_sha256: str | None = package_id or None
        self.format = "investigation-package"
        self.files: list[dict[str, Any]] = []
        self.context: dict[str, Any] = {}
        self.counts = {"events": 0, "mails": 0, "observations": 0}
        self.ranges = {"eventRange": {"firstTs": None, "lastTs": None}, "mailRange": {"firstTs": None, "lastTs": None}}
        self.bytes_read = 0
        self.inventory_complete = True
        self.manifest_count = 0
        # what the collection scripts this package comes from say of each item asked (answers.py)
        self.answers: list[dict[str, Any]] = []
        self.budget = budget if budget is not None else {"bytes": 0, "files": 0, "decodes": 0, "decodeSeconds": 0.0}
        self.budget.setdefault("decodes", 0)
        self.budget.setdefault("decodeSeconds", 0.0)
        if "memberCap" not in self.budget:
            # set once per request and shared by every nesting level, like the other allowances
            fresh = request_budget()
            self.budget.update(memberCap=fresh["memberCap"], totalCap=fresh["totalCap"], heldCap=fresh["heldCap"], held=0)
        self.depth = depth
        self.inherited_context = inherited_context or {}
        self.expectations = []
        self.nested_reconciliation = []
        # Artifacts decoded as a group later, keyed by staged path so a release is idempotent.
        # A group being decoded stays in here: taking it out is what stranded the files when a
        # client disconnected part-way through one.
        self.deferred: dict[str, tuple[dict[str, Any], str, str, int]] = {}
        self.budget.setdefault("deferredBytes", 0)
        # A collection laid out like a drive (KAPE, Velociraptor, acquire, a copied volume) is read
        # by dissect as one target after the member loop; see _drain_triage.
        self.triage = False
        self.triage_summary: dict[str, Any] = {}
        # Whether that pass also reads the $MFT and the USN journal. Off unless the analyst asks:
        # on a real volume they are millions of records, and the pass shares its time allowance
        # with the external engines that run after it, which would otherwise be the ones skipped.
        self.filesystem = False
        # a 7z archive (DFIR-ORC) has no streaming member access, so it is extracted once: the
        # directory, the bytes it holds, the members listed but not extracted with the reason,
        # and why the extraction failed if it did
        self._extracted: str | None = None
        self._expanded_7z: tuple[int, list[tuple[str, int, str]], str | None] | None = None
        # External detection engines to run over the event logs this package carries. The event
        # log members are held back for that, within the same hold allowance as prefetch, and the
        # findings are collected rather than streamed, so consumers that only want rows are not
        # handed something that is not one.
        self.engines: list[str] = []
        # what runs them over a folder of held-back logs: hayabusa.run here, and in a parse process
        # a request to the server, which runs the engine under its own limit on concurrent runs
        self.run_engine = None
        # keys of the cloud audit and sign-in records read so far, across every member
        self.seen_records = m365.RecordKeys()
        # the date order and time zone the analyst set for this evidence, for the cloud exports in
        # it, and what reading their dates came to across every member (shared with nested packages)
        self.dates: m365.DateSetting | None = None
        self.cloud_counts: dict[str, int] = dict.fromkeys(m365.DATE_COUNTS, 0)
        # a disk image is listed once, by its own worker, which copies out the files to read: the
        # context that holds the copies, what was listed, their folder and the bytes they take
        self._image: tuple[Any, images.Listing, str, int] | None = None
        self.evtx_held: dict[str, tuple[dict[str, Any], str]] = {}
        # event logs that came after the hold was full: parsed, but never seen by the engines
        self.not_scanned = 0
        self.not_scanned_bytes = 0
        self.findings: list[dict[str, Any]] = []
        self.engine_summaries: list[dict[str, Any]] = []
        # decodes a long event log on several processors, when the caller takes blocks of rows
        self.decoder: Decoder | None = None

    def stats(self) -> dict[str, Any]:
        return {
            "count": sum(self.counts.values()),
            **self.counts,
            **self.ranges,
            "files": self.files,
            "errors": sum(f["status"] == "error" for f in self.files),
            "unsupported": sum(f["status"] == "unsupported" for f in self.files),
            "skipped": sum(f["status"] == "skipped" for f in self.files),
            "duplicates": sum(int(f.get("duplicates") or 0) for f in self.files),
            **m365.date_stats(self.cloud_counts, self.dates),
            "inventoryComplete": self.inventory_complete,
            "context": self.context,
            "reconciliation": reconcile(self.files, self.expectations) + self.nested_reconciliation,
            **({"requests": self.answers[:MAX_ANSWERS]} if self.answers else {}),
        }

    def _release(self, tmp_path: str) -> None:
        """Give a held-back artifact its staging bytes back. Safe to call more than once."""
        held = self.deferred.pop(tmp_path, None)
        if held is not None:
            self.budget["deferredBytes"] = max(0, self.budget["deferredBytes"] - int(held[0].get("size") or 0))
            self._unstage(int(held[0].get("size") or 0))
        _unlink(tmp_path)

    def _unstage(self, size: int) -> None:
        """Give back the staging room of bytes this request no longer holds."""
        self.budget["held"] = max(0, self.budget["held"] - size)

    def _emit(self, entry: dict[str, Any], member_name: str, index: int, rows) -> Iterator[dict[str, Any]]:
        """Stamp provenance onto a member's rows and account for them against the package."""
        row_index = -1
        for kind, row in rows:
            if isinstance(row, Block):
                self._stamp(row, entry, member_name, index, row_index + 1)
                row_index += row.n
                yield row
                continue
            row_index += 1
            if row.get("artifactType") == "collection-summary" and len(self.expectations) < MAX_EXPECTATIONS:
                self.expectations.append(row["data"])
            row.update(type=kind, packageId=self.package_id, sourceFile=member_name, sourceSha256=entry["sha256"], memberIndex=index)
            row.setdefault("sourceIndex", row_index)
            if str(row.get("parserVersion", "")).startswith("dissect-"):
                row["sourceIndex"] = row_index
            row.setdefault("recordKind", "event")
            row.setdefault("parserVersion", f"remn/{VERSION}")
            if kind == "event" and not row.get("computer") and self.context.get("host"):
                row["computer"] = self.context["host"]
            entry["count"] += 1
            bucket = "observations" if row["recordKind"] == "observation" else "mails" if kind == "mail" else "events"
            self.counts[bucket] += 1
            ts = row.get("date") if kind == "mail" else row.get("ts")
            if isinstance(ts, int):
                time_range = self.ranges["mailRange" if kind == "mail" else "eventRange"]
                time_range["firstTs"] = ts if time_range["firstTs"] is None else min(ts, time_range["firstTs"])
                time_range["lastTs"] = ts if time_range["lastTs"] is None else max(ts, time_range["lastTs"])
            yield row

    def _stamp(self, block: Block, entry: dict[str, Any], member_name: str, index: int, start: int) -> None:
        """What _emit writes on each row, on a block of an event log's rows."""
        block.set.update(packageId=self.package_id, sourceFile=member_name, sourceSha256=entry["sha256"], memberIndex=index)
        block.set.update(recordKind="event", parserVersion=f"remn/{VERSION}")
        block.start = start
        if self.context.get("host"):
            block.fill["computer"] = self.context["host"]
        entry["count"] += block.n
        self.counts["events"] += block.n
        time_range = self.ranges["eventRange"]
        if block.first_ts is not None and block.last_ts is not None:
            time_range["firstTs"] = block.first_ts if time_range["firstTs"] is None else min(block.first_ts, time_range["firstTs"])
            time_range["lastTs"] = block.last_ts if time_range["lastTs"] is None else max(block.last_ts, time_range["lastTs"])

    def _decode_one(self, held: tuple[dict[str, Any], str, str, int], raw_records=None, failure: str | None = None) -> Iterator[dict[str, Any]]:
        """Turn one held-back artifact into rows, whether a group decoded it or it decoded alone."""
        entry, tmp_path, member_name, index = held
        rows = None
        try:
            if raw_records is None:
                raw_records = collection.native_records("prefetch", tmp_path, member_name, self.context, self.tmp_dir)
            else:
                raw_records = collection.native_rows("prefetch", raw_records, member_name, self.context)
            rows = (("event", row) for row in raw_records)
            yield from self._emit(entry, member_name, index, rows)
            if failure:
                # Records decoded before the failure are kept, exactly as for a lone artifact.
                raise ValueError(failure)
            entry["status"] = "parsed"
        except Exception as exc:  # noqa: BLE001
            entry.update(status="error", reason=error_text(exc, 300))
        finally:
            closer = getattr(rows, "close", None)
            if closer is not None:
                try:
                    closer()
                except Exception:  # noqa: BLE001
                    pass
            self._release(tmp_path)

    def _drain_native(self) -> Iterator[dict[str, Any]]:
        """Decode the prefetch artifacts held back from the member loop, in groups.

        One interpreter start per artifact is fine for a handful of registry hives and ruinous for
        prefetch, which arrives in the hundreds. A real 354-file collection spent its whole
        decoding allowance on process startup and reported two thirds of its prefetch as
        unsupported: artifacts the parser understands perfectly well, described as ones it does not.
        """
        while self.deferred:
            if self.budget["decodes"] >= MAX_NATIVE_DECODES or self.budget["decodeSeconds"] >= MAX_NATIVE_SECONDS:
                for entry, tmp_path, _name, _index in list(self.deferred.values()):
                    entry.update(status="unsupported", reason=BUDGET_SPENT)
                    self._release(tmp_path)
                return
            # Never take more into a group than the allowance still covers, or the allowance would
            # be enforced only between groups and a hostile package could overshoot it by a group.
            size = min(native.MAX_BATCH, MAX_NATIVE_DECODES - self.budget["decodes"])
            group = list(self.deferred.values())[:size]
            started = time.monotonic()
            try:
                results = native.batch_records("prefetch", [held[1] for held in group], self.tmp_dir)
            except Exception:  # noqa: BLE001
                results = []  # every artifact falls back to its own decode below
            finally:
                self.budget["decodeSeconds"] += time.monotonic() - started
            reached = set()
            for position, raw_records, failure in results:
                reached.add(position)
                self.budget["decodes"] += 1
                yield from self._decode_one(group[position], raw_records, failure)
            # An artifact the group never reached is decoded on its own, so one artifact that
            # exhausts a group limit costs its own decode rather than its neighbours.
            for position, held in enumerate(group):
                if position in reached:
                    continue
                if self.budget["decodes"] >= MAX_NATIVE_DECODES or self.budget["decodeSeconds"] >= MAX_NATIVE_SECONDS:
                    held[0].update(status="unsupported", reason=BUDGET_SPENT)
                    self._release(held[1])
                    continue
                self.budget["decodes"] += 1
                started = time.monotonic()
                try:
                    yield from self._decode_one(held)
                finally:
                    self.budget["decodeSeconds"] += time.monotonic() - started

    def _refusal(self, size: int, besides: int = 0) -> str | None:
        """Why a member of this size is not copied out, or None. besides is what this package is
        about to hold in the staging area along with it."""
        cap = self.budget["memberCap"]
        if size > cap:
            if cap >= MAX_MEMBER:
                return f"member exceeds {size_text(MAX_MEMBER)} limit"
            return f"member exceeds {size_text(cap)}, half the staging area, which is the most one member may take"
        if self.budget["bytes"] + size > self.budget["totalCap"]:
            return f"package exceeds {size_text(self.budget['totalCap'])} expanded-byte limit"
        room = self.budget["heldCap"] - self.budget["held"] - besides
        if size > room:
            return f"the staging area has room for {size_text(max(0, room))} more while this package is read, and the member is {size_text(size)}"
        return None

    def _expand_7z(self, py7zr, src) -> None:
        """Expand, once, the members of a 7z that fit, and note why each of the others does not."""
        refused: list[tuple[str, int, str]] = []
        targets: list[tuple[str, int]] = []
        chosen = largest = staged = 0
        expansion = Expansion(os.path.getsize(self.path) if self.path else len(self.data or b""))
        error = None
        try:
            # py7zr stops once it has decompressed more than max_extract_size in all, which counts
            # the members it passes over in a solid block to reach the ones wanted
            with py7zr.SevenZipFile(src, mode="r", max_extract_size=expansion.limit) as archive:
                files = [info for info in archive.list() if not info.is_directory]
                for position, info in enumerate(files):
                    name, size = info.filename, int(info.uncompressed or 0)
                    parts = PurePosixPath(name.replace("\\", "/")).parts
                    reason = None
                    if position >= MAX_FILES:
                        reason = f"past the {MAX_FILES:,}-member inventory limit; not expanded"
                    elif getattr(info, "is_symlink", False):
                        reason = "symbolic link"
                    elif ".." in parts or name.startswith(("/", "\\")) or (parts and ":" in parts[0]):
                        reason = "unsafe member path"
                    elif not expansion.fits(size):
                        reason = f"{expansion.reason}; not expanded"
                    elif self.budget["bytes"] + chosen + size > self.budget["totalCap"]:
                        reason = f"package exceeds {size_text(self.budget['totalCap'])} expanded-byte limit"
                    else:
                        # the expanded members stay on disk while each is copied out to be read,
                        # so room is kept for the largest copy as well
                        reason = self._refusal(size, chosen + max(largest, size))
                    if reason:
                        refused.append((name, size, reason))
                        continue
                    expansion.charge(size)
                    targets.append((name, size))
                    chosen += size
                    largest = max(largest, size)
                if targets:
                    self._extracted = tempfile.mkdtemp(dir=self.tmp_dir, suffix=".7z")
                    self.budget["held"] += chosen
                    staged = chosen
                    archive.extract(path=self._extracted, targets=[name for name, _size in targets])
        except Exception as exc:  # noqa: BLE001
            error = f"7z: {type(exc).__name__}: {exc}"[:300]
            refused += [(name, size, "not read: the archive could not be expanded") for name, size in targets]
            if self._extracted:
                shutil.rmtree(self._extracted, ignore_errors=True)
                self._extracted = None
            self._unstage(staged)
            staged = 0
            self.inventory_complete = False
        self._expanded_7z = (staged, refused, error)

    def _members_7z(self, src, every: bool = False) -> Iterator[tuple[Member, str | None]]:
        """DFIR-ORC ships 7z. py7zr offers no streaming member access, so the members that fit are
        expanded once into the staging area and read from there."""
        try:
            import py7zr
        except ImportError:
            yield Member(self.name, 0, lambda: io.BytesIO(b"")), "7z archives need py7zr (backend/requirements-optional.txt)"
            return
        if self._expanded_7z is None:
            self._expand_7z(py7zr, src)
        assert self._expanded_7z is not None
        _held, refused, error = self._expanded_7z
        if error:
            yield Member(self.name, 0, lambda: io.BytesIO(b"")), error
        listed: dict[str, tuple[int, str | None, str | None]] = {name: (size, reason, None) for name, size, reason in refused}
        root = os.path.realpath(self._extracted) if self._extracted else None
        if root:
            for dirpath, _dirs, files in os.walk(root):
                for filename in files:
                    real = os.path.realpath(os.path.join(dirpath, filename))
                    if not real.startswith(root + os.sep):
                        continue  # a member that escaped the extraction directory is not evidence
                    listed[os.path.relpath(real, root).replace(os.sep, "/")] = (os.path.getsize(real), None, real)
        for i, (name, (size, reason, real)) in enumerate(sorted(listed.items())):
            if i >= MAX_FILES and not every:
                self.inventory_complete = False
                break
            if real is None:
                yield Member(name, size, lambda: io.BytesIO(b"")), reason
                continue
            # the staging sweep goes by age; touched as each member is taken, the expansion of a
            # parse that runs for hours is not taken from under it.
            try:
                os.utime(root)
            except OSError:
                pass
            yield Member(name, size, lambda p=real: open(p, "rb")), None

    def _members_image(self, every: bool = False) -> Iterator[tuple[Member, str | None]]:
        """The files of a small disk image (ISO, IMG, VHD, VHDX). They are listed once and those
        there is room for copied out, each under its number, so no name in the image is a path here."""
        if self._image is None:
            path, staged = self.path, None
            if path is None:
                with tempfile.NamedTemporaryFile(dir=self.tmp_dir, suffix=".member", delete=False) as out:
                    out.write(self.data or b"")
                    path = staged = out.name
            # each copy is copied once more to be read, so half the room is for the copies
            room = max(0, min(self.budget["heldCap"] - self.budget["held"], MAX_TOTAL - self.budget["bytes"])) // 2
            seconds = max(1.0, min(MAX_IMAGE_SECONDS, MAX_NATIVE_SECONDS - self.budget["decodeSeconds"]))
            started = time.monotonic()
            held = images.listing(
                path, self.tmp_dir, read=2 * room, keep=room, each=min(self.budget["memberCap"], room), files=MAX_IMAGE_COPIES, seconds=seconds
            )
            try:
                found, folder = held.__enter__()
            finally:
                self.budget["decodeSeconds"] += time.monotonic() - started
                self.budget["decodes"] += 1
                _unlink(staged)
            copied = sum(f["size"] for f in found.files if f.get("kept"))
            self.budget["held"] += copied
            self._image = (held, found, folder, copied)
        _held, found, folder, _copied = self._image
        files = [f for f in found.files if f["kind"] != "dir"]
        for i, f in enumerate(files):
            if i >= MAX_FILES and not every:
                self.inventory_complete = False
                break
            # a name an image gives may start at its root or climb out of it; it is only a label here
            name = str(f["path"]).lstrip("/\\") or f"(file {f['f']})"
            copy = os.path.join(folder, str(f["f"]))
            if f.get("kept"):
                yield Member(name, f["size"], lambda copy=copy: open(copy, "rb")), None
            elif f["kind"] == "file" and f["size"] == 0 and not f.get("error"):
                yield Member(name, 0, lambda: io.BytesIO(b"")), None
            else:
                why = (
                    "a link"
                    if f["kind"] == "link"
                    else f.get("error")
                    or ("listed and hashed; no room was left to read it" if f.get("sha256") else "listed only: past what is read of one image")
                )
                yield Member(name, f["size"], lambda: io.BytesIO(b"")), why

    def _release_image(self) -> None:
        if self._image is not None:
            held, _found, _folder, copied = self._image
            self._image = None
            self._unstage(copied)
            held.__exit__(None, None, None)

    def _image_rows(self) -> Iterator[dict[str, Any]]:
        """One observation a file of the image, with its hashes and, for a shortcut, what it starts;
        and an entry a volume in the coverage table, so a volume that could not be read is said."""
        if self._image is None:
            return
        _held, found, folder, _copied = self._image
        for i, volume in enumerate(found.volumes):
            entry: dict[str, Any] = {
                "name": f"image!/volume {i + 1}",
                "size": volume.get("size") or 0,
                "memberIndex": -1,
                "status": "unsupported" if volume.get("reason") else "parsed",
                "count": 0,
                "format": volume.get("format"),
                "sha256": self.image_sha256,
            }
            if volume.get("reason"):
                entry["reason"] = str(volume["reason"])[:300]
            said = [str(n) for n in volume.get("notes") or []]
            if any(f["v"] == volume["volume"] and _WINDOWS.search(f["path"]) for f in found.files):
                said.insert(0, "holds a Windows installation, read here as a list of files: add it as a disk image on the server to read its artifacts")
            if said:
                entry["note"] = "; ".join(said)[:300]
            self.files.append(entry)
            looks = 0
            for f in found.files:
                if f["v"] != volume["volume"] or f["kind"] == "dir":
                    continue
                details, looks = _look(f, folder, looks)
                yield from self._emit(entry, str(f["path"]).lstrip("/\\"), f["f"], [("event", _image_row(f, volume, details, self.context))])
        if found.stopped:
            self.inventory_complete = False
            self.files.append({"name": "image!/listing", "size": 0, "memberIndex": -1, "status": "error", "count": 0, "reason": found.stopped})

    def _release_evtx(self) -> None:
        for tmp_path, (entry, _name) in list(self.evtx_held.items()):
            self.budget["deferredBytes"] = max(0, self.budget["deferredBytes"] - int(entry.get("size") or 0))
            self._unstage(int(entry.get("size") or 0))
            _unlink(tmp_path)
        self.evtx_held = {}

    def _drain_engines(self) -> None:
        """Run the external engines over the event logs held back for them, once, together."""
        if not self.engines or not (self.evtx_held or self.not_scanned):
            self._release_evtx()
            return
        # the logs past the hold are counted on the summary, so a run that looks clean is not
        # mistaken for one that read every log in the package
        skipped = {}
        if self.not_scanned:
            skipped = {
                "notScanned": self.not_scanned,
                "reason": (
                    f"{self.not_scanned:,} event log(s), {self.not_scanned_bytes / 1024**2:,.1f} MiB, came after the "
                    f"{MAX_DEFERRED_BYTES // 1024**2} MiB of logs held for the engine and were not scanned; their rows are in the case"
                ),
            }
        if not self.evtx_held:
            self.engine_summaries.append({"engine": hayabusa.ENGINE, "status": "unsupported", "findings": 0, "seconds": 0.0, **skipped})
            return
        remaining = MAX_NATIVE_SECONDS - self.budget["decodeSeconds"]
        if remaining <= 0:
            reason = "; ".join(x for x in (BUDGET_SPENT, skipped.get("reason")) if x)
            self.engine_summaries.append({"engine": hayabusa.ENGINE, "status": "unsupported", "findings": 0, "seconds": 0.0, **skipped, "reason": reason})
            self._release_evtx()
            return
        staged = None
        started = time.monotonic()
        try:
            staged = hayabusa.stage([(name, path) for path, (_entry, name) in self.evtx_held.items()], self.tmp_dir)
            findings, summary = (self.run_engine or hayabusa.run)(staged, self.tmp_dir, deadline_s=remaining)
            for finding in findings:
                finding["packageId"] = self.package_id
            self.findings.extend(findings)
            self.engine_summaries.append(hayabusa.finish(summary, {"members": len(self.evtx_held), **skipped}))
        finally:
            self.budget["decodeSeconds"] += time.monotonic() - started
            if staged:
                shutil.rmtree(staged, ignore_errors=True)
            self._release_evtx()

    def _drain_triage(self) -> Iterator[dict[str, Any]]:
        """Read the collection as one dissect target and turn its records into rows.

        Every function gets an entry in the coverage table, so the analyst sees which artifacts
        this collection carried, which it did not, and which were cut short.
        """
        if not self.triage:
            return
        remaining = MAX_NATIVE_SECONDS - self.budget["decodeSeconds"]
        if remaining <= 0 or self.budget["decodes"] >= MAX_NATIVE_DECODES:
            self.files.append({"name": "triage!/dissect", "size": 0, "memberIndex": -1, "status": "unsupported", "count": 0, "reason": BUDGET_SPENT})
            return
        staged = None
        target = self.path
        # dissect picks its loader by suffix (ZipLoader and VelociraptorLoader want ".zip"), so the
        # target it opens must carry the archive's own
        suffix = PurePosixPath(self.name.replace("\\", "/")).suffix.lower() or ".zip"
        if target is None:
            with tempfile.NamedTemporaryFile(dir=self.tmp_dir, suffix=suffix, delete=False) as out:
                out.write(self.data or b"")
                staged = target = out.name
        elif not str(target).lower().endswith(suffix):
            # A chunked upload, which is every collection over 32 MiB, is staged as <id>.part. Under
            # that name dissect fell back to its raw loader and reported every artifact "not in this
            # collection". A hard link gives it the right name without a second copy of the upload.
            fd, staged = tempfile.mkstemp(dir=self.tmp_dir, suffix=suffix)
            os.close(fd)
            os.unlink(staged)
            try:
                os.link(target, staged)
            except OSError:
                shutil.copyfile(target, staged)
            target = staged
        run = triage.TriagePass(target, self.tmp_dir, self.context, filesystem=self.filesystem, deadline_s=remaining)
        entries: dict[str, dict[str, Any]] = {}
        started = time.monotonic()
        try:
            for function, row in run:
                entry = entries.get(function)
                if entry is None:
                    entry = {
                        "name": f"triage!/{function}",
                        "size": 0,
                        "memberIndex": -1,
                        "status": "pending",
                        "count": 0,
                        "format": triage.VERSION,
                        "sha256": self.package_id or None,
                        "artifactType": row.get("artifactType"),
                    }
                    entries[function] = entry
                    self.files.append(entry)
                yield from self._emit(entry, entry["name"], -1, [("event", row)])
        finally:
            self.budget["decodeSeconds"] += time.monotonic() - started
            self.budget["decodes"] += 1
            _unlink(staged)
        for function, info in run.summary.items():
            entry = entries.get(function)
            if entry is None:
                entry = {
                    "name": f"triage!/{function}",
                    "size": 0,
                    "memberIndex": -1,
                    "status": "pending",
                    "count": 0,
                    "format": triage.VERSION,
                    "sha256": self.package_id or None,
                }
                self.files.append(entry)
            entry["status"] = info.get("status", "parsed")
            if info.get("reason"):
                entry["reason"] = info["reason"]
            if info.get("note"):
                entry["note"] = info["note"]
        self.triage_summary = {"target": run.target, "functions": run.summary}

    def _members(self, every: bool = False) -> Iterator[tuple[Member, str | None]]:
        """The archive's members in order, up to the inventory cap unless every is set.

        The first pass sets every: it only reads names, and the layout check must see the whole
        tree, since a collector that writes profile directories before Windows lists System32 last.
        """
        if self.path:
            with open(self.path, "rb") as fh:
                head = fh.read(512)
        else:
            head = (self.data or b"")[:512]
        fmt = detect_archive(self.name, head)
        src = self.path or io.BytesIO(self.data or b"")
        if fmt == "zip":
            # zipfile writes no more of a member than it declares, so the declared sizes of the
            # members read bound what the archive expands to
            expansion = Expansion(os.path.getsize(self.path) if self.path else len(self.data or b""))
            with zipfile.ZipFile(src) as zf:
                for i, info in enumerate(zf.infolist()):
                    if i >= MAX_FILES and not every:
                        self.inventory_complete = False
                        break
                    if info.is_dir():
                        continue
                    reason = "encrypted member" if info.flag_bits & 1 else None
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        reason = "symbolic link"
                    if not reason and info.file_size <= self.budget["memberCap"]:
                        if expansion.fits(info.file_size):
                            expansion.charge(info.file_size)
                        else:
                            reason = f"{expansion.reason}; not read"
                    yield Member(info.filename, info.file_size, lambda info=info: zf.open(info)), reason
        elif fmt == "7z":
            yield from self._members_7z(src, every)
        elif fmt == "tar" and (lone := lone_gzip(self.path, self.data, self.name)):
            yield lone
        elif fmt == "tar":
            with open_tar(self.path, self.data) as (tf, walk):
                try:
                    for i in itertools.count():
                        info = tf.next()
                        if info is None:
                            break
                        if i >= MAX_FILES:
                            if not every:
                                self.inventory_complete = False
                                break
                            # tarfile keeps every header it has read; past the cap only the name is
                            # wanted, so the list does not grow with the archive
                            tf.members.clear()
                        if info.isdir():
                            continue
                        reason = None if info.isfile() else "non-regular member"
                        if not reason and not walk.fits(info.size):
                            reason = f"{walk.reason}; not read"
                        yield Member(info.name, info.size, lambda info=info: tf.extractfile(info)), reason
                except ExpansionLimit as exc:
                    # passing over a member decompresses all of it, so a walk past the allowance
                    # cannot even list the members after it
                    self.inventory_complete = False
                    yield Member(REST_OF_ARCHIVE, 0, lambda: io.BytesIO(b"")), f"{exc}; the members after this point were not listed"
        elif images.is_image_file(self.path) if self.path else images.is_image_bytes(self.data or b""):
            yield from self._members_image(every)
        else:
            yield (
                Member(
                    self.name,
                    os.path.getsize(self.path) if self.path else len(self.data or b""),
                    lambda: open(self.path, "rb") if self.path else io.BytesIO(self.data or b""),
                ),
                None,
            )

    def __iter__(self) -> Iterator[dict[str, Any]]:
        try:
            yield from self._iterate()
        finally:
            # A cancelled ingest must not leave held-back artifacts in the staging area. They
            # are named like any other staged member, so the periodic sweep would not reclaim
            # them until their retention window expired.
            for held_path in list(self.deferred):
                self._release(held_path)
            self._release_evtx()
            self._release_image()
            if self._extracted:
                shutil.rmtree(self._extracted, ignore_errors=True)
                self._extracted = None
            if self._expanded_7z:
                self._unstage(self._expanded_7z[0])
                self._expanded_7z = None

    def _system_host(self, member: Member) -> str | None:
        """The computer a systeminfo export names, read before the rows so that every row can carry it."""
        if member.size > systeminfo.MAX_TEXT or not member.name.lower().endswith(".txt") or collection.category(member.name) != "system":
            return None
        try:
            with member.open() as fh:
                data = fh.read(systeminfo.MAX_TEXT + 1)
        except (ValueError, OSError, RuntimeError):
            return None  # the inventory pass reports the member
        text = data.decode(collection._text_encoding(io.BytesIO(data)), "replace")
        record = systeminfo.parse(text.splitlines())
        return str(record["HostName"])[:255] if record else None

    def _iterate(self) -> Iterator[dict[str, Any]]:
        # A small explicit manifest supplies collection context regardless of archive order.
        found_layout = False
        named: set[str] = set()
        for member, reason in self._members(every=True):
            if not reason and (host := self._system_host(member)):
                named.add(host)
            found_layout = found_layout or triage.is_triage_layout([member.name])
            if not reason and member.name == "collection-manifest.json":
                self.manifest_count += 1
                if member.size > MAX_MANIFEST_BYTES:
                    continue
                try:
                    with member.open() as fh:
                        value = json.loads(fh.read(MAX_MANIFEST_BYTES + 1).decode("utf-8-sig"))
                    if isinstance(value, dict):
                        self.context = {k: v for k in ("host", "collectedAt", "collector") if isinstance(v := value.get(k), str) and len(v) <= 500}
                        self.expectations = (
                            [v for v in value.get("expectedFiles", []) if isinstance(v, dict)][:10000] if isinstance(value.get("expectedFiles"), list) else []
                        )
                        answer = answers.read(value, self.context)
                        self.answers = [answer] if answer else []
                except (ValueError, OSError, RuntimeError):
                    pass  # The inventory pass reports the malformed member.
        if self.manifest_count != 1:
            self.context = {}
            self.expectations = []
            self.answers = []
        self.context = {**self.inherited_context, **self.context}
        # A Defender for Endpoint package has no manifest and its exports do not name the computer:
        # systeminfo's output does. Two names in one archive are two hosts, and none is the default.
        if len(named) == 1 and not self.context.get("host"):
            self.context["host"] = named.pop()
        self.triage = found_layout
        for index, (member, reason) in enumerate(self._members()):
            if self.budget["files"] >= MAX_FILES:
                self.inventory_complete = False
                break
            self.budget["files"] += 1
            entry: dict[str, Any] = {"name": member.name, "size": member.size, "memberIndex": index, "status": "pending", "count": 0}
            entry["artifactType"] = collection.category(member.name)
            self.files.append(entry)
            parts = PurePosixPath(member.name.replace("\\", "/")).parts
            if ".." in parts or member.name.startswith(("/", "\\")) or (parts and ":" in parts[0]):
                reason = "unsafe member path"
            reason = self._refusal(member.size) or reason
            if reason:
                entry.update(status="skipped", reason=reason)
                continue
            tmp_path = None
            rows = source = None
            decode_started = None
            notes: dict[str, Any] = {}
            size = decoded_size = 0
            try:
                digest = hashlib.sha256()
                with tempfile.NamedTemporaryFile(dir=self.tmp_dir, suffix=".member", delete=False) as out:
                    tmp_path = out.name
                    with member.open() as fh:
                        while chunk := fh.read(1024**2):
                            size += len(chunk)
                            self.bytes_read += len(chunk)
                            self.budget["bytes"] += len(chunk)
                            self.budget["held"] += len(chunk)
                            if (
                                size > self.budget["memberCap"]
                                or self.budget["bytes"] > self.budget["totalCap"]
                                or self.budget["held"] > self.budget["heldCap"]
                            ):
                                raise ValueError("expanded-byte limit reached")
                            digest.update(chunk)
                            out.write(chunk)
                entry["sha256"] = digest.hexdigest()
                if size != member.size:
                    raise ValueError("member size does not match archive metadata")
                with open(tmp_path, "rb") as fh:
                    head = fh.read(SNIFF_BYTES)
                low = member.name.lower()
                image = None if head.startswith(b"MSCF") else images.is_image_file(tmp_path)
                if image or detect_archive(member.name, head) or head.startswith(b"MSCF"):
                    if self.depth >= 3:
                        raise ValueError("nested archive depth exceeds 3")
                    decoded = None
                    try:
                        if head.startswith(b"MSCF"):
                            # A cabinet is a native decode like any other: it spawns the same
                            # bounded worker and manufactures a whole nested package, so it is
                            # gated and charged against the same allowance instead of being free.
                            if self.budget["decodes"] >= MAX_NATIVE_DECODES or self.budget["decodeSeconds"] >= MAX_NATIVE_SECONDS:
                                raise ValueError(BUDGET_SPENT)
                            self.budget["decodes"] += 1
                            cab_started = time.monotonic()
                            try:
                                decoded = native.decode("cab", tmp_path, self.tmp_dir)
                            finally:
                                self.budget["decodeSeconds"] += time.monotonic() - cab_started
                            # What it expanded to counts against the package, like any other bytes,
                            # and is held in the staging area while its members are read.
                            decoded_size = os.path.getsize(decoded)
                            self.budget["bytes"] += decoded_size
                            self.budget["held"] += decoded_size
                            if self.budget["bytes"] > self.budget["totalCap"]:
                                raise ValueError(f"package exceeds {size_text(self.budget['totalCap'])} expanded-byte limit")
                            if self.budget["held"] > self.budget["heldCap"]:
                                raise ValueError(
                                    f"the cabinet expands to {size_text(decoded_size)}, more than the staging area has room for while this package is read"
                                )
                        inherited = {**self.context, "artifactDefault": collection.category(member.name) or self.context.get("artifactDefault")}
                        nested = PackageSource(
                            "nested.zip" if decoded else member.name,
                            decoded or tmp_path,
                            None,
                            self.tmp_dir,
                            self.ctx,
                            self.include_raw,
                            self.package_id,
                            budget=self.budget,
                            depth=self.depth + 1,
                            inherited_context=inherited,
                        )
                        nested.image_sha256 = entry["sha256"] if image else None
                        nested.engines = list(self.engines)
                        nested.filesystem = self.filesystem
                        nested.run_engine = self.run_engine
                        nested.dates, nested.cloud_counts = self.dates, self.cloud_counts
                        nested_error = None
                        try:
                            for row in nested:
                                row["sourceFile"] = member.name + "!/" + row["sourceFile"]
                                if row.get("artifactType") == "unknown" and collection.category(member.name) == "defender":
                                    row.update(artifactType="defender", category="collection:defender")
                                yield row
                        except Exception as exc:  # noqa: BLE001
                            nested.inventory_complete = False
                            nested_error = exc
                        for check in nested.stats()["reconciliation"]:
                            self.nested_reconciliation.append({**check, "name": member.name + "!/" + check["name"]})
                        for f in nested.files:
                            f["name"] = member.name + "!/" + f["name"]
                            f.setdefault("containerSha256", entry["sha256"])
                        self.files.extend(nested.files)
                        self.findings.extend(nested.findings)
                        self.engine_summaries.extend(nested.engine_summaries)
                        self.answers.extend(nested.answers)
                        for k, v in nested.counts.items():
                            self.counts[k] += v
                        for k, v in nested.ranges.items():
                            if v["firstTs"] is not None:
                                self.ranges[k]["firstTs"] = min(x for x in [self.ranges[k]["firstTs"], v["firstTs"]] if x is not None)
                                self.ranges[k]["lastTs"] = max(x for x in [self.ranges[k]["lastTs"], v["lastTs"]] if x is not None)
                        self.inventory_complete &= nested.inventory_complete
                        entry.update(status="parsed", format="cab" if decoded else image or "archive", count=sum(nested.counts.values()))
                        if nested_error:
                            raise nested_error
                    finally:
                        if decoded:
                            os.unlink(decoded)
                            self._unstage(decoded_size)
                    continue
                if PurePosixPath(low.replace("\\", "/")).name == "collection-manifest.json":
                    if member.name != "collection-manifest.json":
                        raise ValueError("collection-manifest.json must be at the package root")
                    if self.manifest_count != 1:
                        raise ValueError("multiple collection manifests; collection context was not applied")
                    if size > MAX_MANIFEST_BYTES:
                        raise ValueError(f"manifest exceeds {size_text(MAX_MANIFEST_BYTES)} limit")
                    with open(tmp_path, encoding="utf-8-sig") as fh:
                        if not isinstance(json.load(fh), dict):
                            raise ValueError("manifest must be an object")
                    entry.update(status="metadata", format="collection-manifest")
                    continue
                if head.startswith(b"regf") and self.triage:
                    # Walked raw, a hive is a hundred thousand keys of noise. The triage pass reads
                    # the same file for what it means: services, run keys, tasks, exclusions.
                    entry.update(status="metadata", format="regf", reason="registry hive read by the triage pass")
                    continue
                if head.startswith(b"regf") or low.endswith(".pf"):
                    if self.budget["decodes"] >= MAX_NATIVE_DECODES or self.budget["decodeSeconds"] >= MAX_NATIVE_SECONDS:
                        entry.update(status="unsupported", reason=BUDGET_SPENT)
                        continue
                    source = None
                    kind = "registry" if head.startswith(b"regf") else "prefetch"
                    entry["format"] = f"dissect-{kind}/1"
                    if (
                        kind == "prefetch"
                        # decode() refuses an oversized artifact before spawning anything, so an
                        # artifact the lone path would reject must not reach a shared worker.
                        and size <= native.MAX_OUTPUT
                        and self.budget["deferredBytes"] + size <= MAX_DEFERRED_BYTES
                    ):
                        # Held back so a group of these can share one interpreter start. The staged
                        # copy is released by the drain, not by this iteration finally block.
                        self.deferred[tmp_path] = (entry, tmp_path, member.name, index)
                        self.budget["deferredBytes"] += size
                        tmp_path = None
                        continue
                    self.budget["decodes"] += 1
                    decode_started = time.monotonic()
                    rows = (("event", r) for r in collection.native_records(kind, tmp_path, member.name, self.context, self.tmp_dir))
                elif (
                    head.startswith(b"ElfFile\x00") or low.endswith(".evtx") or m365.detect_format(member.name, head) or evtx_parser.looks_like_event_xml(head)
                ):
                    source = EvtxSource(
                        member.name, tmp_path, None, self.tmp_dir, self.include_raw, seen=self.seen_records, dates=self.dates, decoder=self.decoder
                    )
                    entry["format"] = source.format
                    rows = (("event", r) for r in source)
                elif (
                    # The Zimmerman parsers' output is recognised by its header before its path, so
                    # an MFTECmd CSV run by hand or a KAPE module folder outside the listed names
                    # is read rather than reported as having no parser.
                    (low.endswith((".log", ".txt", ".csv", ".json", ".jsonl")) and collection.sniff_category(member.name, head))
                    or collection.supported(member.name)
                    # access.log.1, ssl_access_log: a web log is known by its lines
                    or weblog.sniff(head)
                    or (self.context.get("artifactDefault") == "defender" and low.endswith((".txt", ".log", ".csv", ".json")))
                ):
                    # No size pre-check: collection.records() enforces the parse budget while
                    # reading, so an oversized export yields the records before the ceiling and is
                    # reported as partial rather than contributing nothing but a hash.
                    entry["format"] = collection.VERSION
                    source = None
                    web = weblog.sniff(head)
                    sniffed = web or (None if collection.category(member.name) else collection.sniff_category(member.name, head))
                    if sniffed:
                        entry["artifactType"] = sniffed
                    parse_name = (
                        f"dhcp/{member.name}"
                        if sniffed == "dhcp"
                        else f"{weblog.PREFIX[web]}{member.name}"
                        if web
                        else member.name
                        if collection.category(member.name) or sniffed
                        else f"WdSupportLogs/{member.name}"
                    )
                    rows = (
                        ("event", row)
                        for i, r in enumerate(collection.records(tmp_path, parse_name, notes))
                        for row in collection.normalize_rows(r, parse_name, i, self.context, notes)
                    )
                elif low.endswith((".eml", ".msg", ".mbox", ".mbx", ".pst", ".ost")) or looks_like_mail(head):
                    source = MailSource(member.name, tmp_path, None, self.ctx, self.tmp_dir)
                    entry["format"] = source.format
                    # a message file sits in no mail folder of its own: the directory that holds it is one, as in a mail archive
                    folder = member.name.rpartition("/")[0] if source.format in ("eml", "msg") else ""
                    rows = (("mail", {**r, "folder": r.get("folder") or folder}) for r in source)
                elif self._image is not None:
                    # a program in an image is what the image is about: its row says what it is
                    entry.update(status="metadata", reason="listed and hashed")
                    continue
                else:
                    entry.update(status="unsupported", reason="no parser for this member; inventoried and hashed")
                    continue
                yield from self._emit(entry, member.name, index, rows)
                if (
                    self.engines
                    # the engines read .evtx files only, not a cloud export or records exported as XML
                    and isinstance(source, EvtxSource)
                    and source.format == "evtx"
                    and tmp_path
                ):
                    if self.budget["deferredBytes"] + size <= MAX_DEFERRED_BYTES:
                        # kept for the engines that run once the loop is done; released by _drain_engines
                        self.evtx_held[tmp_path] = (entry, member.name)
                        self.budget["deferredBytes"] += size
                        tmp_path = None
                    else:
                        notes["engineSkipped"] = True
                        self.not_scanned += 1
                        self.not_scanned_bytes += size
                if isinstance(source, EvtxSource) and source.stats.duplicates:
                    # a repeat is not a compromise in reading the member, so it is no note
                    entry["duplicates"] = source.stats.duplicates
                if isinstance(source, EvtxSource):
                    # the member's record numbering and chunk checksums, for what the evidence cannot show
                    entry.update(source.stats.coverage())
                    if source.stats.repaired:
                        notes["xmlRepaired"] = source.stats.repaired
                    cloud = m365.counts(source.stats)
                    for name in m365.DATE_COUNTS:
                        self.cloud_counts[name] += cloud[name]
                    if cloud_note := m365.note(cloud, self.dates):
                        notes["cloud"] = cloud_note
                if source is not None and source.stats.errors:
                    raise ValueError(f"parser reported {source.stats.errors} error(s); any emitted rows are partial")
                if notes.get("unreadableRecords"):
                    raise ValueError(f"{notes['unreadableRecords']:,} record(s) could not be read and are not in the case; the records read are kept")
                entry["status"] = "parsed"
            except Exception as exc:  # noqa: BLE001
                entry.update(status="error", reason=error_text(exc, 300))
            finally:
                # Charged here rather than after the row loop: a decode that raises jumps
                # straight past that point, so a failing decode used to cost the allowance nothing
                # and only the artifact count stopped a package of them.
                if decode_started is not None:
                    self.budget["decodeSeconds"] += time.monotonic() - decode_started
                    decode_started = None
                # Every compromise the parser made to read this member is reported on it, so a
                # table that looks complete cannot quietly be one that was repaired or cut short.
                if notes.get("unreadableRecords"):
                    entry["unreadable"] = notes["unreadableRecords"]
                if notes.get("undatedRows"):
                    entry["undated"] = notes["undatedRows"]
                if notes:
                    encoding = notes.get("encoding")
                    repaired = notes.get("repairedRows", 0)
                    malformed = notes.get("malformedRows", 0)
                    truncated = notes.get("truncatedAtLine", 0)
                    said = []
                    if encoding:
                        said.append(f"decoded as {ENCODING_LABEL.get(encoding, encoding)}")
                    if repaired:
                        said.append(f"{repaired} row(s) had columns merged by the exporter and were split back apart")
                    if malformed:
                        said.append(f"{malformed} row(s) do not match the header and were kept with the mismatch marked")
                    if notes.get("xmlRepaired"):
                        said.append(
                            f"{notes['xmlRepaired']} record(s) held an ampersand or markup inside a value that the exporter left "
                            "unescaped, and were read with it escaped"
                        )
                    if notes.get("defenderKept") is not None:
                        said.append(
                            f"Defender engine log: {notes.get('defenderScanned', 0):,} lines read, "
                            f"{notes['defenderKept']:,} kept: those naming a detection, threat, quarantine, remediation, "
                            f"exclusion or protection change, with the lines either side that qualify them"
                        )
                    said.extend(weblog.notes_text(notes))
                    if truncated:
                        said.append(f"kept the first {truncated:,} lines; the file is longer than that")
                    if notes.get("undatedRows"):
                        said.append(
                            f"{notes['undatedRows']:,} row(s) carry a date that reads as day-first and as month-first, and no date in the "
                            "file settles which; that date has no time on the timeline and is kept as written in data"
                        )
                    if notes.get("engineSkipped"):
                        said.append(
                            f"not scanned by {', '.join(self.engines)}: the {MAX_DEFERRED_BYTES // 1024**2} MiB of logs held for it was "
                            "full when this log was read; its rows are in the case"
                        )
                    if notes.get("cloud"):
                        said.append(notes["cloud"])
                    if said:
                        entry["note"] = "; ".join(said)
                # The parsers hold the member file open across their yields, and CPython only
                # clears this frame after the finally block, so the handles are still live here.
                # Windows refuses to unlink an open file, which would both raise out of generator
                # close (masking a cancel) and leak a member of up to 4 GiB.
                for closeable in (rows, source):
                    closer = getattr(closeable, "close", None)
                    if closer is not None:
                        try:
                            closer()
                        except Exception:  # noqa: BLE001
                            pass
                if tmp_path:
                    self._unstage(size)
                _unlink(tmp_path)

        yield from self._image_rows()
        yield from self._drain_native()
        yield from self._drain_triage()
        self._drain_engines()
