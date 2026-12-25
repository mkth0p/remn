"""A disk image read in place: its layout, its artifacts, and what of it could not be read.

Runs in the parse process, which has none of the server's rights, and leaves every byte of the
image to a worker (worker.py) that is stopped and started again when one extractor passes its
limits. The rows go out as those of a collection do, through PackageSource, so an event log read
here is the same evidence as the log exported by hand; only where it came from differs.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import psutil

from services.analysis.attachments import lnk
from services.common import AnalystMessage
from services.ingest import package
from services.ingest.isolation import _Work, child_env
from services.ingest.pipeline import Member
from services.ingest.staging import size_text
from services.parsers import images, m365
from services.parsers.mail.common import ParseContext
from services.scopes.disk import extractors

FORMAT = "disk-image"
MAX_RSS = 2 * 1024**3
LAYOUT_SECONDS = 300.0
LIST_SECONDS = 900.0
# the logs copied out at once: as much as a package holds back for the detection engine, so every
# log of a group is seen by it
GROUP_BYTES = package.MAX_DEFERRED_BYTES
GROUP_FILES = 512
# what is listed of a volume without an operating system, and how much of it is hashed
MAX_LISTED = 20_000
MAX_HASHED = 2_000
MAX_HASHED_BYTES = 8 * 1024**3
MAX_HASHED_FILE = 512 * 1024**2
MAX_SHORTCUTS = 20_000


class Stopped(Exception):
    """The worker was killed at a limit, or ended on its own; the message says which."""


class Worker:
    """The process that holds the image, asked one thing at a time."""

    def __init__(self, files: list[str], tmp_dir: str) -> None:
        self.files = files
        self.folder = tempfile.mkdtemp(dir=tmp_dir, suffix=".image")
        self.process: subprocess.Popen[bytes] | None = None
        self._lines: queue.Queue[bytes | None] = queue.Queue()

    def _start(self) -> None:
        here = Path(__file__)
        self.process = subprocess.Popen(
            [sys.executable, "-X", "utf8", str(here.with_name("worker.py"))],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=child_env(home=self.folder),
            cwd=self.folder,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        # bounded, so a worker that is quicker than the case store waits for it
        self._lines = queue.Queue(maxsize=5000)
        threading.Thread(target=self._read, args=(self.process, self._lines), daemon=True).start()
        self._send({"files": self.files, "folder": self.folder, "library": str(here.parents[2] / "parsers")})

    @staticmethod
    def _read(process: subprocess.Popen[bytes], lines: queue.Queue[bytes | None]) -> None:
        assert process.stdout is not None
        with contextlib.suppress(OSError, ValueError):
            for line in process.stdout:
                while process.returncode is None:
                    try:
                        lines.put(line, timeout=1)
                        break
                    except queue.Full:
                        continue
        while True:
            try:
                lines.put(None, timeout=1)
                return
            except queue.Full:
                if process.returncode is not None:
                    return

    def _send(self, message: dict[str, Any]) -> None:
        assert self.process is not None and self.process.stdin is not None
        with contextlib.suppress(OSError):  # a worker that is gone is told by its missing answer
            self.process.stdin.write(json.dumps(message).encode() + b"\n")
            self.process.stdin.flush()

    def ask(self, do: str, seconds: float, **more: Any) -> Iterator[dict[str, Any]]:
        """The lines of one answer. Raises Stopped when the worker is killed or dies on the way, and
        AnalystMessage when the image itself cannot be read."""
        if self.process is None or self.process.poll() is not None:
            self._start()
        assert self.process is not None
        self._send({"do": do, **more})
        # the time is the worker's own: what the rows wait for the case store does not count
        spent, looked = 0.0, 0.0
        monitor = None
        with contextlib.suppress(psutil.Error):
            monitor = psutil.Process(self.process.pid)
        finished = False
        try:
            while True:
                started = time.monotonic()
                try:
                    line = self._lines.get(timeout=0.25)
                except queue.Empty:
                    line = b""
                now = time.monotonic()
                spent += now - started
                if spent > seconds:
                    raise Stopped(f"stopped at its {seconds:g}-second time limit")
                if monitor is not None and now - looked > 0.25:
                    looked = now
                    with contextlib.suppress(psutil.Error):
                        if monitor.memory_info().rss > MAX_RSS:
                            raise Stopped(f"stopped at its {MAX_RSS // 1024**2:,} MiB memory limit")
                if line == b"":
                    continue
                if line is None:
                    raise Stopped("the process that read the image ended on an error")
                said = json.loads(line)
                if said.get("end"):
                    finished = True
                    if said.get("refused"):
                        raise AnalystMessage(str(said["refused"]))
                    if said.get("error"):
                        raise Stopped(str(said["error"]))
                    return
                yield said
        finally:
            if not finished:
                self.kill()

    def kill(self) -> None:
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait()
            for stream in (self.process.stdin, self.process.stdout):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()
            self.process = None

    def close(self) -> None:
        self.kill()
        shutil.rmtree(self.folder, ignore_errors=True)


class DiskSource(package.PackageSource):
    def __init__(self, name: str, path: str, files: list[str], *args: Any, **kwargs: Any) -> None:
        super().__init__(name, path, *args, **kwargs)
        self.format = FORMAT
        self.probe = False
        self.verify = True
        self.layout: dict[str, Any] | None = None
        self.coverage: list[dict[str, Any]] = []
        self.integrity: dict[str, Any] = {}
        self.parts = files
        self.worker = Worker(files, self.tmp_dir)
        self._group: list[tuple[str, int, str]] | None = None

    # -- what the package reader is given ---------------------------------
    def _members(self, every: bool = False) -> Iterator[tuple[Member, str | None]]:
        if self._group is None:
            yield from super()._members(every)
            return
        for name, size, copy in self._group:
            yield Member(name, size, lambda copy=copy: open(copy, "rb")), None

    def _drain_triage(self) -> Iterator[dict[str, Any]]:
        yield from ()  # the functions of the triage pass are run on the image itself

    def stats(self) -> dict[str, Any]:
        return {**super().stats(), "image": {"layout": self.layout, "coverage": self.coverage, "integrity": self.integrity}}

    def close(self) -> None:
        self.worker.close()

    # -- the image --------------------------------------------------------
    def _iterate(self) -> Iterator[dict[str, Any]]:
        if len(self.parts) == 1 and images.is_image_file(self.parts[0]) in ("iso", "udf"):
            yield from self._disc()
            return
        try:
            said = [*self.worker.ask("layout", LAYOUT_SECONDS), None][0]
        except Stopped as exc:
            raise AnalystMessage(f"the image could not be opened: {exc}") from exc
        if not said or "layout" not in said:
            raise AnalystMessage("the image could not be opened: its reader gave no layout")
        self.layout = layout = said["layout"]
        volumes = layout["volumes"]
        read = [v for v in volumes if v["format"] and not v["reason"]]
        if not read:
            why = "; ".join(f"volume {v['volume']}: {v['reason']}" for v in volumes[:20]) or "it holds no volume"
            raise AnalystMessage(f"nothing in this image can be read. {why}")
        if self.probe:
            return
        self.inherited_context = {**self.inherited_context, **({"host": layout["hostname"]} if layout.get("hostname") else {})}
        self.context = dict(self.inherited_context)
        for v in volumes:
            if v["reason"]:
                status = "empty" if v.get("empty") else "encrypted" if v["encrypted"] else "unsupported"
                self._cover(v["volume"], "volume", status, 0, v["reason"], size=v["size"], format=v["format"])
        system = next((v for v in read if v["system"]), None)
        if system is not None:
            yield from self._system(system)
        else:
            self.inventory_complete = False
        for v in read:
            if v is not system:
                yield from self._volume(v)
        self._verify()

    def _disc(self) -> Iterator[dict[str, Any]]:
        """An optical disc, read by the reader of small images (services/parsers/images.py)."""
        volumes: list[dict[str, Any]] = []
        if self.probe:
            with images.listing(self.parts[0], self.tmp_dir, read=0, keep=0, each=0, files=0, seconds=package.MAX_IMAGE_SECONDS) as (found, _folder):
                volumes = found.volumes
                if not found.readable:
                    raise AnalystMessage(f"nothing in this image can be read. {found.reasons()}")
        else:
            yield from super()._iterate()
            found_entries = [f for f in self.files if f["name"].startswith("image!/")]
            if not any(f["status"] == "parsed" for f in found_entries):
                raise AnalystMessage(f"nothing in this image can be read. {'; '.join(str(f.get('reason')) for f in found_entries)}")
            for n, f in enumerate((f for f in found_entries if "/volume " in f["name"]), 1):
                volumes.append({"format": f.get("format"), "size": f["size"], "reason": f.get("reason")})
                self.coverage.append(
                    {
                        "volume": n,
                        "extractor": "files",
                        "status": "read" if f["status"] == "parsed" else "unsupported",
                        "count": f["count"],
                        "reason": f.get("reason") or f.get("note"),
                    }
                )
        self.layout = {
            "container": "disc",
            "size": os.path.getsize(self.parts[0]),
            "stored": {},
            "os": None,
            "notes": [],
            "volumes": [
                {"volume": n, "offset": 0, "system": False, "mounts": [], "encrypted": None, **{k: v.get(k) for k in ("format", "size", "label", "reason")}}
                for n, v in enumerate(volumes, 1)
            ],
        }

    def _cover(self, volume: int, extractor: str, status: str, count: int, reason: str | None = None, entry: dict[str, Any] | None = None, **more: Any) -> None:
        """One cell of the coverage table, and its line in the list of files every report reads."""
        self.coverage.append({"volume": volume, "extractor": extractor, "status": status, "count": count, "reason": reason, **more})
        if entry is None:
            entry = {"name": f"image!/volume {volume}/{extractor}", "size": more.get("size") or 0, "memberIndex": -1, "count": count}
            entry["sha256"] = self.package_id or None
            self.files.append(entry)
        entry["status"] = {"read": "parsed", "cut": "parsed", "error": "error", "empty": "metadata", "absent": "metadata", "skipped": "skipped"}.get(
            status, "unsupported"
        )
        if status in ("read", "cut", "empty", "absent"):
            if reason:
                entry["note"] = reason[:300]
        else:
            entry["reason"] = (reason or status)[:300]
        if status in ("cut", "error"):
            self.inventory_complete = False

    # -- the volume of the operating system -------------------------------
    def _system(self, volume: dict[str, Any]) -> Iterator[dict[str, Any]]:
        n = volume["volume"]
        assert self.layout is not None
        windows = self.layout["os"] == "windows"
        if windows:
            for name, folders, suffix, artifact in extractors.WINDOWS_FILES:
                yield from self._files(n, name, folders, suffix, artifact)
        for name, artifact, cap in extractors.plan(self.layout["os"], self.filesystem):
            yield from self._function(n, name, artifact, cap)
        if windows:
            yield from self._shortcuts(n)
            if not self.filesystem:
                self._cover(n, "file system journals", "skipped", 0, "the $MFT and the USN journal are read only when the option is set")
        if volume.get("shadowCopies"):
            self._cover(n, "shadow copies", "unsupported", 0, f"{volume['shadowCopies']} volume shadow copies are there and are not read")

    def _function(self, volume: int, name: str, artifact: str, cap: int) -> Iterator[dict[str, Any]]:
        entry: dict[str, Any] = {
            "name": f"image!/volume {volume}/{name}",
            "size": 0,
            "memberIndex": -1,
            "status": "pending",
            "count": 0,
            "format": extractors.VERSION,
            "sha256": self.package_id or None,
            "artifactType": artifact,
        }
        self.files.append(entry)
        journal = name in {f[0] for f in extractors.WINDOWS_JOURNALS}
        said: dict[str, Any] = {}
        index = 0
        try:
            for line in self.worker.ask("run", extractors.JOURNAL_SECONDS if journal else extractors.SECONDS, name=name, cap=cap):
                if "r" not in line:
                    said = line
                    continue
                row = extractors.to_row(name, artifact, line["r"], index, self.context)
                index += 1
                if row is not None:
                    yield from self._emit(entry, entry["name"], -1, [("event", row)])
        except Stopped as exc:
            kept = f"; the {index:,} records before are kept" if index else ""
            self._cover(volume, name, "cut" if index else "error", entry["count"], f"{exc}{kept}", entry)
            return
        if "skipped" in said:
            self._cover(volume, name, "absent", 0, said["skipped"], entry)
        elif "failed" in said:
            self._cover(volume, name, "cut" if index else "error", entry["count"], f"stopped after {index:,} records: {said['failed']}", entry)
        elif said.get("truncated"):
            self._cover(volume, name, "cut", entry["count"], f"stopped at {cap:,} records, the cap for this artifact", entry)
        else:
            self._cover(volume, name, "read", entry["count"], None if index else "read, and it holds no record", entry)

    # -- files copied out and read by their own parser --------------------
    def _list(self, volume: int, folders: tuple[str, ...], suffix: tuple[str, ...], most: int, deep: bool = False) -> tuple[list[dict[str, Any]], str | None]:
        """The files found, and why the list is not whole when it is not."""
        found: list[dict[str, Any]] = []
        said: dict[str, Any] = {}
        try:
            for line in self.worker.ask("list", LIST_SECONDS, volume=volume, folders=list(folders), suffix=list(suffix), most=most, deep=deep):
                if "path" in line:
                    found.append(line)
                else:
                    said = line
        except Stopped as exc:
            return found, f"the listing was {exc}" if str(exc).startswith("stopped") else f"the listing ended early: {exc}"
        why = [str(said["failed"])] if said.get("failed") else []
        if said.get("truncated"):
            why.append(f"listed up to the first {most:,} files")
        if said.get("unreadable"):
            why.append(f"{said['unreadable']:,} entries could not be read")
        return found, "; ".join(why) or None

    def _copies(self, volume: int, found: list[dict[str, Any]]) -> Iterator[list[tuple[dict[str, Any], str | None, str | None]]]:
        """The files copied out a group at a time: (file, its copy, or why there is none)."""
        room = max(1, (self.budget["heldCap"] - self.budget["held"]) // 3)
        largest = min(self.budget["memberCap"], room)
        group: list[dict[str, Any]] = []
        size = 0
        for f in [*found, None]:
            if group and (f is None or size + f["size"] > min(GROUP_BYTES, room) or len(group) >= GROUP_FILES):
                yield self._copy(volume, group, size)
                group, size = [], 0
            if f is None:
                return
            if f["size"] > largest:
                yield [(f, None, f"it is {size_text(f['size'])}, and the staging area has room for {size_text(largest)} at a time")]
                continue
            group.append(f)
            size += f["size"]

    def _copy(self, volume: int, group: list[dict[str, Any]], size: int) -> list[tuple[dict[str, Any], str | None, str | None]]:
        failed: dict[int, str] = {}
        done: set[int] = set()
        try:
            for line in self.worker.ask(
                "copy",
                60 + size / 1024**2,  # a megabyte a second is a disk that is failing
                volume=volume,
                files=[[i, f["path"]] for i, f in enumerate(group)],
                folder=self.worker.folder,
                each=max(f["size"] for f in group) + 1024**2,
            ):
                if "failed" in line:
                    failed[line["copied"]] = str(line["failed"])
                else:
                    done.add(line["copied"])
                    group[line["copied"]]["size"] = line["size"]
        except Stopped as exc:
            for i in range(len(group)):
                if i not in done:
                    failed.setdefault(i, f"not copied out: {exc}")
        return [(f, None if i in failed else os.path.join(self.worker.folder, str(i)), failed.get(i)) for i, f in enumerate(group)]

    def _read(self, volume: int, found: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        """Read files of a volume as the members of a collection, a group at a time."""
        for group in self._copies(volume, found):
            members = []
            for f, copy, why in group:
                name = f"volume {volume}/{str(f['path']).lstrip('/')}"
                if copy is None:
                    self.files.append({"name": name, "size": f["size"], "memberIndex": -1, "status": "error", "count": 0, "reason": why})
                    self.inventory_complete = False
                else:
                    members.append((name, f["size"], copy))
            if not members:
                continue
            size = sum(m[1] for m in members)
            # each group has the allowance of a package of its own: a disk holds more than one
            self.budget.update(bytes=0, files=0, decodes=0, decodeSeconds=0.0)
            self.budget["held"] += size
            self._group = members
            try:
                yield from super()._iterate()
            finally:
                self._group = None
                self._unstage(size)
                for _name, _size, copy in members:
                    with contextlib.suppress(OSError):
                        os.unlink(copy)

    def _files(self, volume: int, name: str, folders: tuple[str, ...], suffix: tuple[str, ...], artifact: str | None) -> Iterator[dict[str, Any]]:
        found, partial = self._list(volume, folders, suffix, package.MAX_FILES)
        if not found:
            self._cover(volume, name, "error" if partial else "absent", 0, partial or "none in their usual folders")
            return
        first = len(self.files)
        before = sum(self.counts.values())
        yield from self._read(volume, found)
        entries = self.files[first:]
        bad = [f for f in entries if f["status"] in ("error", "unsupported", "skipped")]
        why = [partial] if partial else []
        if bad:
            why.append(f"{len(bad):,} of {len(found):,} files not read whole, the first {bad[0]['name'].rpartition('/')[2]}: {bad[0].get('reason')}")
        count = sum(self.counts.values()) - before
        status = "read" if not why else "cut" if count else "error"
        self._cover(volume, name, status, count, "; ".join([f"{len(found):,} files", *why]), files=len(found))

    def _shortcuts(self, volume: int) -> Iterator[dict[str, Any]]:
        """What each user's shortcuts start or point to, the recent files among them."""
        found, partial = self._list(volume, ("/Users", "/ProgramData/Microsoft/Windows/Start Menu"), (".lnk",), MAX_SHORTCUTS, deep=True)
        found = [f for f in found if f["size"] <= 1024**2]
        if not found:
            self._cover(volume, "shortcuts", "error" if partial else "absent", 0, partial or "none in the folders of the users")
            return
        entry: dict[str, Any] = {"name": f"image!/volume {volume}/shortcuts", "size": 0, "memberIndex": -1, "status": "pending", "count": 0}
        entry.update(format=extractors.VERSION, sha256=self.package_id or None, artifactType="shortcut")
        self.files.append(entry)
        bad = 0
        index = 0
        for group in self._copies(volume, found):
            for f, copy, _why in group:
                said: dict[str, Any] = {}
                if copy is not None:
                    with contextlib.suppress(Exception), open(copy, "rb") as fh:
                        said = lnk.parse(fh.read())
                    with contextlib.suppress(OSError):
                        os.unlink(copy)
                if not said.get("commandLine"):
                    bad += 1
                    continue
                row = {
                    "recordKind": "observation",
                    "artifactType": "shortcut",
                    "eventId": None,
                    "ts": None,
                    "sourceIndex": index,
                    "parserVersion": extractors.VERSION,
                    "provider": "REMN Disk",
                    "category": "disk:shortcut",
                    "path": f["path"],
                    "image": said.get("target"),
                    "commandLine": said["commandLine"],
                    "data": {**said, "path": f["path"], "modifiedOnDisk": f["modified"]},
                    "summary": f"shortcut {f['path']} to {said['commandLine']}"[:2000],
                }
                index += 1
                yield from self._emit(entry, entry["name"], -1, [("event", row)])
        why = [partial] if partial else []
        if bad:
            why.append(f"{bad:,} name no target this reader knows (a shell folder, a store app) or could not be read")
        self._cover(volume, "shortcuts", "cut" if partial else "read", entry["count"], "; ".join([f"{len(found):,} files", *why]), entry)

    # -- a volume without an operating system -----------------------------
    def _volume(self, volume: dict[str, Any]) -> Iterator[dict[str, Any]]:
        n = volume["volume"]
        found, partial = self._list(n, (), (), MAX_LISTED)
        logs = [f for f in found if f["path"].lower().endswith(".evtx")]
        order = {ext: i for i, ext in enumerate(images.FIRST)}
        room = MAX_HASHED_BYTES
        chosen = []
        for f in sorted(found, key=lambda f: order.get(f["path"].rpartition(".")[2].lower(), len(order))):
            if f["path"].rpartition(".")[2].lower() not in order or len(chosen) >= MAX_HASHED:
                break
            if f["size"] <= min(room, MAX_HASHED_FILE):
                chosen.append(f)
                room -= f["size"]
        by_path = {f["path"]: f for f in found}
        if chosen:
            try:
                for line in self.worker.ask("hash", LIST_SECONDS, volume=n, paths=[f["path"] for f in chosen]):
                    by_path[line["path"]].update({k: v for k, v in line.items() if k in ("sha256", "md5", "program")})
            except Stopped as exc:
                partial = "; ".join(x for x in (partial, f"the hashing was {exc}") if x)
        entry: dict[str, Any] = {"name": f"image!/volume {n}/files", "size": volume["size"], "memberIndex": -1, "status": "pending", "count": 0}
        entry.update(format=volume["format"], sha256=self.package_id or None, artifactType="image-file")
        self.files.append(entry)
        links = {f["path"]: f for f in found if f["path"].lower().endswith(".lnk") and f["size"] <= 1024**2}
        for group in self._copies(n, list(links.values())[:MAX_HASHED]):
            for f, copy, _why in group:
                if copy is not None:
                    with contextlib.suppress(Exception), open(copy, "rb") as fh:
                        f["lnk"] = lnk.parse(fh.read())
                    with contextlib.suppress(OSError):
                        os.unlink(copy)
        for i, f in enumerate(found):
            details: dict[str, Any] | None = {"details": {"lnk": f["lnk"]}} if f.get("lnk") else None
            if f.get("program"):
                details = {**(details or {}), "realExt": "exe"}
            row = package._image_row({**f, "kind": "file"}, volume, details, self.context)
            row.update(parserVersion=extractors.VERSION, provider="REMN Disk", category="disk:image-file")
            yield from self._emit(entry, f"volume {n}/{f['path'].lstrip('/')}", i, [("event", row)])
        said = f"{len(found):,} files listed, the {len(chosen):,} that can run or carry something hashed" if found else "the volume holds no file"
        self._cover(n, "files", "cut" if partial else "read", entry["count"], "; ".join(x for x in (said, partial) if x), entry)
        if logs:
            yield from self._logs(n, logs)

    def _logs(self, volume: int, logs: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
        first, before = len(self.files), sum(self.counts.values())
        yield from self._read(volume, logs)
        bad = [f for f in self.files[first:] if f["status"] in ("error", "unsupported", "skipped")]
        count = sum(self.counts.values()) - before
        why = f"; {len(bad):,} not read whole, the first: {bad[0].get('reason')}" if bad else ""
        self._cover(volume, "event logs", ("cut" if count else "error") if bad else "read", count, f"{len(logs):,} files{why}", files=len(logs))

    # -- the chain of custody ---------------------------------------------
    def _verify(self) -> None:
        """Compare the disk with the hash the acquisition tool stored in the image, when it did."""
        assert self.layout is not None
        stored = self.layout["stored"]
        if not stored:
            self.integrity = {"status": "none", "reason": "the image stores no hash of the disk"}
            return
        if not self.verify:
            self.integrity = {"status": "pending", "stored": stored, "reason": "the disk was not read again to compare it"}
            return
        said: dict[str, Any] = {}
        try:
            # ten megabytes a second at the least, and ten minutes whatever the size
            for line in self.worker.ask("digest", 600 + self.layout["size"] / 10e6):
                said = line
        except Stopped as exc:
            self.integrity = {"status": "pending", "stored": stored, "reason": f"the disk could not be read whole: {exc}"}
            return
        same = all(said.get(k) == v for k, v in stored.items()) and said.get("size") == said.get("of")
        self.integrity = {"status": "verified" if same else "mismatch", "stored": stored, "computed": {k: said.get(k) for k in ("md5", "sha1")}}


class DiskWork(_Work):
    format = FORMAT

    def __init__(self, spec: dict[str, Any], deadline: float | None, run_engine: Any) -> None:
        super().__init__(spec, deadline, run_engine)
        o = self.options
        path = str(self.path)
        self.source = DiskSource(
            self.name,
            path,
            [str(p) for p in o.get("parts") or [path]],
            None,
            self.tmp_dir,
            ParseContext(analyze_attachments=False),
            bool(o.get("include_raw", True)),
            str(o.get("package_id") or ""),
            budget=o.get("budget"),
        )
        self.source.probe = bool(o.get("probe"))
        self.source.verify = o.get("verify") is not False
        self.source.engines = list(o.get("engines") or [])
        self.source.filesystem = bool(o.get("filesystem"))
        self.source.dates = m365.date_setting(o.get("dates"))
        self.source.run_engine = run_engine
        self.findings = self.source.findings
        self._rows: Iterator[dict[str, Any]] | None = None

    def __iter__(self) -> Iterator[dict[str, Any]]:
        self._rows = iter(self.source)
        return self._rows

    def entries(self) -> int:
        return len(self.source.files)

    def state(self) -> dict[str, Any]:
        return {"format": self.format, "stats": self.source.stats(), "engineSummaries": self.source.engine_summaries}

    def stop(self) -> None:
        self.source.inventory_complete = False

    def close(self) -> None:
        closer = getattr(self._rows, "close", None)
        if closer is not None:
            closer()
        self.source.close()
