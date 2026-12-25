"""The contents of a small disk image, read by a bounded worker process.

`listing` is what the rest of REMN calls, for an image attached to a mail and for one inside a
package. It returns every file the image names, with its hashes and, for those small enough to look
into, a copy in a folder that is removed at the end.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

VERSION = "remn-image/1"
MAX_RSS = 512 * 1024**2
MAX_SECONDS = 30.0
EXTENSIONS = (".iso", ".img", ".udf", ".vhd", ".vhdx")
# the names read first when an image holds more than is looked into
FIRST = (
    "lnk exe dll scr com pif cpl msi js jse vbs vbe wsf wsh hta bat cmd ps1 sct url library-ms search-ms settingcontent-ms "
    "chm one iso img vhd vhdx zip rar 7z cab docm xlsm xlam xll pptm doc xls rtf html htm svg pdf docx xlsx eml msg evtx"
).split()


@dataclass
class Listing:
    container: str = ""
    volumes: list[dict[str, Any]] = field(default_factory=list)
    files: list[dict[str, Any]] = field(default_factory=list)
    # why the listing is not whole, when a limit or a crash ended it
    stopped: str | None = None

    @property
    def readable(self) -> bool:
        """Whether at least one volume was listed. When none was, the reasons are on the volumes."""
        return any(v.get("reason") is None for v in self.volumes)

    def reasons(self) -> str:
        said = [str(v["reason"]) for v in self.volumes if v.get("reason")]
        return "; ".join([*said, *([self.stopped] if self.stopped else [])]) or "no volume or file system recognised in this image"

    def notes(self) -> list[str]:
        """What the analyst has to know of a listing that is not whole."""
        out = [str(n) for v in self.volumes for n in v.get("notes") or []]
        if self.readable:
            out += [f"volume {i + 1}: {v['reason']}" for i, v in enumerate(self.volumes) if v.get("reason")]
        return out + ([self.stopped] if self.stopped else [])


def is_image(head: bytes, tail: bytes = b"", at_32k: bytes = b"") -> str | None:
    """The kind of image a file starts as, or None. `at_32k` is its bytes from 0x8000 on, where an
    optical disc says what it is, and `tail` its last 512, where a fixed VHD does."""
    from services.parsers import imagefs

    if at_32k[1:6] == b"CD001":
        return "iso"
    if at_32k[1:6] in (b"BEA01", b"NSR02", b"NSR03"):
        return "udf"
    if head.startswith(b"vhdxfile"):
        return "vhdx"
    if head.startswith(b"conectix") or tail.startswith(b"conectix"):
        return "vhd"
    if head[:12] == b"\x00" + b"\xff" * 10 + b"\x00":
        return "iso"
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        if imagefs.looks_like_fat(head) or head[3:11] in (b"NTFS    ", b"EXFAT   "):
            return "img"
        entries = [head[446 + 16 * i : 462 + 16 * i] for i in range(4)]
        if all(e[0] in (0, 0x80) for e in entries) and any(e[4] and any(e[8:12]) and any(e[12:16]) for e in entries):
            return "img"
    return None


def is_image_file(path: str) -> str | None:
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        head = fh.read(512)
        fh.seek(0x8000)
        disc = fh.read(8)
        fh.seek(max(0, size - 512))
        return is_image(head, fh.read(512), disc)


def is_image_bytes(data: bytes) -> str | None:
    return is_image(data[:512], data[-512:], data[0x8000:0x8008])


@contextlib.contextmanager
def listing(path: str, tmp_dir: str | None, *, read: int, keep: int, each: int, files: int, seconds: float = MAX_SECONDS) -> Iterator[tuple[Listing, str]]:
    """The listing of an image and the folder its copied files are in, each under its number ("f").

    read: the most bytes read out of it to hash. keep, each, files: the most bytes, the largest file
    and the number of files copied out."""
    from services.ingest.isolation import child_env

    folder = tempfile.mkdtemp(dir=tmp_dir, suffix=".image")
    process = None
    try:
        limits = {"read": read, "keep": keep, "each": each, "files": files, "first": FIRST}
        process = subprocess.Popen(
            [sys.executable, str(Path(__file__).with_name("image_worker.py")), path, folder, json.dumps(limits)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=child_env(home=folder),
            cwd=folder,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        yield _collect(process, folder, seconds), folder
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        shutil.rmtree(folder, ignore_errors=True)


def _collect(process: subprocess.Popen, folder: str, seconds: float) -> Listing:
    out = Listing()
    started = time.monotonic()
    with contextlib.suppress(psutil.Error):
        monitor = psutil.Process(process.pid)
        while process.poll() is None:
            if monitor.memory_info().rss > MAX_RSS:
                out.stopped = f"stopped at the {MAX_RSS // 1024**2} MiB memory limit; what was listed before is kept"
            elif time.monotonic() - started > seconds:
                out.stopped = f"stopped at the {seconds:g}-second time limit; what was listed before is kept"
            if out.stopped:
                process.kill()
                break
            time.sleep(0.01)
    process.wait()
    done = False
    by_number: dict[int, dict[str, Any]] = {}
    try:
        with open(os.path.join(folder, "listing"), encoding="utf-8") as fh:
            for line in fh:
                try:
                    said = json.loads(line)
                except ValueError:
                    break  # the last line of a worker that was stopped
                if "f" in said:
                    by_number[said["f"]] = said
                    out.files.append(said)
                elif "volume" in said:
                    out.volumes.append(said)
                elif "h" in said and said["h"] in by_number:
                    by_number[said["h"]].update({k: v for k, v in said.items() if k != "h"})
                elif "container" in said:
                    out.container = said["container"]
                done = done or "done" in said
    except OSError:
        pass
    if not done and not out.stopped:
        out.stopped = "the image could not be read to its end: its reader stopped on an error"
    return out
