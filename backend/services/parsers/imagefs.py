"""The file list of a small disk image: ISO 9660 (with Joliet and Rock Ridge), UDF, FAT, and VHD.

Written for the images that arrive as lures: a few megabytes, made by whoever wants them opened,
and possibly broken on purpose. So nothing here trusts a length, a pointer or a count: every read
is bounded by the image, every walk by a number of entries and by the places it has already been,
and a structure that makes no sense ends that walk with a note rather than the reading. Only the
standard library is used. NTFS, exFAT and VHDX are opened by the worker with other libraries
(image_worker.py), which plugs them into the same Volume and File shapes.

An image can show different files to different systems: an ISO may hold three trees over the same
sectors. The tree Windows shows is the one listed, and a file only another tree names is listed too,
marked, because hiding it there is a choice somebody made.
"""

from __future__ import annotations

import datetime as dt
import io
import struct
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, BinaryIO

SECTOR = 2048
MAX_ENTRIES = 20_000
MAX_DEPTH = 64
# a directory larger than this is damage or a trap: at 34 bytes an entry it would hold 240,000 names
MAX_DIRECTORY = 8 * 1024**2
MAX_PARTITIONS = 128
CHUNK = 1024**2


class ImageError(ValueError):
    """Why an image or one of its volumes cannot be listed, in words for the analyst."""


@dataclass
class File:
    path: str
    size: int
    modified: str | None = None
    hidden: bool = False
    # "file", "dir" or "link"
    kind: str = "file"
    note: str | None = None
    # yields the content, never more than `size` bytes
    content: Callable[[], Iterator[bytes]] | None = None


@dataclass
class Volume:
    """One file system of an image, or a part of the image that could not be read as one."""

    format: str
    offset: int = 0
    size: int = 0
    label: str = ""
    files: Callable[[], Iterator[File]] | None = None
    # why its files are not listed
    reason: str | None = None
    notes: list[str] = field(default_factory=list)


class Window(io.RawIOBase):
    """A part of a file as a file of its own, that never reads outside that part."""

    def __init__(self, fh: BinaryIO, offset: int, size: int) -> None:
        self._fh, self._offset, self.size, self._pos = fh, offset, max(0, size), 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = 0 if whence == io.SEEK_SET else self._pos if whence == io.SEEK_CUR else self.size
        self._pos = max(0, base + offset)
        return self._pos

    def read(self, n: int = -1) -> bytes:
        left = max(0, self.size - self._pos)
        n = left if n is None or n < 0 else min(n, left)
        if not n:
            return b""
        self._fh.seek(self._offset + self._pos)
        data = self._fh.read(n)
        self._pos += len(data)
        return data

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


class RawSectors(io.RawIOBase):
    """A CD image that kept its 2,352-byte sectors (.bin, some .img), read as its 2,048 data bytes."""

    def __init__(self, fh: BinaryIO, size: int, skip: int) -> None:
        self._fh, self._skip, self.size, self._pos = fh, skip, size // 2352 * SECTOR, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = 0 if whence == io.SEEK_SET else self._pos if whence == io.SEEK_CUR else self.size
        self._pos = max(0, base + offset)
        return self._pos

    def read(self, n: int = -1) -> bytes:
        left = max(0, self.size - self._pos)
        n = left if n is None or n < 0 else min(n, left)
        out = bytearray()
        while n > 0:
            sector, within = divmod(self._pos, SECTOR)
            self._fh.seek(sector * 2352 + self._skip + within)
            data = self._fh.read(min(n, SECTOR - within))
            if not data:
                break
            out += data
            self._pos += len(data)
            n -= len(data)
        return bytes(out)


def read_at(fh: BinaryIO, offset: int, size: int) -> bytes:
    fh.seek(offset)
    return fh.read(size)


def _runs(fh: BinaryIO, runs: list[tuple[int | None, int]], size: int) -> Iterator[bytes]:
    """The bytes of (offset, length) runs, `size` of them in all; a run at None is a hole of zeros."""
    left = size
    for offset, length in runs:
        length = min(length, left)
        done = 0
        while done < length:
            n = min(CHUNK, length - done)
            data = bytes(n) if offset is None else read_at(fh, offset + done, n)
            if not data:
                return
            yield data
            done += len(data)
        left -= length
        if left <= 0:
            return


# ---------------------------------------------------------------------------
# ISO 9660, Joliet, Rock Ridge
# ---------------------------------------------------------------------------
def _iso_time(b: bytes) -> str | None:
    try:
        zone = dt.timezone(dt.timedelta(minutes=15 * struct.unpack("b", b[6:7])[0]))
        return dt.datetime(1900 + b[0], b[1], b[2], b[3], b[4], b[5], tzinfo=zone).astimezone(dt.UTC).isoformat()
    except (ValueError, IndexError, struct.error, OverflowError):
        return None


@dataclass
class _Record:
    name: bytes
    extent: int
    size: int
    flags: int
    modified: str | None
    system_use: bytes


def _iso_records(data: bytes, block: int) -> Iterator[_Record]:
    pos = 0
    while pos < len(data):
        length = data[pos]
        if length == 0:
            # records do not cross a sector: the rest of this one is padding
            pos = (pos // block + 1) * block
            continue
        rec = data[pos : pos + length]
        pos += length
        if len(rec) < 34:
            return
        n = rec[32]
        name = rec[33 : 33 + n]
        yield _Record(
            name, struct.unpack_from("<I", rec, 2)[0], struct.unpack_from("<I", rec, 10)[0], rec[25], _iso_time(rec[18:25]), rec[33 + n + (1 - n % 2) :]
        )


def _rock_ridge(fh: BinaryIO, area: bytes, block: int, skip: int) -> tuple[str | None, bool]:
    """The POSIX name of a record, and whether it is a symbolic link."""
    name, link = b"", False
    area = area[skip:]
    for _ in range(8):  # continuation areas
        more = None
        pos = 0
        while pos + 4 <= len(area):
            sig, length = area[pos : pos + 2], area[pos + 2]
            if length < 4:
                break
            body = area[pos + 4 : pos + length]
            if sig == b"NM" and body:
                name += body[1:]
            elif sig == b"SL":
                link = True
            elif sig == b"CE" and len(body) >= 24:
                at, off, size = struct.unpack_from("<I", body, 0)[0], struct.unpack_from("<I", body, 8)[0], struct.unpack_from("<I", body, 16)[0]
                more = read_at(fh, at * block + off, min(size, block))
            elif sig == b"ST":
                break
            pos += length
        if not more:
            break
        area = more
    return (name.decode("utf-8", "replace") if name else None), link


def _iso_tree(fh: BinaryIO, root: _Record, block: int, joliet: bool, notes: list[str]) -> Iterator[tuple[File, int]]:
    """Every entry under root with the sector it starts at."""
    seen = {root.extent}
    stack = [(root, "", 0)]
    skip = 0
    count = 0
    while stack:
        directory, prefix, depth = stack.pop()
        data = read_at(fh, directory.extent * block, min(directory.size, MAX_DIRECTORY))
        pending: list[_Record] = []
        for i, rec in enumerate(_iso_records(data, block)):
            if rec.name in (b"\x00", b"\x01"):
                if i == 0 and not prefix and rec.system_use[:2] == b"SP" and len(rec.system_use) >= 7:
                    skip = rec.system_use[6]
                continue
            count += 1
            if count > MAX_ENTRIES:
                notes.append(f"stopped at {MAX_ENTRIES:,} entries")
                return
            link = False
            if joliet:
                name = rec.name.decode("utf-16-be", "replace")
            else:
                name = rec.name.decode("latin-1")
                posix, link = _rock_ridge(fh, rec.system_use, block, skip) if rec.system_use else (None, False)
                name = posix or name
            stem, semi, version = name.rpartition(";")
            if semi and version.isdigit():
                name = stem.rstrip(".") if stem.endswith(".") and not joliet else stem
            path = f"{prefix}{name}"
            hidden = bool(rec.flags & 1)
            if rec.flags & 2:
                yield File(path, 0, rec.modified, hidden, "dir"), rec.extent
                if rec.extent in seen or depth >= MAX_DEPTH:
                    notes.append(f"{path}: a directory that leads back to one already read")
                    continue
                seen.add(rec.extent)
                stack.append((rec, path + "/", depth + 1))
                continue
            pending.append(rec)
            if rec.flags & 0x80:
                continue  # the file goes on in the next record
            size = sum(r.size for r in pending)
            runs: list[tuple[int | None, int]] = [(r.extent * block, r.size) for r in pending]
            first = pending[0].extent
            pending = []
            yield (
                File(path, 0 if link else size, rec.modified, hidden, "link" if link else "file", content=lambda runs=runs, size=size: _runs(fh, runs, size)),
                first,
            )


def iso9660(fh: BinaryIO, size: int) -> Volume | None:
    """The ISO 9660 volume of an image, or None. Its Joliet tree when it has one, as Windows shows it."""
    primary = joliet = None
    label = ""
    boot = False
    for sector in range(16, 16 + 64):
        d = read_at(fh, sector * SECTOR, SECTOR)
        if len(d) < 190 or d[1:6] != b"CD001" or d[0] == 255:
            break
        if d[0] == 0 and d[7:30] == b"EL TORITO SPECIFICATION":
            boot = True
        elif d[0] in (1, 2):
            root = next(_iso_records(d[156:190], SECTOR), None)
            block = struct.unpack_from("<H", d, 128)[0]
            if root is None or block not in (512, 1024, 2048):
                continue
            if d[0] == 1 and primary is None:
                primary = (root, block)
                label = d[40:72].decode("latin-1").strip(" \x00")
            elif d[0] == 2 and d[88:91] in (b"%/@", b"%/C", b"%/E") and joliet is None:
                joliet = (root, block)
                label = d[40:72].decode("utf-16-be", "replace").strip(" \x00") or label
    if primary is None and joliet is None:
        return None
    volume = Volume("iso9660+joliet" if joliet else "iso9660", 0, size, label)
    if boot:
        volume.notes.append("holds an El Torito boot image")

    def files() -> Iterator[File]:
        shown: set[tuple[int, int]] = set()
        if joliet:
            for f, extent in _iso_tree(fh, joliet[0], joliet[1], True, volume.notes):
                shown.add((extent, f.size))
                yield f
        if primary:
            for f, extent in _iso_tree(fh, primary[0], primary[1], False, volume.notes):
                if not joliet:
                    yield f
                elif f.kind == "file" and f.size and (extent, f.size) not in shown:
                    f.note = "only in the ISO 9660 tree: Windows shows the Joliet tree, which does not name it"
                    yield f

    volume.files = files
    return volume


# ---------------------------------------------------------------------------
# UDF
# ---------------------------------------------------------------------------
def _tag(d: bytes) -> int:
    """The type of a UDF descriptor, or 0 when its tag's checksum is wrong."""
    if len(d) < 16 or sum(d[:4] + d[5:16]) & 0xFF != d[4]:
        return 0
    return struct.unpack_from("<H", d)[0]


def _dstring(b: bytes) -> str:
    """An OSTA compressed string: 8 or 16 bits a character, as its first byte says."""
    if not b:
        return ""
    if b[0] in (8, 254):
        return b[1:].decode("latin-1")
    if b[0] in (16, 255):
        return b[1:].decode("utf-16-be", "replace")
    return b[1:].decode("latin-1")


def _udf_time(b: bytes) -> str | None:
    try:
        zone, year, month, day, hour, minute, second = struct.unpack_from("<HhBBBBB", b)
        offset = zone & 0xFFF
        offset = offset - 0x1000 if offset & 0x800 else offset
        tz = dt.UTC if offset == -2047 else dt.timezone(dt.timedelta(minutes=offset))
        return dt.datetime(year, month, day, hour, minute, second, tzinfo=tz).astimezone(dt.UTC).isoformat()
    except (ValueError, struct.error, OverflowError):
        return None


class _Udf:
    def __init__(self, fh: BinaryIO, size: int, block: int) -> None:
        self.fh, self.size, self.block = fh, size, block
        self.partitions: dict[int, int] = {}  # partition number -> its first byte
        # partition reference -> a function from a block to a byte offset
        self.maps: list[Callable[[int], int] | None] = []
        self.label = ""
        self.fsd: tuple[int, int] | None = None

    def descriptors(self, start: int, length: int) -> None:
        logical = None
        for i in range(min(length // self.block, 256)):
            d = read_at(self.fh, start * self.block + i * self.block, self.block)
            tag = _tag(d)
            if tag == 5:
                number, first = struct.unpack_from("<H", d, 22)[0], struct.unpack_from("<I", d, 188)[0]
                self.partitions[number] = first * self.block
            elif tag == 6:
                logical = d
            elif tag == 8 or tag == 0:
                break
        if logical is None or not self.partitions:
            raise ImageError("the UDF volume describes no partition")
        self.label = _dstring(logical[84 : 84 + max(1, min(127, logical[211]))]).strip("\x00")
        lbn, ref = struct.unpack_from("<IH", logical, 248 + 4)
        self.fsd = (lbn, ref)
        pos, count = 440, struct.unpack_from("<I", logical, 268)[0]
        for _ in range(min(count, 8)):
            kind, length = logical[pos], logical[pos + 1]
            if length < 6 or pos + length > len(logical):
                break
            m = logical[pos : pos + length]
            pos += length
            if kind == 1:
                base = self.partitions.get(struct.unpack_from("<H", m, 4)[0])
                self.maps.append(None if base is None else (lambda b, base=base: base + b * self.block))
            elif b"*UDF Metadata Partition" in m and length >= 64:
                base = self.partitions.get(struct.unpack_from("<H", m, 38)[0])
                self.maps.append(self._metadata(base, struct.unpack_from("<I", m, 40)[0]) if base is not None else None)
            elif b"*UDF Sparable Partition" in m:
                base = self.partitions.get(struct.unpack_from("<H", m, 38)[0])
                self.maps.append(None if base is None else (lambda b, base=base: base + b * self.block))
            else:
                self.maps.append(None)

    def _metadata(self, base: int, location: int) -> Callable[[int], int] | None:
        """The metadata partition of UDF 2.50 and later is a file: its blocks are found through its runs."""
        entry = self._entry(base + location * self.block, lambda b: base + b * self.block)
        if entry is None or entry["runs"] is None:
            return None
        runs = entry["runs"]

        def at(block: int) -> int:
            wanted = block * self.block
            for offset, length in runs:
                if wanted < length and offset is not None:
                    return offset + wanted
                wanted -= length
            raise ImageError("a UDF metadata block lies outside its partition")

        return at

    def at(self, block: int, ref: int) -> int:
        where = self.maps[ref] if ref < len(self.maps) else None
        if where is None:
            raise ImageError("a UDF partition of a kind that is not read (a multi-session or rewritable disc)")
        return where(block)

    def _entry(self, offset: int, here: Callable[[int], int]) -> dict[str, Any] | None:
        d = read_at(self.fh, offset, self.block)
        tag = _tag(d)
        if tag not in (261, 266):
            return None
        kind = d[16 + 11]
        flags = struct.unpack_from("<H", d, 16 + 18)[0]
        size = struct.unpack_from("<Q", d, 56)[0]
        if tag == 261:
            modified, ea, ad, start = d[84:96], struct.unpack_from("<I", d, 168)[0], struct.unpack_from("<I", d, 172)[0], 176
        else:
            modified, ea, ad, start = d[92:104], struct.unpack_from("<I", d, 208)[0], struct.unpack_from("<I", d, 212)[0], 216
        start += ea
        area = d[start : start + ad]
        out: dict[str, Any] = {"kind": kind, "size": size, "modified": _udf_time(modified), "inline": None, "runs": None}
        form = flags & 7
        if form == 3:
            out["inline"] = area[:size]
            return out
        if form not in (0, 1):
            return None
        width = 8 if form == 0 else 16
        runs: list[tuple[int | None, int]] = []
        for _ in range(256):  # areas that continue the list of runs
            more = None
            for pos in range(0, len(area) - width + 1, width):
                raw, block = struct.unpack_from("<II", area, pos)
                length, state = raw & 0x3FFFFFFF, raw >> 30
                if not length:
                    break
                ref = struct.unpack_from("<H", area, pos + 8)[0] if form else None
                where = here if ref is None else (lambda b, ref=ref: self.at(b, ref))
                if state == 3:
                    more = where(block)
                    break
                runs.append((where(block) if state == 0 else None, length))
            if more is None or len(runs) > 100_000:
                break
            d = read_at(self.fh, more, self.block)
            if _tag(d) != 258:
                break
            area = d[24 : 24 + struct.unpack_from("<I", d, 20)[0]]
        out["runs"] = runs
        return out

    def entry(self, block: int, ref: int) -> dict[str, Any] | None:
        return self._entry(self.at(block, ref), lambda b: self.at(b, ref))

    def content(self, entry: dict[str, Any], limit: int | None = None) -> Iterator[bytes]:
        size = entry["size"] if limit is None else min(entry["size"], limit)
        if entry["inline"] is not None:
            yield entry["inline"][:size]
        else:
            yield from _runs(self.fh, entry["runs"], size)

    def files(self, notes: list[str]) -> Iterator[File]:
        assert self.fsd is not None
        d = read_at(self.fh, self.at(*self.fsd), self.block)
        if _tag(d) != 256:
            raise ImageError("the UDF volume has no file set")
        root = struct.unpack_from("<IH", d, 400 + 4)
        seen = {root}
        stack = [(root, "", 0)]
        count = 0
        while stack:
            place, prefix, depth = stack.pop()
            directory = self.entry(*place)
            if directory is None:
                notes.append(f"{prefix or '/'}: the directory entry is damaged")
                continue
            data = b"".join(self.content(directory, MAX_DIRECTORY))
            pos = 0
            while pos + 38 <= len(data) and _tag(data[pos:]) == 257:
                traits, n = data[pos + 18], data[pos + 19]
                icb = struct.unpack_from("<IH", data, pos + 20 + 4)
                use = struct.unpack_from("<H", data, pos + 36)[0]
                name = _dstring(data[pos + 38 + use : pos + 38 + use + n])
                pos += (38 + use + n + 3) & ~3
                if traits & 8 or traits & 4:
                    continue  # the parent, or a deleted name
                count += 1
                if count > MAX_ENTRIES:
                    notes.append(f"stopped at {MAX_ENTRIES:,} entries")
                    return
                path = prefix + name
                entry = self.entry(*icb)
                if entry is None:
                    yield File(path, 0, note="its UDF file entry is damaged or of a kind that is not read")
                    continue
                hidden = bool(traits & 1)
                if traits & 2:
                    yield File(path, 0, entry["modified"], hidden, "dir")
                    if icb in seen or depth >= MAX_DEPTH:
                        notes.append(f"{path}: a directory that leads back to one already read")
                        continue
                    seen.add(icb)
                    stack.append((icb, path + "/", depth + 1))
                elif entry["kind"] == 12:
                    yield File(path, 0, entry["modified"], hidden, "link")
                else:
                    yield File(path, entry["size"], entry["modified"], hidden, content=lambda e=entry: self.content(e))


def udf(fh: BinaryIO, size: int) -> Volume | None:
    """The UDF volume of an image, or None when it carries none."""
    marks = {read_at(fh, 16 * SECTOR + i * SECTOR + 1, 5) for i in range(16)}
    if not marks & {b"NSR02", b"NSR03"}:
        return None
    volume = Volume("udf", 0, size)
    for block in (2048, 512, 4096):
        for anchor in (256, size // block - 1, size // block - 257, 512):
            d = read_at(fh, anchor * block, block) if anchor > 0 else b""
            if _tag(d) != 2 or struct.unpack_from("<I", d, 12)[0] != anchor:
                continue
            length, start = struct.unpack_from("<II", d, 16)
            disc = _Udf(fh, size, block)
            try:
                disc.descriptors(start, length)
            except (ImageError, struct.error, IndexError) as exc:
                volume.reason = str(exc)
                continue
            volume.reason, volume.label = None, disc.label
            volume.files = lambda disc=disc: disc.files(volume.notes)
            return volume
    volume.reason = volume.reason or "the UDF volume has no anchor: it is cut short or damaged"
    return volume


# ---------------------------------------------------------------------------
# FAT
# ---------------------------------------------------------------------------
def _fat_time(date: int, time: int) -> str | None:
    try:
        # FAT keeps local time without a zone: it is given without one, not as UTC
        return dt.datetime(1980 + (date >> 9), date >> 5 & 15, date & 31, time >> 11, time >> 5 & 63, min(59, (time & 31) * 2)).isoformat()
    except ValueError:
        return None


class _Fat:
    def __init__(self, fh: BinaryIO, size: int) -> None:
        b = read_at(fh, 0, 512)
        self.fh = fh
        self.sector, per, reserved, fats, roots, small = struct.unpack_from("<HBHBHH", b, 11)
        large = struct.unpack_from("<I", b, 32)[0]
        per_fat = struct.unpack_from("<H", b, 22)[0] or struct.unpack_from("<I", b, 36)[0]
        self.cluster = self.sector * per
        root_bytes = (roots * 32 + self.sector - 1) // self.sector * self.sector
        self.root_at, self.root_size = (reserved + fats * per_fat) * self.sector, root_bytes
        self.data_at = self.root_at + root_bytes
        total = min((small or large) * self.sector, size)
        self.clusters = max(0, total - self.data_at) // self.cluster
        self.bits = 12 if self.clusters < 4085 else 16 if self.clusters < 65525 else 32
        self.root = struct.unpack_from("<I", b, 44)[0] if self.bits == 32 else 0
        self.fat = read_at(fh, reserved * self.sector, min(per_fat * self.sector, (self.clusters + 2) * 4))
        self.label = ""

    def next(self, cluster: int) -> int:
        try:
            if self.bits == 32:
                return struct.unpack_from("<I", self.fat, cluster * 4)[0] & 0x0FFFFFFF
            if self.bits == 16:
                return struct.unpack_from("<H", self.fat, cluster * 2)[0]
            pair = struct.unpack_from("<H", self.fat, cluster * 3 // 2)[0]
            return pair >> 4 if cluster & 1 else pair & 0xFFF
        except struct.error:
            return 0

    def chain(self, first: int, size: int) -> list[tuple[int | None, int]]:
        """The runs of a chain of clusters, no longer than size and never through a cluster twice."""
        runs: list[tuple[int | None, int]] = []
        seen: set[int] = set()
        cluster, left = first, size
        while left > 0 and 2 <= cluster < self.clusters + 2 and cluster not in seen:
            seen.add(cluster)
            at = self.data_at + (cluster - 2) * self.cluster
            if runs and runs[-1][0] is not None and runs[-1][0] + runs[-1][1] == at:
                runs[-1] = (runs[-1][0], runs[-1][1] + self.cluster)
            else:
                runs.append((at, self.cluster))
            left -= self.cluster
            cluster = self.next(cluster)
        return runs

    def files(self, notes: list[str]) -> Iterator[File]:
        root = (
            b"".join(_runs(self.fh, self.chain(self.root, MAX_DIRECTORY), MAX_DIRECTORY)) if self.bits == 32 else read_at(self.fh, self.root_at, self.root_size)
        )
        stack = [(root, "", 0)]
        seen: set[int] = set()
        count = deleted = 0
        while stack:
            data, prefix, depth = stack.pop()
            parts: dict[int, bytes] = {}
            check = -1
            for pos in range(0, len(data) - 31, 32):
                e = data[pos : pos + 32]
                if e[0] == 0:
                    break
                if e[0] == 0xE5:
                    deleted += e[11] != 0x0F
                    parts = {}
                    continue
                if e[11] & 0x3F == 0x0F:
                    if e[0] & 0x40:
                        parts, check = {}, e[13]
                    if e[13] == check:
                        parts[e[0] & 0x1F] = e[1:11] + e[14:26] + e[28:32]
                    continue
                long, parts = parts, {}
                if e[11] & 8:
                    if not prefix:
                        self.label = e[:11].decode("cp437").strip()
                    continue
                stem, ext = e[:8].decode("cp437").rstrip(), e[8:11].decode("cp437").rstrip()
                # Windows keeps an all lower-case short name in two bits rather than as a long name
                stem, ext = stem.lower() if e[12] & 8 else stem, ext.lower() if e[12] & 16 else ext
                name = f"{stem}.{ext}" if ext else stem
                if name in (".", ".."):
                    continue
                short = 0
                for byte in e[:11]:
                    short = ((short & 1) << 7) + (short >> 1) + byte & 0xFF
                if long and short == check and sorted(long) == list(range(1, len(long) + 1)):
                    name = b"".join(long[i] for i in sorted(long)).decode("utf-16-le", "replace").split("\x00", 1)[0]
                count += 1
                if count > MAX_ENTRIES:
                    notes.append(f"stopped at {MAX_ENTRIES:,} entries")
                    return
                path = prefix + name
                time, date, low, size = struct.unpack_from("<HHHI", e, 22)
                first = low | (struct.unpack_from("<H", e, 20)[0] << 16 if self.bits == 32 else 0)
                modified, hidden = _fat_time(date, time), bool(e[11] & 2)
                if e[11] & 0x10:
                    yield File(path, 0, modified, hidden, "dir")
                    if first in seen or depth >= MAX_DEPTH:
                        notes.append(f"{path}: a directory that leads back to one already read")
                        continue
                    seen.add(first)
                    stack.append((b"".join(_runs(self.fh, self.chain(first, MAX_DIRECTORY), MAX_DIRECTORY)), path + "/", depth + 1))
                else:
                    yield File(path, size, modified, hidden, content=lambda first=first, size=size: _runs(self.fh, self.chain(first, size), size))
        if deleted:
            notes.append(f"{deleted:,} deleted entr{'y' if deleted == 1 else 'ies'} not listed")


def looks_like_fat(b: bytes) -> bool:
    """Whether a boot sector describes a FAT volume, by the figures it must hold rather than its label."""
    if len(b) < 512 or b[510:512] != b"\x55\xaa" or b[0] not in (0xEB, 0xE9) or b[3:11] in (b"NTFS    ", b"EXFAT   "):
        return False
    sector, per, reserved, fats = struct.unpack_from("<HBHB", b, 11)
    return sector in (512, 1024, 2048, 4096) and per in (1, 2, 4, 8, 16, 32, 64, 128) and reserved > 0 and fats in (1, 2) and b[21] >= 0xF0


def fat(fh: BinaryIO, size: int) -> Volume | None:
    if not looks_like_fat(read_at(fh, 0, 512)):
        return None
    volume = Volume("fat", 0, size)
    try:
        disk = _Fat(fh, size)
    except (struct.error, ZeroDivisionError) as exc:
        volume.reason = f"the FAT boot sector is damaged ({type(exc).__name__})"
        return volume
    volume.format = f"fat{disk.bits}"

    def files() -> Iterator[File]:
        yield from disk.files(volume.notes)
        volume.label = disk.label

    volume.files = files
    return volume


# ---------------------------------------------------------------------------
# VHD and partition tables
# ---------------------------------------------------------------------------
class DynamicVhd(io.RawIOBase):
    """The disk inside a dynamic VHD: blocks found through its allocation table, zeros where there is none."""

    def __init__(self, fh: BinaryIO, size: int, header_at: int) -> None:
        self._fh, self.size, self._pos = fh, size, 0
        h = read_at(fh, header_at, 1024)
        if h[:8] != b"cxsparse":
            raise ImageError("the VHD's dynamic disk header is missing")
        table, _version, entries, self._block = struct.unpack_from(">QIII", h, 16)
        if not 512 <= self._block <= 256 * 1024**2 or self._block % 512:
            raise ImageError("the VHD declares an impossible block size")
        entries = min(entries, size // self._block + 1, 4 * 1024**2)
        raw = read_at(fh, table, entries * 4)
        self._table = struct.unpack(f">{len(raw) // 4}I", raw[: len(raw) // 4 * 4])
        self._bitmap = (self._block // 512 // 8 + 511) // 512 * 512

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = 0 if whence == io.SEEK_SET else self._pos if whence == io.SEEK_CUR else self.size
        self._pos = max(0, base + offset)
        return self._pos

    def read(self, n: int = -1) -> bytes:
        left = max(0, self.size - self._pos)
        n = left if n is None or n < 0 else min(n, left)
        out = bytearray()
        while n > 0:
            index, within = divmod(self._pos, self._block)
            take = min(n, self._block - within)
            sector = self._table[index] if index < len(self._table) else 0xFFFFFFFF
            data = b"" if sector == 0xFFFFFFFF else read_at(self._fh, sector * 512 + self._bitmap + within, take)
            out += data.ljust(take, b"\x00")
            self._pos += take
            n -= take
        return bytes(out)


def vhd(fh: BinaryIO, size: int) -> tuple[BinaryIO, int, str] | None:
    """The disk inside a VHD, its size and the kind of VHD, or None when the file is not one."""
    footer = read_at(fh, max(0, size - 512), 512)
    if footer[:8] != b"conectix":
        footer = read_at(fh, 0, 512)  # a dynamic VHD keeps a copy at its start
        if footer[:8] != b"conectix":
            return None
    header_at, current, kind = struct.unpack_from(">Q", footer, 16)[0], struct.unpack_from(">Q", footer, 48)[0], struct.unpack_from(">I", footer, 60)[0]
    if kind == 2:
        inside = min(current, size)
        return Window(fh, 0, inside), inside, "vhd (fixed)"  # type: ignore[return-value]
    if kind == 3:
        return DynamicVhd(fh, current, header_at), current, "vhd (dynamic)"  # type: ignore[return-value]
    if kind == 4:
        raise ImageError("a differencing VHD holds only the changes to a parent disk, which is not in this file")
    raise ImageError(f"a VHD of an unknown kind ({kind})")


def partitions(fh: BinaryIO, size: int) -> list[tuple[int, int, str]]:
    """(offset, size, type) of each partition of a GPT or MBR disk; none when there is no table."""
    head = read_at(fh, 0, 512)
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return []
    gpt = read_at(fh, 512, 92)
    out: list[tuple[int, int, str]] = []
    if gpt[:8] == b"EFI PART":
        at, count, width = struct.unpack_from("<QII", gpt, 72)
        if not 128 <= width <= 4096:
            return []
        for i in range(min(count, MAX_PARTITIONS)):
            e = read_at(fh, at * 512 + i * width, 128)
            if len(e) < 128 or not any(e[:16]):
                continue
            first, last = struct.unpack_from("<QQ", e, 32)
            if last >= first and first * 512 < size:
                out.append((first * 512, min((last - first + 1) * 512, size - first * 512), str(uuid.UUID(bytes_le=e[:16]))))
        return out
    table, base, extended, seen = head, 0, 0, set()
    while len(out) < MAX_PARTITIONS:
        follow = 0
        for i in range(4):
            boot, kind, first, count = struct.unpack_from("<B3xB3xII", table, 446 + 16 * i)
            if boot not in (0, 0x80):
                return out  # code, not a partition table: a file system that starts at the first sector
            if not kind or not count:
                continue
            if kind in (5, 0x0F, 0x85):
                follow = (extended + first) if extended else first
                continue
            at = (base + first) * 512
            if first and at < size:
                out.append((at, min(count * 512, size - at), f"0x{kind:02x}"))
        if not follow or follow in seen:
            return out
        seen.add(follow)
        base, extended = follow, extended or follow
        table = read_at(fh, follow * 512, 512)
        if len(table) < 512 or table[510:512] != b"\x55\xaa":
            return out
    return out


# ---------------------------------------------------------------------------
# an image
# ---------------------------------------------------------------------------
# (window, size) -> its volume, or None: how the worker adds the file systems read by other libraries
Opener = Callable[[BinaryIO, int], "Volume | None"]


def volumes(fh: BinaryIO, size: int, more: tuple[Opener, ...] = ()) -> tuple[str, list[Volume]]:
    """What the image is, and its volumes. A volume that is recognised and cannot be listed says why;
    an image in which nothing is recognised gives one volume that says so, never an empty list."""
    head = read_at(fh, 0, 16)
    container = "raw"
    if head[:12] == b"\x00" + b"\xff" * 10 + b"\x00" and size >= 2352:
        fh = RawSectors(fh, size, 24 if head[15] == 2 else 16)  # type: ignore[assignment]
        size, container = fh.size, "raw CD sectors"  # type: ignore[attr-defined]
    else:
        try:
            inside = vhd(fh, size)
        except ImageError as exc:
            return "vhd", [Volume("vhd", 0, size, reason=str(exc))]
        if inside is not None:
            fh, size, container = inside
    disc, iso = udf(fh, size), iso9660(fh, size)
    if disc is not None or iso is not None:
        return container, _optical(disc, iso)
    whole = _volume(fh, 0, size, more)
    if whole is not None:
        return container, [whole]
    found = []
    for offset, length, kind in partitions(fh, size):
        volume = _volume(Window(fh, offset, length), offset, length, more)  # type: ignore[arg-type]
        if volume is None:
            volume = Volume("unknown", offset, length, reason=f"no file system recognised (partition type {kind})")
        found.append(volume)
    return container, found or [Volume("unknown", 0, size, reason="no volume or file system recognised in this image")]


def _volume(fh: BinaryIO, offset: int, size: int, more: tuple[Opener, ...]) -> Volume | None:
    for opener in (fat, *more):
        volume = opener(fh, size)
        if volume is not None:
            volume.offset, volume.size = offset, size
            return volume
    return None


def _optical(disc: Volume | None, iso: Volume | None) -> list[Volume]:
    """The volumes of an optical image. One that carries UDF and ISO 9660 is a bridge disc: Windows
    shows the UDF side, so that is listed, with the files only the other side names."""
    if disc is None or iso is None or disc.files is None or iso.files is None:
        return [v for v in (disc, iso) if v is not None]
    udf_files, iso_files = disc.files, iso.files

    def files() -> Iterator[File]:
        shown: set[tuple[str, int]] = set()
        for f in udf_files():
            shown.add((f.path.lower(), f.size))
            yield f
        for f in iso_files():
            if f.kind != "file" or (f.path.lower(), f.size) in shown:
                continue
            if iso.format == "iso9660":
                # plain ISO 9660 cuts and folds names, so only a size nothing else has says another file
                if any(size == f.size for _path, size in shown):
                    continue
            f.note = "only in the ISO 9660 side of this disc: Windows shows the UDF side, which does not name it"
            yield f

    return [Volume("udf+iso9660", 0, disc.size, disc.label or iso.label, files, notes=disc.notes)]
