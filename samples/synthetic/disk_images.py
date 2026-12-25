"""Disk images written in pure Python: an ISO 9660 disc with a Joliet tree, a FAT volume, a
partitioned disk and the two kinds of VHD around it, and a shortcut to put inside them. Every byte
is made here, so the tests need no disk tool and hold no real evidence."""

from __future__ import annotations

import hashlib
import struct
import uuid
import zlib

SECTOR = 2048


def _both(value: int, size: int) -> bytes:
    return value.to_bytes(size, "little") + value.to_bytes(size, "big")


def _record(name: bytes, extent: int, size: int, folder: bool, hidden: bool = False) -> bytes:
    body = struct.pack("BB", 0, 0) + _both(extent, 4) + _both(size, 4) + bytes((126, 9, 9, 10, 0, 0, 0))
    body = body[1:] + bytes(((2 if folder else 0) | (1 if hidden else 0), 0, 0)) + _both(1, 2) + bytes((len(name),)) + name
    body += b"\x00" * ((len(body) + 1) % 2)
    return bytes((len(body) + 1,)) + body


def _tree(files: dict[str, tuple[int, int, bool]], at: int, encode) -> tuple[int, int, bytes]:
    """The directories of one tree, from sector `at` on: where its root is, its size, its bytes."""
    folders = {""}
    for path in files:
        parts = path.split("/")[:-1]
        folders |= {"/".join(parts[: i + 1]) for i in range(len(parts))}
    order = sorted(folders, key=lambda f: (f.count("/") + bool(f), f))
    where = {f: at + i for i, f in enumerate(order)}
    out = b""
    for folder in order:
        up = folder.rpartition("/")[0]
        data = _record(b"\x00", where[folder], SECTOR, True) + _record(b"\x01", where[up], SECTOR, True)
        for child in order:
            if child and child.rpartition("/")[0] == folder:
                data += _record(encode(child.rpartition("/")[2], True), where[child], SECTOR, True)
        for path, (extent, size, hidden) in files.items():
            if path.rpartition("/")[0] == folder:
                data += _record(encode(path.rpartition("/")[2], False), extent, size, False, hidden)
        assert len(data) <= SECTOR
        out += data.ljust(SECTOR, b"\x00")
    return where[""], SECTOR, out


def _short(name: str, folder: bool) -> bytes:
    stem, _, ext = name.upper().rpartition(".") if "." in name else (name.upper(), "", "")
    kept = "".join(c if c.isascii() and c.isalnum() else "_" for c in stem)[:8]
    return kept.encode() if folder else f"{kept}.{ext[:3]};1".encode()


def iso(files: dict[str, bytes], hidden: tuple[str, ...] = (), not_in_joliet: tuple[str, ...] = (), joliet: bool = True) -> bytes:
    """`hidden` files carry the hidden bit; `not_in_joliet` ones are only in the tree Windows does
    not show."""
    content, extents, at = b"", {}, 40
    for path, data in files.items():
        extents[path] = (at, len(data), path in hidden)
        padded = data.ljust(-(-len(data) // SECTOR) * SECTOR, b"\x00")
        content += padded
        at += len(padded) // SECTOR
    root, size, plain = _tree(extents, 20, _short)
    seen = {p: e for p, e in extents.items() if p not in not_in_joliet}
    wide_root, wide_size, wide = _tree(seen, 30, lambda name, folder: (name if folder else name + ";1").encode("utf-16-be"))

    def descriptor(kind: int, root: int, size: int, escape: bytes, label: bytes) -> bytes:
        out = bytearray(SECTOR)
        out[0:7] = bytes((kind,)) + b"CD001\x01"
        out[40:72] = label
        out[80:88] = _both(at, 4)
        out[88 : 88 + len(escape)] = escape
        out[120:124] = _both(1, 2)
        out[124:128] = _both(1, 2)
        out[128:132] = _both(SECTOR, 2)
        out[156:190] = _record(b"\x00", root, size, True)
        out[881] = 1
        return bytes(out)

    out = b"\x00" * 16 * SECTOR + descriptor(1, root, size, b"", b"LURE".ljust(32))
    if joliet:
        out += descriptor(2, wide_root, wide_size, b"%/E", "LURE".ljust(16).encode("utf-16-be"))
    out += (b"\xffCD001\x01").ljust(SECTOR, b"\x00")
    out = out.ljust(20 * SECTOR, b"\x00") + plain
    return out.ljust(30 * SECTOR, b"\x00") + wide.ljust(10 * SECTOR, b"\x00") + content


def _long(name: str, short: bytes) -> bytes:
    check = 0
    for c in short:
        check = ((check >> 1) + ((check & 1) << 7) + c) & 0xFF
    units = name.encode("utf-16-le") + b"\x00\x00"
    units = units.ljust(-(-len(units) // 26) * 26, b"\xff")
    parts = [units[i : i + 26] for i in range(0, len(units), 26)]
    out = b""
    for i, part in reversed(list(enumerate(parts))):
        order = i + 1 | (0x40 if i == len(parts) - 1 else 0)
        out += bytes((order,)) + part[:10] + bytes((0x0F, 0, check)) + part[10:22] + b"\x00\x00" + part[22:]
    return out


def fat(files: dict[str, bytes], hidden: tuple[str, ...] = (), sectors: int = 16384) -> bytes:
    """A FAT16 volume with long names, one level of folders deep."""
    per_cluster, roots, table = 1, 512, 64
    if sectors > 16384:
        per_cluster = 4
    first = 1 + 2 * table + roots * 32 // 512
    out = bytearray(sectors * 512)
    out[0:62] = struct.pack(
        "<3s8sHBHBHHBHHHIIBBBI11s8s",
        b"\xeb\x3c\x90", b"MSDOS5.0", 512, per_cluster, 1, 2, roots, sectors if sectors < 65536 else 0, 0xF8, table, 63, 255, 0,
        0 if sectors < 65536 else sectors, 0x80, 0, 0x29, 0x1234ABCD, b"LURE       ", b"FAT16   ",
    )  # fmt: skip
    out[510:512] = b"\x55\xaa"
    chain = {0: 0xFFF8, 1: 0xFFFF}
    size = per_cluster * 512
    free = 2

    def store(data: bytes) -> int:
        nonlocal free
        if not data:
            return 0
        start, count = free, -(-len(data) // size)
        for i in range(count):
            chain[free + i] = free + i + 1 if i < count - 1 else 0xFFFF
        at = (first + (start - 2) * per_cluster) * 512
        out[at : at + len(data)] = data
        free += count
        return start

    names = 0

    def entry(name: str, start: int, length: int, attributes: int) -> bytes:
        nonlocal names
        names += 1
        short = f"F{names:07d}".encode() + b"   "
        date, time = (2026 - 1980) << 9 | 9 << 5 | 9, 10 << 11
        return _long(name, short) + short + struct.pack("<BBBHHHHHHHI", attributes, 0, 0, time, date, date, 0, time, date, start, length)

    folders: dict[str, bytes] = {"": b""}
    for path, data in files.items():
        folder, _, name = path.rpartition("/")
        folders[folder] = folders.get(folder, b"") + entry(name, store(data), len(data), 0x20 | (2 if path in hidden else 0))
    root = folders.pop("")
    for folder, data in folders.items():
        root += entry(folder, store(data), 0, 0x10)
    at = (1 + 2 * table) * 512
    out[at : at + len(root)] = root
    fats = b"".join(struct.pack("<H", chain.get(i, 0)) for i in range(table * 256))
    out[512 : 512 + len(fats)] = fats
    out[512 + table * 512 : 512 + 2 * table * 512] = fats
    return bytes(out)


def partitioned(*volumes: bytes) -> bytes:
    """An MBR disk, each volume in its partition from 1 MiB on."""
    table, body, at = b"", b"", 2048
    for volume in volumes:
        sectors = len(volume) // 512
        table += struct.pack("<B3sB3sII", 0, b"\0\0\0", 7 if volume[3:11] == b"NTFS    " else 6, b"\0\0\0", at, sectors)
        body += volume
        at += sectors
    return (b"\x00" * 446 + table.ljust(64, b"\x00") + b"\x55\xaa").ljust(2048 * 512, b"\x00") + body


def _footer(size: int, kind: int, header_at: int) -> bytes:
    out = bytearray(512)
    struct.pack_into(">8sIIQI4sI4sQQIII16s", out, 0, b"conectix", 2, 0x10000, header_at, 0, b"remn", 0, b"Wi2k", size, size, 0, kind, 0, uuid.UUID(int=7).bytes)
    struct.pack_into(">I", out, 64, ~sum(out) & 0xFFFFFFFF)
    return bytes(out)


def vhd(disk: bytes, dynamic: bool = False) -> bytes:
    if not dynamic:
        return disk + _footer(len(disk), 2, 0xFFFFFFFFFFFFFFFF)
    block = 2 * 1024**2
    count = -(-len(disk) // block)
    footer = _footer(len(disk), 3, 512)
    header = bytearray(1024)
    struct.pack_into(">8sQQIII", header, 0, b"cxsparse", 0xFFFFFFFFFFFFFFFF, 1536, 0x10000, count, block)
    struct.pack_into(">I", header, 36, ~sum(header) & 0xFFFFFFFF)
    table_size = -(-count * 4 // 512) * 512
    table, body = b"", b""
    for i in range(count):
        data = disk[i * block : (i + 1) * block].ljust(block, b"\x00")
        if any(data):
            table += struct.pack(">I", (1536 + table_size + len(body)) // 512)
            body += b"\xff" * 512 + data
        else:
            table += b"\xff" * 4
    return footer + bytes(header) + table.ljust(table_size, b"\xff") + body + footer


def shortcut(target: str, arguments: str, machine: str = "builder-pc", mac: int = 0x0242AC110002) -> bytes:
    """A shortcut that starts `target`, with the tracker block that names who made it."""
    out = b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"
    out += struct.pack("<IIQQQIIIHHII", 0x2 | 0x20 | 0x80, 0x20, 0, 0, 0, 1000, 0, 7, 0, 0, 0, 0)
    local = target.encode("cp1252") + b"\x00"
    volume = struct.pack("<IIII", 17, 3, 0xCAFE1234, 16) + b"\x00"
    out += struct.pack("<IIIIIII", 28 + len(volume) + len(local) + 1, 28, 1, 28, 28 + len(volume), 0, 28 + len(volume) + len(local)) + volume + local + b"\x00"
    out += struct.pack("<H", len(arguments)) + arguments.encode("utf-16-le")
    birth = uuid.UUID(fields=(0x5F2E1000, 0x1B2C, 0x11F0, 0x80, 0x01, mac))
    out += struct.pack("<IIII", 96, 0xA0000003, 88, 0) + machine.encode().ljust(16, b"\x00") + (birth.bytes_le * 4)
    return out + b"\x00" * 4


def ewf(disk: bytes, segments: int = 1, digest: bool = True, acquired: bytes | None = None) -> list[bytes]:
    """The disk as an EnCase 6 image (E01), split over so many segments. `acquired` is
    the disk its stored hash is of, when the image is to hold another one."""
    chunk = 64 * 512
    chunks = [disk[i : i + chunk].ljust(chunk, b"\x00") for i in range(0, len(disk), chunk)]
    header = zlib.compress(b"1\nmain\nc\tn\ta\te\tt\nsynthetic\t\t\t\t\n\n")
    volume = struct.pack("<IIIIQ", 1, len(chunks), 64, 512, len(chunks) * 64).ljust(1048, b"\x00")
    volume += struct.pack("<I", zlib.adler32(volume))
    out = []
    share = -(-len(chunks) // segments)
    for n in range(segments):
        data = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<HH", n + 1, 0))

        def section(kind: bytes, body: bytes, last: bool = False, data=data) -> None:
            at = len(data)
            head = kind.ljust(16, b"\x00") + struct.pack("<QQ", at if last else at + 76 + len(body), 76 + len(body)) + b"\x00" * 40
            data.extend(head + struct.pack("<I", zlib.adler32(head)) + body)

        if n == 0:
            section(b"header", header)
            section(b"volume", volume)
        mine = chunks[n * share : (n + 1) * share]
        base = len(data) + 76
        body, table = b"", b""
        for c in mine:
            packed = zlib.compress(c, 6)
            small = len(packed) < len(c)
            table += struct.pack("<I", len(body) | (0x80000000 if small else 0))
            body += packed if small else c + struct.pack("<I", zlib.adler32(c))
        section(b"sectors", body)
        head = struct.pack("<IIQI", len(mine), 0, base, 0)
        section(b"table", head + struct.pack("<I", zlib.adler32(head)) + table + struct.pack("<I", zlib.adler32(table)))
        if n == segments - 1:
            if digest:
                sums = hashlib.md5(acquired or disk).digest() + hashlib.sha1(acquired or disk).digest() + b"\x00" * 40
                section(b"digest", sums + struct.pack("<I", zlib.adler32(sums)))
            section(b"done", b"", last=True)
        else:
            section(b"next", b"", last=True)
        out.append(bytes(data))
    return out
