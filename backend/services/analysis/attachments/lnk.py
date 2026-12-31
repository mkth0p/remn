"""A Windows shortcut read by its structure ([MS-SHLLINK]): what it starts, with which arguments,
from where, and the machine it was made on.

A shortcut is the usual way a lure image runs something, and its tracker block names the computer
and the network card of whoever built it, which ties one campaign's files together. Every offset in
it is checked against the file: a field that lies outside is left out, not guessed.
"""

from __future__ import annotations

import datetime as dt
import re
import struct
import uuid
from typing import Any

HEADER = b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"
_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.UTC)
_SHOW = {1: "normal", 3: "maximised", 7: "minimised"}
_DRIVES = {0: "unknown", 1: "no root", 2: "removable", 3: "fixed", 4: "network", 5: "optical", 6: "RAM disk"}
MAX_TEXT = 4096


def _time(raw: bytes) -> str | None:
    ticks = struct.unpack("<Q", raw)[0]
    if not ticks:
        return None
    try:
        return (_EPOCH + dt.timedelta(microseconds=ticks // 10)).isoformat()
    except OverflowError:
        return None


def _cstring(data: bytes, at: int, wide: bool = False) -> str | None:
    if not 0 < at < len(data):
        return None
    if not wide:
        return data[at : at + MAX_TEXT].split(b"\x00", 1)[0].decode("cp1252", "replace") or None
    text = data[at : at + MAX_TEXT * 2].decode("utf-16-le", "replace")
    return text.split("\x00", 1)[0] or None


def _items(data: bytes) -> list[str]:
    """The names along a target's item list: the drive, then each folder down to the file."""
    out: list[str] = []
    pos = 0
    while pos + 2 <= len(data) and len(out) < 64:
        size = struct.unpack_from("<H", data, pos)[0]
        if size < 3:
            break
        item = data[pos + 2 : pos + size]
        pos += size
        kind = item[0]
        if kind & 0x70 == 0x20 and len(item) > 3:  # a drive
            name = item[1:].split(b"\x00", 1)[0].decode("cp1252", "replace")
            if re.match(r"^[A-Za-z]:", name):
                out.append(name.rstrip("\\"))
        elif kind & 0x70 == 0x30 and len(item) > 14:  # a file or a folder
            wide = bool(kind & 4)
            name = _cstring(item, 12, wide) or ""
            # the block after the short name carries the long one, in UTF-16
            mark = item.find(b"\x04\x00\xef\xbe")
            if mark >= 4:
                version = struct.unpack_from("<H", item, mark - 2)[0]
                start = mark + {3: 16, 7: 34, 8: 38, 9: 42}.get(version, 42)
                name = _cstring(item, start, True) or name
            if name:
                out.append(name)
    return out


def _link_info(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if len(data) < 28:
        return out
    header, flags, volume, base, network, suffix = struct.unpack_from("<IIIIII", data, 4)
    wide = header >= 0x24 and len(data) >= 36
    if flags & 1:
        path = (_cstring(data, struct.unpack_from("<I", data, 28)[0], True) if wide else None) or _cstring(data, base)
        rest = (_cstring(data, struct.unpack_from("<I", data, 32)[0], True) if wide else None) or _cstring(data, suffix) or ""
        if path:
            out["localPath"] = path + rest
        if volume + 16 <= len(data):
            _size, drive, serial, label = struct.unpack_from("<IIII", data, volume)
            out["driveType"] = _DRIVES.get(drive, str(drive))
            out["driveSerial"] = f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"
            if label != 0x14 and (name := _cstring(data, volume + label)):
                out["volumeLabel"] = name
    if flags & 2 and network + 20 <= len(data):
        share = _cstring(data, network + struct.unpack_from("<I", data, network + 8)[0])
        if share:
            out["networkPath"] = share + ("\\" + rest if (rest := _cstring(data, suffix)) else "")
    return out


def parse(data: bytes) -> dict[str, Any]:
    """What a shortcut says, or {} when it is not one."""
    if len(data) < 0x4C or not data.startswith(HEADER):
        return {}
    flags, attributes = struct.unpack_from("<II", data, 0x14)
    out: dict[str, Any] = {
        "created": _time(data[0x1C:0x24]),
        "accessed": _time(data[0x24:0x2C]),
        "modified": _time(data[0x2C:0x34]),
        "targetSize": struct.unpack_from("<I", data, 0x34)[0],
        "window": _SHOW.get(struct.unpack_from("<I", data, 0x3C)[0], "normal"),
        "hiddenTarget": bool(attributes & 2),
    }
    pos = 0x4C
    names: list[str] = []
    if flags & 1 and pos + 2 <= len(data):
        size = struct.unpack_from("<H", data, pos)[0]
        names = _items(data[pos + 2 : pos + 2 + size])
        pos += 2 + size
    if flags & 2 and pos + 4 <= len(data):
        size = struct.unpack_from("<I", data, pos)[0]
        out.update(_link_info(data[pos : pos + size]))
        pos += max(size, 4)
    wide = bool(flags & 0x80)
    for bit, key in ((4, "description"), (8, "relativePath"), (0x10, "workingDirectory"), (0x20, "arguments"), (0x40, "icon")):
        if not flags & bit:
            continue
        if pos + 2 > len(data):
            break
        count = struct.unpack_from("<H", data, pos)[0]
        raw = data[pos + 2 : pos + 2 + count * (2 if wide else 1)]
        pos += 2 + count * (2 if wide else 1)
        text = raw.decode("utf-16-le" if wide else "cp1252", "replace")
        if key == "arguments":
            # spaces in front push the real command out of the properties window
            out["argumentsLength"] = len(text)
            text = re.sub(r"\s{20,}", lambda m: f" [{len(m.group(0))} blanks] ", text)
        if text.strip("\x00 "):
            out[key] = text[:MAX_TEXT].strip("\x00")
    for _ in range(32):  # the blocks at the end
        if pos + 8 > len(data):
            break
        size, signature = struct.unpack_from("<II", data, pos)
        if size < 8:
            break
        block = data[pos : pos + size]
        pos += size
        if signature == 0xA0000001 and len(block) >= 788:
            out["environmentTarget"] = _cstring(block, 268, True) or _cstring(block, 8)
        elif signature == 0xA0000003 and len(block) >= 96:
            machine = block[16:32].split(b"\x00", 1)[0].decode("ascii", "replace")
            birth = uuid.UUID(bytes_le=block[80:96])
            if machine:
                out["machineId"] = machine
            if birth.version == 1:
                out["machineMac"] = ":".join(f"{birth.node:012x}"[i : i + 2] for i in range(0, 12, 2))
    out["target"] = out.get("environmentTarget") or out.get("localPath") or out.get("networkPath") or "\\".join(names) or out.get("relativePath")
    if out["target"]:
        out["commandLine"] = f"{out['target']} {out['arguments']}" if out.get("arguments") else out["target"]
    return {k: v for k, v in out.items() if v not in (None, "", False)}
