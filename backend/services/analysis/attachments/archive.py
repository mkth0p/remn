"""Archive and disk-image attachment analysis (zip/tar/gz, iso/udf/img/vhd + heuristics for rar/7z)."""

from __future__ import annotations

import gzip
import io
import logging
import os
import re
import tarfile
import tempfile
import time
import zipfile
from collections.abc import Callable
from typing import Any

from services.analysis.attachments.magic import DANGEROUS_EXT, EXEC_CATEGORIES, analyze_name, extension_of
from services.common import read_zip_member
from services.parsers import images

log = logging.getLogger(__name__)

MAX_NESTED_BYTES = 15 * 1024 * 1024
MAX_ENTRIES_ANALYZED = 40
# a tar walk is bounded three ways: what it decompresses (the nested limit, whatever compression
# the tar carries), how many headers it reads, and how long it runs.
MAX_TAR_MEMBERS = 10_000
MAX_TAR_SECONDS = 10.0
_UTF16_EXE_RE = re.compile(
    rb"(?i)\.\x00(?:e\x00x\x00e|l\x00n\x00k|d\x00l\x00l|j\x00s|v\x00b\x00s|b\x00a\x00t|c\x00m\x00d|h\x00t\x00a|p\x00s\x001|s\x00c\x00r|m\x00s\x00i|w\x00s\x00f|c\x00p\x00l)\x00"
)
# the lookahead names the first letters of the extensions: on a long run of dots each of the 60
# positions a name may end at tried all thirteen extensions, five microseconds a byte
_ASCII_EXE_RE = re.compile(rb"(?i)[A-Z0-9_\-. ]{1,60}\.(?=[bcdehjlmpsvw])(exe|lnk|dll|js|vbs|bat|cmd|hta|ps1|scr|msi|wsf|cpl)\b")


# the names that make a disk image one that carries something to run
IMAGE_PAYLOAD = re.compile(r"\.(?:exe|lnk|dll|js|vbs|bat|cmd|hta|ps1|scr|msi|wsf|cpl)$", re.I)
# the most read out of one disk image, to hash its files and to look into them
MAX_IMAGE_READ = 256 * 1024 * 1024


def bounded_decompress(fmt: str, data: bytes, limit: int) -> tuple[bytes, bool]:
    """Decompress bz2 or xz data, producing at most limit bytes. Returns (output, truncated).

    The one-shot bz2.decompress / lzma.decompress expand the whole payload before anything can
    look at its size, so a few hundred bytes of zeros become gigabytes in memory. This asks the
    decompressor for no more than the limit, and walks concatenated streams the way the one-shot
    functions do."""
    import bz2 as _bz2
    import lzma as _lzma

    out = bytearray()
    rest = data
    streams = 0
    while rest and len(out) <= limit:
        dec = _bz2.BZ2Decompressor() if fmt == "bz2" else _lzma.LZMADecompressor()
        try:
            out += dec.decompress(rest, max_length=limit + 1 - len(out))
        except (OSError, _lzma.LZMAError):
            if streams:
                break  # trailing bytes after a complete stream are ignored, as the one-shot functions do
            raise
        if not dec.eof:
            if len(out) > limit or not dec.needs_input:
                return bytes(out[:limit]), True
            raise EOFError("compressed data ended before the end-of-stream marker")
        streams += 1
        rest = dec.unused_data
    return bytes(out[:limit]), len(out) > limit


def _entry_flags(names: list[str]) -> set[str]:
    flags: set[str] = set()
    for n in names:
        info = analyze_name(n)
        cat = info["category"]
        if cat in ("executable", "installer"):
            flags.add("archive_contains_executable")
        elif cat == "script":
            flags.add("archive_contains_script")
        elif cat == "shortcut":
            flags.add("archive_contains_shortcut")
        elif cat == "disk_image":
            flags.add("archive_contains_disk_image")
        elif cat == "archive":
            flags.add("nested_archive")
        elif cat in ("office_macro",):
            flags.add("archive_contains_office_macro")
        elif cat == "office_legacy":
            flags.add("archive_contains_legacy_office")
        elif cat == "html":
            flags.add("archive_contains_html")
        elif cat == "onenote":
            flags.add("archive_contains_onenote")
        elif cat == "help":
            flags.add("archive_contains_executable")
        for f in info["flags"]:
            flags.add("archive_entry_" + f)
        if ".." in n.replace("\\", "/").split("/") or n.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", n):
            flags.add("archive_path_traversal")
    return flags


def analyze_archive(
    data: bytes, ext: str, real_ext: str, analyze_nested: Callable[[str, bytes, int], dict[str, Any]] | None = None, depth: int = 0
) -> dict[str, Any]:
    flags: set[str] = set()
    out: dict[str, Any] = {
        "flags": [],
        "format": real_ext or ext,
        "entries": [],
        "entryCount": 0,
        "encrypted": False,
        "uncompressedSize": 0,
        "ratio": None,
        "nested": [],
    }
    fmt = real_ext or ext
    entries: list[dict[str, Any]] = []

    def add_entry(name: str, size: int, csize: int | None, encrypted: bool, is_dir: bool) -> None:
        entries.append(
            {
                "name": name[:300],
                "size": size,
                "compressedSize": csize,
                "encrypted": encrypted,
                "dir": is_dir,
                "ext": extension_of(name),
                "category": DANGEROUS_EXT.get(extension_of(name)),
            }
        )

    try:
        if fmt in ("zip", "jar", "apk", "docx", "xlsx", "pptx", "ooxml", "zipx", "appx"):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                out["entryCount"] = len(infos)
                total = 0
                for zi in infos[:2000]:
                    enc = bool(zi.flag_bits & 0x1)
                    if enc:
                        out["encrypted"] = True
                    total += zi.file_size
                    add_entry(zi.filename, zi.file_size, zi.compress_size, enc, zi.is_dir())
                out["uncompressedSize"] = total
                if data and total:
                    out["ratio"] = round(total / max(len(data), 1), 1)
                    if out["ratio"] > 100 and total > 50 * 1024 * 1024:
                        flags.add("zip_bomb")
                if out["encrypted"]:
                    flags.add("encrypted_archive")
                # Look inside (non-encrypted) small entries
                if analyze_nested and depth < 2:
                    analyzed = 0
                    for zi in infos:
                        if zi.is_dir() or zi.flag_bits & 0x1 or zi.file_size > MAX_NESTED_BYTES or zi.file_size == 0:
                            continue
                        cat = DANGEROUS_EXT.get(extension_of(zi.filename))
                        if cat is None and extension_of(zi.filename) in ("png", "jpg", "jpeg", "gif", "bmp", "xml", "rels"):
                            continue
                        if analyzed >= MAX_ENTRIES_ANALYZED:
                            flags.add("archive_partially_analyzed")
                            break
                        try:
                            blob = read_zip_member(zf, zi, MAX_NESTED_BYTES)
                        except Exception:  # noqa: BLE001
                            continue
                        if blob is None:
                            flags.add("archive_partially_analyzed")
                            continue
                        analyzed += 1
                        nested = analyze_nested(zi.filename, blob, depth + 1)
                        out["nested"].append(nested)
                        for f in nested.get("flags", []):
                            flags.add("nested_" + f if not f.startswith("archive_") else f)
        elif fmt in ("gz", "tgz", "gzip"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                inner = gz.read(MAX_NESTED_BYTES + 1)
            name = ""
            # gzip header may contain the original file name (FNAME flag)
            if len(data) > 10 and data[3] & 0x08:
                end = data.find(b"\x00", 10)
                if end != -1:
                    name = data[10:end].decode("latin-1", "replace")
            if inner[:262].find(b"ustar") != -1 or (ext in ("tgz",)):
                if len(inner) > MAX_NESTED_BYTES:
                    _truncated(out, flags, inner, data)
                return _analyze_tar(inner[:MAX_NESTED_BYTES], out, flags, analyze_nested, depth)
            add_entry(name or "(gzip member)", len(inner), len(data), False, False)
            out["entryCount"] = 1
            if analyze_nested and depth < 2 and len(inner) <= MAX_NESTED_BYTES:
                nested = analyze_nested(name or "member", inner, depth + 1)
                out["nested"].append(nested)
                for f in nested.get("flags", []):
                    flags.add("nested_" + f)
        elif fmt in ("tar",):
            return _analyze_tar(data, out, flags, analyze_nested, depth)
        elif fmt in ("bz2", "xz"):
            try:
                inner, truncated = bounded_decompress(fmt, data, MAX_NESTED_BYTES)
                if truncated:
                    # more than the nested limit from this input: say so rather than expand it
                    flags.add("archive_partially_analyzed")
                    out["truncatedAt"] = MAX_NESTED_BYTES
                    if len(inner) > 100 * max(len(data), 1):
                        flags.add("zip_bomb")
                if inner[:262].find(b"ustar") != -1:
                    return _analyze_tar(inner, out, flags, analyze_nested, depth)
                add_entry("(compressed member)", len(inner), len(data), False, False)
                out["entryCount"] = 1
                if analyze_nested and depth < 2 and not truncated:
                    nested = analyze_nested("member", inner, depth + 1)
                    out["nested"].append(nested)
                    for f in nested.get("flags", []):
                        flags.add("nested_" + f)
            except Exception as exc:  # noqa: BLE001
                out["error"] = str(exc)[:200]
        elif fmt == "rar":
            flags.add("unsupported_archive_format")
            # RAR: file headers store names in plain text; encrypted headers hide them.
            names = [m.group(0).decode("latin-1", "replace") for m in _ASCII_EXE_RE.finditer(data[:5_000_000])]
            if names:
                for n in sorted(set(names))[:50]:
                    add_entry(n.strip(), 0, None, False, False)
            if data[:8] == b"Rar!\x1a\x07\x01\x00":
                out["format"] = "rar5"
            # RAR4 header-encryption flag (0x0080 in main header flags) / RAR5 encryption header type 4
            if (len(data) > 12 and data[:7] == b"Rar!\x1a\x07\x00" and data[10] & 0x80) or (data[:8] == b"Rar!\x1a\x07\x01\x00" and b"\x04" in data[8:16]):
                out["encrypted"] = True
                flags.add("encrypted_archive")
            if b"\x00" not in data[8:64] and not names:
                out["encrypted"] = True
        elif fmt in ("7z", "ace", "arj", "cab", "lzh", "lha"):
            flags.add("unsupported_archive_format")
            if fmt == "7z":
                # 7z with encrypted headers: no readable names at all
                names = [m.group(0).decode("latin-1", "replace") for m in _ASCII_EXE_RE.finditer(data[:5_000_000])]
                for n in sorted(set(names))[:50]:
                    add_entry(n.strip(), 0, None, False, False)
                if b"\x06\xf1\x07\x01" in data[:64] or (len(data) > 64 and not names):
                    # 0x06f10701 = kEncodedHeader ... heuristic only
                    out["encryptedHeaders"] = "possible"
        elif fmt in ("iso", "img", "vhd", "vhdx", "udf", "daa", "bin"):
            flags.add("disk_image")
            names = _analyze_image(data, fmt, out, flags, entries, analyze_nested, depth)
            if names is None:
                # the image could not be listed: the names its bytes hold are better than nothing
                flags.add("disk_image_unreadable")
                names = _scraped_names(data)
                for n in sorted(names)[:50]:
                    add_entry(n, 0, None, False, False)
            if any(IMAGE_PAYLOAD.search(n) for n in names):
                flags.add("disk_image_contains_executable")
            if any(n.lower().endswith(".lnk") for n in names):
                flags.add("disk_image_contains_shortcut")
    except zipfile.BadZipFile:
        flags.add("archive_corrupt")
    except Exception as exc:  # noqa: BLE001
        log.debug("archive analysis failed: %s", exc)
        out["error"] = str(exc)[:200]

    out["entries"] = entries[:300]
    if entries:
        flags |= _entry_flags([e["name"] for e in entries if not e["dir"]])
        files = [e for e in entries if not e["dir"]]
        if len(files) == 1 and DANGEROUS_EXT.get(files[0]["ext"]) in EXEC_CATEGORIES:
            flags.add("archive_single_executable")
        if len(files) == 1 and files[0]["ext"] in ("html", "htm", "pdf", "docm", "xlsm", "one", "iso", "img", "lnk"):
            flags.add("archive_single_lure")
    if out["entryCount"] > 500:
        flags.add("archive_many_entries")
    out["flags"] = sorted(flags)
    return out


def _scraped_names(data: bytes) -> set[str]:
    """The program names a pattern finds in the bytes of an image that could not be listed."""
    names: set[str] = set()
    for m in _UTF16_EXE_RE.finditer(data[:20_000_000]):
        txt = data[max(0, m.start() - 120) : m.end()].decode("utf-16-le", "ignore")
        cand = re.findall(r"[\w\-. ]{1,60}\.(?=[bcdehjlmpsvw])(?:exe|lnk|dll|js|vbs|bat|cmd|hta|ps1|scr|msi|wsf|cpl)", txt, re.I)
        if cand:
            names.add(cand[-1].strip())
    for m in _ASCII_EXE_RE.finditer(data[:20_000_000]):
        names.add(m.group(0).decode("latin-1", "replace").strip())
    return names


def _analyze_image(
    data: bytes,
    fmt: str,
    out: dict[str, Any],
    flags: set[str],
    entries: list[dict[str, Any]],
    analyze_nested: Callable[[str, bytes, int], dict[str, Any]] | None,
    depth: int,
) -> list[str] | None:
    """List the files of a disk image and look into the ones that matter. Returns their names, or
    None when no volume of the image could be listed."""
    with tempfile.TemporaryDirectory(suffix=".image") as folder:
        path = os.path.join(folder, "image")
        with open(path, "wb") as fh:
            fh.write(data)
        # what an image expands to is bounded as an archive is: a dynamic VHD or an ISO whose
        # entries share sectors can declare far more than it holds
        with images.listing(path, folder, read=MAX_IMAGE_READ, keep=MAX_IMAGE_READ, each=MAX_NESTED_BYTES, files=MAX_ENTRIES_ANALYZED) as (found, copies):
            out["volumes"] = [{k: v.get(k) for k in ("format", "label", "size", "reason")} for v in found.volumes][:20]
            out["container"] = found.container
            if notes := found.notes():
                out["notes"] = notes[:20]
            if not found.readable:
                out["error"] = found.reasons()[:300]
                return None
            files = [f for f in found.files if f["kind"] == "file"]
            out["entryCount"] = len(found.files)
            out["uncompressedSize"] = sum(f["size"] for f in files)
            if found.stopped or any(f["size"] and not f.get("sha256") for f in files):
                flags.add("archive_partially_analyzed")
            # programs first, so the 300 entries kept of a large image are the ones that matter
            for f in sorted(found.files, key=lambda f: DANGEROUS_EXT.get(extension_of(f["path"])) not in EXEC_CATEGORIES):
                ext = extension_of(f["path"])
                category = DANGEROUS_EXT.get(ext)
                entry = {
                    "name": f["path"][:300],
                    "size": f["size"],
                    "compressedSize": None,
                    "encrypted": False,
                    "dir": f["kind"] == "dir",
                    "ext": ext,
                    "category": category,
                }
                entry.update({k: f[k] for k in ("modified", "hidden", "sha256", "md5", "note", "error") if f.get(k)})
                entries.append(entry)
                unseen = f.get("hidden") or str(f.get("note") or "").startswith("only in")
                if unseen and category in EXEC_CATEGORIES and f["kind"] == "file":
                    flags.add("disk_image_hidden_payload")
            if analyze_nested and depth < 2:
                for f in files:
                    if not f.get("kept"):
                        continue
                    ext = extension_of(f["path"])
                    if DANGEROUS_EXT.get(ext) is None and ext in ("png", "jpg", "jpeg", "gif", "bmp"):
                        continue
                    with open(os.path.join(copies, str(f["f"])), "rb") as fh:
                        nested = analyze_nested(f["path"], fh.read(), depth + 1)
                    out["nested"].append(nested)
                    # a program under a name that says something else is still a program
                    if nested.get("realExt") in ("exe", "lnk"):
                        flags.add("disk_image_contains_executable")
                        if nested["realExt"] == "lnk":
                            flags.add("disk_image_contains_shortcut")
                    for flag in nested.get("flags", []):
                        flags.add(flag if flag.startswith("archive_") else "nested_" + flag)
            return [f["path"] for f in files]


def _truncated(out: dict[str, Any], flags: set[str], expanded: bytes, compressed: bytes) -> None:
    """Say that only the first MAX_NESTED_BYTES of what the data expands to were looked at."""
    flags.add("archive_partially_analyzed")
    out["truncatedAt"] = MAX_NESTED_BYTES
    if len(expanded) > 100 * max(len(compressed), 1):
        flags.add("zip_bomb")


def _plain_tar(data: bytes, out: dict[str, Any], flags: set[str]) -> tuple[bytes, bool]:
    """The tar in data, with any gzip, bz2 or xz layer expanded to at most the nested limit, and
    whether it was cut there.

    The tar reader's automatic mode accepted a compressed stream behind any name and walked it with
    no bound, decompressing every member it passed over to reach the next header: a .tgz whose
    payload was a bz2 tar of a few hundred kilobytes described terabytes."""
    fmt = "bz2" if data.startswith(b"BZh") else "xz" if data.startswith(b"\xfd7zXZ\x00") else "gz" if data.startswith(b"\x1f\x8b") else None
    if fmt is None:
        return data, False
    if fmt == "gz":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            inner = gz.read(MAX_NESTED_BYTES + 1)
        truncated = len(inner) > MAX_NESTED_BYTES
    else:
        inner, truncated = bounded_decompress(fmt, data, MAX_NESTED_BYTES)
    if truncated:
        _truncated(out, flags, inner, data)
    return inner[:MAX_NESTED_BYTES], truncated


def _analyze_tar(
    data: bytes, out: dict[str, Any], flags: set[str], analyze_nested: Callable[[str, bytes, int], dict[str, Any]] | None, depth: int
) -> dict[str, Any]:
    out["format"] = "tar"
    entries: list[dict[str, Any]] = []
    given = len(data)
    try:
        data, truncated = _plain_tar(data, out, flags)
        # data cut at the nested limit ends inside a member; the walk stops there, not in error
        truncated = truncated or "truncatedAt" in out
        started = time.monotonic()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            walked = 0
            analyzed = 0
            while True:
                if walked >= MAX_TAR_MEMBERS or time.monotonic() - started > MAX_TAR_SECONDS:
                    flags.add("archive_partially_analyzed")
                    break
                try:
                    m = tf.next()
                except tarfile.ReadError:
                    if truncated:
                        break
                    raise
                if m is None:
                    break
                walked += 1
                out["entryCount"] = walked
                out["uncompressedSize"] += m.size
                if walked > 2000:
                    continue
                entries.append(
                    {
                        "name": m.name[:300],
                        "size": m.size,
                        "compressedSize": None,
                        "encrypted": False,
                        "dir": m.isdir(),
                        "ext": extension_of(m.name),
                        "category": DANGEROUS_EXT.get(extension_of(m.name)),
                    }
                )
                if analyze_nested and depth < 2 and m.isfile() and 0 < m.size <= MAX_NESTED_BYTES and analyzed < MAX_ENTRIES_ANALYZED:
                    cat = DANGEROUS_EXT.get(extension_of(m.name))
                    if cat is None:
                        continue
                    f = tf.extractfile(m)
                    if f is None:
                        continue
                    try:
                        blob = f.read()
                    except tarfile.ReadError:
                        if truncated:
                            break  # the member runs past what was decompressed
                        raise
                    analyzed += 1
                    nested = analyze_nested(m.name, blob, depth + 1)
                    out["nested"].append(nested)
                    for fl in nested.get("flags", []):
                        flags.add("nested_" + fl)
    except Exception as exc:  # noqa: BLE001
        out["error"] = str(exc)[:200]
        flags.add("archive_corrupt")
    # the sizes the headers declare against the bytes given, judged as for a zip
    if out["uncompressedSize"] and given:
        out["ratio"] = round(out["uncompressedSize"] / given, 1)
        if out["ratio"] > 100 and out["uncompressedSize"] > 50 * 1024 * 1024:
            flags.add("zip_bomb")
    out["entries"] = entries[:300]
    flags |= _entry_flags([e["name"] for e in entries if not e["dir"]])
    out["flags"] = sorted(flags)
    return out
