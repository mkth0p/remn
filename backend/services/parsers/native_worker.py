"""Isolated library adapters. No paths supplied by evidence are executed or extracted."""

from __future__ import annotations

import json
import os
import struct
import sys
import zipfile
import zlib


def prefetch(path):
    from dissect.target.plugins.os.windows import prefetch as layouts
    from dissect.target.plugins.os.windows.prefetch import Prefetch

    # dissect reads version 30 with the version 26 layout (Windows 8.1) but does not list version
    # 26 itself, so a Windows 8.1 file failed as not implemented although the layout is there.
    layouts.prefetch_version_structs.setdefault(26, layouts.prefetch_version_structs[30])
    with open(path, "rb") as fh:
        header = fh.read(8)
        if header[:4] == b"MAM\x04" and struct.unpack_from("<I", header, 4)[0] > 64 * 1024**2:
            raise ValueError("prefetch declared expanded size exceeds 64 MiB")
        if header[:4] != b"MAM\x04" and header[4:8] != b"SCCA":
            raise ValueError("invalid Prefetch signature")
        fh.seek(0)
        parsed = Prefetch(fh)
        if parsed.version == 17:
            raise ValueError("Prefetch v17 is not supported by this adapter; export to structured records")
        executable = parsed.header.name.decode("utf-16-le").split("\x00", 1)[0]
        # version 23 keeps one run time; the 16 bytes after it, which dissect offers as earlier
        # runs, are not times and read as a few minutes after 1601
        earlier = parsed.previous_timestamps if parsed.version >= 26 else []
        dates = sorted(set(([parsed.latest_timestamp] if parsed.fn.last_run_time else []) + earlier))
        record = {"Name": executable, "RunCount": parsed.fn.run_count, "ReferencedFiles": parsed.metrics, "PrefetchVersion": parsed.version}
        if parsed.version >= 30 and parsed.fn.metrics_array_offset == 0x128:
            # the layout of Windows 10 1903 and later, told apart by where its metrics array
            # starts, keeps the run count at offset 116 of the file information, not 124 (libscca)
            parsed.fh.seek(84 + 116)
            record["RunCount"] = struct.unpack("<I", parsed.fh.read(4))[0]
            # it also names the executable's full path, which the referenced files lack when the
            # program ran from a place they do not list, such as a network share
            parsed.fh.seek(84 + 128)
            offset, size = struct.unpack("<II", parsed.fh.read(8))
            parsed.fh.seek(offset)
            record["ExecutablePath"] = parsed.fh.read(min(size, 4096)).decode("utf-16-le", "replace").split("\x00", 1)[0] or None
        if not dates:
            yield record
        for date in dates:
            yield {**record, "LastRunTime": date.isoformat()}


def registry(path):
    from dissect.regf import RegistryHive

    with open(path, "rb") as fh:
        hive = RegistryHive(fh)
        stack = [(hive.root(), "", 0)]
        count = 0
        while stack:
            key, name, depth = stack.pop()
            if depth > 128 or count >= 100000:
                raise ValueError("registry traversal limit reached")
            count += 1
            values = {}
            for value in key.values():
                data = value.value
                values[value.name] = data.hex() if isinstance(data, bytes) else data
            yield {"KeyPath": name or "\\", "LastWriteTime": key.timestamp.isoformat(), "Values": values, "HiveInTransaction": hive.in_transaction}
            for subkey in key.subkeys():
                stack.append((subkey, name + "\\" + subkey.name, depth + 1))


# A cabinet is read one data block at a time and each member is written out as it is expanded, so
# what it costs in memory is a block and the deflate window, whatever the cabinet expands to. The
# library this replaced expanded every member in memory while it parsed the archive: a Windows
# Defender support cab of 98 MB, whose system and application event logs alone come to 600 MB,
# went past the worker's memory limit before anything was kept. The expanded ceiling now says how
# much disk one cabinet may take; the package reader then charges it against the staging area.
MAX_CAB_EXPANDED = 2 * 1024**3
MAX_CAB_MEMBERS = 20000
# Several CFFILE entries may point at the same folder data, so the expanded total is bytes written
# rather than bytes allocated, and the ceiling alone puts no limit on the ratio. A real support cab
# runs about ten to one; a cabinet claiming hundreds of times its own size is a bomb, not evidence.
MAX_CAB_RATIO = 200
CAB_HEADER = "<4sIIIIIBBHHHHH"
CAB_FOLDER = "<IHH"
CAB_FILE = "<IIHHHH"
CAB_DATA = "<IHH"


def _cab_layout(fh, size):
    """The header, folders and file table of a cabinet: where each folder's data starts and which members it holds."""
    head = fh.read(struct.calcsize(CAB_HEADER))
    if len(head) < struct.calcsize(CAB_HEADER):
        raise ValueError("CAB header truncated")
    sig, _r1, _cb, _r2, coff_files, _r3, _minor, _major, n_folders, n_files, flags, _set, _icab = struct.unpack(CAB_HEADER, head)
    if sig != b"MSCF":
        raise ValueError("not a cabinet")
    if flags & 0x3:
        raise ValueError("CAB spans several cabinets; only a whole cabinet is read")
    res_folder = res_data = 0
    if flags & 0x4:
        res_header, res_folder, res_data = struct.unpack("<HBB", fh.read(4))
        fh.seek(res_header, os.SEEK_CUR)
    folders = []
    for _ in range(n_folders):
        start, n_blocks, compression = struct.unpack(CAB_FOLDER, fh.read(struct.calcsize(CAB_FOLDER)))
        fh.seek(res_folder, os.SEEK_CUR)
        if compression & 0xF not in (0, 1):
            raise ValueError(f"CAB compression {compression & 0xF} is not supported (only none and MSZIP)")
        folders.append({"start": start, "blocks": n_blocks, "mszip": compression & 0xF == 1, "files": []})
    if n_files > MAX_CAB_MEMBERS:
        raise ValueError(f"CAB holds {n_files} members, past the {MAX_CAB_MEMBERS} limit")
    fh.seek(coff_files)
    table = fh.read(min(size - coff_files, n_files * (struct.calcsize(CAB_FILE) + 256)))
    at, names, expanded = 0, set(), 0
    for _ in range(n_files):
        usize, uoffset, ifolder, _date, _time, attrs = struct.unpack_from(CAB_FILE, table, at)
        at += struct.calcsize(CAB_FILE)
        end = table.index(b"\0", at)
        raw = table[at:end]
        at = end + 1
        name = raw.decode("utf-8" if attrs & 0x80 else "latin-1")
        if ifolder >= len(folders):
            raise ValueError("CAB member continues in another cabinet")
        if name in names:
            raise ValueError("CAB member count mismatch (possibly duplicate member names)")
        names.add(name)
        folders[ifolder]["files"].append((uoffset, usize, name))
        expanded += usize
    if expanded > MAX_CAB_EXPANDED:
        raise ValueError(f"CAB expands to {expanded // 1024**2} MiB, past the {MAX_CAB_EXPANDED // 1024**2} MiB limit")
    if expanded > size * MAX_CAB_RATIO:
        raise ValueError(f"CAB expands {expanded // max(1, size)}:1, past the {MAX_CAB_RATIO}:1 limit")
    for folder in folders:
        folder["files"].sort()
        reach = 0
        for uoffset, usize, _name in folder["files"]:
            if uoffset < reach:
                raise ValueError("CAB members overlap in their folder")
            reach = uoffset + usize
    return folders, res_data


def _cab_blocks(fh, folder, res_data):
    """A folder's expanded bytes, one data block at a time."""
    fh.seek(folder["start"])
    history = b""
    for _ in range(folder["blocks"]):
        _csum, cb_data, cb_uncomp = struct.unpack(CAB_DATA, fh.read(struct.calcsize(CAB_DATA)))
        fh.seek(res_data, os.SEEK_CUR)
        data = fh.read(cb_data)
        if len(data) != cb_data:
            raise ValueError("CAB data truncated")
        if folder["mszip"]:
            if data[:2] != b"CK":
                raise ValueError("CAB block is not MSZIP")
            # each block is a deflate stream whose dictionary is the block before it
            inflate = zlib.decompressobj(-zlib.MAX_WBITS, zdict=history) if history else zlib.decompressobj(-zlib.MAX_WBITS)
            block = inflate.decompress(data[2:], cb_uncomp + 1) + inflate.flush()
        else:
            block = data
        if len(block) != cb_uncomp:
            raise ValueError("CAB block expands to another size than it declares")
        history = block
        yield block


def cabinet(path, output):
    size = os.path.getsize(path)
    with open(path, "rb") as fh, zipfile.ZipFile(output, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
        folders, res_data = _cab_layout(fh, size)
        for folder in folders:
            if not folder["files"]:
                continue
            files = iter(folder["files"])
            current = next(files, None)
            sink, written, position = None, 0, 0
            for block in _cab_blocks(fh, folder, res_data):
                view = memoryview(block)
                while view and current is not None:
                    uoffset, usize, name = current
                    if position < uoffset:
                        skip = min(len(view), uoffset - position)
                        view, position = view[skip:], position + skip
                        continue
                    if sink is None:
                        sink, written = z.open(name, "w", force_zip64=True), 0
                    take = min(len(view), usize - written)
                    sink.write(view[:take])
                    view, position, written = view[take:], position + take, written + take
                    if written == usize:
                        sink.close()
                        sink = None
                        current = next(files, None)
                if current is None:
                    break
            if sink is not None:
                sink.close()
                raise ValueError(f"CAB folder ends inside {current[2]}")
            # empty members at the end of the folder have nothing left to wait for
            while current is not None and current[1] == 0 and current[0] <= position:
                z.writestr(current[2], b"")
                current = next(files, None)
            if current is not None:
                raise ValueError(f"CAB folder ends before {current[2]}")


def batch(manifest_path, output):
    """Decode a group of artifacts in one process.

    Starting an interpreter and importing a decoder costs about half a second. That is nothing
    beside a registry hive and everything beside a prefetch file, and a real collection carries
    several hundred prefetch files. Each artifact's records are framed by its position in the
    manifest so they stay separable, a failure is recorded against its own artifact rather than
    ending the group, and the file is flushed after every artifact so a worker that is killed
    still leaves behind everything it finished.
    """
    with open(manifest_path, encoding="utf-8") as fh:
        jobs = json.load(fh)
    with open(output, "w", encoding="utf-8") as out:
        for index, (kind, path) in enumerate(jobs):
            written = 0
            try:
                for record in prefetch(path) if kind == "prefetch" else registry(path):
                    print(json.dumps({"_i": index, "r": record}, ensure_ascii=False), file=out)
                    written += 1
                print(json.dumps({"_i": index, "done": written}), file=out)
            except Exception as exc:  # noqa: BLE001
                reason = f"{kind}: {type(exc).__name__}: {exc}"[:500]
                print(json.dumps({"_i": index, "done": written, "failed": reason}, ensure_ascii=False), file=out)
            out.flush()


def _jsonable(value, depth=0):
    """Record field values as JSON: dissect types carry datetimes, paths, digests and byte blobs."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if depth > 6:
        return str(value)[:4096]
    if isinstance(value, bytes):
        return value[:4096].hex()
    if isinstance(value, dict):
        return {str(k): _jsonable(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, depth + 1) for v in list(value)[:10000]]
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:  # noqa: BLE001
            pass
    for algo in ("md5", "sha1", "sha256"):
        if hasattr(value, algo) and hasattr(value, "sha256"):
            return {a: getattr(value, a, None) for a in ("md5", "sha1", "sha256")}
    if hasattr(value, "executable") and hasattr(value, "args"):
        # the flow.record command type: a quoted executable makes its str() raise
        executable = value.executable
        args = value.args or []
        parts = [str(executable)] if executable else []
        parts += [str(a) for a in args]
        return " ".join(parts)
    try:
        return str(value)[:4096]
    except Exception:  # noqa: BLE001
        return repr(value)[:4096]


def triage(target_path, manifest_path, output):
    """Run dissect functions over a collection laid out like a drive, one framed line per record.

    Each function is its own attempt: one that the collection has no artifacts for is reported
    as skipped, one that raises part-way keeps what it yielded, and the file is flushed after
    every function so a worker that is killed still leaves behind everything it finished.
    """
    from dissect.target import Target
    from dissect.target.exceptions import UnsupportedPluginError

    with open(manifest_path, encoding="utf-8") as fh:
        functions = json.load(fh)
    target = Target.open(target_path)
    with open(output, "w", encoding="utf-8") as out:
        info = {"loader": type(getattr(target, "_loader", None)).__name__, "os": str(getattr(target, "os", "") or "")}
        for attr in ("hostname", "version", "domain"):
            try:
                info[attr] = _jsonable(getattr(target, attr))
            except Exception:  # noqa: BLE001
                info[attr] = None
        print(json.dumps({"_target": info}, ensure_ascii=False), file=out)
        out.flush()
        for name, cap in functions:
            written = 0
            try:
                obj = target
                for part in str(name).split("."):
                    obj = getattr(obj, part)
                truncated = False
                for record in obj():
                    if written >= int(cap):
                        truncated = True
                        break
                    fields = {k: _jsonable(v) for k, v in record._asdict().items() if not k.startswith("_")}
                    fields["_type"] = record._desc.name
                    print(json.dumps({"_fn": name, "r": fields}, ensure_ascii=False), file=out)
                    written += 1
                print(json.dumps({"_fn": name, "done": written, "truncated": truncated}), file=out)
            except UnsupportedPluginError as exc:
                print(json.dumps({"_fn": name, "skipped": f"not in this collection: {str(exc)[:200]}"}, ensure_ascii=False), file=out)
            except Exception as exc:  # noqa: BLE001
                print(json.dumps({"_fn": name, "done": written, "failed": f"{type(exc).__name__}: {exc}"[:500]}, ensure_ascii=False), file=out)
            out.flush()


if __name__ == "__main__":
    if sys.argv[1] == "triage":
        triage(sys.argv[2], sys.argv[3], sys.argv[4])
        sys.exit(0)
    if sys.argv[1] == "batch":
        batch(sys.argv[2], sys.argv[3])
        sys.exit(0)
    kind, path, output = sys.argv[1:]
    written = 0
    try:
        if kind == "cab":
            cabinet(path, output)
        else:
            with open(output, "w", encoding="utf-8") as out:
                for record in prefetch(path) if kind == "prefetch" else registry(path):
                    out.write(json.dumps(record, ensure_ascii=False) + "\n")
                    written += 1
    except Exception as exc:
        reason = f"{kind}: {type(exc).__name__}: {exc}"[:500]
        if written:
            # Damaged artefacts are the normal case in forensics: what was decoded before the
            # failure is evidence and must survive it. Keep the records, append the reason as a
            # trailing marker record, and report success so the reader sees both.
            with open(output, "a", encoding="utf-8") as out:
                out.write(json.dumps({"_partial": reason, "_decoded": written}, ensure_ascii=False) + "\n")
            sys.exit(0)
        with open(output, "w", encoding="utf-8") as out:
            out.write(reason)
        sys.exit(1)
