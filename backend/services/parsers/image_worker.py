"""List a small disk image and copy out what is looked into, in a process of its own.

Started by services.parsers.images, which bounds its memory and its time and reads what it writes:
one JSON line for the image, one a file, then one a file hashed. The lines are flushed as they
come, so a worker stopped at a limit leaves what it had found. The file systems of imagefs.py are
read with the standard library; NTFS, exFAT and VHDX with dissect, which is imported only here and
only for an image that holds one. Nothing in the image names a path that is opened or written: a
file is copied out under its number.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys

try:
    import imagefs  # as the worker, with only this folder on the path
except ModuleNotFoundError:
    from services.parsers import imagefs


def _ntfs(fh, size):
    if imagefs.read_at(fh, 3, 8) != b"NTFS    ":
        return None
    from dissect.ntfs import NTFS

    volume = imagefs.Volume("ntfs", 0, size)
    try:
        disk = NTFS(fh)
        volume.label = disk.volume_name or ""
    except Exception as exc:  # noqa: BLE001
        volume.reason = f"the NTFS volume is damaged ({type(exc).__name__})"
        return volume

    def files():
        stack, seen, count = [(disk.mft.root, "", 0)], {5}, 0
        while stack:
            directory, prefix, depth = stack.pop()
            try:
                entries = directory.listdir(ignore_dos=True)
            except Exception as exc:  # noqa: BLE001
                volume.notes.append(f"{prefix or '/'}: the directory could not be read ({type(exc).__name__})")
                continue
            for name, index in entries.items():
                if name == "." or (not prefix and name.startswith("$")):
                    continue  # the volume's own files ($MFT, $LogFile)
                count += 1
                if count > imagefs.MAX_ENTRIES:
                    volume.notes.append(f"stopped at {imagefs.MAX_ENTRIES:,} entries")
                    return
                path = prefix + name
                try:
                    record = index.dereference()
                    std = record.attributes.STANDARD_INFORMATION
                    modified = std[0].last_modification_time.isoformat() if std else None
                    hidden = bool(std and int(std[0].file_attributes) & 2)
                    if record.is_dir():
                        yield imagefs.File(path, 0, modified, hidden, "dir")
                        if record.segment in seen or depth >= imagefs.MAX_DEPTH:
                            volume.notes.append(f"{path}: a directory that leads back to one already read")
                            continue
                        seen.add(record.segment)
                        stack.append((record, path + "/", depth + 1))
                        continue
                    length = record.size()
                    streams = sorted({a.name for a in record.attributes.DATA if a.name})
                    note = f"alternate data streams: {', '.join(streams)[:200]}" if streams else None
                    yield imagefs.File(path, length, modified, hidden, note=note, content=lambda r=record, n=length: _stream(r.open(), n))
                except Exception as exc:  # noqa: BLE001
                    yield imagefs.File(path, 0, note=f"its NTFS record could not be read ({type(exc).__name__})")

    volume.files = files
    return volume


def _stream(fh, size):
    while size > 0 and (data := fh.read(min(imagefs.CHUNK, size))):
        yield data
        size -= len(data)


def _exfat(fh, size):
    if imagefs.read_at(fh, 3, 8) != b"EXFAT   ":
        return None
    volume = imagefs.Volume("exfat", 0, size)
    try:
        from dissect.target.filesystems.exfat import ExfatFilesystem

        disk = ExfatFilesystem(fh)
    except ImportError:
        volume.reason = "exFAT is read with the disk image packages (backend/requirements-disk.txt), which are not installed"
        return volume
    except Exception as exc:  # noqa: BLE001
        volume.reason = f"the exFAT volume is damaged ({type(exc).__name__})"
        return volume

    def files():
        count = 0
        for base, dirs, names in disk.walk("/"):
            for name in [*dirs, *names]:
                count += 1
                if count > imagefs.MAX_ENTRIES:
                    volume.notes.append(f"stopped at {imagefs.MAX_ENTRIES:,} entries")
                    return
                path = f"{base.rstrip('/')}/{name}"
                try:
                    entry = disk.get(path)
                    st = entry.stat()
                    modified = dt.datetime.fromtimestamp(st.st_mtime, dt.UTC).isoformat()
                    if entry.is_dir():
                        yield imagefs.File(path.lstrip("/"), 0, modified, kind="dir")
                    else:
                        yield imagefs.File(path.lstrip("/"), st.st_size, modified, content=lambda e=entry, n=st.st_size: _stream(e.open(), n))
                except Exception as exc:  # noqa: BLE001
                    yield imagefs.File(path.lstrip("/"), 0, note=f"its entry could not be read ({type(exc).__name__})")

    volume.files = files
    return volume


def _open(fh, size):
    """The image, with a VHDX opened to the disk inside it."""
    if imagefs.read_at(fh, 0, 8) != b"vhdxfile":
        return imagefs.volumes(fh, size, (_ntfs, _exfat))
    from dissect.hypervisor.disk.vhdx import VHDX

    try:
        # given without a path, so a differencing disk cannot name another file to open
        disk = VHDX(imagefs.Window(fh, 0, size))
    except Exception as exc:  # noqa: BLE001
        return "vhdx", [
            imagefs.Volume(
                "vhdx", 0, size, reason=f"the VHDX could not be opened: damaged, or holding only the changes to a parent disk ({type(exc).__name__})"
            )
        ]
    return "vhdx", imagefs.volumes(disk, disk.size, (_ntfs, _exfat))[1]


def main(path, folder, limits):
    first = set(limits.get("first") or ())
    with open(path, "rb") as fh, open(os.path.join(folder, "listing"), "w", encoding="utf-8") as out:

        def say(line):
            out.write(json.dumps(line, ensure_ascii=True) + "\n")
            out.flush()

        container, volumes = _open(fh, os.fstat(fh.fileno()).st_size)
        found = []
        for number, volume in enumerate(volumes):
            if volume.files is not None:
                before = len(found)
                try:
                    for f in volume.files():
                        index = len(found)
                        found.append(f)
                        said = {
                            "f": index,
                            "v": number,
                            "path": f.path[:1024],
                            "size": f.size,
                            "modified": f.modified,
                            "hidden": f.hidden,
                            "kind": f.kind,
                            "note": f.note,
                        }
                        out.write(json.dumps(said, ensure_ascii=True) + "\n")
                        if len(found) >= imagefs.MAX_ENTRIES:
                            break
                except Exception as exc:  # noqa: BLE001
                    said = str(exc) if isinstance(exc, imagefs.ImageError) else f"{type(exc).__name__}: {exc}"
                    if len(found) == before:
                        volume.reason = f"its files could not be listed: {said}"[:300]
                    else:
                        volume.notes.append(f"the listing stopped early: {said}"[:300])
            say(
                {
                    "volume": number,
                    "format": volume.format,
                    "offset": volume.offset,
                    "size": volume.size,
                    "label": volume.label[:200],
                    "reason": volume.reason,
                    "notes": volume.notes[:20],
                }
            )
        say({"container": container, "listed": len(found)})
        # what is read is the names that matter first, then the small files, until the allowance ends
        order = sorted(
            (i for i, f in enumerate(found) if f.kind == "file" and f.content and f.size > 0),
            key=lambda i: (found[i].path.rpartition(".")[2].lower() not in first, found[i].size, i),
        )
        left, room, slots = int(limits["read"]), int(limits["keep"]), int(limits["files"])
        for index in order:
            f = found[index]
            if f.size > left:
                continue
            keep = f.size <= int(limits["each"]) and f.size <= room and slots > 0
            target = os.path.join(folder, str(index))
            sha256, md5, size = hashlib.sha256(), hashlib.md5(usedforsecurity=False), 0
            try:
                with open(target if keep else os.devnull, "wb") as copy:
                    for data in f.content():
                        sha256.update(data)
                        md5.update(data)
                        copy.write(data)
                        size += len(data)
            except Exception as exc:  # noqa: BLE001
                say({"h": index, "error": f"{type(exc).__name__}: {exc}"[:200]})
                if keep:
                    os.unlink(target)
                continue
            left -= size
            if size != f.size:
                say({"h": index, "error": f"holds {size:,} of the {f.size:,} bytes it declares"})
                if keep:
                    os.unlink(target)
                continue
            if keep:
                room -= size
                slots -= 1
            say({"h": index, "sha256": sha256.hexdigest(), "md5": md5.hexdigest(), "kept": keep})
        say({"done": True})


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]))
