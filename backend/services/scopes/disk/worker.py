"""Read one disk image with dissect, in a process of its own. This is the only place that opens it.

It takes requests, one JSON line each on its standard input, and answers each with JSON lines on its
standard output, the last of them {"end": true}. The process that asks holds the time and memory
limits: it kills this one and starts another, so a function that hangs on a damaged file costs
itself and not the rest of the image.

An image can name other files: the parent of a snapshot, the extents of a virtual disk, a
configuration beside it. Nothing of that is followed. Before the image is opened a hook refuses
every open but the files the image is made of (given by the server), the interpreter's own library,
read only, and this process's working folder; and it refuses any program or connection. It guards
against what an image makes a parser do, not against native code: for that the whole parse runs
without the server's rights (services/ingest/isolation.py).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import logging
import os
import re
import sys
import threading

CHUNK = 1024 * 1024
VSS = bytes.fromhex("6b87083876c1484eb7ae04046e6cc752")
BITLOCKER = b"-FVE-FS-"
# the installation of an EXTRA file system, said when a volume needs it
EXTRA = "is read with the disk image packages (backend/requirements-disk.txt), which are not installed"

refused: list[str] = []


def confine(images, folder):
    """From here on, only these files can be opened, and only the folder written to."""
    allowed = {os.path.realpath(p) for p in images}
    folder = os.path.realpath(folder)
    roots = {os.path.realpath(p) for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, os.path.dirname(os.__file__), *(p for p in sys.path if p))}
    roots.discard(os.path.sep)
    system = tuple(f"/usr/{d}/" for d in ("lib", "share/zoneinfo")) + ("/lib/", "/lib64/", "/etc/localtime", "/etc/ld.so.cache", "/dev/null", "/proc/self/")

    def under(path, root):
        return path == root or path.startswith(root.rstrip(os.path.sep) + os.path.sep)

    def hook(event, args):
        if event == "open":
            path, _mode, flags = args
            if isinstance(path, int):
                return
            path = os.path.realpath(os.fsdecode(path))
            if under(path, folder):
                return
            writes = isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
            if not writes and (path in allowed or path.startswith(system) or any(under(path, r) for r in roots)):
                return
            if path == os.path.realpath(os.devnull):
                return
            if not any(under(path, r) for r in roots):
                refused.append(os.path.basename(path)[:200])
            raise PermissionError(f"{os.path.basename(path)} is not part of this image and is not opened")
        if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "socket.connect", "socket.bind", "ctypes.dlopen"):
            if event == "ctypes.dlopen":
                return  # the interpreter's own extension libraries
            raise PermissionError(f"{event} is not allowed here")

    sys.addaudithook(hook)


class Said(logging.Handler):
    """What dissect warned of, kept for the layout."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.lines = []

    def emit(self, record):
        if len(self.lines) < 200:
            try:
                self.lines.append(record.getMessage()[:300])
            except Exception:  # noqa: BLE001
                pass


def snapshot(name):
    return Refuse(
        f"the image depends on another file, {name}, which is not part of it: a snapshot or a differencing disk. "
        "Merge it with its base disk first (qemu-img convert, vmware-vdiskmanager), then register the result"
    )


class Refuse(Exception):
    """Why the image cannot be read, in words for the analyst."""


class Image:
    def __init__(self, files):
        self.files = files
        self.notes = []
        self.stored = {}
        self.container = None
        self.target = None
        self.format = "raw"
        self.said = Said()
        logger = logging.getLogger("dissect")
        logger.addHandler(self.said)
        logger.propagate = False

    # -- the container ----------------------------------------------------
    def disk(self):
        """The disk inside the container, whichever files it is kept in."""
        if self.container is not None:
            return self.container
        from pathlib import Path

        from dissect.target import container

        with open(self.files[0], "rb") as fh:
            head = fh.read(512)
            size = os.fstat(fh.fileno()).st_size
        if not size:
            raise Refuse("the file is empty")
        paths = [Path(p) for p in self.files]
        magics = {b"KDMV": "vmdk", b"COWD": "vmdk", b"# Di": "vmdk", b"QFI\xfb": "qcow2", b"vhdx": "vhdx", b"cone": "vhd"}
        self.format = magics.get(head[:4], "raw")
        if self.format == "qcow2" and any(head[8:16]):
            at, length = int.from_bytes(head[8:16], "big"), int.from_bytes(head[16:20], "big")
            with open(self.files[0], "rb") as fh:
                name = _at(fh, min(at, size), min(length, 1023)).decode("utf-8", "replace")
            raise snapshot(name.replace("\\", "/").rpartition("/")[2][:200] or "its backing file")
        try:
            if head.startswith(b"EVF"):
                # given as open files: by name dissect would look for the segments itself and pass
                # over one it cannot read
                self.format = "ewf"
                self.container = container.open([open(p, "rb") for p in self.files])
                self._check_ewf()
            elif head[:4] in (b"LVF\x09", b"LEF2"):
                raise Refuse("a logical evidence file (L01): it holds copied files, not a disk; export its files and add them as a package")
            elif head.startswith(b"EVF2") or head.startswith(b"ADSEGMENTEDFILE"):
                raise Refuse("this evidence format is not read (EnCase 7 Ex01 or AD1): convert the image to E01 or raw")
            elif len(paths) > 1 and not head.startswith(b"# Di"):
                self.format = "split"
                from dissect.target.containers.split import SplitContainer

                self.container = SplitContainer([open(p, "rb") for p in self.files])
            else:
                self.container = container.open(paths[0])
                self.format = self.container.__type__
        except Refuse:
            raise
        except Exception as exc:
            if refused:
                raise snapshot(refused[0]) from exc
            raise Refuse(f"the {self.format} container could not be opened: it is damaged or incomplete ({_why(exc)})") from exc
        return self.container

    def _check_ewf(self):
        """That every segment is there and readable, and the hashes the acquisition tool stored."""
        ewf = self.container.ewf
        chunks = 0
        ended = False
        for i in range(len(self.files)):
            name = os.path.basename(self.files[i])
            try:
                segment = ewf.segment(i)
            except Exception as exc:  # noqa: BLE001
                raise Refuse(f"the segment {name} could not be read ({_why(exc)}), so the disk has a hole where it was") from exc
            if segment.ewfheader.segment_number != i + 1:
                raise Refuse(f"{name} says it is segment {segment.ewfheader.segment_number}, not {i + 1}: the segments are not of one image")
            chunks += segment.chunk_count
            for section in segment.sections:
                ended = ended or section.type == b"done"
                if section.type in (b"digest", b"hash"):
                    segment.fh.seek(section.data_offset)
                    raw = segment.fh.read(36 if section.type == b"digest" else 16)
                    if any(raw[:16]):
                        self.stored["md5"] = raw[:16].hex()
                    if len(raw) == 36 and any(raw[16:36]):
                        self.stored["sha1"] = raw[16:36].hex()
        if not ended or chunks < ewf.volume.chunk_count:
            read = 100 * chunks // max(1, ewf.volume.chunk_count)
            raise Refuse(f"the last segments are missing: these {len(self.files)} file(s) hold {read}% of the disk")

    # -- the volumes ------------------------------------------------------
    def open(self):
        if self.target is not None:
            return self.target
        from dissect.target import Target

        disk = self.disk()
        target = Target()
        target.disks.add(disk)
        try:
            target.apply()
        except Exception as exc:  # noqa: BLE001
            self.notes.append(f"the operating system was not recognised: {_why(exc)}")
        self.target = target
        return target

    def volumes(self):
        """(number, volume) in the order they are on the disk, those of a volume group after them."""
        target = self.open()
        # LVM logical volumes and decrypted volumes come with an offset of their own container
        return list(enumerate(target.volumes.entries, 1))

    def filesystem(self, number):
        for n, volume in self.volumes():
            if n == number:
                return getattr(volume, "fs", None)
        return None

    def layout(self):
        target = self.open()
        disk = self.container
        out = {
            "container": self.format,
            "size": disk.size,
            "stored": self.stored,
            "volumes": [self._volume(n, v) for n, v in self.volumes()],
            "os": None,
        }
        fs_of = {id(getattr(v, "fs", None)): n for n, v in self.volumes() if getattr(v, "fs", None) is not None}
        # an operating system nothing recognised still answers, as "default"
        family = _quiet(lambda: str(target.os))
        if family and family not in ("default", "unknown"):
            out["os"] = family
            for name in ("hostname", "version", "domain", "architecture", "timezone", "install_date"):
                value = _quiet(lambda name=name: getattr(target, name))
                if name == "timezone" and value is None:
                    value = _quiet(lambda: target.datetime.tzinfo)
                out[name] = _text(value)
            mounts = {}
            for mount, fs in target.fs.mounts.items():
                n = fs_of.get(id(fs))
                if n and "$fs$" not in mount:
                    mounts.setdefault(n, []).append(mount)
            for v in out["volumes"]:
                v["mounts"] = sorted(mounts.get(v["volume"], []), key=lambda m: (m == "sysvol", m))[:20]
                v["system"] = any(m in ("sysvol", "/") for m in v["mounts"])
        for v in out["volumes"]:
            v.setdefault("mounts", [])
            v.setdefault("system", False)
        out["notes"] = (self.notes + list(dict.fromkeys(self.said.lines)))[:40]
        if refused:
            out["notes"].insert(0, f"it names files that are not part of it and were not opened: {', '.join(dict.fromkeys(refused))[:300]}")
        return out

    def _volume(self, number, volume):
        head = _quiet(lambda: _at(volume, 0, 8192)) or b""
        fs = getattr(volume, "fs", None)
        out = {
            "volume": number,
            "offset": volume.offset if isinstance(volume.offset, int) else None,
            "size": volume.size,
            "name": None if str(volume.name or "").startswith("part_") else _text(volume.name),
            "format": fs.__type__ if fs is not None else None,
            "label": _text(_quiet(lambda: _label(fs))),
            "reason": None,
            "encrypted": None,
            "logical": getattr(volume.vs, "__type__", "disk") not in ("disk", None),
        }
        if fs is None:
            out.update(_unread(head, volume.size))
            swap = _quiet(lambda: _at(volume, 4086, 10))
            if swap == b"SWAPSPACE2":
                out.update(format="swap", reason="Linux swap space: no files", empty=True)
        elif fs.__type__ == "ntfs":
            copies = _quiet(lambda: _shadows(volume))
            if copies:
                out["shadowCopies"] = copies
        return out

    # -- the requests -----------------------------------------------------
    def digest(self, say):
        disk = self.disk()
        md5, sha1, done = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), 0
        disk.seek(0)
        while done < disk.size:
            data = disk.read(min(8 * CHUNK, disk.size - done))
            if not data:
                break
            other = threading.Thread(target=md5.update, args=(data,))
            other.start()
            sha1.update(data)
            other.join()
            done += len(data)
            say({"read": done, "of": disk.size})
        say({"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "size": done, "of": disk.size})

    def run(self, say, name, cap):
        """One dissect function, framed as the triage pass frames it (services/parsers/triage.py)."""
        from dissect.target.exceptions import PluginNotFoundError, UnsupportedPluginError

        target, written, more = self.open(), 0, False
        try:
            obj = target
            for part in name.split("."):
                obj = getattr(obj, part)
            for record in obj():
                if written >= cap:
                    more = True
                    break
                fields = {k: _jsonable(v) for k, v in record._asdict().items() if not k.startswith("_")}
                fields["_type"] = record._desc.name
                say({"r": fields})
                written += 1
            say({"done": written, "truncated": more})
        except (UnsupportedPluginError, PluginNotFoundError):
            # a function that exists for another system, or whose artifacts are not there
            say({"skipped": "not on this system", "done": written})
        except Exception as exc:  # noqa: BLE001
            say({"failed": _why(exc), "done": written})

    def list(self, say, volume, folders, suffix, most, deep=False):
        """The files of these folders of a volume, or of all of it when there are none named."""
        fs = self.filesystem(volume)
        if fs is None:
            say({"failed": "the volume holds no file system that is read"})
            return
        count, more, unreadable = 0, False, 0
        seen = set()
        stack = [(f, 0) for f in reversed(folders or ["/"])]
        while stack and not more:
            folder, depth = stack.pop()
            try:
                entries = sorted(fs.scandir(folder), key=lambda e: e.name)
            except Exception as exc:  # noqa: BLE001
                if depth or type(exc).__name__ not in ("FileNotFoundError", "NotADirectoryError"):
                    unreadable += 1
                continue
            for entry in entries:
                if entry.name in (".", "..") or (depth == 0 and not folders and entry.name.startswith("$")):
                    continue
                path = f"{folder.rstrip('/')}/{entry.name}"
                try:
                    st = entry.stat(follow_symlinks=False)
                    if entry.is_symlink():
                        continue
                    if entry.is_dir():
                        key = (st.st_dev, st.st_ino)
                        if (deep or not folders) and depth < 64 and (not st.st_ino or key not in seen):
                            seen.add(key)
                            stack.append((path, depth + 1))
                        continue
                    if not entry.is_file() or (suffix and not entry.name.lower().endswith(tuple(suffix))):
                        continue
                    size, modified = st.st_size, st.st_mtime
                except Exception:  # noqa: BLE001
                    unreadable += 1
                    continue
                if count >= most:
                    more = True
                    break
                count += 1
                say({"path": path, "size": size, "modified": _iso(modified)})
        say({"done": count, "truncated": more, "unreadable": unreadable})

    def copy(self, say, volume, files, folder, each):
        """Copy files out of a volume, each under its number."""
        fs = self.filesystem(volume)
        for number, path in files:
            target = os.path.join(folder, str(int(number)))
            size = 0
            try:
                with fs.get(path).open() as src, open(target, "wb") as out:
                    while data := src.read(CHUNK):
                        size += len(data)
                        if size > each:
                            raise ValueError("it grows past the size it was listed with")
                        out.write(data)
                say({"copied": number, "size": size})
            except Exception as exc:  # noqa: BLE001
                if os.path.exists(target):
                    os.unlink(target)
                say({"copied": number, "failed": _why(exc)})

    def hash(self, say, volume, paths):
        """The digests of files of a volume, and their first bytes' story: is it a program."""
        fs = self.filesystem(volume)
        for path in paths:
            sha256, md5, start = hashlib.sha256(), hashlib.md5(usedforsecurity=False), b""
            try:
                with fs.get(path).open() as src:
                    while data := src.read(CHUNK):
                        start = start or data[:2]
                        sha256.update(data)
                        md5.update(data)
                say({"path": path, "sha256": sha256.hexdigest(), "md5": md5.hexdigest(), "program": start == b"MZ"})
            except Exception as exc:  # noqa: BLE001
                say({"path": path, "failed": _why(exc)})


def _label(fs):
    inner = getattr(fs, fs.__type__, None)  # the parser dissect.target wraps, under its own name
    for name in ("volume_name", "volume_label", "label"):
        if value := getattr(inner, name, None):
            return value if isinstance(value, str) else None
    return None


def _at(fh, offset, size):
    fh.seek(offset)
    return fh.read(size)


def _unread(head, size):
    """Why a volume with no file system has none."""
    if head[3:11] == BITLOCKER:
        return {"format": "bitlocker", "encrypted": "BitLocker", "reason": "encrypted with BitLocker: nothing in it is read without its recovery key"}
    if head.startswith(b"LUKS\xba\xbe"):
        return {"format": "luks", "encrypted": "LUKS", "reason": "encrypted with LUKS: nothing in it is read without its passphrase"}
    if not head.strip(b"\x00"):
        return {"reason": "its first bytes are empty: reserved, or never formatted", "empty": True}
    if b"LABELONE" in head[:2048]:
        return {"format": "lvm", "reason": "part of an LVM volume group: its logical volumes are listed on their own", "empty": True}
    known = (
        (3, b"NTFS    ", "NTFS"),
        (3, b"EXFAT   ", "exFAT"),
        (54, b"FAT", "FAT"),
        (82, b"FAT32", "FAT32"),
        (0, b"XFSB", "XFS"),
        (1080, b"\x53\xef", "ext"),
        (32, b"NXSB", "APFS"),
        (1024, b"H+", "HFS+"),
        (1024, b"HX", "HFSX"),
        (3, b"ReFS", "ReFS"),
        (3, b"MSWIN4", "FAT"),
    )
    for at, magic, name in known:
        if head[at : at + len(magic)] == magic:
            module = {"exFAT": "fat", "FAT": "fat", "FAT32": "fat", "XFS": "xfs", "ext": "extfs"}.get(name)
            why = "damaged, or of a version that is not read"
            if module:
                try:
                    __import__(f"dissect.{module}")
                except ImportError:
                    why = EXTRA
            elif name in ("HFS+", "HFSX", "ReFS", "APFS"):
                why = "a file system that is not read"
            return {"format": name.lower(), "reason": f"{name}: {why}"}
    return {"reason": "no file system recognised"}


def _shadows(volume):
    """How many shadow copies the first block of the catalogue of an NTFS volume lists."""
    head = _at(volume, 0x1E00, 128)
    if head[:16] != VSS:
        return 0
    at = int.from_bytes(head[48:56], "little")
    if not 0 < at < volume.size:
        return 0
    block = _at(volume, at, 0x4000)
    if block[:16] != VSS:
        return 0
    return sum(block[i : i + 8] == b"\x02" + b"\x00" * 7 for i in range(128, len(block) - 127, 128))


def _quiet(what):
    try:
        return what()
    except Exception:  # noqa: BLE001
        return None


def _why(exc):
    def plain(value):
        # the folders of the server are not the analyst's business, and an object's repr says nothing
        return re.sub(r"(?:/[^/\s'\"]+)+/", "", re.sub(r"<[^>]*>", "", str(value))).strip()

    said = plain(exc)[:300]
    cause = exc.__cause__
    if cause is not None and plain(cause) and plain(cause) not in said:
        said = f"{said}: {plain(cause)[:200]}"
    return f"{type(exc).__name__}: {said}" if said else type(exc).__name__


def _iso(seconds):
    try:
        return dt.datetime.fromtimestamp(seconds, dt.UTC).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def _text(value):
    return None if value in (None, "") else (value.isoformat() if hasattr(value, "isoformat") else str(value))[:300]


def _jsonable(value):
    from native_worker import _jsonable as plain

    return plain(value)


def main():
    sys.dont_write_bytecode = True
    job = json.loads(sys.stdin.readline())
    # a request is answered on the channel it came by; nothing dissect prints reaches it
    channel = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    sys.stdout = io.StringIO()
    # the record formatter is shared with the triage pass
    sys.path.append(job["library"])
    import native_worker  # noqa: F401
    from dissect.target import Target  # noqa: F401  (imported before the hook, which slows an import)

    confine(job["files"], job["folder"])

    def say(line):
        channel.write(json.dumps(line, ensure_ascii=True) + "\n")
        if "read" in line:  # progress is only of use as it happens
            channel.flush()

    image = Image(job["files"])
    for line in sys.stdin:
        ask = json.loads(line)
        what = ask.pop("do")
        try:
            if what == "layout":
                say({"layout": image.layout()})
            elif what in ("digest", "run", "list", "copy", "hash"):
                getattr(image, what)(say, **ask)
            else:
                raise ValueError(f"no request {what!r}")
            say({"end": True})
        except Refuse as exc:
            say({"end": True, "refused": str(exc)})
        except Exception as exc:  # noqa: BLE001
            say({"end": True, "error": _why(exc)})
        channel.flush()


if __name__ == "__main__":
    main()
