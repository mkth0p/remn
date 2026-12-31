"""The folders of the server that hold disk images, and the files in them the page may name.

A path from a request is never opened as it came: it is resolved, links and all, and has to end up
inside one of the folders the operator listed. The files are only ever read.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable
from typing import Any

from django.conf import settings

from services.common import AnalystMessage
from services.scopes.disk.parts import EXTENSIONS, PartError, parts

MAX_ENTRIES = 5000
UNSET = "disk images are read from folders of the server: set FORENSIC_EVIDENCE_DIRS to the folders that hold them"


class NotEvidence(AnalystMessage):
    """A path that names nothing the page may read. It does not say whether the file exists."""


def roots() -> list[str]:
    return [r for r in dict.fromkeys(os.path.realpath(d) for d in settings.FORENSIC_EVIDENCE_DIRS) if os.path.dirname(r) != r and os.path.isdir(r)]


def unavailable() -> str | None:
    """Why this server reads no disk image, or None when it does."""
    if settings.FORENSIC_BROWSER_ONLY:
        return "disk images need a case kept on a server"
    if not settings.FORENSIC_EVIDENCE_DIRS:
        return UNSET
    return None if roots() else "none of the folders of FORENSIC_EVIDENCE_DIRS can be read"


def resolve(path: str) -> str:
    """The real path of a file or folder inside the evidence folders."""
    if not isinstance(path, str) or not path or "\x00" in path or len(path) > 4096 or not os.path.isabs(path):
        raise NotEvidence("name a file inside one of the evidence folders of this server")
    real = os.path.realpath(path)
    if not any(real == r or real.startswith(r + os.path.sep) for r in roots()):
        raise NotEvidence("that path is not inside the evidence folders of this server")
    return real


def listing(folder: str | None) -> dict[str, Any]:
    """The folders and the images of one evidence folder, or the evidence folders themselves."""
    if not folder:
        return {"dir": None, "parent": None, "entries": [{"name": r, "path": r, "kind": "dir"} for r in roots()], "truncated": False}
    real = resolve(folder)
    out: list[dict[str, Any]] = []
    more = False
    try:
        with os.scandir(real) as found:
            for entry in found:
                if entry.name.startswith("."):
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        out.append({"name": entry.name, "path": entry.path, "kind": "dir"})
                    elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(EXTENSIONS):
                        out.append({"name": entry.name, "path": entry.path, "kind": "image", "size": entry.stat(follow_symlinks=False).st_size})
                except OSError:
                    continue
                if len(out) >= MAX_ENTRIES:
                    more = True
                    break
    except OSError as exc:
        raise NotEvidence("that folder cannot be read") from exc
    out.sort(key=lambda e: (e["kind"] != "dir", e["name"].lower()))
    return {"dir": real, "parent": None if real in roots() else os.path.dirname(real), "entries": out, "truncated": more}


def image(path: str) -> list[str]:
    """Every file of the image this path opens, each a plain file inside the evidence folders."""
    first = resolve(path)
    try:
        found = parts(first) if stat.S_ISREG(os.stat(first).st_mode) else []
    except PartError as exc:
        raise NotEvidence(str(exc)) from exc
    except OSError as exc:
        raise NotEvidence("that image cannot be read by the server") from exc
    for part in found:
        # a segment that is a link could lead out of the folders, to anything the server can read
        if os.path.islink(part) or resolve(part) != part or not os.path.isfile(part) or not os.access(part, os.R_OK):
            raise NotEvidence(f"{os.path.basename(part)} is a link, or cannot be read by the server")
    if not found:
        raise NotEvidence("that path is not a file")
    return found


def fingerprint(files: list[str]) -> list[tuple[int, int]]:
    """Size and time of change of each file, to tell whether the image changed while it was read."""
    return [(st.st_size, st.st_mtime_ns) for st in map(os.stat, files)]


def digest(files: list[str], progress: Callable[[int], None]) -> tuple[str, list[dict[str, Any]]]:
    """The SHA-256 of the files one after the other, as `cat image.E* | sha256sum` gives it, and of
    each. `progress` is called with the bytes read so far and may raise to stop."""
    whole, each, done = hashlib.sha256(), [], 0
    for path in files:
        own = hashlib.sha256()
        with open(path, "rb", buffering=0) as fh:
            size = 0
            while data := fh.read(8 * 1024**2):
                whole.update(data)
                if len(files) > 1:
                    own.update(data)
                size += len(data)
                done += len(data)
                progress(done)
        each.append({"name": os.path.basename(path), "size": size, "sha256": own.hexdigest() if len(files) > 1 else whole.hexdigest()})
    return whole.hexdigest(), each
