"""Which files make up one disk image, found without opening the image as one.

An acquisition is often split over many files, and a virtual disk may keep its data in another file
than the one it is named by. The list is what the server hashes and the only evidence the worker
may open: a name inside an image that points anywhere else is refused, not followed.
"""

from __future__ import annotations

import os
import re
import string

# what the page offers of an evidence folder, besides the first file of a split image
EXTENSIONS = (".e01", ".ex01", ".s01", ".raw", ".dd", ".img", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".vdi", ".iso", ".udf", ".001", ".bin")
MAX_PARTS = 20_000
_EXTENT = re.compile(r'^[ \t]{0,16}(?:RW|RDONLY|NOACCESS)[ \t]{1,16}\d{1,20}[ \t]{1,16}\w{1,20}[ \t]{1,16}"([^"\r\n]{1,255})"', re.M)


class PartError(ValueError):
    """An image whose files are not all there, said in words for the analyst."""


def _segment_names(first: str):
    """The extensions of an EnCase set after .E01: E02 to E99, EAA to EZZ, FAA on; Ex02 to Ex99, ExAA on."""
    lead = first[:-2]
    upper = lead[0].isupper()
    letters = string.ascii_uppercase if upper else string.ascii_lowercase
    for n in range(2, 100):
        yield f"{lead}{n:02d}"
    if len(lead) == 2:  # Ex01: the letter after x runs too, as x, y, z
        for middle in (string.ascii_uppercase if lead[1].isupper() else string.ascii_lowercase)[23:]:
            for a in letters:
                for b in letters:
                    yield f"{lead[0]}{middle}{a}{b}"
        return
    for c in letters[letters.index(lead[0]) :]:
        for a in letters:
            for b in letters:
                yield f"{c}{a}{b}"


def _descriptor(path: str) -> str | None:
    """The text that describes a VMDK whose data is in other files, or None."""
    with open(path, "rb") as fh:
        head = fh.read(65536)
    return head.decode("utf-8", "replace") if head.startswith(b"# Di") else None


def parts(path: str) -> list[str]:
    """Every file of the image, the one it is opened by first."""
    folder, name = os.path.split(path)
    stem, dot, ext = name.rpartition(".")
    low = ext.lower()
    out = [path]

    def follow(names):
        listed = set(os.listdir(folder))
        missing = None
        for other in names:
            if f"{stem}.{other}" not in listed:
                missing = missing or other
            elif missing:
                raise PartError(f"{stem}.{missing} is missing: the image goes on in {stem}.{other}, so it cannot be read whole")
            else:
                out.append(os.path.join(folder, f"{stem}.{other}"))

    if re.fullmatch(r"e01|s01|ex01", low):
        follow(_segment_names(ext))
    elif re.fullmatch(r"0*1", ext) and len(ext) >= 3:
        follow(f"{n:0{len(ext)}d}" for n in range(2, MAX_PARTS))
    elif re.fullmatch(r"[esl]x?[0-9a-z]{2}", low) and low[-2:] != "01" and _is_ewf(path):
        raise PartError(f"{name} is one segment of a split image: register its first segment, {stem}.{ext[:-2]}01")
    elif low == "vmdk" and (text := _descriptor(path)) is not None:
        for other in dict.fromkeys(_EXTENT.findall(text)):
            if other in (".", "..") or "/" in other or "\\" in other or ":" in other:
                raise PartError(f"its descriptor names a file outside its folder ({other[:100]}), which is not followed")
            sibling = os.path.join(folder, other)
            if not os.path.isfile(sibling) or os.path.islink(sibling):
                raise PartError(f"{other} is missing: the descriptor {name} keeps its data in it")
            out.append(sibling)
    if len(out) > MAX_PARTS:
        raise PartError(f"the image is split over more than {MAX_PARTS:,} files")
    return out


def _is_ewf(path: str) -> bool:
    with open(path, "rb") as fh:
        return fh.read(3) == b"EVF"
