"""Disk images in mails and packages: every file listed and hashed, every shortcut's target read,
the rules that fired on an image's bytes still firing, and an image that lies kept within bounds."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import time
import zipfile

import disk_images
import pytest

from services.analysis.attachments import lnk
from services.analysis.attachments.analyzer import analyze_attachment
from services.ingest.package import PackageSource
from services.parsers import images
from services.parsers.mail.common import ParseContext

LINK = disk_images.shortcut(r"C:\Windows\System32\cmd.exe", "/c start run.js")
FILES = {
    "Invoice 2026.pdf.exe": b"MZ" + b"\x90" * 5000,
    "Facturé.txt": "é".encode(),
    "Documents/Open me.lnk": LINK,
    "Documents/run.js": b"WScript.Echo(1)",
}
FAT = disk_images.fat(FILES, hidden=("Documents/run.js",))
DISK = disk_images.partitioned(FAT)
IMAGES = {
    "joliet.iso": disk_images.iso(FILES, hidden=("Documents/run.js",)),
    "fat.img": FAT,
    "mbr.img": DISK,
    "fixed.vhd": disk_images.vhd(DISK),
    "dynamic.vhd": disk_images.vhd(DISK, dynamic=True),
}


def listed(tmp_path, data, **limits):
    path = tmp_path / "image"
    path.write_bytes(data)
    with images.listing(str(path), str(tmp_path), **{"read": 2**28, "keep": 2**28, "each": 2**26, "files": 100, **limits}) as (found, _folder):
        return found


@pytest.mark.parametrize("name", IMAGES)
def test_every_file_is_listed_with_its_hash(tmp_path, name):
    found = listed(tmp_path, IMAGES[name])
    assert found.stopped is None and found.readable, found
    files = {f["path"]: f for f in found.files if f["kind"] == "file"}
    assert {p: f["size"] for p, f in files.items()} == {p: len(d) for p, d in FILES.items()}
    assert {p: f["sha256"] for p, f in files.items()} == {p: hashlib.sha256(d).hexdigest() for p, d in FILES.items()}
    assert [p for p, f in files.items() if f.get("hidden")] == ["Documents/run.js"]
    assert not (set(p.name for p in tmp_path.iterdir()) - {"image"}), "the copies are removed"


@pytest.mark.parametrize("name", IMAGES)
def test_an_attached_image_is_opened(name):
    r = analyze_attachment(name, IMAGES[name])
    # what the scraped names fired before, and what only a listing can say
    assert {"disk_image", "disk_image_contains_executable", "disk_image_contains_shortcut", "disk_image_hidden_payload"} <= set(r["flags"])
    assert "disk_image_unreadable" not in r["flags"]
    link = next(n for n in r["details"]["archive"]["nested"] if n["name"].endswith(".lnk"))
    assert link["details"]["lnk"]["commandLine"] == r"C:\Windows\System32\cmd.exe /c start run.js"


def test_a_file_only_one_tree_of_a_disc_shows_is_marked(tmp_path):
    data = disk_images.iso(FILES, not_in_joliet=("Documents/run.js",))
    note = next(f["note"] for f in listed(tmp_path, data).files if f["path"].upper().endswith("RUN.JS"))
    assert note.startswith("only in")
    assert "disk_image_hidden_payload" in analyze_attachment("a.iso", data)["flags"]


def test_an_image_that_cannot_be_listed_keeps_the_names_its_bytes_hold():
    broken = bytearray(IMAGES["joliet.iso"])
    broken[16 * 2048 : 19 * 2048] = b"\x00" * 3 * 2048
    broken[0x8001:0x8006] = b"CD001"
    r = analyze_attachment("lure.iso", bytes(broken))
    assert {"disk_image", "disk_image_unreadable", "disk_image_contains_executable"} <= set(r["flags"])
    assert r["details"]["archive"]["error"]


def test_a_shortcut_says_what_it_starts_and_who_made_it():
    said = lnk.parse(LINK)
    assert said["target"] == r"C:\Windows\System32\cmd.exe" and said["arguments"] == "/c start run.js"
    assert said["machineId"] == "builder-pc" and said["machineMac"] == "02:42:ac:11:00:02"
    assert said["driveSerial"] == "CAFE-1234" and said["window"] == "minimised"
    for cut in range(0, len(LINK), 3):
        lnk.parse(LINK[:cut])
    assert lnk.parse(b"MZ" + LINK) == {}


def package(tmp_path, name, data):
    source = PackageSource(name, None, data, str(tmp_path), ParseContext(analyze_attachments=False), package_id=hashlib.sha256(data).hexdigest())
    return list(source), source.stats()


@pytest.mark.parametrize("wrapped", [False, True])
def test_an_image_in_a_package_gives_a_row_a_file(tmp_path, wrapped):
    data, name = IMAGES["dynamic.vhd"], "usb.vhd"
    if wrapped:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("evidence/usb.vhd", data)
        data, name = out.getvalue(), "case.zip"
    rows, stats = package(tmp_path, name, data)
    rows = {r["path"]: r for r in rows if r["artifactType"] == "image-file"}
    assert set(rows) == set(FILES)
    assert hashlib.sha256(LINK).hexdigest() in rows["Documents/Open me.lnk"]["hashes"]
    assert rows["Documents/Open me.lnk"]["commandLine"].endswith("cmd.exe /c start run.js")
    assert any(f["name"].endswith("image!/volume 1") and f["status"] == "parsed" for f in stats["files"])
    assert not list(tmp_path.iterdir())


def test_a_volume_that_cannot_be_read_is_said(tmp_path):
    _rows, stats = package(tmp_path, "two.img", disk_images.partitioned(FAT, b"\x5a" * 512 * 100))
    volumes = {f["name"]: f for f in stats["files"] if "image!/volume" in f["name"]}
    assert volumes["image!/volume 1"]["status"] == "parsed"
    assert volumes["image!/volume 2"]["status"] == "unsupported" and volumes["image!/volume 2"]["reason"]


def hostile():
    iso = bytearray(IMAGES["joliet.iso"])
    loop = bytearray(iso)
    # each folder's extent and size point back at the root of the Joliet tree
    at = loop.index("Documents".encode("utf-16-be")) - 33
    struct.pack_into("<I", loop, at + 2, 30)
    yield "a folder that holds itself", bytes(loop)
    huge = bytearray(iso)
    at = huge.index("run.js;1".encode("utf-16-be")) - 33
    struct.pack_into("<I", huge, at + 10, 0xFFFFFFFF)
    yield "a file larger than its disc", bytes(huge)
    yield "a cut disc", bytes(iso[: 31 * 2048 + 100])
    circle = bytearray(FAT)
    for table in (512, 512 + 64 * 512):
        struct.pack_into("<H", circle, table + 4, 2)
    yield "a cluster chain in a circle", bytes(circle)
    wide = bytearray(IMAGES["dynamic.vhd"])
    struct.pack_into(">I", wide, 512 + 28, 0xFFFFFFFF)
    yield "a VHD of four billion blocks", bytes(wide)
    many = bytearray(512)
    many[510:512] = b"\x55\xaa"
    struct.pack_into("<B3sB3sII", many, 446, 0, b"\0" * 3, 5, b"\0" * 3, 0xFFFFFFF0, 0xFFFFFFFF)
    yield "a partition past the end", bytes(many) + b"\x00" * 4096


@pytest.mark.parametrize("what,data", list(hostile()), ids=lambda v: v if isinstance(v, str) else "")
def test_an_image_that_lies_ends_within_bounds(tmp_path, what, data):
    started = time.monotonic()
    found = listed(tmp_path, data, read=2**24)
    assert time.monotonic() - started < 15, what
    assert len(found.files) < 100
    assert found.readable or found.reasons()


def test_what_an_image_expands_to_is_bounded(tmp_path):
    found = listed(tmp_path, IMAGES["fat.img"], read=1000, keep=100, each=100, files=1)
    assert len(found.files) == len(FILES) + 1, "the listing is whole even when little is read"
    assert sum(f["size"] for f in found.files if f.get("kept")) <= 100
    assert json.dumps(found.files)


def test_what_is_not_an_image_stays_what_it_was():
    for name, data in (("notes.bin", b"\x00" * 9000), ("setup.exe", b"MZ" + b"\x00" * 600)):
        assert images.is_image_bytes(data) is None
        assert "disk_image_unreadable" not in analyze_attachment(name, data)["flags"]
