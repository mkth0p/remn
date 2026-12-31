"""Write tests/fixtures/disk/windows.img.xz: a small disk with a synthetic Windows on it.

An NTFS volume needs a real NTFS driver to be written, so the image is made once, here, and kept
compressed with the tests. Needs Linux, root and ntfs-3g:

    sudo python samples/synthetic/make_disk_fixture.py

The disk is one MBR with four partitions: the NTFS system volume (triage_fixture.py's Windows, with
two event logs written by evtx_writer.py, a prefetch file and a shortcut), a FAT data volume, one
that starts as a BitLocker volume does, and one of noise. Nothing on it is collected evidence.
"""

from __future__ import annotations

import lzma
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "backend")]
import disk_images  # noqa: E402
import triage_fixture  # noqa: E402
from evtx_writer import EvtxWriter, event_node  # noqa: E402

OUT = HERE.parents[1] / "tests" / "fixtures" / "disk" / "windows.img.xz"
DATA = {
    "tools/rclone.exe": b"MZ" + b"synthetic, not a program" * 40,
    "notes.txt": b"nothing here\n",
    "Open me.lnk": disk_images.shortcut(r"C:\Windows\System32\cmd.exe", "/c start run.js"),
}


def renamed(tree: dict) -> dict:
    """The hive with the computer name under the key as dissect spells it: its lookup in the plain key
    lists this writer makes is by the exact letters."""
    return {k.replace("ComputerName", "Computername"): renamed(v) if isinstance(v, dict) else v for k, v in tree.items()}


def system_volume(folder: Path) -> bytes:
    drive = triage_fixture.write_triage(folder / "drive") / "C"
    (drive / "Windows" / "System32" / "config" / "SYSTEM").write_bytes(triage_fixture.build_hive(renamed(triage_fixture.SYSTEM), "CMI-CreateHive{SYSTEM}"))
    logs = drive / "Windows" / "System32" / "winevt" / "Logs"
    (logs / ".keep").unlink()
    for name, provider, channel, first in (
        ("Security.evtx", "Microsoft-Windows-Security-Auditing", "Security", 4624),
        ("System.evtx", "Service Control Manager", "System", 7045),
    ):
        with EvtxWriter(logs / name) as out:
            for i in range(40):
                values = {"TargetUserName": f"user{i % 3}", "IpAddress": f"198.51.100.{i}"} if first == 4624 else {"ServiceName": f"svc{i}"}
                out.add(
                    event_node(i + 1, f"2026-09-09T10:{i:02d}:00.000000Z", provider, channel, triage_fixture.HOST, first, values), 1788948000000 + i * 60_000
                )
    (drive / "Users" / "jdoe" / "Desktop").mkdir()
    (drive / "Users" / "jdoe" / "Desktop" / "Invoice.lnk").write_bytes(DATA["Open me.lnk"])
    image, mount = folder / "ntfs.img", folder / "mount"
    with open(image, "wb") as fh:
        fh.truncate(12 * 1024**2)
    subprocess.run(["mkntfs", "-q", "-F", "-L", "SYSTEM", str(image)], check=True)
    mount.mkdir()
    subprocess.run(["ntfs-3g", str(image), str(mount)], check=True)
    try:
        shutil.copytree(drive, mount, dirs_exist_ok=True)
    finally:
        subprocess.run(["umount", str(mount)], check=True)
    return image.read_bytes()


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        system = system_volume(Path(folder))
    locked = b"\xeb\x58\x90-FVE-FS-" + os.urandom(64 * 1024 - 11)
    noise = b"\x5a" * 64 * 1024
    disk = disk_images.partitioned(system, disk_images.fat(DATA), locked, noise)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(lzma.compress(disk, preset=9 | lzma.PRESET_EXTREME))
    print(f"wrote {OUT} ({OUT.stat().st_size:,} bytes for a disk of {len(disk):,})")


if __name__ == "__main__":
    main()
