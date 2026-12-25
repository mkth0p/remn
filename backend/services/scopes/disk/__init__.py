"""Disk images of a whole machine: registered by their path on the server and read in place."""

from __future__ import annotations

from typing import Any

from services.scopes.base import ParseRequest, Recognised, Scope


def recognise(name: str, head: bytes, size: int) -> Recognised | None:
    if head.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
        return Recognised("ewf", 1.0)
    if head[:4] in (b"KDMV", b"COWD") or head.startswith(b"# Disk DescriptorFile"):
        return Recognised("vmdk", 0.95)
    if head.startswith(b"QFI\xfb"):
        return Recognised("qcow2", 0.95)
    if head[64:68] == b"\x7f\x10\xda\xbe":
        return Recognised("vdi", 0.95)
    return None  # an ISO, a VHD or a raw image that was uploaded is read as a package


def unavailable() -> str | None:
    from services.scopes.disk import evidence

    return evidence.unavailable()


def options(request: ParseRequest) -> dict[str, Any]:
    from services.analysis import hayabusa
    from services.ingest.package import request_budget

    return {
        "include_raw": request.include_raw,
        "package_id": request.package_id,
        "engines": hayabusa.engines(),
        "filesystem": request.filesystem,
        "budget": request_budget(claim=True),
        "dates": request.dates,
        # read where it is: never copied, linked or given to another account
        "in_place": True,
        **{k: request.options[k] for k in ("parts", "probe", "verify") if k in request.options},
    }


SCOPE = Scope(
    id="disk",
    label="Disk image",
    summary="A whole disk read in place on the server: E01, raw, VMDK, VHD, VHDX, QCOW2, VDI, ISO",
    recognise=recognise,
    work="services.scopes.disk.work:DiskWork",
    transports=("path",),
    stores=("server",),
    extensions=(".e01", ".001", ".dd", ".raw", ".img", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".vdi", ".iso"),
    licence="AGPL-3.0-or-later (dissect)",
    extra="backend/requirements-disk.txt",
    options=options,
    unavailable=unavailable,
    limits=(
        "A disk image shows what was on the disk when it was taken: not the memory, the network connections or the processes of the running machine.",
        "Deleted files are not recovered, and unallocated space is not searched.",
        "Volume shadow copies are counted, not read. An encrypted volume is named and not opened.",
        "On a disk that trims what is deleted (most SSDs), what was deleted before the image was taken may leave no trace at all.",
        "When a disk holds more than one operating system, the artifacts of one are read and the others are listed as files.",
    ),
)
