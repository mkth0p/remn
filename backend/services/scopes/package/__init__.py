"""Collections: archives and folders of mixed evidence, read member by member."""

from __future__ import annotations

from typing import Any

from services.scopes.base import ParseRequest, Recognised, Scope


def recognise(name: str, head: bytes, size: int) -> Recognised | None:
    from services.ingest.pipeline import detect_archive
    from services.parsers import collection, images

    archive = detect_archive(name, head)
    if archive:
        return Recognised(archive, 0.9)
    image = images.is_image(head[:512], at_32k=head[0x8000:0x8008])
    if image or name.lower().endswith(images.EXTENSIONS):
        return Recognised(image or "image", 0.9 if image else 0.6)
    if head.startswith(b"MSCF"):
        return Recognised("cab", 0.9)
    if head.startswith(b"regf"):
        return Recognised("regf", 0.9)
    if name.lower().endswith(".pf"):
        return Recognised("prefetch", 0.6)
    return Recognised("collection", 0.4) if collection.sniff_category(name, head) or collection.supported(name) else None


def options(request: ParseRequest) -> dict[str, Any]:
    from services.analysis import hayabusa
    from services.ingest.package import request_budget

    return {
        "ctx": request.ctx,
        "include_raw": request.include_raw,
        "package_id": request.package_id,
        "engines": hayabusa.engines(),
        "filesystem": request.filesystem,
        "budget": request_budget(claim=True),
        "dates": request.dates,
    }


SCOPE = Scope(
    id="package",
    label="Investigation package",
    summary="Archives and folders of mixed evidence: triage collections, exports, logs, mail, small disk images",
    recognise=recognise,
    work="services.ingest.isolation:_PackageWork",
    rows=("event", "mail"),
    extensions=(".zip", ".7z", ".tar", ".tgz", ".cab", ".pf", ".iso", ".img", ".udf", ".vhd", ".vhdx"),
    options=options,
    limits=("A collection holds the files its collector was told to take: a file that is not in it may still have been on the machine.",),
)
