"""Disk images added to a server case by their path on the server: browse the evidence folders, look
at an image's layout, and read it into the case. Nothing is uploaded and nothing is copied."""

from __future__ import annotations

import os
import time
from typing import Any

from django.conf import settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_GET, require_POST

from api.jobs import Job, manager
from api.views.store import _account_name, _already_in_case, _json, _store
from forensic.access import permission
from services import scopes
from services.analysis import hayabusa
from services.common import AnalystMessage
from services.ingest import isolation, staging
from services.ingest.isolation import ParseStopped
from services.parsers import m365
from services.scopes.base import ParseRequest
from services.scopes.disk import evidence
from services.store.writers import EventWriter


def _refuse(exc: Exception) -> JsonResponse:
    return JsonResponse({"error": str(exc)}, status=400)


def _closed() -> JsonResponse | None:
    why = evidence.unavailable()
    return JsonResponse({"error": why, "code": "diskImages"}, status=409) if why else None


@permission("write", case="url", create=True)
@require_GET
def browse(request: HttpRequest, key: str):
    """The evidence folders, or what one of them holds."""
    _st, err = _store(key)
    if err := err or _closed():
        return err
    try:
        return JsonResponse(evidence.listing(request.GET.get("dir")))
    except evidence.NotEvidence as exc:
        return _refuse(exc)


@permission("write", case="url", create=True)
@require_POST
def probe(request: HttpRequest, key: str):
    """Open an image and say what is on it, before anything of it is read into the case."""
    _st, err = _store(key)
    if err := err or _closed():
        return err
    try:
        files = evidence.image(_json(request).get("path") or "")
    except evidence.NotEvidence as exc:
        return _refuse(exc)

    def run(job: Job) -> dict[str, Any]:
        job.update(phase="opening", name=os.path.basename(files[0]))
        options = scopes.SCOPES["disk"].options(ParseRequest(options={"parts": files, "probe": True}))
        try:
            parse = isolation.start(
                "disk", name=os.path.basename(files[0]), path=files[0], data=None, tmp_dir=str(settings.FILE_UPLOAD_TEMP_DIR), options=options, check=job.check
            )
            try:
                for _row in parse:
                    pass
            finally:
                parse.close()
            layout = parse.result()["stats"]["image"]["layout"]
        finally:
            staging.release(options["budget"]["claim"])
        return {
            "path": files[0],
            "files": [{"name": os.path.basename(f), "size": os.path.getsize(f)} for f in files],
            "size": sum(map(os.path.getsize, files)),
            "layout": layout,
        }

    job = manager.submit("probe", key, run, label=os.path.basename(files[0]), account=_account_name(request))
    return JsonResponse({"jobId": job.id})


@permission("write", case="url", create=True)
@require_POST
def register(request: HttpRequest, key: str):
    """Hash an image and read its artifacts into the case, in a job."""
    st, err = _store(key)
    if err := err or _closed():
        return err
    body = _json(request)
    given = body.get("evidence") or {}
    options = body.get("options") or {}
    try:
        files = evidence.image(body.get("path") or "")
        dates = m365.date_setting(options.get("dates"))
        evidence_id = int(given.get("id"))
    except (evidence.NotEvidence, ValueError) as exc:
        return _refuse(exc)
    except TypeError:
        return JsonResponse({"error": "evidence.id is required"}, status=400)
    if st.cursor().execute("SELECT 1 FROM evidence WHERE id = ?", [evidence_id]).fetchone():
        return JsonResponse({"error": f"evidence #{evidence_id} of this case is already another file; add the image again", "code": "evidenceId"}, status=409)
    name = os.path.basename(files[0])
    size = sum(map(os.path.getsize, files))
    include_raw = options.get("includeRaw") is not False
    entry: dict[str, Any] = {
        "id": evidence_id,
        "name": name,
        "kind": "disk",
        "size": size,
        "count": 0,
        "stats": None,
        "addedAt": given.get("addedAt") or int(time.time() * 1000),
        "status": "parsing",
    }
    st.upsert_evidence(entry)

    def run(job: Job) -> dict[str, Any]:
        started = time.time()
        job.update(rows=0, bytes=size, phase="hashing", name=name, read=0)
        count = 0
        stats: dict[str, Any] | None = None
        parse_options: dict[str, Any] = {}

        def hashed(done: int) -> None:
            job.check()
            job.update(read=done)

        try:
            before = evidence.fingerprint(files)
            sha256, each = evidence.digest(files, hashed)
            entry["sha256Server"] = sha256
            st.upsert_evidence(entry)
            job.update(phase="opening", sha256=sha256)
            parse_options = scopes.SCOPES["disk"].options(
                ParseRequest(
                    include_raw=include_raw,
                    package_id=sha256,
                    filesystem=options.get("fileSystem") is True,
                    dates=dates.to_dict() if dates is not None else None,
                    options={"parts": files, "verify": options.get("verify") is not False},
                )
            )
            writer = EventWriter(st, evidence_id, include_raw=include_raw)
            parse = isolation.start(
                "disk",
                name=name,
                path=files[0],
                data=None,
                tmp_dir=str(settings.FILE_UPLOAD_TEMP_DIR),
                options=parse_options,
                check=job.check,
                notify=lambda: job.update(phase="engines"),
            )
            try:
                last = 0.0
                for row in parse:
                    writer.add(row)
                    count += 1
                    if time.time() - last > 0.5:
                        job.update(rows=count, phase="reading", files=parse.entries())
                        last = time.time()
            except ParseStopped as exc:
                # what was read before the stop is in the store; the evidence says it is incomplete
                stats = parse.result(str(exc))["stats"]
                raise
            finally:
                parse.close()
                writer.flush()
            result = parse.result()
            stats = result["stats"]
            count -= _already_in_case(stats, writer)
            image = stats["image"]
            image["parts"] = each
            if evidence.fingerprint(files) != before:
                image["changed"] = True
                raise AnalystMessage(
                    "the image changed on the server while it was read, so its rows and its hash are not of one file; remove this evidence and add it again"
                )
            findings = hayabusa.resolve_refs(st, evidence_id, parse.findings)
        except BaseException:
            st.upsert_evidence({**entry, "count": count, "stats": stats, "status": "error"})
            raise
        finally:
            if "budget" in parse_options:
                staging.release(parse_options["budget"]["claim"])
        st.upsert_evidence({**entry, "format": "disk-image", "count": count, "stats": stats, "status": "done"})
        job.update(rows=count, phase="done", seconds=round(time.time() - started, 1))
        return {
            "count": count,
            "stats": stats,
            "sha256Server": sha256,
            # an image that stores no hash has nothing to be compared with; its own is on the evidence
            "integrity": {"verified": "verified", "mismatch": "mismatch"}.get((image.get("integrity") or {}).get("status"), "pending"),
            "findings": findings,
            "engineSummaries": result.get("engineSummaries") or [],
            "format": "disk-image",
            "evidenceId": evidence_id,
            "seconds": round(time.time() - started, 1),
        }

    job = manager.submit("image", key, run, label=name, account=_account_name(request))
    return JsonResponse({"jobId": job.id})
