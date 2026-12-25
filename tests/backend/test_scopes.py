"""The scopes the server reads: what each says it recognises, and a new one that needs nothing but
its own class and its line in the registry."""

from __future__ import annotations

import json
import time
import uuid

import disk_images
import pytest
from django.test import Client, override_settings

from services import scopes
from services.ingest import isolation
from services.scopes.base import Recognised, Scope
from services.store.casestore import registry

HDR = {"HTTP_X_FORENSIC_CLIENT": "1"}


class LinesWork(isolation._Work):
    """A reader of a format REMN does not know: one event a line."""

    format = "lines"

    def __iter__(self):
        with open(self.path, encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                yield {"type": "event", "eventId": 1, "ts": 1_780_000_000_000 + i, "provider": "Stub", "computer": "WS01", "summary": line.strip()}

    def state(self):
        return {"format": self.format, "stats": {"count": 2, "files": []}, "engineSummaries": []}


STUB = Scope(
    id="lines",
    label="Lines",
    summary="One event a line",
    recognise=lambda name, head, size: Recognised("lines", 0.99) if head.startswith(b"#lines") else None,
    work=f"{__name__}:LinesWork",
)


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setitem(scopes.SCOPES, "lines", STUB)


def test_a_new_scope_is_listed_and_recognised(stub):
    listed = Client().get("/api/meta", **HDR).json()["scopes"]
    assert [s["id"] for s in listed][-1] == "lines"
    scope, said = scopes.recognise("a.log", b"#lines\n", 7)
    assert scope.id == "lines" and said.format == "lines"


def test_a_new_scope_is_ingested_into_a_case(stub, settings, tmp_path):
    settings.CASES_DIR = tmp_path / "cases"
    registry.configure(settings.CASES_DIR)
    client = Client()
    key = str(uuid.uuid4())
    with override_settings(FORENSIC_PARSE_ISOLATION=False):
        data = b"one\ntwo\n"
        up = client.post("/api/upload/init", json.dumps({"name": "a.log", "size": len(data)}), content_type="application/json", **HDR).json()["uploadId"]
        client.generic("PUT", f"/api/upload/{up}/chunk?offset=0", data, content_type="application/octet-stream", **HDR)
        assert client.post(f"/api/upload/{up}/complete", **HDR).status_code == 200
        body = {"uploadId": up, "kind": "lines", "evidence": {"id": 1, "name": "a.log"}}
        job = client.post(f"/api/store/{key}/ingest", json.dumps(body), content_type="application/json", **HDR).json()["jobId"]
        for _ in range(200):
            state = client.get(f"/api/jobs/{job}?case={key}", **HDR).json()
            if state["status"] in ("done", "error", "cancelled"):
                break
            time.sleep(0.05)
    assert state["status"] == "done", state
    assert state["result"]["count"] == 2 and state["result"]["format"] == "lines"
    client.delete(f"/api/store/{key}", **HDR)


@pytest.mark.parametrize(
    "name,head,expected",
    [
        ("Security.evtx", b"ElfFile\x00", "evtx"),
        ("a.eml", b"From: a@example.test\nTo: b@example.test\nSubject: x\n\n", "mail"),
        ("case.zip", b"PK\x03\x04", "package"),
        ("usb.img", disk_images.fat({"a.txt": b"a"})[:512], "package"),
    ],
)
def test_each_scope_recognises_its_own(name, head, expected):
    said = scopes.recognise(name, head, len(head))
    assert said is not None and said[0].id == expected


def test_a_scope_that_contradicts_itself_is_refused():
    with pytest.raises(ValueError, match="either"):
        Scope(id="x", label="x", summary="x", recognise=lambda *a: None)
    with pytest.raises(ValueError, match="not among"):
        Scope(id="x", label="x", summary="x", recognise=lambda *a: None, work="a:b", transports=("post",))
