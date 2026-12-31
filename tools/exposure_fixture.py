#!/usr/bin/env python3
"""The rows the server's parsers make of the synthetic compromised mailbox (samples/synthetic/make_exposure.py),
frozen for the browser's test of what an attacker read (frontend/src/data/exposure/exposure.case.test.ts).

    .venv/bin/python tools/exposure_fixture.py --write

tests/backend/test_exposure_fixture.py fails when the parsers no longer give these rows.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "backend", ROOT / "samples" / "synthetic"):
    sys.path.insert(0, str(p))

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "forensic.settings")

import make_exposure  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "exposure" / "case.json.gz"


def build() -> dict[str, Any]:
    from services.ingest.pipeline import EvtxSource, MailSource
    from services.parsers.mail.common import ParseContext

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        make_exposure.main(d)
        evidence = []
        for name in ("UnifiedAuditLog.jsonl", "MessageTrace.csv"):
            evidence.append({"name": name, "kind": "evtx", "rows": list(EvtxSource(name, str(d / name), None, tmp))})
        evidence.append({"name": "alice.zip", "kind": "mail", "rows": list(MailSource("alice.zip", str(d / "alice.zip"), None, ParseContext(), tmp))})
        return json.loads(json.dumps({"answer": make_exposure.answer(), "evidence": evidence}))


def load() -> dict[str, Any]:
    return json.loads(gzip.decompress(FIXTURE.read_bytes()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    built = build()
    if args.write:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_bytes(gzip.compress(json.dumps(built, ensure_ascii=False, sort_keys=True).encode(), mtime=0))
        print(f"wrote {FIXTURE.relative_to(ROOT)}: " + ", ".join(f"{e['name']} {len(e['rows'])}" for e in built["evidence"]))
    elif built != load():
        sys.exit("the parsers no longer give the frozen rows; review the change and run with --write")
