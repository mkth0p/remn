#!/usr/bin/env python
"""
How often the investigator (backend/services/analysis/investigator/) is right, wrong, or says it does
not know, on evidence whose answer is known.

    python tools/measure_investigator.py cases [--seeds 5]
    python tools/measure_investigator.py sessions [--seeds 5]
    python tools/measure_investigator.py recordings --datasets DS --cache DIR [--set practice|aside] [--jobs 4]

cases: invented evidence in twins (samples/synthetic/rival_cases.py), the same traces left by an
intruder and by someone with a right to be there. sessions: invented Microsoft 365 tenants
(samples/synthetic/make_sessions.py). recordings: the public libraries tools/library_measures.py
fetches into DS. An attack recording is right when an intruder is found and wrong when everything
flagged in it is put down to staff or software; a clean machine is wrong each time an intruder is
found on it. `practice` is what the investigator was written against (EVTX-ATTACK-SAMPLES and three
clean machines); `aside` was read only once it was finished. On a clean machine each rule's measure
is taken without that machine, so that a rule is not called quiet for having been measured there.

Counted for each: right, wrong, not settled, and *truth ruled out*, the true explanation contradicted
by a check, whatever the verdict: the error that matters most, since an analyst reads those too. Then
the same evidence with one log taken away at a time: a verdict may become "not settled" and must not
become wrong.
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import shutil
import sys
import tempfile
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "tools"), str(ROOT / "samples" / "synthetic")]
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "forensic.settings")

from services.analysis.investigator import investigate  # noqa: E402
from services.analysis.investigator.evidence import CHANNELS  # noqa: E402

RIGHT, WRONG, OPEN, RULED_OUT, SILENT = "right", "wrong", "not settled", "truth ruled out", "nothing raised"
PRACTICE = {"attackSamples", "clean:win10-client", "clean:win2022-evtx", "clean:win7-x86"}
SESSION_TRUTH = {
    "": "owner",
    "aitm": "relay",
    "aitm-quiet": "relay",
    "aitm-kit": "relay",
    "consent": "relay",
    "device": "left",
    "device-code": "code",
    "replay": "replay",
}


def judge(matter: dict[str, Any], truth: str) -> list[str]:
    out = [OPEN if matter["survivor"] is None else RIGHT if matter["survivor"] == truth else WRONG]
    if not next(r["stands"] for r in matter["rivals"] if r["id"] == truth):
        out.append(RULED_OUT)
    return out


def without(rows: list[dict[str, Any]]) -> Iterable[tuple[str, list[dict[str, Any]]]]:
    """The same rows with one log, or one kind of record, taken away."""
    kinds = {(str(r.get("channel")), r.get("eventId")) for r in rows}
    for ch in sorted({c for c, _ in kinds}):
        yield f"no {ch}", [r for r in rows if str(r.get("channel")) != ch]
    for ch, eid in sorted(kinds, key=str):
        if eid in (1, 3, 10, 4624, 4688, 4724):
            yield f"no {eid}", [r for r in rows if (str(r.get("channel")), r.get("eventId")) != (ch, eid)]
    ts = sorted(int(r["ts"]) for r in rows if r.get("ts"))
    if len(ts) > 3:
        yield "last half", [r for r in rows if int(r.get("ts") or 0) >= ts[len(ts) // 2]]
        yield "first half", [r for r in rows if int(r.get("ts") or 0) <= ts[len(ts) // 2]]


# ---------------------------------------------------------------------------
def rules_of(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings of the rules a new case has on, on the SQL engine."""
    from apt29_stories import rules_for

    from services.store.casestore import StoreRegistry
    from services.store.rules import run_rules
    from services.store.writers import EventWriter

    work = Path(tempfile.mkdtemp(prefix="remn-investigator-"))
    reg = StoreRegistry()
    reg.configure(work)
    try:
        store = reg.get(str(uuid.uuid4()))
        w = EventWriter(store, 1)
        for r in rows:
            w.add(dict(json.loads(json.dumps(r, default=str)), caseId=1, evidenceId=1))
        w.flush()
        return run_rules(store, rules_for(True), {}, diagnose=False)["findings"]
    finally:
        reg.close_all()
        shutil.rmtree(work, ignore_errors=True)


def measured() -> dict[str, Any]:
    return json.loads((ROOT / "rules" / "measures.json").read_text())["rules"]


def cases(seeds: int, first: int = 0) -> tuple[Counter[str], Counter[str], dict[str, Counter[str]], list[str]]:
    import rival_cases

    made = rival_cases.cases(range(first, first + seeds))
    everything, n = [], 0
    for c in made:
        for r in c.rows:
            n += 1
            r["id"] = n
            everything.append(r)
    by_ref: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for f in rules_of(everything):
        for ref in f.get("refs") or []:
            by_ref[int(ref)].append(f)
    total, cut, per, bad = Counter(), Counter(), defaultdict(Counter), []
    measures = measured()
    for c in made:
        ids = {r["id"] for r in c.rows}
        findings = list({id(f): f for i in ids for f in by_ref.get(i, [])}.values())
        for name, rows, mails in [("", c.rows, c.mails), ("no mail", c.rows, []), *((n, rows, c.mails) for n, rows in without(c.rows))]:
            result = investigate(rows, mails, findings, c.settings, measures=measures)
            for kind, truth in c.truth.items():
                got = [m for m in result["matters"] if m["kind"] == kind]
                marks = [x for m in got for x in judge(m, truth)] or [SILENT]
                (cut if name else total).update(marks)
                if not name:
                    per[f"{c.name.rsplit('-', 1)[0]}: {kind}"].update(marks)
                if WRONG in marks or RULED_OUT in marks:
                    bad.append(f"{c.name} {kind} (true: {truth}) {name or 'whole'}: " + "; ".join(f"{m['survivor']}" for m in got))
    return total, cut, per, bad


def sessions(seeds: int, first: int = 0) -> tuple[Counter[str], dict[str, Counter[str]]]:
    import make_sessions

    from services.analysis.sessions import build_sessions

    total, per = Counter(), defaultdict(Counter)
    for linked in ("full", "v1", "none"):
        for seed in range(first, first + seeds):
            t = make_sessions.tenant(seed, 40, 30, True, linked)
            rows, labels = t.rows(), t.labels()
            for m in investigate(rows, [], [], {}, sessions=build_sessions(rows))["matters"]:
                if m["kind"] == "session":
                    hits = Counter(labels[i] for i in m["refs"] if labels[i])
                    truth = SESSION_TRUTH[hits.most_common(1)[0][0] if hits else ""]
                    marks = judge(m, truth)
                    total.update(marks)
                    per[f"{linked}: {truth}"].update(marks)
    return total, per


# ---------------------------------------------------------------------------
def units(ds: Path) -> list[dict[str, Any]]:
    import measure_rules as M
    import security_datasets as SD

    out: list[dict[str, Any]] = []

    def add(kind: str, name: str, files: Iterable[Path], reader: str = "evtx") -> None:
        fs = [str(f) for f in files]
        out.append({"set": kind, "name": name, "files": fs, "reader": reader, "size": sum(Path(f).stat().st_size for f in fs)})

    for kind, folder in (("attackSamples", "EVTX-ATTACK-SAMPLES"), ("evtxToMitre", "EVTX-to-MITRE-Attack")):
        for p in sorted((ds / folder).rglob("*.evtx")):
            add(kind, p.relative_to(ds / folder).as_posix(), [p])
    if (ds / "Security-Datasets" / SD.METADATA).is_dir():
        for d in SD.datasets(ds / "Security-Datasets"):
            if d.files:
                add("securityDatasets", d.id, d.files, "securityDatasets")
    for f in sorted((ds / "apt29").glob("*.json")):
        add("apt29", f.stem, [f], "nxlog")
    for d in sorted((ds / "baseline").iterdir()) if (ds / "baseline").is_dir() else []:
        add(f"clean:{d.name}", d.name, sorted(d.rglob("*.evtx")))
    assert M  # the pins of the datasets are there
    return sorted(out, key=lambda u: u["size"])


def cached(unit: dict[str, Any], cache: Path) -> Path:
    return cache / f"{uuid.uuid5(uuid.NAMESPACE_URL, unit['set'] + '/' + unit['name'])}.pkl"


def prepare(unit: dict[str, Any], cache: str) -> str:
    """Read a recording into a store as an import does, run the rules a new case has on, and keep what a build reads of it."""
    dest = cached(unit, Path(cache))
    if dest.exists():
        return str(dest)
    import django

    django.setup()
    import library_measures as L
    import measure_rules as M
    from apt29_stories import rules_for

    from services.analysis.stories import select_for_store
    from services.store.casestore import StoreRegistry
    from services.store.coverage import coverage
    from services.store.rules import run_rules
    from services.store.writers import EventWriter

    work = Path(tempfile.mkdtemp(prefix="remn-investigator-", dir=cache))
    (work / "tmp").mkdir()
    reg = StoreRegistry()
    reg.configure(work)
    L._W.update(stores=work, unread=0)
    try:
        store = reg.get(str(uuid.uuid4()))
        w = EventWriter(store, 1, include_raw=False)
        for n, row in enumerate(L._rows(unit["reader"], unit["files"]), 1):
            row = json.loads(json.dumps(row, default=str))
            row.pop("raw", None)
            w.add(dict(row, id=n, caseId=1, evidenceId=1))
        w.flush()
        findings = run_rules(store, rules_for(True), M.SETTINGS, diagnose=False)["findings"]
        events, mails, _ = select_for_store(store, M.SETTINGS, findings)
        kept = {
            "unit": unit,
            "events": list(events.values()),
            "mails": list(mails.values()),
            "findings": findings,
            "coverage": coverage(store, CHANNELS, CHANNELS, [], []),
        }
        part = dest.with_suffix(".part")
        part.write_bytes(pickle.dumps(kept))
        part.rename(dest)
    finally:
        reg.close_all()
        shutil.rmtree(work, ignore_errors=True)
    return str(dest)


def measures_without(machine: str) -> dict[str, Any]:
    """Each rule's measure as it would be had this clean machine not been measured."""
    detail = json.loads((ROOT / "rules" / "measures-detail.json").read_text())["rules"]
    out = {}
    for rid, m in measured().items():
        seen = (detail.get(rid) or {}).get("clean") or {}
        if m.get("clean") and machine in seen:
            m = {**m, "clean": {**m["clean"], "findings": max(0, int(m["clean"].get("findings") or 0) - int(seen[machine]))}}
        out[rid] = m
    return out


def read(path: str, cut: bool) -> dict[str, Any]:
    """The verdict on one recording, whole and with a log taken away."""
    d = pickle.loads(Path(path).read_bytes())  # written by prepare
    unit = d["unit"]
    clean = unit["set"].startswith("clean:")
    measures = measures_without(unit["name"]) if clean else measured()

    def verdict(events: list[dict[str, Any]], coverage: Any) -> tuple[Counter[str], list[dict[str, Any]]]:
        who = [m for m in investigate(events, d["mails"], d["findings"], {}, coverage=coverage, measures=measures)["matters"] if m["kind"] == "who"]
        marks: Counter[str] = Counter()
        if clean:
            for m in who:
                marks[OPEN if m["survivor"] is None else WRONG if m["survivor"] == "intruder" else RIGHT] += 1
                marks[RULED_OUT] += not any(r["stands"] for r in m["rivals"] if r["id"] != "intruder")
        elif not who:
            marks[SILENT] += 1
        else:
            found = any(m["survivor"] == "intruder" for m in who)
            marks[RIGHT if found else WRONG if all(m["survivor"] for m in who) else OPEN] += 1
            marks[RULED_OUT] += not any(r["stands"] for m in who for r in m["rivals"] if r["id"] == "intruder")
        return +marks, who

    marks, who = verdict(d["events"], d["coverage"])
    lost: Counter[str] = Counter()
    if cut:
        for _, rows in without(d["events"]):
            lost += verdict(rows, None)[0]
    wrong = [
        {
            "survivor": m["survivor"],
            "records": m["records"],
            "why": [c["text"] for r in m["rivals"] if r["id"] == m["survivor"] for c in r["checks"] if c["result"] == "for"][:2],
        }
        for m in who
        if m["survivor"]
    ]
    return {"unit": unit, "marks": marks, "cut": lost, "wrong": wrong if marks[WRONG] else []}


def recordings(ds: Path, cache: Path, which: str, jobs: int, cut: bool = True) -> dict[str, tuple[Counter[str], Counter[str]]]:
    cache.mkdir(parents=True, exist_ok=True)
    us = [u for u in units(ds) if which == "all" or (u["set"] in PRACTICE) == (which == "practice")]
    out: dict[str, tuple[Counter[str], Counter[str]]] = defaultdict(lambda: (Counter(), Counter()))
    with ProcessPoolExecutor(jobs) as ex:
        paths = list(ex.map(prepare, us, [str(cache)] * len(us)))
        for r in ex.map(read, paths, [cut] * len(paths), chunksize=4):
            whole, lost = out[r["unit"]["set"]]
            whole.update(r["marks"])
            lost.update(r["cut"])
            for w in r["wrong"]:
                print("  wrong:", r["unit"]["set"], r["unit"]["name"], w["survivor"], w["records"], w["why"])
    return out


def line(name: str, c: Counter[str]) -> str:
    return f"{name:34} " + "  ".join(f"{k} {c[k]}" for k in (RIGHT, WRONG, OPEN, RULED_OUT, SILENT))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("cases", "sessions", "recordings"))
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--first-seed", type=int, default=0)
    ap.add_argument("--datasets", type=Path)
    ap.add_argument("--cache", type=Path)
    ap.add_argument("--set", choices=("practice", "aside", "all"), default="practice")
    ap.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    ap.add_argument("--whole-only", action="store_true", help="leave out the trials with a log taken away")
    a = ap.parse_args(argv)
    if a.what == "cases":
        total, cut, per, bad = cases(a.seeds, a.first_seed)
        print("\n".join(line(k, v) for k, v in per.items()), line("\nall cases", total), line("with a log taken away", cut), *bad, sep="\n")
    elif a.what == "sessions":
        total, per = sessions(a.seeds, a.first_seed)
        print("\n".join(line(k, v) for k, v in sorted(per.items())), line("\nall sessions", total), sep="\n")
    else:
        if not a.datasets or not a.cache:
            ap.error("recordings needs --datasets and --cache")
        for name, (whole, lost) in sorted(recordings(a.datasets, a.cache, a.set, a.jobs, not a.whole_only).items()):
            print(line(name, whole))
            if lost:
                print(line("  with a log taken away", lost))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
