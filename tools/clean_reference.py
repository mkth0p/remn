#!/usr/bin/env python
"""
Write backend/services/reference/clean_windows.parquet and clean_words.txt: what the seven clean Windows installations of
NextronSystems/evtx-baseline log, which rules proposed from a confirmed attack are tried on
(backend/services/analysis/attackrules/clean.py, docs/attack-rules.md).

    .venv/bin/python tools/clean_reference.py --baseline DIR/baseline [--jobs 4]

DIR/baseline is laid out as tools/measure_rules.py --fetch leaves it, one folder per machine. The
records are read by REMN's own parser, reduced to the fields a proposed rule may read, and kept once
each with their number, machine and hours. Numbers, GUIDs, account SIDs and users' folders are
replaced by a mark, so that records differing only by those are one. Run it again when the parser
names its fields otherwise, or the baseline moves to another version.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import uuid
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "tools"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "forensic.settings")

import duckdb  # noqa: E402
from measure_rules import BASELINE_MACHINES  # noqa: E402

# what makes two records of the same thing differ; a rule never reads these
MARKS = [
    (r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?", "{#}"),
    (r"S-1-(5-21|12-1|15-[23])(-\d+)+", "S-#"),
    # a user's folder is any user's; the Public and Default ones are not a user's
    (r"(?i)\\Users\\(Public|Default|All Users)\\", r"\\Users/\1\\"),
    (r"(?i)\\Users\\[^\\]+\\", r"\\Users\\#\\"),
    (r"\\Users/", r"\\Users\\"),
    (r"0x[0-9a-fA-F]{6,}", "0x#"),
    (r"[0-9a-fA-F]{16,}", "#"),
    (r"\d{4,}", "#"),
]
# fields whose values are kept as they are: a rule compares them whole
WHOLE = {"provider", "channel", "grantedAccess", "accessMask", "signed"}


def read_machine(folder: str, work: str) -> tuple[str, int]:
    """One machine's logs in a store of their own; the store's path."""
    import django

    django.setup()
    from services.ingest.pipeline import UNRECOGNISED, EvtxSource
    from services.store.casestore import StoreRegistry
    from services.store.writers import EventWriter

    reg = StoreRegistry()
    reg.configure(Path(work))
    store = reg.get(str(uuid.uuid4()))
    writer = EventWriter(store, 1, include_raw=False)
    n = 0
    for f in sorted(Path(folder).rglob("*.evtx")):
        src = EvtxSource(f.name, str(f), None, work, include_raw=False)
        if src.format == UNRECOGNISED:
            continue
        for row in src:
            n += 1
            writer.add(json.loads(json.dumps(row, default=str)))
    writer.flush()
    path = str(store.path)
    reg.close_all()
    return path, n


# written by the million, and read by no rule made from an attack: file times changed, files deleted
LEFT_OUT = "NOT (\"eventId\" IN (2, 23, 26) AND provider = 'Microsoft-Windows-Sysmon')"
SHORT = {"details": 300, "newValue": 300}


def expression(column: str, value_max: int) -> str:
    from services.store.casestore import q

    sql = f"left({q(column)}, {SHORT.get(column, value_max)})"
    if column == "details":
        # a number set is compared whole; the bytes of a binary value are not
        marks = "".join("regexp_replace(" for _ in MARKS) + sql + "".join(f", '{p}', '{m}', 'g')" for p, m in MARKS)
        sql = f"CASE WHEN starts_with({q(column)}, 'DWORD') THEN {sql} ELSE {marks} END"
    elif column not in WHOLE:
        for pattern, mark in MARKS:
            sql = f"regexp_replace({sql}, '{pattern}', '{mark}', 'g')"
    return f"{sql} AS {q(column)}"


def main() -> None:
    import django

    django.setup()
    from services.analysis.attackrules.clean import NUMBER_FIELDS, PATH, TEXT_FIELDS, VALUE_MAX, WORD_FIELDS, WORDS
    from services.analysis.attackrules.words import tokens
    from services.store.casestore import q

    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--baseline", type=Path, help="the clean machines, one folder each")
    ap.add_argument("--stores", type=Path, help="case stores already holding them, <machine>.duckdb, instead of reading the logs")
    ap.add_argument("--out", type=Path, default=PATH)
    ap.add_argument("--jobs", type=int, default=4)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="remn-clean-") as work:
        if args.stores:
            stores = {m: str(args.stores / f"{m}.duckdb") for m in BASELINE_MACHINES}
        else:
            with ProcessPoolExecutor(max_workers=args.jobs) as pool:
                found = list(pool.map(read_machine, [str(args.baseline / m) for m in BASELINE_MACHINES], [work] * len(BASELINE_MACHINES)))
            stores = {m: path for m, (path, _) in zip(BASELINE_MACHINES, found, strict=True)}
        con = duckdb.connect(str(Path(work) / "reference.duckdb"))
        columns = [*NUMBER_FIELDS, *TEXT_FIELDS]
        parts = []
        for machine, path in stores.items():
            name = q("m-" + machine)
            con.execute(f"ATTACH '{path}' AS {name} (READ_ONLY)")
            exprs = ", ".join(q(c) if c in NUMBER_FIELDS else expression(c, VALUE_MAX) for c in columns)
            parts.append(f"SELECT '{machine}' AS machine, {exprs}, ts FROM {name}.events WHERE {LEFT_OUT}")
        names = ", ".join(q(c) for c in columns)
        con.execute(
            f"CREATE TABLE clean AS SELECT machine, count(*)::INTEGER AS n, list_sort(list_distinct(list((ts // 3600000)::INTEGER) FILTER (WHERE ts IS NOT NULL))) AS hours, {names} "
            f"FROM ({' UNION ALL '.join(parts)}) GROUP BY machine, {names}"
        )
        con.execute(
            f'COPY (SELECT * FROM clean ORDER BY "eventId", provider, "commandLine", "image", "targetObject", machine, {names}) TO \'{args.out}\' (FORMAT parquet, COMPRESSION zstd, COMPRESSION_LEVEL 19)'
        )
        rows, records = con.execute("SELECT count(*), sum(n) FROM clean").fetchone()
        seen: dict[str, set[str]] = {}
        for column in WORD_FIELDS:
            for machine, value in con.execute(f"SELECT DISTINCT machine, {q(column)} FROM clean WHERE {q(column)} IS NOT NULL").fetchall():
                for w in tokens(value):
                    seen.setdefault(w, set()).add(machine)
        # a word of one machine may be its own name or its user's
        common = sorted(w for w, machines in seen.items() if len(machines) > 1 and len(w) >= 3 and not w.endswith("_"))
        args.out.with_name(WORDS.name).write_text("\n".join(common) + "\n", encoding="utf-8")
        print(f"{len(common):,} words")
        print(f"{records:,} records of {len(stores)} machines kept as {rows:,} rows, {args.out.stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
