"""
Measure the session tracing on synthetic tenants whose records are labelled
(samples/synthetic/make_sessions.py): sessions found and missed, sessions flagged that are the
owner's, and how many of the attacker's records each reading brings back.

    python tools/measure_sessions.py [--seeds 10] [--users 40] [--days 30]

The tenants are written by the same hands as the detection. They say that what was designed for is
found and that the look-alikes they hold are left alone; they are not a rate to expect on a real
tenant.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "samples" / "synthetic")]

import make_sessions

from services.analysis import sessions as S


def measure(seed: int, users: int, days: int, attacks: bool, linked: str) -> Counter[str]:
    t = make_sessions.tenant(seed, users, days, attacks, linked)
    rows, labels = t.rows(), t.labels()
    start = time.perf_counter()
    result = S.build_sessions(rows)
    out: Counter[str] = Counter({"rows": len(rows), "ms": int(1000 * (time.perf_counter() - start))})
    named: set[int] = set()
    kinds: dict[str, set[str]] = {}
    for s in result["sessions"]:
        hits = Counter(labels[i] for i in s["rowIds"])
        theirs = sum(n for k, n in hits.items() if k)
        if theirs:
            for k in hits:
                if k:
                    kinds.setdefault(k, set()).add(s["verdict"])
        else:
            out[f"false-{s['verdict']}"] += 1
        if s["verdict"] == "attacker":
            named.update(s["rowIds"])
            out["wrong-rows"] += hits[""]
    truth = {i for i, a in labels.items() if a}
    out["attack-rows"], out["found-rows"] = len(truth), len(truth & named)
    by_user = {(v["user"], v["attack"]) for v in t.truth.values()}
    for user, attack in by_user:
        mine = [s for s in result["sessions"] if s["user"] == user and any(labels[i] == attack for i in s["rowIds"])]
        out["attacks"] += 1
        best = "attacker" if any(s["verdict"] == "attacker" for s in mine) else "suspect" if mine else "missed"
        out[best] += 1
        out[f"{attack}: {best}"] += 1
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--users", type=int, default=40)
    ap.add_argument("--days", type=int, default=30)
    args = ap.parse_args()
    for title, attacks, linked in (
        ("every identifier in the exports", True, "full"),
        ("sign-ins without session ids (Graph v1.0), audit log with them", True, "v1"),
        ("no session or token id anywhere", True, "none"),
        ("no attack at all, every identifier", False, "full"),
        ("no attack at all, no session or token id anywhere", False, "none"),
    ):
        total: Counter[str] = Counter()
        for seed in range(1, args.seeds + 1):
            total += measure(seed, args.users, args.days, attacks, linked)
        print(f"\n{title} ({args.seeds} tenants, {total['rows']:,} records, {total['ms'] / 1000:.1f} s)")
        if attacks:
            print(f"  attacks {total['attacks']}: attacker {total['attacker']}, suspect {total['suspect']}, missed {total['missed']}")
            print(f"  the attacker's records: {total['found-rows']:,} of {total['attack-rows']:,}; the owner's among them: {total['wrong-rows']}")
            for k in sorted(k for k in total if ": " in k):
                print(f"    {k} {total[k]}")
        print(f"  the owner's sessions flagged: attacker {total['false-attacker']}, suspect {total['false-suspect']}")


if __name__ == "__main__":
    main()
