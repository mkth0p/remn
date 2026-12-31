"""
Rules proposed from a confirmed attack (docs/attack-rules.md).

`build` takes the steps of a confirmed story with their records. A step no rule flagged, or only a
quiet one, gives a rule on one record; the steps of a host in their order give a sequence. For each,
it takes the fewest parts of what was done that no clean machine has together, then `check` runs the
rule on altered copies of the attack and on the clean machines. A rule that fails is not proposed,
and the answer says why.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import re
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from services.analysis.attackrules import clean, variations
from services.analysis.attackrules.shapes import ADMIN, Atom, Cond, Shape, read
from services.analysis.attackrules.words import Names, private_in
from services.store import sequences
from services.store.casestore import StoreRegistry
from services.store.rules import parse_duration, rule_problem, run_rule
from services.store.sqlfilter import Ctx, FilterError, compile_cond
from services.store.writers import EventWriter

ROWS_MAX = 2000
SHAPES_MAX = 80
ATOMS_MAX = 14
RULES_MAX = 12
SAMPLE_ROWS = 6
SECONDS_MAX = 60  # a build stops proposing past this, and says so
TRIED = 6  # the combinations of parts tried on the variations before one is kept
WITHIN = [("10m", 600_000), ("30m", 1_800_000), ("1h", 3_600_000), ("4h", 14_400_000), ("24h", 86_400_000), ("3d", 259_200_000), ("7d", 604_800_000)]
LOW = {"info", "low"}
CLOUD = "cloud"
_ENTITIES = {
    "process": ["computer", "user", "subjectUser", "image", "processName", "commandLine", "parentImage", "parentProcessName"],
    "script": ["computer", "user", "path"],
    "service": ["computer", "serviceName", "serviceFile", "subjectUser"],
    "task": ["computer", "taskName", "subjectUser"],
    "registry": ["computer", "image", "targetObject", "objectName", "details"],
    "file": ["computer", "image", "targetFilename"],
    "network": ["computer", "image", "destinationIp", "destinationPort"],
    "pipe": ["computer", "image", "pipeName"],
    "library": ["computer", "image", "imageLoaded"],
    "process-access": ["computer", "sourceImage", "targetImage", "grantedAccess"],
    "wmi": ["computer", "wmiConsumer", "user"],
    "share": ["computer", "subjectUser", "ipAddress", "shareName", "relativeTargetName"],
    CLOUD: ["subjectUser", "ipAddress", "objectName"],
}


@dataclass
class Read:
    """A record of the attack, what it says was done, and the step it is in."""

    row: dict[str, Any]
    shape: Shape
    step: dict[str, Any]


@dataclass
class Found:
    shape: Shape
    atoms: list[Atom]
    records: int  # clean records that match
    reads: list[Read] = field(default_factory=list)


# --- the store the engine runs a rule on ------------------------------------------------------------


class Bench:
    """A store of its own for the records of one request, removed with it."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="remn-attack-rules-", ignore_cleanup_errors=True)
        self._reg = StoreRegistry()
        self._reg.configure(Path(self._tmp.name), memory_mb=512, threads=2)

    def __enter__(self) -> Bench:
        return self

    def __exit__(self, *_: object) -> None:
        self._reg.close_all()
        self._tmp.cleanup()

    def run(self, rule: dict[str, Any], rows: list[dict[str, Any]], settings: dict[str, Any]) -> list[dict[str, Any]]:
        """The findings of a rule on these rows; `refs` are positions in the list."""
        key = str(uuid.uuid4())
        store = self._reg.get(key)
        try:
            writer = EventWriter(store, 1, include_raw=False, preserve_ids=True)
            for i, row in enumerate(rows, 1):
                writer.add({**{k: v for k, v in row.items() if v is not None}, "id": i, "recordKey": None})
            writer.flush()
            found = run_rule(store, rule, settings)
            return [{**f, "refs": [r - 1 for r in f["refs"]]} for f in found]
        finally:
            self._reg.delete(key)


# --- choosing what a rule says ----------------------------------------------------------------------


def _all_of(base: Cond, atoms: list[Atom]) -> Cond:
    """The base and every atom in one mapping, the way a rule is written by hand."""
    where: Cond = dict(base)
    rest: list[Cond] = []
    any_of = 1
    for a in atoms:
        for k, v in a.cond.items():
            if k == "any_of":
                where["any_of" if any_of == 1 else f"any_of_{any_of}"] = v
                any_of += 1
            elif k in where:
                rest.append({k: v})
            else:
                where[k] = v
    if rest:
        where["all_of"] = rest
    return where


def _specific(atoms: list[Atom]) -> bool:
    """Whether these parts say an act rather than a program or a word: two kinds of them, or one that is an act by itself."""
    telling = [a for a in atoms if a.weight >= 1.4]
    kinds = {a.kind for a in telling}
    program = next((a for a in atoms if a.kind == "program"), None)
    process = any("processName|" in json.dumps(a.cond) or "commandLine|" in json.dumps(a.cond) for a in atoms)
    if any("imageLoaded|" in json.dumps(a.cond) for a in atoms) and len(telling) < 3:
        return False  # any program loads libraries: two parts of that are a program with an ordinary one
    if process:
        others = [a for a in telling if a.kind not in ("program", "program-folder")]
        if program is not None and program.label in ADMIN and len(others) < 2 and not any(a.kind == "parent" and a.weight >= 2 for a in others):
            return False
        if not kinds & {"program", "program-folder", "parent", "parent-folder"} and len(telling) < 3:
            return False
    if len(atoms) == 1:
        return atoms[0].kind in ("key", "setting") and atoms[0].weight >= 2.5
    # a program and the folder it is in are one thing; so are two loose words
    return len({k.removesuffix("-folder") for k in kinds}) >= 2 or (kinds == {"call"} and len(atoms) >= 2)


def _value(atoms: list[Atom], near: int) -> float:
    """How good a rule these parts make: what they say, less a price for each (a rule that asks for more misses more), and less
    when clean machines come within one part of matching."""
    return sum(a.weight for a in atoms) - 3.1 * len(atoms) - 0.35 * math.log10(1 + near)


def choices(shape: Shape, most: int = 0, sizes: tuple[int, ...] = (1, 2, 3, 4)) -> tuple[list[tuple[float, list[Atom], int]], dict[str, int]]:
    """The combinations of a record's parts that at most `most` clean records have together, the best first, and how many clean
    records the rule could have matched."""
    atoms = sorted(shape.atoms, key=lambda a: -a.weight)[:ATOMS_MAX]
    scope = clean.scope(shape.base, shape.needs)
    met = clean.masks(shape.base, [a.cond for a in atoms]) if scope["records"] else {}

    def hits(bits: int) -> int:
        return sum(n for m, (n, _) in met.items() if m & bits == bits)

    out = []
    for size in sizes:
        for combo in itertools.combinations(range(len(atoms)), size):
            chosen = [atoms[i] for i in combo]
            if not _specific(chosen):
                continue
            bits = sum(1 << i for i in combo)
            n = hits(bits)
            if n > most:
                continue
            near = min(hits(bits & ~(1 << i)) for i in combo) if size > 1 else 0
            out.append((_value(chosen, near), chosen, n))
    out.sort(key=lambda c: (-c[0], [a.label for a in c[1]]))
    return out, scope


def _title(shape: Shape, atoms: list[Atom]) -> str:
    """What the rule looks for, in words, from the parts it keeps."""
    by = {a.kind: a.label for a in atoms}
    if shape.kind == "process":
        head = by.pop("program", None) or by.pop("program-folder", None) or "A program"
        parent = by.pop("parent", None) or by.pop("parent-folder", None)
        head += f" {parent}" if parent else ""
    elif shape.kind == CLOUD:
        head = shape.label
    else:
        head = {"script": "PowerShell script", "service": "Service installed", "task": "Scheduled task created", "registry": "Registry value set", "file": "File written",
                "network": "Connection", "pipe": "Named pipe", "library": "Library loaded", "process-access": "Memory of a process opened", "wmi": "WMI consumer registered",
                "share": "File over an administration share"}.get(shape.kind, shape.label)  # fmt: skip
        if by.get("program", "").startswith(("written by", "from ", "by ", "of ", "into ")):
            head = f"{'File' if shape.kind == 'file' else head} {by.pop('program')}"
    rest = [a.label for a in atoms if by.get(a.kind) is not None]
    title = head + (f", {'with ' if shape.kind in ('process', 'script', CLOUD) else ''}{', '.join(rest)}" if rest else "")
    return (title[0].upper() + title[1:] if not re.match(r"[\w-]+\.exe", title) else title)[:160]


def _identified(rule: dict[str, Any]) -> dict[str, Any]:
    """The rule under an id made from what it matches: the same rule from two cases is one rule."""
    logic = {k: rule[k] for k in ("source", "where", "exclude", "sequence") if rule.get(k)}
    digest = hashlib.sha256(json.dumps(logic, sort_keys=True).encode()).hexdigest()[:10]
    return {"id": f"case-{digest}", **rule}


def _record_rule(shape: Shape, atoms: list[Atom], reads: list[Read], tested: bool) -> dict[str, Any]:
    # what opens another process's memory on a real desktop (agents, updaters, debuggers) is more than seven machines show
    strong = tested and shape.kind != "process-access" and sum(a.weight for a in atoms) >= 5.5
    phases = sorted({r.step["phase"] for r in reads if r.step.get("phase")})
    attack = sorted({t for r in reads for t in r.step.get("attack") or []})
    return _identified(
        {
            "title": _title(shape, atoms),
            "description": "Written from the records of a confirmed attack, for the parts of it that no clean machine shows together. Check what ran before and after it on the host.",
            "severity": "high" if strong else "medium",
            "confidence": "medium" if tested else "low",
            "source": "events",
            **({"attack": attack} if attack else {}),
            "tags": ["from-case", *(["m365"] if shape.kind == CLOUD else []), *phases],
            "where": _all_of(shape.base, atoms),
            "entities": _ENTITIES[shape.kind],
        }
    )


# --- trying a rule ----------------------------------------------------------------------------------


def _on(row: dict[str, Any], tag: str) -> dict[str, Any]:
    """A copy on a host, or of an account, of its own: a rule that groups its rows never mixes two copies."""
    if row.get("operation") and row.get("eventId") is None:
        return {**row, **{f: f"{tag}@other.example" for f in ("subjectUser", "upn", "user", "targetUser") if row.get(f)}}
    return {**row, "computer": f"{tag}.other.example"}


def _scenes(rule: dict[str, Any], rows: list[dict[str, Any]], names: Names) -> list[tuple[dict[str, str], list[dict[str, Any]], set[int]]]:
    """The attack as it was, then under each variation that changes it: (what it is, its rows, the rows changed)."""
    scenes: list[tuple[dict[str, str], list[dict[str, Any]], set[int]]] = [
        ({"id": "original", "group": "original", "label": "The attack as recorded"}, [dict(r) for r in rows], set(range(len(rows))))
    ]
    for v in variations.VARIATIONS:
        out, changed = [], set()
        for i, r in enumerate(rows):
            c = v.change(r, names)
            if c is not None and c != r:
                changed.add(i)
            out.append(dict(c) if c is not None else dict(r))
        if changed:
            scenes.append(({"id": v.id, "group": v.group, "label": v.label}, out, changed))
    if sequences.is_sequence(rule) and len(rows) > 1:
        t0 = min(int(r["ts"]) for r in rows)
        for vid, group, label, factor in (("slower", "elsewhere", "Half as fast", 1.9), ("faster", "elsewhere", "Ten times as fast", 0.1)):
            scenes.append(
                ({"id": vid, "group": group, "label": label}, [{**r, "ts": int(t0 + (int(r["ts"]) - t0) * factor)} for r in rows], set(range(len(rows))))
            )
        # of two steps, one left out is no sequence
        for i in range(len(rows) if len(rows) > 2 else 0):
            scenes.append(
                (
                    {"id": f"without-{i + 1}", "group": "hidden", "label": f"Without step {i + 1}"},
                    [r for j, r in enumerate(rows) if j != i],
                    set(range(len(rows) - 1)),
                )
            )
    return scenes


def try_variations(bench: Bench, rule: dict[str, Any], rows: list[dict[str, Any]], names: Names, settings: dict[str, Any]) -> list[dict[str, Any]]:
    """The rule run by the engine on the attack and on each way of doing it again: which it sees."""
    scenes = _scenes(rule, rows, names)
    placed: list[dict[str, Any]] = []
    spans = []
    for n, (_, copies, _changed) in enumerate(scenes):
        spans.append((len(placed), len(placed) + len(copies)))
        placed += [_on(r, f"v{n:03d}") for r in copies]
    seen = {i for f in bench.run({**rule, "collapse_after": 100_000} if not sequences.is_sequence(rule) else rule, placed, settings) for i in f["refs"]}
    out = []
    whole = sequences.is_sequence(rule) or bool(rule.get("group_by") or rule.get("threshold"))
    first = {i for i in range(len(rows)) if i in seen}
    for (what, _copies, changed), (a, b) in zip(scenes, spans, strict=True):
        if whole:
            of, caught = 1, int(any(i in seen for i in range(a, b)))
        else:
            # only the records the rule sees in the first place can be missed for having changed
            mine = [i for i in changed if i in first or what["group"] == "original"]
            of, caught = len(mine), sum(a + i in seen for i in mine)
            if not of:
                continue
        out.append({**what, "caught": caught, "of": of, "seen": caught == of if what["group"] != "original" else caught > 0})
    return out


def try_clean(rule: dict[str, Any]) -> dict[str, Any]:
    """The rule on the clean machines: whether they log what it reads, and what of it they show."""
    summary = clean.summary()
    if summary is None:
        return {"tested": False, "why": "this installation has no record of the clean machines"}
    if sequences.is_sequence(rule):
        steps = sequences.steps_of(rule)
        conds = [
            _with_exclude({"where": {"all_of": [rule["where"], s["where"]]} if rule.get("where") else s["where"], "exclude": s.get("exclude")}) for s in steps
        ]
    else:
        conds = [_with_exclude(rule)]
    if not all(clean.readable(c) for c in conds):
        return {
            "tested": False,
            "why": "it reads fields the clean machines were not kept with"
            if not _is_cloud(rule)
            else "no clean Microsoft 365 tenant is public, so its noise is not known",
        }
    scopes = [clean.scope(_selector(c), sorted(clean.fields_of(c) - {"eventId", "provider", "channel"})) for c in conds]
    if not all(s["records"] for s in scopes):
        missing = [str(s.get("name")) for s, k in zip(sequences.steps_of(rule), scopes, strict=False) if not k["records"]]
        why = "the clean machines do not log what it reads" + (f" ({', '.join(missing)})" if missing else "")
        return {"tested": False, "why": why}
    result: dict[str, Any] = {
        "tested": True,
        "of": summary["machines"],
        "scope": min(s["records"] for s in scopes),
        "scopeMachines": min(s["machines"] for s in scopes),
    }
    if sequences.is_sequence(rule):
        seq = rule["sequence"]
        both = clean.together(conds, parse_duration(seq["within"]) or 0, sequences.needed(rule), seq.get("ordered") is not False)
        return {
            **result,
            "machines": both["machines"],
            "records": 0,
            "examples": [],
            "steps": [{"name": s["name"], **k} for s, k in zip(steps, both["steps"], strict=True)],
        }
    return {**result, **clean.matches(conds[0])}


def _with_exclude(rule: dict[str, Any]) -> Cond:
    where = rule.get("where") or {}
    return {"all_of": [where, {"not": rule["exclude"]}]} if rule.get("exclude") else where


def _selector(cond: Cond) -> Cond:
    """The part of a condition that says which events it reads."""
    if "all_of" in cond and len(cond) == 1:
        return _selector(cond["all_of"][0])
    return {k: v for k, v in cond.items() if k.partition("|")[0] in ("eventId", "provider", "channel")}


def _is_cloud(rule: dict[str, Any]) -> bool:
    return "operation" in clean.fields_of([rule.get("where") or {}, *(s.get("where") or {} for s in sequences.steps_of(rule))])


def check(bench: Bench, rule: dict[str, Any], rows: list[dict[str, Any]], names: Names, settings: dict[str, Any]) -> dict[str, Any]:
    """Every test of a rule, and what keeps it from being proposed (`problems`)."""
    problem = rule_problem(rule)
    if not problem:
        try:
            for part in [rule, *(sequences.steps_of(rule) if sequences.is_sequence(rule) else [])]:
                compile_cond(_with_exclude(part), Ctx(source="events"))
        except FilterError as exc:
            problem = str(exc)
    if problem:
        return {"problems": [{"code": "invalid", "text": problem}], "variations": [], "clean": {"tested": False, "why": "the rule does not run"}, "names": []}
    problems = []
    held = private_in(rule, names)
    if held:
        problems.append({"code": "names", "text": f"it holds {', '.join(held[:5])}, which only this case has"})
    tried = try_variations(bench, rule, rows, names, settings) if rows else []
    if tried and not tried[0]["seen"]:
        problems.append({"code": "misses-attack", "text": "it does not fire on the attack it was written from"})
    lost = [t["label"].lower() for t in tried if t["group"] in ("elsewhere", "written") and not t["seen"]]
    if lost and not any(p["code"] == "misses-attack" for p in problems):
        problems.append({"code": "tied", "text": f"it misses the same attack done again: {'; '.join(lost)}"})
    on_clean = try_clean(rule)
    if on_clean["tested"] and on_clean["machines"]:
        problems.append({"code": "clean", "text": f"it could fire on {on_clean['machines']} of the {on_clean['of']} clean machines"})
    return {"problems": problems, "variations": tried, "clean": on_clean, "names": held}


# --- from a confirmed attack ------------------------------------------------------------------------


def _wraps(group: list[Read]) -> bool:
    """A shell started to run one command: read after the command itself."""
    return group[0].shape.kind == "process" and bool(
        re.search(r"^\W{0,4}(\S{0,260}\\)?(cmd|powershell|pwsh)(\.exe)?\W{1,4}[/-]c", str(group[0].row.get("commandLine") or ""), re.I)
    )


def _key(shape: Shape) -> str:
    return json.dumps([shape.kind, shape.base, sorted(json.dumps(a.cond, sort_keys=True) for a in shape.atoms)], sort_keys=True)


def _best(bench: Bench, shape: Shape, reads: list[Read], names: Names, settings: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], list[Atom]] | str:
    """The best rule of a record's parts that passes every test, with its tests; or why there is none."""
    if not shape.atoms:
        return "nothing in its records but names of this case"
    options, scope = choices(shape)
    tested = bool(scope["records"])
    if not options:
        return (
            "clean machines do the same"
            if tested and any(_specific(list(c)) for c in itertools.combinations(shape.atoms[:ATOMS_MAX], 2))
            else "too little in its records tells it from ordinary use"
        )
    rows = [r.row for r in reads[:SAMPLE_ROWS]]
    why, best = "", None
    for value, atoms, _ in options[:TRIED]:
        rule = _record_rule(shape, atoms, reads, tested)
        tests = check(bench, rule, rows, names, settings)
        if tests["problems"]:
            why = why or tests["problems"][0]["text"]
            continue
        hidden = [t for t in tests["variations"] if t["group"] == "hidden"]
        # between rules nearly as good, the one that sees more of the ways to hide
        rank = value + 0.5 * sum(t["seen"] for t in hidden)
        if best is None or rank > best[0]:
            best = (rank, rule, tests, atoms)
    return best[1:] if best else why


def _step_condition(shape: Shape) -> tuple[Cond, int, str] | None:
    """A step of a sequence: fewer parts than a rule of its own needs, since the other steps say the rest."""
    options, _ = choices(shape, most=200, sizes=(1, 2, 3))
    if not options:
        return None
    _, atoms, n = max(options, key=lambda o: o[0] - 0.3 * math.log10(1 + o[2]))
    return _all_of(shape.base, atoms), n, _title(shape, atoms)


def _sequence_rule(reads: list[Read], alone: set[str]) -> tuple[dict[str, Any], list[Read]] | str:
    """The steps of one host, or one account. `alone` holds the conditions of the rules proposed on one record: two steps, one of
    which is such a rule, would only say less than it does."""
    picked: list[tuple[Read, Cond, int, str]] = []
    for r in reads:
        got = _step_condition(r.shape)
        if got and all(got[0] != p[1] and got[2] != p[3] for p in picked):
            picked.append((r, *got))
    if len(picked) == 2 and any(json.dumps(c, sort_keys=True) in alone for _, c, _, _ in picked):
        return "one of its two steps is a rule by itself"
    if len(picked) < 2:
        return "fewer than two of its steps on one host can be told from ordinary use"
    if len(picked) > 4:
        # one step a phase, the rarest on clean machines, then the others by the same order
        by_rarity = sorted(picked, key=lambda p: (p[2], p[0].row["ts"]))
        phases: set[str] = set()
        first = [p for p in by_rarity if not (p[0].step.get("phase") in phases or phases.add(p[0].step.get("phase") or p[0].step["id"]))]
        chosen = (first + [p for p in by_rarity if p not in first])[:4]
        picked = [p for p in picked if p in chosen]
    span = int(picked[-1][0].row["ts"]) - int(picked[0][0].row["ts"])
    within = next((w for w, ms in WITHIN if ms >= max(2 * span, 1)), None)
    if within is None:
        return "its steps are more than three days apart"
    cloud = all(r.shape.kind == CLOUD for r, _, _, _ in picked)
    steps = []
    for _, cond, _, name in picked:
        steps.append({"name": name, "where": cond})
    phases_told = [p for p in dict.fromkeys(r.step.get("phase") for r, _, _, _ in picked) if p]
    attack = sorted({t for r, _, _, _ in picked for t in r.step.get("attack") or []})
    title = "Attack in several steps: " + ", then ".join(s["name"] for s in steps)
    rule = {
        "title": title if len(title) <= 200 else title[:197] + "...",
        "description": "Steps of a confirmed attack close together on one "
        + ("account" if cloud else "host")
        + ". Each may be ordinary by itself; no clean machine shows them together.",
        "severity": "high",
        "confidence": "medium",
        "source": "events",
        **({"attack": attack} if attack else {}),
        "tags": ["from-case", "sequence", *(["m365"] if cloud else []), *phases_told],
        "entities": ["subjectUser", "ipAddress"] if cloud else ["computer", "user", "subjectUser"],
        "sequence": {"by": ["subjectUser" if cloud else "computer"], "within": within, "steps": steps},
    }
    if len(steps) >= 4:
        # one step done otherwise, or in another order, is still this attack, when no clean machine shows as much
        loose = {**rule["sequence"], "ordered": False, "min_steps": len(steps) - 1}
        if not try_clean({**rule, "sequence": loose}).get("machines"):
            rule["sequence"] = loose
    return _identified(rule), [r for r, _, _, _ in picked]


def _yaml(rule: dict[str, Any]) -> str:
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=110)


def _proposal(kind: str, why: str, rule: dict[str, Any], tests: dict[str, Any], reads: list[Read], shapes: list[Shape]) -> dict[str, Any]:
    withheld: dict[tuple[str, str], dict[str, str]] = {}
    for s in shapes:
        for w in s.withheld:
            withheld.setdefault((w.field, w.value.lower()), {"field": w.field, "value": w.value[:200], "why": w.why})
    return {
        "id": rule["id"],
        "kind": kind,
        "why": why,
        "rule": rule,
        "yaml": _yaml(rule),
        "steps": list(dict.fromkeys(r.step["id"] for r in reads)),
        "rows": [r.row["id"] for r in reads][:200],
        "tests": tests,
        "withheld": list(withheld.values())[:40],
    }


def build(body: dict[str, Any]) -> dict[str, Any]:
    """
    {steps: [{id, title, phase, confirmed, routine, findings: [{ruleId, severity, title}], attack, rows}], names, settings}
    to {proposals, setAside: [{step, title, why}], detected, reference}.
    """
    names = Names(body.get("names") or [])
    settings = body.get("settings") or {}
    steps = [s for s in body.get("steps") or [] if isinstance(s, dict)]
    set_aside: list[dict[str, Any]] = []
    detected: list[dict[str, Any]] = []
    reads: list[Read] = []
    seen = 0
    for s in steps:
        rows = [r for r in s.get("rows") or [] if isinstance(r, dict) and isinstance(r.get("ts"), int)]
        got = []
        for row in rows[: max(0, ROWS_MAX - seen)]:
            seen += 1
            shape = read(row, names)
            if shape is not None:
                got.append(Read(row, shape, s))
        s["_reads"] = got
        reads += got
        if not got:
            set_aside.append({"step": s["id"], "title": s.get("title") or "", "why": "no rule is made from this kind of record yet"})

    stop_at = time.monotonic() + SECONDS_MAX
    cut = sum(len(s.get("rows") or []) for s in steps) > ROWS_MAX
    with Bench() as bench:
        proposals: list[dict[str, Any]] = []
        # one record: the steps nothing raised at medium or more, the analyst's own first
        groups: dict[str, list[Read]] = {}
        for s in sorted(steps, key=lambda s: not s.get("confirmed")):
            loud = [f for f in s.get("findings") or [] if f.get("severity") not in LOW]
            if not s["_reads"]:
                continue
            if loud:
                detected.append({"step": s["id"], "title": s.get("title") or "", "by": [f.get("title") or f.get("ruleId") for f in loud][:3]})
                continue
            if s.get("routine") and not s.get("confirmed") and not s.get("findings"):
                set_aside.append(
                    {"step": s["id"], "title": s.get("title") or "", "why": "the story reads it as routine; confirm the step to have a rule made from it"}
                )
                continue
            for r in s["_reads"]:
                groups.setdefault(_key(r.shape), []).append(r)
        covered: set[int] = set()
        lines: set[str] = set()
        for group in sorted(groups.values(), key=_wraps)[:SHAPES_MAX]:
            if len(proposals) >= RULES_MAX or time.monotonic() > stop_at:
                cut = True
                break
            if all(id(r) in covered for r in group):
                continue
            best = _best(bench, group[0].shape, group, names, settings)
            if isinstance(best, str):
                set_aside.append({"step": group[0].step["id"], "title": group[0].shape.label, "why": best})
                continue
            rule, tests, atoms = best
            # cmd /c around a program holds the same line as the program it starts: one rule says both
            words = json.dumps(sorted(json.dumps(a.cond, sort_keys=True) for a in atoms if a.kind not in ("program", "parent")))
            if any(p["id"] == rule["id"] for p in proposals) or (group[0].shape.kind == "process" and words != "[]" and words in lines):
                continue
            lines.add(words)
            # what else of the attack this rule sees needs no rule of its own
            others = [r for g in groups.values() for r in g][:ROWS_MAX]
            hit = {i for f in bench.run({**rule, "collapse_after": 100_000}, [r.row for r in others], settings) for i in f["refs"]}
            mine = [others[i] for i in sorted(hit)]
            covered |= {id(r) for r in mine}
            why = "weak" if all(r.step.get("findings") for r in mine or group) else "missed"
            proposals.append(_proposal("record", why, rule, tests, mine or group, [group[0].shape]))

        # the steps in their order, on the host or the account that has the most of them
        by_place: dict[str, list[Read]] = {}
        for s in steps:
            if s.get("findings") or s.get("confirmed"):
                for r in s["_reads"][:1]:
                    place = str(r.row.get("subjectUser") if r.shape.kind == CLOUD else r.row.get("computer") or "").lower()
                    if place:
                        by_place.setdefault(place, []).append(r)
        chains = sorted((sorted(rs, key=lambda r: r.row["ts"]) for rs in by_place.values() if len(rs) > 1), key=len, reverse=True)
        alone = {json.dumps(p["rule"]["where"], sort_keys=True) for p in proposals}
        for chain in chains[:2]:
            got = _sequence_rule(chain, alone)
            if isinstance(got, str):
                set_aside.append({"step": chain[0].step["id"], "title": "the steps in their order", "why": got})
                continue
            rule, used = got
            tests = check(bench, rule, [r.row for r in used], names, settings)
            if tests["problems"]:
                set_aside.append({"step": chain[0].step["id"], "title": "the steps in their order", "why": tests["problems"][0]["text"]})
            elif all(p["id"] != rule["id"] for p in proposals):
                if not tests["clean"]["tested"]:
                    rule |= {"severity": "medium", "confidence": "low"}
                proposals.append(_proposal("sequence", "chain", rule, tests, used, [r.shape for r in used]))
    for s in steps:
        s.pop("_reads", None)
    order = {"chain": 0, "missed": 1, "weak": 2}
    proposals.sort(key=lambda p: order[p["why"]])
    unique = {(a["title"], a["why"]): a for a in reversed(set_aside)}
    return {
        "version": 1,
        "proposals": proposals,
        "setAside": list(reversed(unique.values()))[:60],
        "detected": detected,
        "reference": clean.summary(),
        "cut": cut or len(groups) > SHAPES_MAX,
    }


def retest(body: dict[str, Any]) -> dict[str, Any]:
    """{rule, rows, names, settings}: every test of a rule the analyst changed."""
    rule = body["rule"]
    names = Names(body.get("names") or [])
    rows = [r for r in body.get("rows") or [] if isinstance(r, dict) and isinstance(r.get("ts"), int)][: 20 if rule.get("sequence") else SAMPLE_ROWS]
    with Bench() as bench:
        return check(bench, rule, rows, names, body.get("settings") or {})
