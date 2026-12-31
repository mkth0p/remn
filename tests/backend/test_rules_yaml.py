"""Static checks on the bundled rule catalogue (rules/**/*.yaml)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

RULES = Path(__file__).resolve().parents[2] / "rules"
OPS = {
    "eq",
    "ne",
    "in",
    "nin",
    "contains",
    "not_contains",
    "contains_any",
    "contains_all",
    "startswith",
    "not_startswith",
    "endswith",
    "not_endswith",
    "re",
    "not_re",
    "re_cs",
    "gt",
    "gte",
    "lt",
    "lte",
    "exists",
    "empty",
    "in_setting",
    "nin_setting",
    "levenshtein",
    "length",
    "contains_cs",
    "startswith_cs",
    "endswith_cs",
}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
GROUP_KEYS = re.compile(r"^(any_of|all_of)(_\d+)?$|^not$")


class DuplicateKey(Exception):
    pass


class StrictLoader(yaml.SafeLoader):
    pass


def _mapping(loader, node, deep=False):
    seen = set()
    for k, _ in node.value:
        key = loader.construct_object(k, deep=deep)
        if key in seen:
            raise DuplicateKey(f"duplicate key {key!r} at line {k.start_mark.line + 1}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _docs():
    for path in sorted(RULES.rglob("*.yaml")):
        for doc in yaml.load_all(path.read_text(encoding="utf-8"), Loader=StrictLoader):
            if isinstance(doc, dict):
                yield path, doc


def _walk_cond(cond, rule_id: str):
    assert isinstance(cond, dict), f"{rule_id}: condition must be a mapping"
    for key, value in cond.items():
        if GROUP_KEYS.match(key):
            alts = value if isinstance(value, list) else [value]
            for alt in alts:
                _walk_cond(alt, rule_id)
            continue
        field, _, op = key.partition("|")
        assert field, f"{rule_id}: empty field in {key!r}"
        assert not op or op in OPS, f"{rule_id}: unknown operator {op!r} in {key!r}"
        if op in ("re", "not_re", "re_cs"):
            for pat in value if isinstance(value, list) else [value]:
                re.compile(str(pat).replace("(?i)", ""))


def test_rules_have_no_duplicate_keys_and_valid_shape():
    docs = list(_docs())  # raises DuplicateKey on duplicates
    assert len(docs) >= 40
    ids = [d["id"] for _, d in docs]
    assert len(ids) == len(set(ids)), f"duplicate rule ids: {[i for i in ids if ids.count(i) > 1]}"
    for path, d in docs:
        rid = d.get("id")
        assert rid and re.match(r"^[a-z0-9-]+$", rid), f"{path}: bad id {rid!r}"
        assert d.get("title") and d.get("severity") in SEVERITIES and d.get("source") in ("events", "mails"), f"{rid}: missing title/severity/source"
        for key in ("where", "exclude", "any_in_group"):
            if key in d:
                _walk_cond(d[key], rid)
        if "then" in d:
            _walk_cond(d["then"]["where"], rid)
        for step in (d.get("sequence") or {}).get("steps", []):
            _walk_cond(step["where"], rid)
        if "threshold" in d:
            assert re.match(r"^\s*(>=|<=|==|=|>|<|!=)?\s*\d+\s*$", str(d["threshold"])), f"{rid}: bad threshold"
        if "window" in d:
            assert re.match(r"^\d+(ms|s|m|h|d|w)$", str(d["window"])), f"{rid}: bad window"
        for t in d.get("attack", []):
            assert re.match(r"^T\d{4}(\.\d{3})?$", t), f"{rid}: bad ATT&CK id {t}"


def test_no_shipped_rule_asks_for_what_the_engines_would_refuse():
    from services.store.rules import rule_problem

    refused = {d["id"]: why for _, d in _docs() if (why := rule_problem(d))}
    assert not refused, refused


@pytest.mark.parametrize("path", sorted(RULES.rglob("*.yaml")))
def test_each_file_parses_strictly(path):
    list(yaml.load_all(path.read_text(encoding="utf-8"), Loader=StrictLoader))


# ATT&CK v19 (April 2026) split Defense Evasion into Stealth and Defense Impairment and revoked
# these ids (MITRE's crosswalk: attack-website modules/resources/docs/subtechniques/de-split-crosswalk.csv)
REVOKED_IN_V19 = {
    "T1672": "T1684.002", "T1562": "T1685", "T1562.001": "T1685", "T1562.002": "T1685.001", "T1562.003": "T1690",
    "T1562.004": "T1686", "T1562.006": "T1685", "T1562.007": "T1686.001", "T1562.008": "T1685.002", "T1562.009": "T1688",
    "T1562.010": "T1689", "T1562.011": "T1685.003", "T1562.012": "T1685.004", "T1562.013": "T1686.002", "T1656": "T1684.001",
    "T1070.001": "T1685.005", "T1070.002": "T1685.006",
}  # fmt: skip


def test_rules_carry_current_attack_ids():
    # REMN's own rules still used the v18 ids while the SigmaHQ packs had moved on, so one case
    # reported Defender tampering under T1562.001 and T1685 at once
    old = [(d["id"], t, REVOKED_IN_V19[t]) for _, d in _docs() for t in d.get("attack", []) if t in REVOKED_IN_V19]
    assert not old, f"ATT&CK ids revoked in v19 (rule, id, replacement): {old}"
