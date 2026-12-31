"""
Which words of an attack may go into a rule that other cases will run.

A rule written from one client's records must not carry that client's names. Taking out the names the
case knows is not enough: the case does not know them all. So the test is the other way round. A word
is kept only when it is public: it stands in a rule REMN ships (its own, SigmaHQ's), or on two of the
clean machines. Everything else is withheld and shown to the analyst, who stays the only one to see it.
The names the case does know are refused even when they are public words.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import yaml
from django.conf import settings as django_settings

from services.rules import packs

_WORD_RUN = re.compile(r"[a-z0-9_$][\w$]*(?:[.\-][\w$]+)*", re.I)
_LETTERS = re.compile(r"[a-z]", re.I)
# account, host and organisation words every network has: they name no one
GENERIC = frozenset(
    """
    admin administrator administrateur administrateurs administrators user users utilisateur utilisateurs guest invite system systeme test default public
    local domain server serveur client host localhost workgroup windows microsoft network service services everyone nobody owner root krbtgt anonymous
    logon authority builtin security office backup scan print printer sql web mail exchange desktop laptop data info support helpdesk account
    computer machine internal external corp company group global remote access manager windowsapps azure entra defender powershell cmd
    trusted installer trustedinstaller update virtual manager font driver host dwm umfd iusr iis apppool defaultapppool defaultaccount wdagutilityaccount
    temp tmp programdata appdata roaming downloads startup software currentversion run program files profile all any new
    com net org local lan intra www http https
    """.split()
)
_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_MAIL = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]+")
_SID = re.compile(r"\bS-1-5-21-\d+", re.I)
_LINK = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>)]+", re.I)


def tokens(text: Any) -> set[str]:
    """The words of a value, in lower case; `net.exe` and `invoke-webrequest` are one word each, and give their parts too."""
    out: set[str] = set()
    for m in _WORD_RUN.finditer(str(text or "")):
        w = m.group(0).lower().strip(".-")
        if len(w) >= 2 and _LETTERS.search(w):
            out.add(w)
            if "." in w or "-" in w:
                out.update(p for p in re.split(r"[.\-]", w) if len(p) >= 3 and _LETTERS.search(p))
    return out


def _literals(cond: Any) -> Iterable[str]:
    if isinstance(cond, dict):
        for k, v in cond.items():
            if isinstance(v, (dict, list)) and (k.startswith(("any_of", "all_of")) or k == "not"):
                yield from _literals(v)
            else:
                yield from _literals(v)
    elif isinstance(cond, list):
        for c in cond:
            yield from _literals(c)
    elif isinstance(cond, str):
        yield cond


@functools.lru_cache(maxsize=1)
def rule_words() -> frozenset[str]:
    """Every word the shipped event rules look for, REMN's own and SigmaHQ's."""
    out: set[str] = set()
    root = Path(django_settings.RULES_DIR)
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    rules: list[dict[str, Any]] = []
    for path in sorted([*root.rglob("*.yaml"), *root.rglob("*.yml")]):
        if not packs.is_pack_path(path, root):
            rules += [d for d in yaml.load_all(path.read_text(encoding="utf-8"), Loader=loader) if isinstance(d, dict)]
    for pack in packs.list_packs():
        if pack.get("source") == "events":
            rules += [r["rule"] for r in (packs.load_pack(pack["id"]) or {}).get("rules", []) if r.get("rule")]
    for r in rules:
        if r.get("source") == "events":
            for part in (r.get("where"), r.get("exclude"), r.get("sequence"), r.get("then")):
                for text in _literals(part):
                    out |= tokens(text)
    return frozenset(out)


@functools.lru_cache(maxsize=1)
def clean_words() -> frozenset[str]:
    """The words two clean machines hold (clean_words.txt)."""
    from services.analysis.attackrules import clean

    return frozenset(clean.words())


class Names:
    """The names a case knows: its hosts, accounts, domains, people and organisations."""

    def __init__(self, given: Iterable[Any]) -> None:
        self.whole: set[str] = set()
        self.parts: set[str] = set()
        for value in given:
            text = str(value or "").strip().lower().strip("$")
            if len(text) < 3 or text in GENERIC or text.startswith(("nt authority", "font driver", "window manager")):
                continue
            if not _LETTERS.search(text):
                continue  # an address is refused by its form, whoever's it is
            self.whole.add(text)
            # rebecca.martin, SRV-ACME-01 and acme.example: each part names them as well
            self.parts.update(p for p in re.split(r"[^\w]+|_", text) if len(p) >= 3 and _LETTERS.search(p) and p not in GENERIC)

    def names(self, word: str) -> bool:
        w = word.lower().strip("$")
        return w in self.whole or w in self.parts or any(p in self.parts for p in re.split(r"[^\w]+|_", w) if len(p) >= 3)

    def found_in(self, text: str, parts: bool = True) -> list[str]:
        """The names a text holds, whole or (parts) as any word of one."""
        low = text.lower()
        hits = {n for n in self.whole if re.search(rf"(?<![^\W_]){re.escape(n)}(?![^\W_])", low)}
        return sorted(hits | ({w for w in tokens(low) if self.names(w)} if parts else set()))


def private_in(rule: dict[str, Any], names: Names) -> list[str]:
    """What in a rule would tell whose case it came from: names, addresses, links, accounts' SIDs. Its conditions are read
    word by word; its title and description, which are prose, for whole names."""
    conditions = list(_literals([rule.get("where"), rule.get("exclude"), rule.get("any_in_group"), rule.get("then"), rule.get("sequence")]))
    prose = [str(rule[k]) for k in ("id", "title", "description") if rule.get(k)] + [str(t) for t in rule.get("tags") or []]
    out: list[str] = []
    for text in conditions:
        out += names.found_in(text)
    for text in prose:
        out += names.found_in(text, parts=False)
    for text in conditions + prose:
        for m in _IP.finditer(text):
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            if not ip.is_loopback and not ip.is_unspecified:
                out.append(m.group(0))
        out += [m.group(0) for rx in (_MAIL, _SID, _LINK) for m in rx.finditer(text)]
    return sorted(set(out))


def is_public(word: str, names: Names) -> bool:
    w = word.lower()
    return (w in rule_words() or w in clean_words()) and not names.names(w)
