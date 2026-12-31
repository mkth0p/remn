"""
The attack done again otherwise: copies of its records changed the way the next one will differ, for
a proposed rule to be run on by the real engine.

Three groups. `elsewhere`: the same act on another client's machines (other host, account, address,
folder and file names, the other log that records it). `written`: the same command typed otherwise
(case, spaces, quotes, `/x` for `-x`). `hidden`: someone trying not to be seen (a renamed program,
carets, short options). A rule that misses one of the first two is tied to this attack; the third
says what the rule does not see, which is reported and refuses nothing.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from services.analysis.attackrules.shapes import base_name, folder
from services.analysis.attackrules.words import Names, is_public, tokens

Row = dict[str, Any]
COMMANDS = ("commandLine", "serviceFile", "taskContent", "parentCommandLine")
TEXTS = (*COMMANDS, "image", "processName", "parentImage", "parentProcessName", "targetFilename", "targetObject", "details", "imageLoaded", "sourceImage", "targetImage",
         "scriptBlockText", "payload", "relativeTargetName", "shareName", "serviceName", "taskName", "pipeName", "computer", "workstation", "targetUser", "subjectUser", "user", "objectName")  # fmt: skip
PATHS = ("image", "processName", "parentImage", "parentProcessName", "targetFilename", "imageLoaded", "sourceImage")


@dataclass
class Variation:
    id: str
    group: str  # elsewhere | written | hidden
    label: str
    # the changed copy, or None when the record has nothing it could change
    change: Callable[[Row, Names], Row | None]


def _each(row: Row, fields: tuple[str, ...], change: Callable[[str], str]) -> Row | None:
    out = dict(row)
    for f in fields:
        if isinstance(row.get(f), str) and row[f]:
            out[f] = change(row[f])
    return out if out != row else None


def _word(seed: str) -> str:
    rnd = random.Random(seed)  # noqa: S311 - a made-up name, the same each time
    return "".join(rnd.choice("bcdfghjklmnpqrstvwxz") + rnd.choice("aeiou") for _ in range(4))


def _elsewhere(row: Row, names: Names) -> Row | None:
    """Every name the case knows, account and address replaced by another."""

    def change(text: str) -> str:
        for w in sorted(tokens(text), key=len, reverse=True):
            if names.names(w) and w in names.whole:
                text = re.sub(rf"(?<![^\W_]){re.escape(w)}(?![^\W_])", _word(w), text, flags=re.I)
        text = re.sub(r"(?i)(\\Users\\)(?!Public\\|Default\\)[^\\\"]+", r"\1zofia.kern", text)
        return re.sub(r"(?<![\d.])(?!127\.0\.0\.1)(\d{1,3}\.){3}\d{1,3}(?![\d.])", "198.51.100.77", text)

    out = _each(row, TEXTS, change) or dict(row)
    out["computer"] = "WS-7731.other.example"
    for f in ("targetUser", "subjectUser", "user"):
        if out.get(f):
            out[f] = "z.kern"
    for f in ("ipAddress", "destinationIp"):
        if out.get(f):
            out[f] = "198.51.100.77"
    return out


def _file_names(row: Row, names: Names) -> Row | None:
    """The files only this attack has, under other names."""

    def change(text: str) -> str:
        return re.sub(
            r"(?<![\w$-])[\w$-]+(\.[a-z0-9]{1,5})\b",
            lambda m: m.group(0) if is_public(m.group(0), names) or m.group(1).lower() in (".com", ".net", ".org") else _word(m.group(0).lower()) + m.group(1),
            text,
            flags=re.I,
        )

    return _each(row, tuple(f for f in TEXTS if f not in ("scriptBlockText", "payload", "computer")), change)


def _other_log(row: Row, _names: Names) -> Row | None:
    """A program started as the other log writes it: Sysmon 1 as Security 4688, and the reverse."""
    out = dict(row)
    if row.get("eventId") == 1:
        out.update(
            eventId=4688,
            provider="Microsoft-Windows-Security-Auditing",
            channel="Security",
            processName=row.get("image"),
            parentProcessName=row.get("parentImage"),
        )
        for f in ("image", "parentImage", "parentCommandLine", "originalFileName", "hashes", "company", "product"):
            out[f] = None
    elif row.get("eventId") == 4688:
        out.update(
            eventId=1,
            provider="Microsoft-Windows-Sysmon",
            channel="Microsoft-Windows-Sysmon/Operational",
            image=row.get("processName"),
            parentImage=row.get("parentProcessName"),
        )
        out.update(processName=None, parentProcessName=None)
    else:
        return None
    return out


def _other_drive(row: Row, _names: Names) -> Row | None:
    """A dropped program or file in another folder of the same kind."""

    def change(text: str) -> str:
        where = folder(text)
        if not where or "\\windows\\system32" in text.lower():
            return text
        head, sep, name = text.rpartition("\\")
        return f"{head}\\kw7{sep}{name}" if sep else text

    return _each(row, PATHS, change)


def _spaces(row: Row, _names: Names) -> Row | None:
    return _each(row, COMMANDS, lambda t: re.sub(r"(?<=\S) (?=\S)", "  ", t) if "<" not in t else t)


def _quotes(row: Row, _names: Names) -> Row | None:
    return _each(row, COMMANDS, lambda t: re.sub(r"(?<= )([-/][A-Za-z]{2,}|[A-Za-z][\w.-]{3,})(?=$| )", r'"\1"', t) if "<" not in t else t)


def _dashes(row: Row, _names: Names) -> Row | None:
    def change(t: str) -> str:
        return re.sub(r"(?<= )([-/])(?=[A-Za-z][\w-]*(?=$|[ :=]))", lambda m: "/" if m.group(1) == "-" else "-", t) if "<" not in t else t

    return _each(row, COMMANDS, change)


def _short_name(row: Row, _names: Names) -> Row | None:
    """The program called without its folder or `.exe`."""

    def change(t: str) -> str:
        m = re.match(r'\s*("[^"]+"|\S+)', t)
        name = base_name(m.group(1)) if m else ""
        return name.removesuffix(".exe") + t[m.end() :] if m and name.endswith(".exe") else t

    return _each(row, ("commandLine",), change)


def _renamed(row: Row, _names: Names) -> Row | None:
    """The program copied under another name; Sysmon still says what it was built as."""
    path = str(row.get("image") or row.get("processName") or "")
    if not path:
        return None
    column = "image" if row.get("image") else "processName"
    old = base_name(path)
    out = {**row, column: path[: len(path) - len(old)] + "hd4rk.exe"}
    if row.get("commandLine"):
        out["commandLine"] = re.sub(re.escape(old.removesuffix(".exe")) + r"(\.exe)?", "hd4rk.exe", str(row["commandLine"]), count=1, flags=re.I)
    return out


def _carets(row: Row, _names: Names) -> Row | None:
    if "cmd" not in f"{row.get('commandLine')} {row.get('parentImage')} {row.get('parentProcessName')}".lower():
        return None
    return _each(row, ("commandLine",), lambda t: re.sub(r"(?<=[A-Za-z]{2})(?=[A-Za-z]{2}\b)", "^", t))


def _abbreviated(row: Row, _names: Names) -> Row | None:
    """PowerShell's options cut short, or written in full."""

    def change(t: str) -> str:
        if not re.search(r"powershell|pwsh", t, re.I):
            return t
        full = {"encodedcommand": "enc", "executionpolicy": "ep", "windowstyle": "w", "noprofile": "nop", "noninteractive": "noni"}
        for name, short in full.items():
            if re.search(rf"[-/]{name}\b", t, re.I):
                t = re.sub(rf"([-/]){name}\b", rf"\1{short}", t, flags=re.I)
            else:
                t = re.sub(rf"([-/]){short}\b", rf"\1{name}", t, flags=re.I)
        return t

    return _each(row, COMMANDS, change)


def _broken_words(row: Row, _names: Names) -> Row | None:
    """A script whose words are cut by backticks."""
    return _each(row, ("scriptBlockText", "payload"), lambda t: re.sub(r"\b([A-Za-z]{3})([A-Za-z]{2,}-[A-Za-z]{3})([A-Za-z]{2,})\b", r"\1`\2`\3", t))


VARIATIONS = [
    Variation("other-machine", "elsewhere", "Another host, account and address", _elsewhere),
    Variation("other-files", "elsewhere", "The files of this attack under other names", _file_names),
    Variation("other-folder", "elsewhere", "A dropped program in another folder of the same kind", _other_drive),
    Variation("other-log", "elsewhere", "Recorded by the other log (Sysmon 1 or Security 4688)", _other_log),
    Variation("upper-case", "written", "In capitals", lambda r, _n: _each(r, (*COMMANDS, *PATHS, "scriptBlockText", "targetObject"), str.upper)),
    Variation("spaces", "written", "With more spaces", _spaces),
    Variation("quotes", "written", "With its words in quotes", _quotes),
    Variation("dashes", "written", "With / for -, or - for /", _dashes),
    Variation("short-name", "written", "The program called without its folder or .exe", _short_name),
    Variation("short-options", "hidden", "PowerShell options cut short or written in full", _abbreviated),
    Variation("renamed", "hidden", "The program renamed", _renamed),
    Variation("carets", "hidden", "Carets in the command (cmd reads past them)", _carets),
    Variation("backticks", "hidden", "Backticks in the script", _broken_words),
]


def of_row(row: Row, names: Names) -> list[tuple[Variation, Row]]:
    """The copies of a record that apply to it."""
    out = []
    for v in VARIATIONS:
        changed = v.change(row, names)
        if changed is not None and changed != row:
            out.append((v, changed))
    return out
