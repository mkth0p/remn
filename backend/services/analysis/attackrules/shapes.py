"""
What a record of an attack says was done, as conditions a rule can be made of.

A record becomes a base (the events the rule reads) and atoms: the program, what started it, its
options and words, the kind of folder it ran from, the registry key, the port. Each atom is written
wide on purpose (`-x` and `/x`, net.exe and net1.exe, Sysmon's columns and Security's), since a rule
is for the next attacker, who will not type the same line. A word that is not public is withheld.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from services.analysis.attackrules.words import GENERIC, Names, clean_words, is_public, rule_words

Cond = dict[str, Any]


@dataclass
class Atom:
    kind: str
    label: str
    cond: Cond
    # how much of a behaviour it is, against an accident of this attack
    weight: float


@dataclass
class Withheld:
    field: str
    value: str
    why: str  # name | unknown


@dataclass
class Shape:
    kind: str
    # what was done, in words: "certutil.exe started by cmd.exe"
    label: str
    base: Cond
    needs: list[str]
    atoms: list[Atom]
    withheld: list[Withheld] = field(default_factory=list)


# folders a program is dropped in, by what they are; the first that fits a path names it
FOLDERS: list[tuple[str, list[str]]] = [
    ("a temporary folder", ["\\temp\\", "\\tmp\\", "%temp%", "%tmp%"]),
    ("the Public user's folder", ["\\users\\public\\", "%public%"]),
    ("ProgramData", ["\\programdata\\", "%programdata%", "%allusersprofile%"]),
    ("PerfLogs", ["\\perflogs\\"]),
    ("the recycle bin", ["\\$recycle.bin\\"]),
    ("a web site's folder", ["\\inetpub\\wwwroot\\", "\\htdocs\\"]),
    ("the Startup folder", ["\\start menu\\programs\\startup\\"]),
    ("a user's Downloads, Desktop or Documents", ["\\downloads\\", "\\desktop\\", "\\documents\\"]),
    ("a user's AppData folder", ["\\appdata\\", "%appdata%", "%localappdata%"]),
]
SAME_PROGRAM = {
    "net.exe": ["net.exe", "net1.exe"],
    "net1.exe": ["net.exe", "net1.exe"],
    "powershell.exe": ["powershell.exe", "pwsh.exe"],
    "pwsh.exe": ["powershell.exe", "pwsh.exe"],
}
# folders installers and tools a user fetched run from every day: a program there is no act by itself
EVERYDAY = {"a user's Downloads, Desktop or Documents", "a user's AppData folder"}
# what starts everything on a machine: being started by one of them says little
STARTERS = {
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "svchost.exe",
    "services.exe",
    "userinit.exe",
    "winlogon.exe",
    "wininit.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "sihost.exe",
}
# what administrators run all day: the clean machines have no administrator, so silence there says little of these
ADMIN = {"net.exe", "net1.exe", "sc.exe", "reg.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "nltest.exe", "ipconfig.exe", "ping.exe", "tasklist.exe",
         "taskkill.exe", "schtasks.exe", "wmic.exe", "netsh.exe", "msiexec.exe", "rundll32.exe", "nslookup.exe", "netstat.exe", "systeminfo.exe", "hostname.exe", "robocopy.exe",
         "xcopy.exe", "regedit.exe", "mmc.exe", "gpupdate.exe", "gpresult.exe", "quser.exe", "query.exe", "route.exe", "arp.exe", "nbtstat.exe", "wevtutil.exe", "dsquery.exe"}  # fmt: skip
# what Windows starts by itself around any program: no act of the attacker's
AROUND = {
    "conhost.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "runtimebroker.exe",
    "wmiadap.exe",
    "werfault.exe",
    "backgroundtaskhost.exe",
    "dllhost.exe",
    "taskhostw.exe",
    "sppsvc.exe",
}
# named pipes any administration of a remote host opens
USUAL_PIPES = {"srvsvc", "samr", "lsarpc", "lsass", "netlogon", "wkssvc", "spoolss", "winreg", "svcctl", "epmapper", "eventlog", "ntsvcs", "browser"}
# options PowerShell reads by any unambiguous start of their name
POWERSHELL = {
    "encodedcommand": ("an encoded command", re.compile(r"\s[-/]e(c|nc?|nco[a-z]*)?\s", re.I)),
    "windowstyle": ("a hidden window", re.compile(r"\s[-/]w[a-z]*\s+['\"]?(hidden|1)\b", re.I)),
    "executionpolicy": ("the execution policy bypassed", re.compile(r"\s[-/]ex?[a-z]*\s+['\"]?(bypass|unrestricted)\b", re.I)),
    "noprofile": ("no profile", re.compile(r"\s[-/]nop[a-z]*\b", re.I)),
    "noninteractive": ("no prompt", re.compile(r"\s[-/]noni[a-z]*\b", re.I)),
}
_OPTION = re.compile(r"(?:^|\s|\")([-/]{1,2})([a-z][\w-]*)(?=$|[\s:=\"])", re.I)
_WORD = re.compile(r"[a-z][\w$]*(?:[.\-][\w$]+)*", re.I)
_CMDLET = re.compile(r"\b[a-z]+-[a-z][a-z0-9]+\b", re.I)
_MEMBER = re.compile(r"(?:\.|::)([a-z][a-z0-9_]{4,})\s*\(", re.I)
_TYPE = re.compile(r"\b(?:system|microsoft|win32|management|net|io|reflection|runtime)(?:\.[a-z][a-z0-9]+)+\b(?<!\.com)(?<!\.dll)", re.I)
# a path, spaces and all when it ends in a file name with an extension
_PATH = re.compile(r"(?:(?<![a-z])[a-z]:|\\\\|%{1,2}\w{1,64}%{1,2})(?:[^\"'<>|*?;,]{0,200}?\.[a-z0-9]{1,5}(?=$|[\s\"'<>|;,])|[^\s\"',;|>]*)", re.I)
# an identifier, which is no word whoever publishes it
_ID = re.compile(r"^(?:s-1-\S*|[0-9a-f]{8}(?:-[0-9a-f]{4}){0,3}\S*|[\d.x]+)$", re.I)
_BLOB = re.compile(r"[A-Za-z0-9+/=]{40,}")
# words of ordinary PowerShell, which say nothing of what a script does
_PLAIN = frozenset(
    "write-host write-output write-verbose write-error new-object foreach-object where-object select-object out-null get-date test-path join-path tostring add contains replace split format".split()
)

SYSMON: Cond = {"provider|contains": "Sysmon"}


def base_name(path: Any) -> str:
    return re.split(r"[\\/]", str(path or "").strip().strip('"'))[-1].lower()


def folder(path: Any) -> tuple[str, list[str]] | None:
    low = str(path or "").lower().replace("/", "\\")
    return next(((name, marks) for name, marks in FOLDERS if any(m in low for m in marks)), None)


def _either(columns: tuple[str, ...], op: str, value: Any) -> Cond:
    conds = [{f"{c}|{op}": value} for c in columns]
    return conds[0] if len(conds) == 1 else {"any_of": conds}


def _ending(names: list[str]) -> str | list[str]:
    ends = ["\\" + n for n in names]
    return ends[0] if len(ends) == 1 else ends


class _Reader:
    """Reads one record into atoms, noting what it had to leave out."""

    def __init__(self, names: Names) -> None:
        self.names = names
        self.atoms: list[Atom] = []
        self.withheld: list[Withheld] = []

    def add(self, kind: str, label: str, cond: Cond, weight: float, word: str | None = None) -> None:
        if word is not None:
            # the words detection authors look for say more than those only Windows' own command lines hold
            weight *= 0.5 if word not in rule_words() else (0.6 if kind == "call" else 0.75) if word in clean_words() else 1.1
        if all(a.cond != cond for a in self.atoms):
            self.atoms.append(Atom(kind, label, cond, weight))

    def public(self, column: str, word: str) -> bool:
        if _ID.match(word):
            return False
        if is_public(word, self.names):
            return True
        if all(w.value.lower() != word.lower() for w in self.withheld):
            self.withheld.append(Withheld(column, word, "name" if self.names.names(word) else "unknown"))
        return False

    def program(self, kind: str, path: Any, columns: tuple[str, ...], label: str, weight: float, original: Any = None) -> str | None:
        """The program of a path: by its name when that is public, and by the kind of folder it is in. The name shown, or None."""
        name = base_name(path)
        shown = None
        # a name with no folder is the kernel's ("System"): no program someone started
        if name and re.search(r"[\\/]", str(path)) and self.public(columns[0], name):
            same = SAME_PROGRAM.get(name, [name])
            cond = _either(columns, "endswith", _ending(same))
            first = str(original or "").strip()
            if first and first != "-" and re.fullmatch(r"[\w .-]{3,60}", first) and is_public(first, self.names):
                # a copy under another name keeps the name it was built with
                cond = {"any_of": [*(cond.get("any_of") or [cond]), {"originalFileName": first}]}
            self.add(kind, label.format(name), cond, weight)
            shown = name
        where = folder(path)
        if where:
            self.add(
                f"{kind}-folder",
                label.format(f"a program in {where[0]}"),
                _either(columns, "contains", [m for m in where[1] if "%" not in m]),
                min(weight, 1.2) if where[0] in EVERYDAY else weight,
            )
            shown = shown or f"a program in {where[0]}"
        return shown

    def line(self, text: Any, column: str, program: str | None) -> None:
        """The options and words of a command line."""
        line = _BLOB.sub(" ", str(text or ""))
        spaced = f" {line} "
        powershell = bool(re.search(r"\b(powershell|pwsh)\b", line, re.I))
        read: set[str] = set()
        if powershell:
            for name, (label, pattern) in POWERSHELL.items():
                if pattern.search(spaced if name != "encodedcommand" else f" {text} "):
                    self.add("option", label, {f"{column}|re": pattern.pattern}, 2.5)
        for m in _OPTION.finditer(line):
            opt = m.group(2).lower()
            read.add(opt)
            if opt in ("embedding", "processid"):
                continue  # COM starting a program, not someone
            if powershell and (len(opt) < 5 or any(k.startswith(opt) for k in POWERSHELL)):
                continue
            if len(opt) == 1 or self.public(column, opt):
                forms = [f"{q}{dash}{opt}" for dash in ("--",) if m.group(1) == "--" for q in (" ", '"')] or [
                    f"{q}{d}{opt}" for q in (" ", '"') for d in ("-", "/")
                ]
                self.add(
                    "option",
                    f"{m.group(1)}{opt}",
                    {f"{column}|contains": forms},
                    3 if len(opt) > 1 else 0.5 if opt in "ckyq" else 1.2 if program in ADMIN else 1.6,
                    opt if len(opt) > 1 else None,
                )
        if "http://" in line.lower() or "https://" in line.lower() or "ftp://" in line.lower():
            self.add("link", "a web address", {f"{column}|re": r"(https?|ftp)://"}, 2)
        if re.search(r"(?:https?://|\\\\)(?:\d{1,3}\.){3}\d{1,3}", line):
            self.add("link", "a host given by its address", {f"{column}|re": r"(https?://|\\\\)[0-9]{1,3}(\.[0-9]{1,3}){3}"}, 2.5)
        where = folder(line)
        if where:
            self.add("folder", f"{where[0]} in its command line", {f"{column}|contains": where[1]}, 2)
        # what is left once links, addresses and paths are out: the words the user typed
        rest = re.sub(r"\b\w+://\S+", " ", line)
        for m in _PATH.finditer(rest):
            name = base_name(m.group(0))
            ext = re.search(r"\.([a-z0-9]{1,5})$", name)
            if name and name != program and not _ID.match(name) and is_public(name, self.names):
                self.add("word", name, {f"{column}|contains": name}, 2, name)
            elif name and ext:
                self.public(column, name)
                if ext.group(1) in EXTENSIONS:
                    self.add("extension", f"a .{ext.group(1)} file", {f"{column}|contains": f".{ext.group(1)}"}, 1.5)
        rest = _PATH.sub(" ", rest)
        for m in _WORD.finditer(rest):
            w = m.group(0).lower().strip(".-")
            if len(w) < 3 or w in read or w == program or f"{w}.exe" == program or w in GENERIC:
                if w in GENERIC and self.names.names(w) is False and w in ("localgroup", "administrators", "administrateurs", "domain"):
                    self.add("word", w, {f"{column}|contains": w}, 1)
                continue
            read.add(w)
            if w.isdigit() or not self.public(column, w):
                continue
            self.add("word", w, {f"{column}|contains": w}, 2.5 if "-" in w or "." in w else 2, w)

    def script(self, text: Any, column: str) -> None:
        """What a script calls: cmdlets, .NET types and methods."""
        code = _BLOB.sub(" ", str(text or ""))[:20_000]
        words: dict[str, tuple[str, float]] = {}
        for rx, weight in ((_CMDLET, 2.0), (_MEMBER, 2.2), (_TYPE, 2.2)):
            for m in rx.finditer(code):
                w = (m.group(1) if rx.groups else m.group(0)).lower()
                if w not in _PLAIN and w not in words:
                    words[w] = (m.group(1) if rx.groups else m.group(0), weight)
        for w, (shown, weight) in list(words.items())[:60]:
            if self.public(column, w):
                self.add("call", shown, {f"{column}|contains": w}, weight, w)


EXTENSIONS = {
    "dll",
    "exe",
    "ps1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "hta",
    "bat",
    "cmd",
    "sct",
    "wsf",
    "msi",
    "scr",
    "cpl",
    "inf",
    "xsl",
    "iso",
    "img",
    "lnk",
    "chm",
    "aspx",
    "jsp",
    "php",
    "zip",
    "rar",
    "7z",
    "dmp",
    "ocx",
    "xll",
}


def _process(r: _Reader, row: dict[str, Any]) -> Shape | None:
    path = row.get("image") or row.get("processName")
    if (
        not path
        or base_name(path) in AROUND
        or (base_name(path) == "net1.exe" and base_name(row.get("parentImage") or row.get("parentProcessName")) == "net.exe")
    ):
        return None
    line = row.get("commandLine")
    program = r.program("program", path, ("image", "processName"), "{}", 3, row.get("originalFileName"))
    parent = r.program(
        "parent",
        row.get("parentImage") or row.get("parentProcessName"),
        ("parentImage", "parentProcessName"),
        "started by {}",
        1 if base_name(row.get("parentImage") or row.get("parentProcessName")) in STARTERS | ADMIN else 2.5,
    )
    # the program's own name at the head of its line says nothing more
    r.line(re.sub(r'^\s*("[^"]+"|\S+)', " ", str(line or "")), "commandLine", base_name(path))
    label = (program or "an unnamed program") + (f" started by {parent}" if parent else "")
    return Shape("process", label, {"eventId|in": [1, 4688]}, ["image", "processName"], r.atoms, r.withheld)


def _script(r: _Reader, row: dict[str, Any]) -> Shape | None:
    column = "scriptBlockText" if row.get("scriptBlockText") else "payload"
    r.script(row.get(column), column)
    return Shape("script", "a PowerShell script", {"eventId": row.get("eventId")}, [column], r.atoms, r.withheld)


def _service(r: _Reader, row: dict[str, Any]) -> Shape | None:
    line = str(row.get("serviceFile") or "")
    m = re.match(r'\s*("[^"]+"|\S+)', line)
    path = m.group(1).strip('"') if m else ""
    name = base_name(path)
    if name and name not in ("%comspec%",) and r.public("serviceFile", name):
        r.add("program", name, {"serviceFile|contains": name}, 2.5)
    if "%comspec%" in line.lower() or name == "cmd.exe":
        r.add("shell", "a command shell", {"serviceFile|contains": ["%comspec%", "cmd.exe", "cmd /c"]}, 3)
    where = folder(path)
    if where:
        r.add("folder", f"a program in {where[0]}", {"serviceFile|contains": where[1]}, 3)
    elif re.fullmatch(r"(%systemroot%|[a-z]:\\windows)\\[^\\]+\.exe", path, re.I):
        r.add("folder", "a program at the root of the Windows folder", {"serviceFile|re": r"^\"?(%systemroot%|[a-z]:\\windows)\\[^\\]+\.exe"}, 2.5)
    r.line(line[m.end() :] if m else "", "serviceFile", name)
    service = str(row.get("serviceName") or "")
    if service and " " not in service and is_public(service, r.names):
        r.add("name", f"the service {service}", {"serviceName|contains": service}, 2)
    elif service:
        r.public("serviceName", service)
    return Shape("service", "a service installed", {"eventId|in": [7045, 4697]}, ["serviceFile"], r.atoms, r.withheld)


def _task(r: _Reader, row: dict[str, Any]) -> Shape | None:
    xml = str(row.get("taskContent") or "")
    if not xml:
        return None
    command = " ".join(re.findall(r"<(?:Command|Arguments)>([^<]*)</(?:Command|Arguments)>", xml, re.I))
    for a, b in (("&quot;", '"'), ("&amp;", "&"), ("&gt;", ">"), ("&lt;", "<"), ("&apos;", "'")):
        command = command.replace(a, b)
    m = re.match(r'\s*("[^"]+"|\S+)', command)
    name = base_name(m.group(1)) if m else ""
    if name and r.public("taskContent", name):
        r.add("program", name, {"taskContent|contains": name.removesuffix(".exe")}, 2.5)
    r.line(command[m.end() :] if m else "", "taskContent", name)
    if m and (where := folder(m.group(1))):
        r.add("folder", f"a program in {where[0]}", {"taskContent|contains": where[1]}, 3)
    if re.search(r"<UserId>(S-1-5-18|SYSTEM|NT AUTHORITY\\SYSTEM)</UserId>", xml, re.I):
        r.add("account", "running as SYSTEM", {"taskContent|re": r"<UserId>(S-1-5-18|SYSTEM|NT AUTHORITY\\SYSTEM)</UserId>"}, 1.5)
    if re.search(r"<Hidden>true</Hidden>", xml, re.I):
        r.add("hidden", "hidden", {"taskContent|contains": "<Hidden>true</Hidden>"}, 1.5)
    return Shape("task", "a scheduled task created", {"eventId|in": [4698, 4702]}, ["taskContent"], r.atoms, r.withheld)


def _registry(r: _Reader, row: dict[str, Any]) -> Shape | None:
    key = str(row.get("targetObject") or "")
    column = "targetObject"
    if not key and row.get("objectName"):
        key, column = f"{row['objectName']}\\{row.get('objectValueName') or ''}", "objectName"
    parts = [p for p in re.split(r"\\", key) if p]
    known = []
    for p in parts:
        if re.fullmatch(r"(hklm|hku|hkcu|hkcr|registry|machine|user|system|software|classes|s-1-.*|\{?[0-9a-f-]{36}\}?)", p, re.I):
            known.append(None)
        else:
            words = [w for w in re.split(r"\s+", p) if w]
            known.append(p if all(is_public(w.strip("()"), r.names) for w in words) else None)
            if known[-1] is None:
                r.public(column, p)
    # the longest run of public parts nearest the end: the setting, whoever's hive it is in
    runs: list[list[str]] = [[]]
    for p in known:
        if p is None:
            runs.append([])
        else:
            runs[-1].append(p)
    runs = [x for x in runs if x]
    if runs and column == "targetObject":
        best = max(reversed(runs), key=len)
        if len(best) >= 2:
            r.add("key", "\\".join(best[-4:]), {"targetObject|contains": "\\" + "\\".join(best[-4:])}, 3)
        if len(best) >= 3:
            r.add("value", "\\".join(best[-2:]), {"targetObject|contains": "\\" + "\\".join(best[-2:])}, 2.5)
    elif runs:
        best = max(reversed(runs), key=len)
        r.add("key", "\\".join(best[-3:]), {"objectName|contains": "\\" + "\\".join(best[-3:])}, 3)
    details = str(row.get("details") or row.get("newValue") or "")
    if details and column == "targetObject":
        if re.fullmatch(r"DWORD \(0x[0-9a-f]+\)", details, re.I):
            r.add("data", f"set to {details}", {"details": details}, 1.5)
        else:
            if where := folder(details):
                r.add("data-folder", f"pointing into {where[0]}", {"details|contains": where[1]}, 2.5)
            r.line(details, "details", None)
    r.program("program", row.get("image"), ("image",), "by {}", 1.5)
    label = f"the registry value {r.atoms[0].label} set" if r.atoms and r.atoms[0].kind == "key" else "a registry value set"
    ids = [4657] if column == "objectName" else [12, 13, 14]
    return Shape("registry", label, {"eventId|in": ids} if len(ids) > 1 else {"eventId": ids[0]}, [column], r.atoms, r.withheld)


def _file(r: _Reader, row: dict[str, Any]) -> Shape | None:
    path = row.get("targetFilename")
    if not path:
        return None
    name = base_name(path)
    ext = re.search(r"\.([a-z0-9]{1,5})$", name)
    if name and r.public("targetFilename", name):
        r.add("file", name, {"targetFilename|endswith": "\\" + name}, 3)
    if ext and ext.group(1) in EXTENSIONS:
        r.add("extension", f"a .{ext.group(1)} file", {"targetFilename|endswith": f".{ext.group(1)}"}, 2)
    if where := folder(path):
        r.add("folder", f"in {where[0]}", {"targetFilename|contains": [m for m in where[1] if "%" not in m]}, 1.2 if where[0] in EVERYDAY else 2.5)
    by = r.program("program", row.get("image"), ("image",), "written by {}", 1 if base_name(row.get("image")) in STARTERS | ADMIN else 3)
    what = name if r.atoms and r.atoms[0].kind == "file" else f"a .{ext.group(1)} file" if ext and ext.group(1) in EXTENSIONS else "a file"
    return Shape("file", f"{what} written" + (f" by {by}" if by else ""), {**SYSMON, "eventId|in": [11, 15]}, ["targetFilename"], r.atoms, r.withheld)


def _network(r: _Reader, row: dict[str, Any]) -> Shape | None:
    by = r.program("program", row.get("image"), ("image",), "from {}", 1 if base_name(row.get("image")) in STARTERS | ADMIN else 3)
    port = row.get("destinationPort")
    if port:
        r.add("port", f"to port {port}", {"destinationPort": int(port)}, 1 if int(port) in (53, 80, 443) else 2)
    if by is None:
        return None
    return Shape("network", f"a connection from {by}", {**SYSMON, "eventId": 3}, ["image"], r.atoms, r.withheld)


def _pipe(r: _Reader, row: dict[str, Any]) -> Shape | None:
    pipe = str(row.get("pipeName") or "")
    stem = re.split(r"[^a-z_]", pipe.strip("\\").lower())[0]
    if len(stem) >= 4 and r.public("pipeName", stem):
        r.add("pipe", f"the pipe {stem}", {"pipeName|contains": "\\" + stem}, 1 if stem in USUAL_PIPES else 3)
    r.program("program", row.get("image"), ("image",), "of {}", 2.5)
    return Shape("pipe", "a named pipe opened", {**SYSMON, "eventId|in": [17, 18]}, ["pipeName"], r.atoms, r.withheld)


def _load(r: _Reader, row: dict[str, Any]) -> Shape | None:
    dll = r.program("library", row.get("imageLoaded"), ("imageLoaded",), "{} loaded", 2.5)
    by = r.program("program", row.get("image"), ("image",), "into {}", 2.5)
    if str(row.get("signed") or "").lower() == "false":
        r.add("signature", "unsigned", {"signed": "false"}, 2)
    return Shape("library", f"{dll or 'a library'} loaded" + (f" by {by}" if by else ""), {**SYSMON, "eventId": 7}, ["imageLoaded"], r.atoms, r.withheld)


def _access(r: _Reader, row: dict[str, Any]) -> Shape | None:
    target = r.program("target", row.get("targetImage"), ("targetImage",), "opening {}", 3)
    source = r.program("program", row.get("sourceImage"), ("sourceImage",), "from {}", 2.5)
    if row.get("grantedAccess"):
        r.add("rights", f"with the rights {row['grantedAccess']}", {"grantedAccess": str(row["grantedAccess"])}, 2)
    eid = int(row["eventId"])
    done = "a thread started in" if eid == 8 else "the memory opened of"
    return Shape(
        "process-access",
        f"{done} {target or 'a process'}" + (f" by {source}" if source else ""),
        {**SYSMON, "eventId": eid},
        ["targetImage"],
        r.atoms,
        r.withheld,
    )


def _wmi(r: _Reader, row: dict[str, Any]) -> Shape | None:
    text = str(row.get("wmiConsumer") or "")
    r.line(text, "wmiConsumer", None)
    return Shape("wmi", "a WMI event consumer registered", {"eventId": row["eventId"], **SYSMON}, ["wmiConsumer"], r.atoms, r.withheld)


def _share(r: _Reader, row: dict[str, Any]) -> Shape | None:
    name = base_name(row.get("relativeTargetName"))
    share = base_name(row.get("shareName"))
    if share in ("admin$", "c$", "ipc$"):
        r.add("share", f"over {share.upper()}", {"shareName|endswith": "\\" + share}, 2)
    if name and name not in ("desktop.ini", "thumbs.db"):
        if r.public("relativeTargetName", name):
            r.add("file", name, {"relativeTargetName|endswith": name}, 3 if "." in name or (share == "ipc$" and name not in USUAL_PIPES) else 1)
        ext = re.search(r"\.([a-z0-9]{1,5})$", name)
        if ext and ext.group(1) in EXTENSIONS:
            r.add("extension", f"a .{ext.group(1)} file", {"relativeTargetName|endswith": f".{ext.group(1)}"}, 2)
    return Shape("share", "a file reached over an administration share", {"eventId": 5145}, ["relativeTargetName"], r.atoms, r.withheld)


# what an audit record of Microsoft 365 or Entra sets, when the parameter alone says what was done
_CLOUD_SKIP = re.compile(
    r"^(id|.*id|.*ids|.*time|.*date|creation.*|user.*|client.*|actor.*|org.*|identity|name|version|workload|.*ip.*|record.*|result.*|.*address|externalaccess|object.*|session.*|app.*access.*|.*token.*|correlation.*)$",
    re.I,
)


def _cloud(r: _Reader, row: dict[str, Any]) -> Shape | None:
    op = str(row.get("operation") or "")
    if not op or not re.fullmatch(r"[\w .\-()/,']{3,90}", op) or r.names.found_in(op):
        return None
    base: Cond = {"operation": op}
    data = row.get("data") if isinstance(row.get("data"), dict) else {}
    for k, v in data.items():
        if not re.fullmatch(r"[A-Z][A-Za-z]{2,40}", k) or _CLOUD_SKIP.match(k) or r.names.names(k) or v in (None, "", [], {}):
            continue
        if str(v).lower() in ("true", "false"):
            if str(v).lower() == "true":
                r.add("setting", f"{k} on", {f"data.{k}|in": ["True", "true"]}, 2.5)
        elif isinstance(v, str):
            r.add("setting", f"{k} given", {f"data.{k}|exists": True}, 2)
            if "@" in v or len(v) > 2:
                r.withheld.append(Withheld(f"data.{k}", v[:200], "unknown"))
    return Shape("cloud", op, base, ["operation"], r.atoms, r.withheld)


_BY_EVENT = {
    1: _process, 4688: _process, 4104: _script, 4103: _script, 800: _script, 7045: _service, 4697: _service, 4698: _task, 4702: _task,
    12: _registry, 13: _registry, 14: _registry, 4657: _registry, 11: _file, 15: _file, 3: _network, 17: _pipe, 18: _pipe, 7: _load,
    8: _access, 10: _access, 19: _wmi, 20: _wmi, 5145: _share,
}  # fmt: skip
_SYSMON_IDS = frozenset({1, 3, 7, 8, 10, 11, 12, 13, 14, 15, 17, 18, 19, 20})


def read(row: dict[str, Any], names: Names) -> Shape | None:
    """What a record says was done; None for a kind of record no rule is made from."""
    r = _Reader(names)
    if row.get("operation") and row.get("eventId") is None:
        return _cloud(r, row)
    eid = row.get("eventId")
    make = _BY_EVENT.get(eid) if isinstance(eid, int) else None
    if make is None or (eid in _SYSMON_IDS and "sysmon" not in f"{row.get('provider') or ''} {row.get('channel') or ''}".lower()):
        return None
    return make(r, row)
