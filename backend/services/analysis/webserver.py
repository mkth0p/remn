"""Which web request led to what the web server did on the host.

A web log says who asked for what and when; the host's own records say what the web server's process
started, wrote and connected to. Neither names the other. This reads the two side by side: for each
thing the web server's process did, the requests that were in progress at that moment, how surely one
of them is the cause, and why; for each script written to the site, the requests that then asked for
it; and what these logs cannot show. Pure functions over plain rows, the same for both stores.

A tie says what it rests on. It is strong only when the request holds what the host recorded (the
command that ran, the file that was written, the address the application's own error names); medium
when it is the only request that could have been the cause; weak when several were in progress, which
is what a busy site gives and no reading of an access log can settle."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote_plus

from services.analysis.lineage import build_lineage, host_key, ip_of

WEB_KINDS = ("iis", "web-access")
# the programs that answer web requests, and those a site hands its requests to
WORKERS = (
    "w3wp.exe",
    "httpd.exe",
    "httpd",
    "apache.exe",
    "apache2",
    "nginx.exe",
    "nginx",
    "php-cgi.exe",
    "php-cgi",
    "php-fpm",
    "php.exe",
    "tomcat.exe",
    "tomcat7.exe",
    "tomcat8.exe",
    "tomcat9.exe",
    "tomcat10.exe",
    "tomcat11.exe",
    "ws_tomcatservice.exe",
    "umworkerprocess.exe",
    "wsusservice.exe",
)
# programs a site's worker starts in the course of its own work, and what each means
ROUTINE = {
    "csc.exe": "ASP.NET compiled a page: the first request to a page that is new or changed does this",
    "vbc.exe": "ASP.NET compiled a page: the first request to a page that is new or changed does this",
    "cvtres.exe": "part of an ASP.NET compilation",
    "conhost.exe": "the console of another program",
    "werfault.exe": "the web server's process crashed",
}
SCRIPT_EXT = (
    "php",
    "php3",
    "php4",
    "php5",
    "php7",
    "phtml",
    "phar",
    "aspx",
    "asp",
    "ashx",
    "asmx",
    "ascx",
    "asa",
    "cer",
    "cshtml",
    "soap",
    "jsp",
    "jspx",
    "jspf",
    "cfm",
)
WEB_ROOT = (
    "\\inetpub\\", "\\wwwroot\\", "\\htdocs\\", "\\webapps\\", "\\httpdocs\\", "\\public_html\\", "\\aspnet_client\\", "\\web server extensions\\", "\\frontend\\httpproxy\\", "\\clientaccess\\",
    "/var/www/", "/htdocs/", "/webapps/", "/public_html/", "/usr/share/nginx/", "/srv/www/",
)  # fmt: skip
STATIC = re.compile(r"\.(css|js|mjs|map|png|jpe?g|gif|ico|svg|webp|avif|woff2?|ttf|eot|otf|mp4|mp3|webm|txt|xml|pdf)$", re.I)
CONTENT_FOLDER = re.compile(
    r"/(uploads?|uploadfiles?|userfiles|attachments?|avatars?|images?|img|pics|photos|css|fonts?|media|temp|tmp|cache|aspnet_client|\.well-known)/", re.I
)
ASPNET_ERRORS = (1309, 1310, 1314, 1315, 1316)

# clocks of two logs of one host agree to a second or two: a log writes when it flushes, in whole seconds
SLACK_MS = 2_000
# how long a request may have run when the log does not say
UNKNOWN_MS = 30_000
MAX_ACTIONS = 1_000
MAX_CANDIDATES = 8
MAX_FILES = 200
MAX_PAGES = 50
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _base(path: Any) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].strip().strip('"').lower()


def is_worker(path: Any) -> bool:
    return _base(path) in WORKERS


def _data(row: dict[str, Any]) -> dict[str, Any]:
    data = row.get("data")
    if isinstance(data, str):
        try:
            data = row["data"] = json.loads(data)
        except ValueError:
            data = row["data"] = {}
    return data if isinstance(data, dict) else {}


def _num(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None


def _ref(row: dict[str, Any]) -> str:
    return f"event:{row.get('id')}"


def is_request(row: dict[str, Any]) -> bool:
    return row.get("artifactType") in WEB_KINDS and row.get("ts") is not None


# --- requests -------------------------------------------------------------------------------
def span_of(row: dict[str, Any]) -> tuple[int, int, bool]:
    """When a request was being answered, and whether the log says how long that took.

    IIS and nginx write the time it ended, Apache the time it came, all in whole seconds. IIS counts
    in time-taken the time the client took to receive the answer, so the start is right and the end
    may be later than the work."""
    ts = int(row["ts"])
    data = _data(row)
    duration = _num(data.get("durationMs"))
    known = duration is not None and duration >= 0
    length = duration if known and duration is not None else UNKNOWN_MS
    when = data.get("timeIs")
    if when == "end":
        return ts - length, ts + 999, known
    if when == "start":
        return ts, ts + 999 + length, known
    return ts - length, ts + 999 + length, False


def _path(row: dict[str, Any]) -> str:
    return str(_data(row).get("decodedUrl") or row.get("url") or "").partition("?")[0]


def _parameters(row: dict[str, Any]) -> list[str]:
    """The values a request carries in its address, decoded, with those that are base64 read as well."""
    decoded = str(_data(row).get("decodedUrl") or "")
    raw = str(row.get("query") or "")
    out = {unquote_plus(part.partition("=")[2] or part) for part in raw.split("&")[:100]}
    if "?" in decoded:
        out |= {part.partition("=")[2] or part for part in decoded.partition("?")[2].split("&")[:100]}
    for value in list(out):
        text = value.strip().replace(" ", "+")
        if 8 <= len(text) <= 8_192 and re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", text):
            try:
                plain = base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4))
                for encoding in ("utf-8", "utf-16-le"):
                    try:
                        read = plain.decode(encoding)
                    except UnicodeDecodeError:
                        continue
                    if read.isascii() and read.isprintable():
                        out.add(read)
            except (binascii.Error, ValueError):
                continue
    return [v for v in out if v.strip()]


def _squash(text: Any) -> str:
    return re.sub(r"[\s\"'^]+", " ", str(text or "").lower()).strip()


def _arguments(command: Any) -> str:
    """A command line without the program it starts with."""
    text = str(command or "").strip()
    rest = text[1:].partition('"')[2] if text.startswith('"') else text.partition(" ")[2]
    return _squash(rest)


def holds_command(row: dict[str, Any], processes: Iterable[dict[str, Any]]) -> str | None:
    """The text a request carries that the host recorded as a command, if it does."""
    values = [(v, _squash(v)) for v in _parameters(row)]
    whole = _squash(_data(row).get("decodedUrl"))
    for process in processes:
        arguments, program = _arguments(process.get("commandLine")), _base(process.get("image")).removesuffix(".exe")
        for value, plain in values:
            if len(plain) >= 6 and plain in arguments:
                return value
            words = plain.split(" ")
            if program not in ("cmd", "powershell", "pwsh", "sh", "bash") and len(program) >= 2 and _base(words[0]).removesuffix(".exe") == program:
                rest = " ".join(words[1:])
                if not rest or rest in arguments:
                    return value
        # code in the address itself (NemesIIS): the command stands inside it, past cmd's /c
        tail = arguments.partition("/c ")[2] or arguments
        if len(tail) >= 8 and tail in whole:
            return tail
    return None


# --- the build ------------------------------------------------------------------------------
def build(
    events: Iterable[dict[str, Any]],
    findings: Iterable[dict[str, Any]] | None = None,
    stats: dict[str, Any] | None = None,
    settings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """events: the host's records of what the web server's process did and the requests around them.
    stats: what the selection counted over every request of the case (page_stats)."""
    rows = [r for r in events if isinstance(r, dict)]
    stats = stats or {}
    requests = sorted((r for r in rows if is_request(r)), key=lambda r: (int(r["ts"]), int(r.get("id") or 0)))
    host_rows = [r for r in rows if r.get("artifactType") not in WEB_KINDS]
    flagged = _flags(findings or [])
    sites = _pair_hosts(requests, host_rows, stats)
    actions = _actions(host_rows, flagged)
    files = _files(host_rows, actions, flagged)
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in requests:
        by_host[sites["of"](r)].append(r)
    for host, rs in by_host.items():
        _tie(host, rs, [a for a in actions if a["host"] == host], [f for f in files if f["host"] == host], flagged, stats)
        _ask(rs, [f for f in files if f["host"] == host])
    for a in actions:
        a["requests"] = a.get("requests") or []
        a["verdict"], a["confidence"] = _verdict(a, _coverage(a["host"], sites))
    actions.sort(key=_action_order)
    files.sort(key=lambda f: (-(f["asked"] > 0), -int(f["byServer"]), f["ts"] or 0))
    pages = _pages(stats, sites, files)
    return {
        "actions": actions[:MAX_ACTIONS],
        "files": files[:MAX_FILES],
        "pages": pages,
        "hosts": _hosts(actions, sites),
        "limits": _limits(actions, requests, host_rows, stats, sites),
        "stats": {
            "requests": int(stats.get("requests") or len(requests)),
            "requestsRead": len(requests),
            "actions": len(actions),
            "tied": sum(1 for a in actions if a["requests"]),
            "strong": sum(1 for a in actions if a["confidence"] == "strong"),
            "filesFound": len(files),
            "truncated": sorted(
                set(stats.get("truncated") or []) | ({"actions"} if len(actions) > MAX_ACTIONS else set()) | ({"files"} if len(files) > MAX_FILES else set())
            ),
        },
    }


def _action_order(a: dict[str, Any]) -> tuple[int, int, int]:
    """What an investigator reads first: what is flagged or tied by its content, then the rest, the routine last."""
    worst = max((_RANK.get(f["severity"], 0) for f in a["findings"]), default=0)
    return (int(a["routine"] is not None), -max(worst, 3 if a["confidence"] == "strong" else 0), a["ts"])


def _flags(findings: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in findings:
        if f.get("status") == "false_positive" or f.get("source") not in (None, "events"):
            continue
        said = {"ruleId": f.get("ruleId"), "title": f.get("title"), "severity": f.get("severity") or "info"}
        for ref in f.get("refs") or []:
            out[f"event:{ref}"].append(said)
    return out


def _worst(flags: list[dict[str, Any]]) -> int:
    return max((_RANK.get(f["severity"], 0) for f in flags), default=-1)


def _pair_hosts(requests: list[dict[str, Any]], host_rows: list[dict[str, Any]], stats: dict[str, Any]) -> dict[str, Any]:
    """Which host each request was answered on. A log carries no host name unless IIS was told to log
    it or the package names the host; then the server's address in the log, or the case holding one
    web server's records only, says it."""
    active = {host_key(r.get("computer")) for r in host_rows if r.get("computer") and _by_worker(r)} - {""}
    known = {host_key(r.get("computer")) for r in host_rows if r.get("computer")} - {""}
    addresses: dict[str, str] = {}
    for r in host_rows:
        if r.get("eventId") == 3 and r.get("computer"):
            own = r.get("sourceIp") if str(r.get("initiated")).lower() != "false" else r.get("destinationIp")
            if ip := ip_of(own):
                addresses[ip] = host_key(r["computer"])
    notes: dict[str, str] = {}

    def of(row: dict[str, Any]) -> str:
        if named := host_key(row.get("computer")):
            return named
        address = ip_of(row.get("destinationIp"))
        if address in addresses:
            host = addresses[address]
            notes[host] = f"the log names no host; its server address, {address}, is one {host}'s own connections come from"
            return host
        only = active or known
        if len(only) == 1:
            host = next(iter(only))
            notes[host] = f"the log names no host; it is read as {host}'s, the only host in the case with records of a web server's process"
            return host
        return ""

    logs: dict[str, dict[str, Any]] = {}
    for h in stats.get("hosts") or []:
        host = of({"computer": h.get("host"), "destinationIp": h.get("address")})
        _join_log(logs.setdefault(host, {"host": host}), h)
    return {"of": of, "notes": notes, "active": active, "logs": logs}


def _join_log(o: dict[str, Any], h: dict[str, Any]) -> None:
    """One host's logs counted together: its several addresses, and its own requests to itself."""
    for k in ("requests", "posts", "timed", "agents", "referers", "forwarded"):
        o[k] = int(o.get(k) or 0) + int(h.get(k) or 0)
    # the same client may have used two of its addresses: the most any of them saw is what is certain
    o["clients"] = max(int(o.get("clients") or 0), int(h.get("clients") or 0))
    for k, pick in (("first", min), ("last", max)):
        if h.get(k) is not None:
            o[k] = h[k] if o.get(k) is None else pick(o[k], h[k])
    o["iis"], o["access"] = bool(o.get("iis") or h.get("iis")), bool(o.get("access") or h.get("access"))
    o["hours"] = sorted({*o.get("hours", ()), *(int(x) for x in h.get("hours") or ())})


def _by_worker(row: dict[str, Any]) -> bool:
    if row.get("eventId") in (1, 4688):
        return is_worker(row.get("parentImage") or row.get("parentProcessName"))
    return is_worker(row.get("image") or row.get("processName"))


def _action(row: dict[str, Any], kind: str, title: str, detail: str, flagged: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return {
        "id": _ref(row),
        "refs": [_ref(row)],
        "ts": int(row["ts"]),
        "host": host_key(row.get("computer")),
        "kind": kind,
        "title": title[:300],
        "detail": detail[:2_000],
        "findings": list(flagged.get(_ref(row), [])),
        "routine": None,
        "then": [],
    }


def _actions(host_rows: list[dict[str, Any]], flagged: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """What each web server process did: the programs it started with what those started, the files it
    wrote, the connections and lookups it made, the errors the application logged."""
    lineage = build_lineage(host_rows)
    by_ref = {_ref(r): r for r in host_rows}
    out: list[dict[str, Any]] = []
    root_of: dict[str, dict[str, Any]] = {}
    for p in sorted(lineage.processes.values(), key=lambda p: p["ts"]):
        if not is_worker(p.get("parentImage")) or is_worker(p.get("image")) or not p["ts"]:
            continue
        row = by_ref.get(p["refs"][0]) or {}
        a = _action(
            {**row, "id": row.get("id"), "ts": p["ts"], "computer": p["host"]},
            "process",
            f"{_base(p['parentImage'])} started {_base(p['image'])}",
            str(p.get("commandLine") or p.get("image") or ""),
            flagged,
        )
        a["host"], a["refs"] = host_key(row.get("computer")) or p["host"], list(p["refs"])
        a["findings"] = _merge(flagged, p["refs"])
        a["user"] = p.get("user")
        pool = re.search(r'-ap "([^"]{1,200})"', str(p.get("parentCommandLine") or ""))
        a["pool"] = pool.group(1) if pool else None
        a["routine"] = ROUTINE.get(_base(p["image"]))
        a["processes"] = [{"image": p.get("image"), "commandLine": p.get("commandLine")}]
        root_of[p["id"]] = a
        stack, seen = list(p["children"]), {p["id"]}
        while stack and len(a["then"]) < 200:
            child = lineage.processes.get(stack.pop(0))
            if not child or child["id"] in seen:
                continue
            seen.add(child["id"])
            root_of.setdefault(child["id"], a)
            a["then"].append(
                {
                    "ref": child["refs"][0],
                    "ts": child["ts"],
                    "kind": "process",
                    "title": f"{_base(child['parentImage'])} started {_base(child['image'])}",
                    "detail": str(child.get("commandLine") or child.get("image") or "")[:2_000],
                    "findings": _merge(flagged, child["refs"]),
                }
            )
            a["processes"].append({"image": child.get("image"), "commandLine": child.get("commandLine")})
            stack.extend(child["children"])
        out.append(a)
    connections: dict[tuple[str, str, str], dict[str, Any]] = {}
    for r in sorted((r for r in host_rows if r.get("ts") is not None), key=lambda r: int(r["ts"])):
        said = _deed(r)
        if not said:
            continue
        kind, title, detail = said
        owner = lineage.process_of_guid(r.get("processGuid"))
        root = root_of.get(owner["id"]) if owner else None
        if root is not None:
            # done by a program the web server started: part of what that request led to
            root["then"].append(
                {"ref": _ref(r), "ts": int(r["ts"]), "kind": kind, "title": title, "detail": detail[:2_000], "findings": _merge(flagged, [_ref(r)])}
            )
            continue
        if kind != "error" and not is_worker(r.get("image") or r.get("processName")):
            continue
        key = (host_key(r.get("computer")), kind, detail)
        if kind in ("connection", "lookup") and key in connections:
            connections[key]["refs"].append(_ref(r))
            connections[key]["repeats"] = connections[key].get("repeats", 0) + 1
            continue
        a = _action(r, kind, title, detail, flagged)
        if kind in ("connection", "lookup"):
            connections[key] = a
        if kind == "connection" and _to_itself(r):
            a["routine"] = "a connection to the server itself, as applications on one server make to each other"
        if kind == "file" and (temporary := "\\temporary asp.net files\\" in detail.lower()):
            a["routine"] = "ASP.NET keeps what it compiled here" if temporary else None
        out.append(a)
    for a in out:
        a["then"].sort(key=lambda t: t["ts"])
        a["findings"] = _unique([*a["findings"], *(f for t in a["then"] for f in t["findings"])])
    return out


def _to_itself(r: dict[str, Any]) -> bool:
    try:
        there = ipaddress.ip_address(ip_of(r.get("destinationIp")))
    except ValueError:
        return False
    return there.is_loopback or there.is_link_local or str(there) == ip_of(r.get("sourceIp"))


def _merge(flagged: dict[str, list[dict[str, Any]]], refs: Iterable[str]) -> list[dict[str, Any]]:
    return _unique([f for ref in refs for f in flagged.get(ref, [])])


def _unique(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[Any, dict[str, Any]] = {}
    for f in findings:
        seen.setdefault(f["ruleId"], f)
    return sorted(seen.values(), key=lambda f: -_RANK.get(f["severity"], 0))


def _deed(r: dict[str, Any]) -> tuple[str, str, str] | None:
    """What a record that is not a process creation says a process did."""
    who = _base(r.get("image") or r.get("processName"))
    eid = r.get("eventId")
    provider = str(r.get("provider") or "").lower()
    if eid == 11 and r.get("targetFilename"):
        return "file", f"{who} wrote {_base(r['targetFilename'])}", str(r["targetFilename"])
    if (
        eid == 4663
        and r.get("objectName")
        and re.search(r"writedata|%%4417|appenddata|%%4418|delete|%%1537", str(r.get("accessMask") or _data(r).get("AccessList") or ""), re.I)
    ):
        return "file", f"{who} wrote to {_base(r['objectName'])}", str(r["objectName"])
    if eid == 3 and "sysmon" in provider and str(r.get("initiated")).lower() != "false":
        ip = ip_of(r.get("destinationIp"))
        if not ip:
            return None
        name = f" ({r['destinationHostname']})" if r.get("destinationHostname") else ""
        return "connection", f"{who} connected to {ip}:{r.get('destinationPort')}", f"{ip}:{r.get('destinationPort')}{name}"
    if eid == 22 and "sysmon" in provider and r.get("query"):
        return "lookup", f"{who} looked up {r['query']}", str(r["query"])
    if eid in ASPNET_ERRORS and "asp.net" in provider:
        text = " ".join(str(v) for v in (r.get("message"), *_data(r).values()) if v)
        address = re.search(r"https?://[^\s\"<>|]{1,2000}", text)
        return "error", "ASP.NET logged an error in the application", (address.group(0) if address else text)
    return None


# --- tying ----------------------------------------------------------------------------------
def _tie(
    host: str,
    requests: list[dict[str, Any]],
    actions: list[dict[str, Any]],
    files: list[dict[str, Any]],
    flagged: dict[str, list[dict[str, Any]]],
    stats: dict[str, Any],
) -> None:
    if not actions:
        return
    spans = [(*span_of(r), r) for r in requests]
    spans.sort(key=lambda s: s[0])
    starts = [s[0] for s in spans]
    longest = max((s[1] - s[0] for s in spans), default=0)
    few = {str(p.get("page")): int(p.get("clients") or 0) for p in stats.get("pages") or []}
    for a in actions:
        # a request that began before the action and had not ended: the longest one bounds how far back to look
        lo = bisect_left(starts, a["ts"] - SLACK_MS - longest)
        hi = bisect_right(starts, a["ts"] + SLACK_MS)
        ranked = []
        for start, end, known, r in spans[lo:hi]:
            if end + SLACK_MS < a["ts"]:
                continue
            ranked.append(_candidate(a, r, start, end, known, files, flagged, few))
        ranked.sort(key=lambda c: (-c["score"], abs(c["ts"] - a["ts"]), c["id"]))
        a["inProgress"] = len(ranked)
        a["requests"] = _settle(ranked)


def _candidate(a, r, start, end, known, files, flagged, few) -> dict[str, Any]:
    data, path = _data(r), _path(r)
    why: list[str] = []
    score, content = 0, False
    # a request for the very file being written reads it, it did not write it; WebDAV's own methods do
    reads = a["kind"] == "file" and _same_file(a["detail"], path)[0] and str(r.get("operation") or "").upper() not in ("PUT", "MOVE", "COPY")
    if reads:
        score -= 60
        why.append("it asked for the file itself, which had to be written before it could answer")
    if a["kind"] == "process" and (held := holds_command(r, a["processes"])):
        content = True
        score += 100
        why.append(f"the request carries the command that ran: {held[:200]}")
    if a["kind"] == "file" and not reads:
        name = _base(a["detail"])
        if len(name) >= 5 and name in str(data.get("decodedUrl") or "").lower():
            content = True
            score += 100
            why.append(f"the request names the file that was written: {name}")
    if a["kind"] in ("connection", "lookup"):
        target = re.sub(r":\d+( .*)?$", "", a["detail"]).lower()
        carried = " ".join(str(data.get(k) or "") for k in ("decodedUrl", "userAgent", "referer")).lower()
        if len(target) >= 7 and target in carried:
            content = True
            score += 100
            why.append(f"the request names what the server then reached: {target}")
    if a["kind"] == "error" and (address := re.match(r"https?://[^/]+(/[^?\s]*)", a["detail"])) and len(path) > 1 and address.group(1).lower() == path.lower():
        content = True
        score += 100
        why.append("the application's error names this address")
    planted = next((f for f in files if f["ts"] and f["ts"] <= a["ts"] + SLACK_MS and _same_file(f["path"], path)[0]), None)
    if planted and not reads:
        score += 50
        why.append(f"it asked for {_base(planted['path'])}, a script written to the site {'by the web server itself' if planted['byServer'] else 'earlier'}")
    flags = flagged.get(_ref(r), [])
    if (worst := _worst(flags)) >= 1:
        score += {1: 10, 2: 25}.get(worst, 40)
        why.append(f"flagged: {max(flags, key=lambda f: _RANK.get(f['severity'], 0))['title']}")
    static = bool(STATIC.search(path))
    if static and not flags:
        score -= 30
        why.append("a static file, which runs no code")
    elif data.get("script"):
        score += 15
    if str(r.get("operation") or "").upper() in ("POST", "PUT"):
        score += 10
        why.append("it sent a body, which the log does not keep")
    if 0 < few.get(str(data.get("script") or path.lower()), 0) <= 2:
        score += 10
        why.append("few addresses ever asked for this page")
    if start <= a["ts"] <= end:
        score += 5
        why.append("it was being answered at that moment" if known else "it may have been in progress: the log does not say how long requests took")
    else:
        why.append("it was within two seconds of it, as the clocks of the two logs allow")
    return {
        "id": _ref(r),
        "ts": int(r["ts"]),
        "start": start,
        "end": end,
        "durationKnown": known,
        "method": r.get("operation"),
        "url": str(r.get("url") or "")[:2_000],
        "decodedUrl": str(data.get("decodedUrl") or "")[:2_000],
        "status": r.get("status"),
        "client": r.get("ipAddress"),
        "forwardedFor": data.get("forwardedFor"),
        "userAgent": str(data.get("userAgent") or "")[:300] or None,
        "findings": flags,
        "content": content,
        "planted": bool(planted) and not reads,
        "static": (static and not flags) or reads,
        "score": score,
        "why": why,
    }


def _settle(ranked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """How surely each candidate is the cause, given the others."""
    if not ranked:
        return []
    live = [c for c in ranked if not c["static"]]
    marked = [c for c in live if c["planted"] or _worst(c["findings"]) >= 2]
    content = [c for c in ranked if c["content"]]
    for c in ranked:
        if c["content"]:
            c["confidence"] = "strong"
        elif content:
            c["confidence"] = "weak"
        elif len(live) == 1 and c is live[0] and c["durationKnown"]:
            c["confidence"] = "medium"
            c["why"].append("no other request that runs code was in progress")
        elif len(marked) == 1 and c is marked[0]:
            c["confidence"] = "medium"
            c["why"].append("the only suspicious one of the requests in progress")
        else:
            c["confidence"] = "weak"
    return ranked[:MAX_CANDIDATES]


def _coverage(host: str, sites: dict[str, Any]) -> tuple[int | None, int | None]:
    log = sites["logs"].get(host) or {}
    return log.get("first"), log.get("last")


def _verdict(a: dict[str, Any], covered: tuple[int | None, int | None]) -> tuple[str, str]:
    top = a["requests"][0] if a["requests"] else None
    others = a.get("inProgress", 0) - 1
    if top is None:
        first, last = covered
        if first is None:
            return "No web log in the case covers this host, so the request behind this is not known.", "none"
        if last is not None and not first <= a["ts"] <= last + UNKNOWN_MS:
            return "The web log does not reach this moment, so the request behind this is not in the evidence.", "none"
        return (
            "No logged request was in progress. The server may have done this by itself (an application starting, a timer), the request may never have ended "
            "(a request still open when the process stopped is not logged), or its line was removed.",
            "none",
        )
    who = f"{top['method'] or '?'} {top['url'][:200] or '/'} from {top['client'] or 'an unknown address'}"
    if top["confidence"] == "strong":
        same = sum(1 for c in a["requests"] if c["confidence"] == "strong")
        return f"{who} led to this: {top['why'][0]}." + (f" {same} requests carry the same text." if same > 1 else ""), "strong"
    if top["confidence"] == "medium":
        return f"{who} is the likely cause: {top['why'][-1]}.", "medium"
    return (
        f"{others + 1} request(s) were in progress and the logs do not say which led to this. The first listed is the most suspicious, not a finding.",
        "weak",
    )


# --- scripts written to the site ---------------------------------------------------------------
def _script_path(path: Any) -> bool:
    return "." in _base(path) and _base(path).rsplit(".", 1)[1] in SCRIPT_EXT


def _in_site(path: Any) -> bool:
    low = str(path or "").lower()
    return any(root in low for root in WEB_ROOT) and "\\temporary asp.net files\\" not in low


def _files(host_rows: list[dict[str, Any]], actions: list[dict[str, Any]], flagged: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The scripts the records show being written where a site serves them from."""
    from_server = {ref for a in actions for ref in (*a["refs"], *(t["ref"] for t in a["then"]))}
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r in sorted((r for r in host_rows if r.get("ts") is not None), key=lambda r: int(r["ts"])):
        kind = r.get("artifactType")
        if r.get("eventId") == 11:
            who = _base(r.get("image"))
            path = r.get("targetFilename")
            # the kernel writes what comes in through a file share
            how = "written by the System process, as a file copied in through a share is (Sysmon 11)" if who == "system" else f"{who} wrote it (Sysmon 11)"
        elif r.get("eventId") == 4663 and _deed(r):
            path, how = r.get("objectName"), f"{_base(r.get('processName'))} wrote to it (4663)"
        elif kind == "usn" and re.search(r"create|renamenew", str(r.get("operation") or ""), re.I):
            path, how = r.get("path"), "created or renamed on the volume (USN journal)"
        elif kind == "mft" and "created" in str(r.get("description") or "").lower():
            path, how = r.get("path"), "created on the volume ($MFT)"
        else:
            continue
        by_server = _ref(r) in from_server
        if not _script_path(path) or not (_in_site(path) or by_server):
            continue
        key = (host_key(r.get("computer")), str(path).lower())
        if key in out:
            out[key]["refs"].append(_ref(r))
            out[key]["byServer"] |= by_server
            continue
        out[key] = {
            "path": str(path)[:1_000],
            "host": key[0],
            "ts": int(r["ts"]),
            "how": how,
            "byServer": by_server,
            "refs": [_ref(r)],
            "findings": list(flagged.get(_ref(r), [])),
            "asked": 0,
            "answered": 0,
            "clients": [],
            "first": None,
            "last": None,
            "missingBefore": 0,
            "requestRefs": [],
            "tie": None,
        }
    return list(out.values())


def _same_file(file_path: str, url_path: str) -> tuple[bool, bool]:
    """Whether an address can be a file's, and whether its whole path is the end of the file's: a
    virtual folder can be anywhere on the disk, so a name alone is a weaker match."""
    file, url = file_path.lower().replace("\\", "/"), url_path.lower().rstrip("/")
    name = file.rsplit("/", 1)[-1]
    if not url or not (url.endswith("/" + name) or f"/{name}/" in url):
        return False, False
    at = url.find("/" + name)
    asked = url[: at + 1 + len(name)]
    return True, file.endswith(asked)


def _ask(requests: list[dict[str, Any]], files: list[dict[str, Any]]) -> None:
    """The requests for each script written to the site, before and after it was."""
    names: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for f in files:
        names[_base(f["path"])].append(f)
    if not names:
        return
    for r in requests:
        path = _path(r)
        script = str(_data(r).get("script") or path).lower()
        for f in names.get(script.rsplit("/", 1)[-1], ()):
            same, whole = _same_file(f["path"], path)
            if not same:
                continue
            _, end, _ = span_of(r)
            status = str(r.get("status") or "")
            if end + SLACK_MS < f["ts"]:
                f["missingBefore"] += status == "404"
                continue
            f["asked"] += 1
            f["answered"] += status[:1] in ("2", "5")
            f["tie"] = "path" if whole or f["tie"] == "path" else "name"
            if r.get("ipAddress") and r["ipAddress"] not in f["clients"] and len(f["clients"]) < 50:
                f["clients"].append(r["ipAddress"])
            f["first"] = f["first"] if f["first"] is not None else int(r["ts"])
            f["last"] = int(r["ts"])
            if len(f["requestRefs"]) < 500:
                f["requestRefs"].append(_ref(r))


# --- pages only a few asked for ------------------------------------------------------------------
def _pages(stats: dict[str, Any], sites: dict[str, Any], files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Scripts used the way a web shell is: by one or two addresses, with bodies, reached from no
    other page, there from one day on. Each reason is said; none is proof."""
    out = []
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for p in stats.get("pages") or []:
        host = sites["of"]({"computer": p.get("host"), "destinationIp": p.get("address")})
        o = merged.setdefault((host, str(p.get("page") or "")), {"page": p.get("page"), "host": host, "sample": p.get("sample"), "firstId": p.get("firstId")})
        # the clients of its addresses added up: more than there were at most, so "only one" stays true
        for k in ("hits", "ok", "clients", "posts", "referers"):
            o[k] = int(o.get(k) or 0) + int(p.get(k) or 0)
        for k, pick in (("first", min), ("last", max), ("missing", min), ("okFirst", min)):
            if p.get(k) is not None:
                o[k] = p[k] if o.get(k) is None else pick(o[k], p[k])
    for (host, _page), p in merged.items():
        site = sites["logs"].get(host) or {}
        script, hits, ok, clients = str(p.get("page") or ""), int(p.get("hits") or 0), int(p.get("ok") or 0), int(p.get("clients") or 0)
        if not script or not ok or not hits:
            continue
        reasons, score = [], 0
        first, last = site.get("first"), site.get("last")
        if clients <= 2 and int(site.get("clients") or 0) >= 10:
            score += 2
            reasons.append(f"{clients} of the site's {int(site['clients']):,} client addresses asked for it")
        if hits >= 3 and int(p.get("posts") or 0) * 2 > hits:
            score += 1
            reasons.append(f"{int(p['posts']):,} of its {hits:,} requests sent a body")
        if site.get("referers") and not p.get("referers"):
            score += 1
            reasons.append("no request came from another page")
        if first is not None and last is not None and last - first > 3 * 86_400_000 and int(p["first"]) - first > (last - first) // 4:
            score += 1
            reasons.append("nobody asked for it in the first quarter of the log")
        if p.get("missing") and p.get("okFirst") and int(p["missing"]) < int(p["okFirst"]):
            score += 2
            reasons.append("it answered 404 before it answered with a page")
        if CONTENT_FOLDER.search(script):
            score += 2
            reasons.append("it is in a folder for uploads or static files")
        if any(_same_file(f["path"], script)[0] for f in files):
            score += 3
            reasons.append("the host's records show a script of that name being written")
        if score < 4:
            continue
        out.append({**p, "score": score, "reasons": reasons})
    out.sort(key=lambda p: (-p["score"], -int(p.get("last") or 0)))
    return out[:MAX_PAGES]


# --- what the logs cannot show ---------------------------------------------------------------------
def _hosts(actions: list[dict[str, Any]], sites: dict[str, Any]) -> list[dict[str, Any]]:
    done: dict[str, int] = defaultdict(int)
    for a in actions:
        done[a["host"]] += 1
    out = {
        host: {
            "host": host,
            "requests": h["requests"],
            "clients": h["clients"],
            "first": h.get("first"),
            "last": h.get("last"),
            "actions": done.pop(host, 0),
            "basis": sites["notes"].get(host),
        }
        for host, h in sites["logs"].items()
    }
    for host, n in done.items():
        out[host] = {"host": host, "requests": 0, "clients": 0, "first": None, "last": None, "actions": n, "basis": None}
    return sorted(out.values(), key=lambda o: (-o["requests"], o["host"]))


def silences(hours: Iterable[Any]) -> list[tuple[int, int]]:
    """The runs of hours without a request in a log that otherwise has one in nearly every hour: a log
    removed, logging turned off, or a server that was down. hours: hour numbers since the epoch."""
    seen = sorted({int(h) for h in hours})
    if len(seen) < 48 or len(seen) < 0.9 * (seen[-1] - seen[0] + 1):
        return []
    return [(a + 1, b) for a, b in zip(seen, seen[1:]) if b - a > 2]


def _limits(
    actions: list[dict[str, Any]], requests: list[dict[str, Any]], host_rows: list[dict[str, Any]], stats: dict[str, Any], sites: dict[str, Any]
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def say(kind: str, text: str, host: str = "") -> None:
        out.append({"kind": kind, "text": text, "host": host})

    total = int(stats.get("requests") or 0)
    if total:
        posts = int(stats.get("posts") or 0)
        say(
            "body",
            f"A web log keeps no request body and no answer. {posts:,} of the {total:,} requests sent a body, and what was in them is not in this evidence; nor is what the server gave back, only its status and, when logged, its size.",
        )
        say(
            "status",
            "A status of 200 says the server answered, not that an attack worked; a 404 or a 500 does not say that it failed. What the host recorded decides.",
        )
    for host, h in sites["logs"].items():
        n = int(h.get("requests") or 0)
        name = host or "the web log"
        if n and int(h.get("timed") or 0) * 2 < n:
            say(
                "duration",
                f"The log of {name} does not say how long requests took, so any request within {UNKNOWN_MS // 1000} seconds may have been in progress and ties by time are loose.",
                host,
            )
        if n >= 100 and int(h.get("clients") or 0) <= 2:
            passed = (
                " The log holds the address the proxy passed on (forwardedFor), which a client can forge."
                if h.get("forwarded")
                else " A proxy keeps the real client addresses in its own log."
            )
            say(
                "proxy",
                f"{n:,} requests on {name} come from {h['clients']} address(es): either a proxy or load balancer stands in front, and the client shown is that machine, or one program uses the site.{passed}",
                host,
            )
        if n and not h.get("agents"):
            say("agent", f"The log of {name} does not record user agents.", host)
        for start, end in silences(h.get("hours") or [])[:10]:
            say(
                "silence",
                f"The log of {name} has no request for {end - start} hours from {_utc(start * 3_600_000)}, while it has some in nearly every other hour: the server was down, logging was off, or lines are missing.",
                host,
            )
        if host and host not in sites["active"]:
            seen = any(host_key(r.get("computer")) == host and r.get("eventId") in (1, 4688) for r in host_rows)
            if seen:
                say(
                    "quiet",
                    f"The records read for {host} show no program, file or connection of a web server's process. Memory-only code inside that process leaves none.",
                    host,
                )
            else:
                say(
                    "host",
                    f"The case holds no process creation records (Sysmon 1 or Security 4688) of {host}, so what the web server did there is not in the evidence.",
                    host,
                )
        elif not host:
            say(
                "unpaired",
                "A web log names no host and the case holds several or none it could belong to, so its requests are tied to nothing on a host. Put the log in a package whose collection-manifest.json names the host.",
            )
        elif sites["notes"].get(host):
            say("paired", sites["notes"][host][0].upper() + sites["notes"][host][1:] + ".", host)
    if any(r.get("artifactType") == "web-access" for r in requests) or any(h.get("access") for h in sites["logs"].values()):
        say(
            "linux",
            "What a web server on Linux started or wrote is not read: REMN reads no auditd or Sysmon for Linux log. A request there is shown without what it led to.",
        )
    if any(h.get("iis") for h in sites["logs"].values()):
        say(
            "httperr",
            "Requests that http.sys refused, or whose application pool died, are in the HTTPERR logs and not in the site's log; REMN does not read those.",
        )
    outside = sum(1 for a in actions if a["confidence"] == "none")
    if outside:
        say("unexplained", f"{outside} action(s) of a web server's process have no request in progress in the logs read.")
    if any(a["kind"] == "process" for a in actions) and not any(r.get("eventId") == 11 for r in host_rows):
        say(
            "files",
            "No file creation records (Sysmon 11) were read, so a script written to the site shows only through the volume's own records ($MFT, USN journal), if collected.",
        )
    for name in stats.get("truncated") or []:
        say("cut", f"More {name} than one build reads: those left out are not on this page, and an absence here proves nothing.")
    return out


def _utc(ms: int) -> str:
    from datetime import UTC, datetime

    return datetime.fromtimestamp(ms / 1000, UTC).strftime("%Y-%m-%d %H:%M UTC")


# --- a server case -----------------------------------------------------------------------------------
HOST_CAP = 20_000
REQUEST_CAP = 50_000
PAGE_CAP = 20_000
# how far after a web server's action the programs it started are followed
FOLLOW_MS = 10 * 60_000
_LEAF = "lower(regexp_extract(coalesce({col}, ''), '[^\\\\/]*$'))"


def _j(name: str) -> str:
    return f'json_extract_string("data", \'$."{name}"\')'


def _quoted(values: Iterable[str]) -> str:
    return ", ".join("'" + v.replace("'", "''") + "'" for v in values)


_WEB_SQL = f'"artifactType" IN ({_quoted(WEB_KINDS)}) AND ts IS NOT NULL'


def store_stats(cur: Any) -> dict[str, Any]:
    """What a build needs to know of every request of the case, counted by SQL: each log's span,
    clients and hours, and each script's use."""

    def rows(sql: str) -> list[dict[str, Any]]:
        cur.execute(sql)
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur.fetchall()]

    status = "try_cast(status AS INTEGER)"
    answered = f"({status} BETWEEN 200 AND 299 OR {status} = 500)"
    body = "upper(coalesce(operation, '')) IN ('POST', 'PUT')"
    # approx_count_distinct would do for a count of thousands, but a page asked for by two addresses must say two
    hosts = rows(
        f"""SELECT lower(computer) AS host, CASE WHEN computer IS NULL AND "destinationIp" NOT IN ('::1', '127.0.0.1') THEN "destinationIp" END AS address, count(*) AS requests, min(ts) AS "first", max(ts) AS "last",
            count(DISTINCT "ipAddress") AS clients, count(*) FILTER ({body}) AS posts, count({_j("durationMs")}) AS timed, count({_j("userAgent")}) AS agents,
            count({_j("referer")}) AS referers, count({_j("forwardedFor")}) AS forwarded, bool_or("artifactType" = 'iis') AS iis, bool_or("artifactType" = 'web-access') AS access,
            list(DISTINCT ts // 3600000) AS hours
            FROM events WHERE {_WEB_SQL} GROUP BY 1, 2 ORDER BY requests DESC LIMIT 200"""
    )
    pages = rows(
        f"""SELECT lower(computer) AS host, CASE WHEN computer IS NULL AND "destinationIp" NOT IN ('::1', '127.0.0.1') THEN "destinationIp" END AS address, {_j("script")} AS page, count(*) AS hits, count(*) FILTER ({answered}) AS ok,
            count(DISTINCT "ipAddress") AS clients, count(*) FILTER ({body}) AS posts, count({_j("referer")}) AS referers, min(ts) AS "first", max(ts) AS "last",
            min(ts) FILTER ({status} = 404) AS missing, min(ts) FILTER ({answered}) AS "okFirst", list("ipAddress" ORDER BY ts)[1:1] AS sample, min(id) AS "firstId"
            FROM events WHERE {_WEB_SQL} AND {_j("script")} IS NOT NULL GROUP BY 1, 2, 3 ORDER BY clients, hits DESC LIMIT {PAGE_CAP + 1}"""
    )
    out = {"requests": sum(h["requests"] for h in hosts), "posts": sum(h["posts"] for h in hosts), "hosts": hosts, "pages": pages[:PAGE_CAP], "truncated": []}
    if len(pages) > PAGE_CAP:
        out["truncated"].append("pages")
    return out


def _spans(times: Iterable[int], before: int, after: int, most: int = 400) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for t in sorted(set(times)):
        if out and t - before <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], t + after))
        else:
            out.append((t - before, t + after))
    while len(out) > most:
        # too many to ask for one by one: the closest are joined, two by two
        out = [(out[i][0], out[min(i + 1, len(out) - 1)][1]) for i in range(0, len(out), 2)]
    return out


def build_for_store(store: Any, findings: list[dict[str, Any]] | None = None, settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """Select a server case's records by SQL, then build."""
    from services.store.casestore import rows_to_dicts

    cur = store.cursor()
    stats = store_stats(cur)
    picked: dict[int, dict[str, Any]] = {}

    def take(where: str, params: list[Any], cap: int, name: str, order: str = "ts") -> list[dict[str, Any]]:
        cur.execute(f"SELECT * FROM events WHERE ts IS NOT NULL AND ({where}) ORDER BY {order} LIMIT {cap + 1}", params)
        rows = rows_to_dicts(cur)
        if len(rows) > cap and name not in stats["truncated"]:
            stats["truncated"].append(name)
        for r in rows[:cap]:
            picked.setdefault(r["id"], r)
        return rows[:cap]

    workers, sysmon = _quoted(WORKERS), "strpos(lower(coalesce(provider, '')), 'sysmon') > 0"
    parent, image, process = (_LEAF.format(col=f'"{c}"') for c in ("parentImage", "image", "processName"))
    scripts = "'\\.(" + "|".join(SCRIPT_EXT) + ")$'"
    done = take(
        f"""("eventId" = 1 AND {parent} IN ({workers})) OR ("eventId" = 4688 AND {_LEAF.format(col='"parentProcessName"')} IN ({workers}))
            OR ("eventId" IN (3, 11, 22) AND {sysmon} AND {image} IN ({workers})) OR ("eventId" = 4663 AND {process} IN ({workers}))
            OR ("eventId" IN ({", ".join(map(str, ASPNET_ERRORS))}) AND strpos(lower(coalesce(provider, '')), 'asp.net') > 0)""",
        [],
        HOST_CAP,
        "records of a web server's process",
    )
    root = " OR ".join(f"contains(lower(coalesce(path, \"targetFilename\", '')), {_quoted([w])})" for w in WEB_ROOT)
    planted = take(
        f"""("artifactType" IN ('mft', 'usn') OR "eventId" = 11) AND regexp_matches(lower(coalesce(path, "targetFilename", '')), {scripts}) AND ({root})""",
        [],
        HOST_CAP,
        "script files on the volume",
        # the newest: a site's own scripts are as old as the site
        order="ts DESC",
    )
    hosts = sorted({str(r["computer"]).lower() for r in done if r.get("computer")})
    if hosts:
        spans = _spans([r["ts"] for r in done if r.get("eventId") in (1, 4688)], 60_000, FOLLOW_MS)
        if spans:
            when = " OR ".join(f"ts BETWEEN {a} AND {b}" for a, b in spans)
            marks = ", ".join("?" for _ in hosts)
            created = take(f'lower(computer) IN ({marks}) AND "eventId" IN (1, 4688) AND ({when})', hosts, HOST_CAP, "programs started on the web servers")
            # the records of the programs the web server started, whatever they are called
            guids = _descendants([*done, *created])
            for i in range(0, len(guids), 5_000):
                part = guids[i : i + 5_000]
                take(
                    f'"eventId" IN (3, 11, 22) AND {sysmon} AND lower(trim("processGuid", \'{{}}\')) IN ({", ".join("?" for _ in part)})',
                    part,
                    HOST_CAP,
                    "records of what they did",
                )
    refs = [int(x) for f in findings or [] if f.get("source") in (None, "events") for x in (f.get("refs") or [])[:2_000] if str(x).isdigit()][:REQUEST_CAP]
    for i in range(0, len(refs), 5_000):
        take(f"{_WEB_SQL} AND id IN ({', '.join(map(str, refs[i : i + 5_000]))})", [], REQUEST_CAP, "requests")
    if stats["requests"]:
        times = [int(r["ts"]) for r in done]
        if times:
            near = " OR ".join(f"ts BETWEEN {a} AND {b}" for a, b in _spans(times, UNKNOWN_MS + SLACK_MS, UNKNOWN_MS + SLACK_MS))
            take(f"{_WEB_SQL} AND ({near})", [], REQUEST_CAP, "requests")
            # a request that ran longer than that is written long after it began (or, for Apache, before what it did)
            slow = f"try_cast({_j('durationMs')} AS DOUBLE)"
            take(f"{_WEB_SQL} AND {slow} > {UNKNOWN_MS} AND ts BETWEEN {min(times) - 86_400_000} AND {max(times) + 86_400_000}", [], REQUEST_CAP, "requests")
        names = sorted(
            {
                _base(r.get("path") or r.get("targetFilename") or r.get("objectName"))
                for r in [*done, *planted]
                if _script_path(r.get("path") or r.get("targetFilename") or r.get("objectName"))
            }
        )
        for i in range(0, min(len(names), 10_000), 2_000):
            part = names[i : i + 2_000]
            take(f"{_WEB_SQL} AND {_LEAF.format(col=_j('script'))} IN ({', '.join('?' for _ in part)})", part, REQUEST_CAP, "requests")
    return build(picked.values(), findings, stats, settings)


def _descendants(rows: list[dict[str, Any]]) -> list[str]:
    """The GUIDs of the programs a web server's process started, and of those they started."""
    children: dict[str, list[str]] = defaultdict(list)
    stack = []
    for r in rows:
        if r.get("eventId") != 1 or not r.get("processGuid"):
            continue
        guid = str(r["processGuid"]).strip("{}").lower()
        children[str(r.get("parentProcessGuid") or "").strip("{}").lower()].append(guid)
        if is_worker(r.get("parentImage")) and not is_worker(r.get("image")):
            stack.append(guid)
    seen: set[str] = set()
    while stack:
        guid = stack.pop()
        if guid not in seen:
            seen.add(guid)
            stack.extend(children.get(guid, ()))
    return sorted(seen)


__all__ = ["build", "build_for_store", "holds_command", "silences", "span_of"]
