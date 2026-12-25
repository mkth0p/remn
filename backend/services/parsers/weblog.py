"""Web server logs: IIS in the W3C extended format, and the access logs Apache, nginx, Tomcat and
IIS (NCSA) write in the common or combined format. One event per request.

What the time of a line means differs, and a request is only tied to what the server did on the host
when that is known: IIS and nginx write a line when the request ends, Apache and Tomcat write the time
it was received. The row says which (data.timeIs: "end", "start", or none when the log does not show
which server wrote it), and how long the request took when the log has it (data.durationMs)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from itertools import chain, islice
from typing import Any
from urllib.parse import unquote

VERSION = "weblog/1"
IIS = "iis"
ACCESS = "web-access"
KINDS = (IIS, ACCESS)
# the folder a member recognised by its content is read under, so that its name gives its kind
PREFIX = {IIS: "remn-iis/", ACCESS: "remn-web-access/"}
# a busy site writes the hundred thousand lines kept of other text files in a morning, and a day
# cut short is the day that went unread
MAX_LINES = 10_000_000
# a request line is a few kilobytes at most; what is longer is not one, or is an attack on the parser
MAX_LINE_CHARS = 256 * 1024
# the decoded form is for reading and for the rules; the address as logged stays whole in url
MAX_DECODED = 8_192

_IIS_NAME = re.compile(r"^(?:u_)?ex\d{6,8}(?:_x)?$")
_IIS_FIELDS = re.compile(r"^#Fields:\s*(.+)$", re.M)
# where a column of an IIS log goes on the event row
IIS_COLUMNS = {
    "c-ip": "ipAddress",
    "s-ip": "destinationIp",
    "s-port": "destinationPort",
    "s-computername": "computer",
    "cs-method": "operation",
    "cs-uri-stem": "path",
    "cs-username": "user",
    "sc-status": "status",
    "sc-substatus": "subStatus",
}

# %h %l %u %t "%r" %>s %b, with the virtual host some layouts put first and what combined adds after
_LINE = re.compile(
    r"^(?:(?P<vhost>[^\s\[\]\"]+) (?=(?:\d{1,3}\.){3}\d{1,3} |[0-9A-Fa-f]*:[0-9A-Fa-f:.]* |\S+ - \S+ \[))?(?P<client>[^\s\[\]\"]+) (?P<ident>[^\s\[\]\"]+) (?P<user>[^\[\]\"]{1,256}?) "
    r"\[(?P<time>\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\.\d+)? [+-]\d{4})\] "
    r"\"(?P<request>(?:[^\"\\]|\\.)*)\" (?P<status>\d{3}|-) (?P<bytes>\d+|-)(?P<rest>.*)$",
    re.S,
)
# a quote left open runs to the end of the line
_REST = re.compile(r'"((?:[^"\\]|\\.)*+)(?:"|\\?$)|([^\s"]\S*)', re.S)
_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
_METHOD = re.compile(r"^[A-Za-z_-]{1,32}$")
_PROTOCOL = re.compile(r"^HTTP/[\d.]{1,8}$")
_ADDRESS = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[^:]{0,4}:)[0-9A-Fa-f:.]{2,45})$")
# a duration the log names: nginx's usual rt=$request_time, in seconds
_NAMED_TIME = re.compile(r"^(?:rt|request_time|reqtime)=\"?(\d{1,7}(?:\.\d{1,6})?)\"?$", re.I)
_ESCAPED = re.compile(r'(?:\\x[0-9A-Fa-f]{2})+|\\["\\]')
_PERCENT_U = re.compile(r"%u([0-9A-Fa-f]{4})")
# the part of a path that names a program the server runs, with what follows it as path info left out
_SCRIPT = re.compile(
    r"^(.*?\.(?:php[3-8]?|phtml|phar|pht|aspx|asp|ashx|asmx|ascx|asa|cer|cshtml|soap|svc|jspx|jspf|jsp|jsw|do|action|cfm|cfc|cgi|pl|py|sh|exe|dll))(?=[/;?]|$)",
    re.I,
)


# the columns IIS logs unless told otherwise (since 8.5; 7 to 8 left the referrer out), for a log cut
# or exported without its header
_DEFAULT_FIELDS = (
    "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"
).split()
_IIS_BARE = re.compile(
    r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [0-9A-Fa-f:.%]{2,60} [A-Za-z_-]{1,32} /\S* \S+ \d{1,5} \S+ [0-9A-Fa-f:.%]{2,60} \S+ (?:\S+ )?\d{3} \d{1,5} \d{1,10} \d{1,10}$"
)
# nginx's key="value" layout, the one Splunk's nginx add-on documents
_KV = re.compile(r'([a-z][a-z0-9_]{0,40})="([^"]*+)"')
_KV_NEEDS = {"time_local", "status", "uri_path"}


def _leaf(name: str) -> tuple[list[str], str]:
    parts = name.replace("\\", "/").split("/")
    return [re.sub(r"[^a-z0-9]", "", p.lower()) for p in parts[:-1]], parts[-1].lower()


def category(name: str) -> str | None:
    """The kind a member's path gives. An access log's name says too little (Squid writes an
    access.log as well), so only its content makes one: see sniff."""
    folders, leaf = _leaf(name)
    if "remnwebaccess" in folders:
        return ACCESS
    if "remniis" in folders:
        return IIS
    if leaf.endswith(".log") and _IIS_NAME.match(leaf.rsplit(".", 1)[0]):
        return IIS
    if leaf.endswith(".log") and any(f == "iis" or f.startswith("w3svc") for f in folders):
        return IIS
    return None


def sniff(head: bytes) -> str | None:
    """The kind of web log a file's first lines show, whatever it is called."""
    text = head[:16_384].decode("utf-8", "replace")
    if "#Software: Microsoft Internet Information Services" in text or (
        (fields := _IIS_FIELDS.search(text)) and {"cs-uri-stem", "time"} <= set(fields.group(1).split())
    ):
        return IIS
    lines = [line for line in text.splitlines()[:-1] or text.splitlines() if line.strip()][:20]
    # most lines, since a scanner's garbage can sit anywhere in the log
    if sum(1 for line in lines if _IIS_BARE.match(line)) * 2 > len(lines):
        return IIS
    return ACCESS if sum(1 for line in lines if _LINE.match(line) or _is_kv(line)) * 2 > len(lines) else None


def _is_kv(line: str) -> bool:
    return 'time_local="' in line and {k for k, _ in _KV.findall(line[:MAX_DECODED])} >= _KV_NEEDS


def _kv_row(line: str) -> dict[str, Any]:
    """A line of nginx's key="value" layout under the names the other layouts' columns have here."""
    raw = {k: None if v in ("-", "") else v for k, v in _KV.findall(line)}
    query = raw.get("uri_query")
    target = (raw.get("uri_path") or "") + (f"?{query}" if query else "")
    return {
        **raw,
        "vhost": raw.get("site") if raw.get("site") not in ("_", None) else None,
        "client": raw.get("src") or raw.get("src_ip"),
        "time": raw["time_local"],
        "request": f"{raw.get('http_method') or '-'} {target} {raw.get('protocol') or 'HTTP/1.1'}",
        "bytes": raw.get("bytes_out"),
        "referer": raw.get("http_referer"),
        "userAgent": raw.get("http_user_agent"),
        "extra": [v for v in (raw.get("http_x_forwarded_for"), f"rt={raw['response_time']}" if raw.get("response_time") else None) if v],
    }


def decoded(url: str) -> str:
    """The address with its percent-encoding undone, again when it was encoded twice or three times,
    and a query's + read as a space: what an attacker encodes to get past a filter is read plain."""
    path, mark, query = url[: MAX_DECODED * 3].partition("?")
    out = path + mark + query.replace("+", " ")
    for _ in range(3):
        if "%" not in out:
            break
        step = unquote(_PERCENT_U.sub(lambda m: chr(int(m.group(1), 16)), out), errors="replace")
        if step == out:
            break
        out = step
    # a lone surrogate (%ud800) is no character and does not encode
    return out[:MAX_DECODED].encode("utf-8", "replace").decode("utf-8")


def script_of(path: str) -> str | None:
    """The program a path asks for, in lower case: /app/a.aspx for /App/a.aspx/x."""
    match = _SCRIPT.match(path[:MAX_DECODED])
    return match.group(1).lower() if match else None


def _bounded(fh) -> Iterator[str]:
    """The lines of a text stream, a line past MAX_LINE_CHARS cut there and its rest read past."""
    while line := fh.readline(MAX_LINE_CHARS):
        if not line.endswith("\n") and len(line) >= MAX_LINE_CHARS:
            while (rest := fh.readline(MAX_LINE_CHARS)) and not rest.endswith("\n"):
                pass
        yield line


def records(fh, kind: str, name: str, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    yield from _iis_records(fh, notes) if kind == IIS else _access_records(fh, name, notes)


def normalize(raw: dict[str, Any], kind: str, index: int, context: dict[str, Any]) -> dict[str, Any]:
    return _iis_row(raw, index, context) if kind == IIS else _access_row(raw, index, context)


def notes_text(notes: dict[str, Any]) -> list[str]:
    """What reading a web log has to say about it, for the member's note."""
    said = []
    if n := notes.get("iisSpacedPaths"):
        said.append(
            f"{n:,} request(s) have a path with spaces in it, written by IIS as it came; "
            "the path was read as everything between the columns before it and those after it"
        )
    if n := notes.get("iisNoFields"):
        said.append(f"{n:,} line(s) come before any #Fields line, so their columns have no names and they were not read")
    if n := notes.get("iisDefaultFields"):
        said.append(f"{n:,} request(s) come before any #Fields line and were read with the columns IIS logs by default")
    if n := notes.get("webUnread"):
        said.append(f'{n:,} line(s) are not in a log format REMN reads (common, combined or nginx key="value") and were not read')
    if notes.get("webServer"):
        said.append(f"read as an access log of {notes['webServer']}")
    elif "webServer" in notes:
        said.append("the log does not show which server wrote it, so whether its times are when a request came or ended is not known")
    return said


# --- IIS ------------------------------------------------------------------------------------
def _iis_records(fh, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """The requests of an IIS log in the W3C extended format. The columns are those of the last
    #Fields line, which IIS writes again whenever the site restarts or its logging changes.

    IIS writes a space in the user agent and the referrer as "+", but a URI stem as it came, so a
    request whose path holds spaces (the shape of the NemesIIS exploit, among others) has more
    values than the header has names: the values on either side of the stem are taken from the
    ends of the line, and what is left between them is the stem."""
    fields: list[str] | None = None
    software = day = None
    last = ""
    for index, line in enumerate(_bounded(fh)):
        if index >= MAX_LINES:
            notes["truncatedAtLine"] = MAX_LINES
            break
        # a server that lost power leaves a run of NULs where its last writes were
        line = line.rstrip("\r\n").lstrip("\0")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#Fields:"):
                fields = line[len("#Fields:") :].split()
            elif line.startswith("#Software:"):
                software = line[len("#Software:") :].strip()
            elif line.startswith("#Date:"):
                day, last = line[len("#Date:") :].split()[:1], ""
            continue
        values = line.split(" ")
        if not fields:
            if not _IIS_BARE.match(line):
                notes["iisNoFields"] = notes.get("iisNoFields", 0) + 1
                continue
            notes["iisDefaultFields"] = notes.get("iisDefaultFields", 0) + 1
        columns = fields or (_DEFAULT_FIELDS if len(values) == len(_DEFAULT_FIELDS) else [f for f in _DEFAULT_FIELDS if f != "cs(Referer)"])
        if len(values) > len(columns) and "cs-uri-stem" in columns:
            at = columns.index("cs-uri-stem")
            after = len(columns) - at - 1
            values = [*values[:at], " ".join(values[at : len(values) - after]), *values[len(values) - after :]]
            notes["iisSpacedPaths"] = notes.get("iisSpacedPaths", 0) + 1
        row: dict[str, Any] = {}
        for i, value in enumerate(values):
            name = columns[i] if i < len(columns) else f"Column{i + 1}"
            row[name] = None if value == "-" else value
        if len(values) < len(columns):
            notes["malformedRows"] = notes.get("malformedRows", 0) + 1
            row["_partial"] = f"{len(values)} of {len(columns)} values"
        if "date" not in columns and day and row.get("time"):
            # a site that does not log the date names it in the header; the log runs past midnight
            if last and str(row["time"]) < last and last > "12" > str(row["time"]):
                try:
                    day = [(datetime.fromisoformat(day[0]) + timedelta(days=1)).date().isoformat()]
                except ValueError:
                    day = None
            last = str(row["time"])
            if day:
                row["#Date"] = day[0]
        if software:
            row["#Software"] = software
        row["LineNumber"] = index + 1
        yield row


def _int(value: Any) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _iis_row(raw: dict[str, Any], index: int, context: dict[str, Any]) -> dict[str, Any]:
    """One request an IIS site answered. W3C logs write the date and time in UTC, when it ended."""

    def get(name: str) -> str | None:
        value = raw.get(name)
        return str(value) if value not in (None, "") else None

    try:
        ts = int(datetime.fromisoformat(f"{get('date') or get('#Date') or ''}T{get('time') or ''}+00:00").timestamp() * 1000)
    except ValueError:
        ts = None
    stem = get("cs-uri-stem") or ""
    query = get("cs-uri-query")
    agent = get("cs(User-Agent)")
    fields = {column: value for name, column in IIS_COLUMNS.items() if (value := get(name)) is not None}
    return _row(
        raw,
        IIS,
        index,
        context,
        ts=ts,
        url=stem + (f"?{query}" if query else ""),
        path=stem,
        query=query,
        fields=fields,
        extra={
            "server": "IIS",
            "timeIs": "end",
            "durationMs": _int(get("time-taken")),
            "bytesOut": _int(get("sc-bytes")),
            "bytesIn": _int(get("cs-bytes")),
            # a + is how IIS writes a space in these two
            "userAgent": agent.replace("+", " ") if agent else None,
            "referer": get("cs(Referer)"),
            "host": get("cs-host"),
            "forwardedFor": next((str(v) for k, v in raw.items() if v and k.lower() in ("x-forwarded-for", "cs(x-forwarded-for)", "x-real-ip")), None),
        },
    )


# --- Apache, nginx, Tomcat -------------------------------------------------------------------
def _plain(text: str) -> str:
    """The text of a quoted field with the server's own escapes undone (\\x22, \\")."""
    if "\\" not in text:
        return text
    return _ESCAPED.sub(lambda m: m.group(0)[1] if m.group(0)[1] != "x" else bytes.fromhex(m.group(0).replace("\\x", "")).decode("utf-8", "replace"), text)


def _server(name: str, lines: list[str]) -> str | None:
    """Which server wrote an access log, from its path or from how it writes an empty answer and a
    quote inside a field: Apache writes - and \\", nginx 0 and \\x22."""
    low = name.lower()
    for token, server in (
        ("nginx", "nginx"),
        ("tomcat", "Tomcat"),
        ("catalina", "Tomcat"),
        ("localhost_access_log", "Tomcat"),
        ("apache", "Apache"),
        ("httpd", "Apache"),
    ):
        if token in low:
            return server
    if re.match(r"^(?:.*/)?nc\d{6,8}\.log$", low) or "w3svc" in low:
        return "IIS"
    apache = nginx = 0
    for line in lines:
        if match := _LINE.match(line):
            apache += match["bytes"] == "-" or '\\"' in line
            nginx += match["bytes"] == "0" or "\\x22" in line
    if bool(apache) == bool(nginx):
        return None
    return "Apache" if apache else "nginx"


_TIME_IS = {"Apache": "start", "Tomcat": "start", "nginx": "end", "IIS": "end"}


def _access_records(fh, name: str, notes: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """The requests of an access log in the common or combined format, with the virtual host some
    layouts put first and whatever a site's own layout adds after the user agent."""
    lines = _bounded(fh)
    head = list(islice(lines, 2_000))
    server = notes["webServer"] = _server(name, head)
    for index, line in enumerate(chain(head, lines)):
        if index >= MAX_LINES:
            notes["truncatedAtLine"] = MAX_LINES
            break
        line = line.rstrip("\r\n").lstrip("\0")
        if not line.strip():
            continue
        if not (match := _LINE.match(line)) and _is_kv(line):
            server = notes["webServer"] = "nginx"
            yield {**_kv_row(line), "#Server": server, "LineNumber": index + 1}
            continue
        if not match:
            notes["webUnread"] = notes.get("webUnread", 0) + 1
            continue
        row: dict[str, Any] = {k: None if v in ("-", None) else v for k, v in match.groupdict().items() if k != "rest"}
        row["request"] = match["request"]
        rest = [(quoted, bare) for quoted, bare in _REST.findall(match["rest"][:MAX_LINE_CHARS])]
        # combined: the referrer then the user agent, both quoted
        if len(rest) >= 2 and not rest[0][1] and not rest[1][1]:
            row["referer"], row["userAgent"] = (None if q in ("-", "") else _plain(q) for q, _ in rest[:2])
            rest = rest[2:]
        extra = [q or b for q, b in rest]
        if extra:
            row["extra"] = extra
        row["#Server"] = server
        row["LineNumber"] = index + 1
        yield row


def _clf_time(text: str) -> int | None:
    try:
        day, month, rest = text.split("/", 2)
        year, hour, minute, second = rest.split(" ")[0].split(":")
        zone = rest.split(" ")[1]
        offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[3:5])) * (-1 if zone[0] == "-" else 1)
        whole, _, fraction = second.partition(".")
        moment = datetime(int(year), _MONTHS[month.lower()], int(day), int(hour), int(minute), min(int(whole), 59), tzinfo=timezone(offset))
        return int(moment.astimezone(UTC).timestamp() * 1000) + int((fraction[:3] or "0").ljust(3, "0"))
    except (ValueError, KeyError, IndexError, OverflowError):
        return None


def _access_row(raw: dict[str, Any], index: int, context: dict[str, Any]) -> dict[str, Any]:
    server = raw.pop("#Server", None)
    line = _plain(raw.get("request") or "")
    method, target, protocol = None, line, None
    first, _, after = line.partition(" ")
    if after and _METHOD.match(first):
        method, target = first, after
        before, _, last = after.rpartition(" ")
        if before and _PROTOCOL.match(last):
            target, protocol = before, last
    # a request to a proxy names the whole address
    target = re.sub(r"^https?://[^/?#]*", "", target, count=1, flags=re.I) or target
    path, _, query = target.partition("?")
    forwarded = duration = None
    for value in raw.get("extra") or []:
        first = value.split(",")[0].strip()
        if forwarded is None and _ADDRESS.match(first):
            forwarded = value
        elif duration is None and (named := _NAMED_TIME.match(value)):
            duration = round(float(named.group(1)) * 1000)
    vhost, _, port = (raw.get("vhost") or "").partition(":") if (raw.get("vhost") or "").count(":") == 1 else (raw.get("vhost") or "", "", "")
    fields = {"ipAddress": raw.get("client"), "operation": method, "user": raw.get("user"), "status": raw.get("status"), "destinationPort": port or None}
    return _row(
        raw,
        ACCESS,
        index,
        context,
        ts=_clf_time(raw.get("time") or ""),
        url=target,
        path=path,
        query=query or None,
        fields={k: v for k, v in fields.items() if v is not None},
        extra={
            "server": server,
            "timeIs": _TIME_IS.get(server or ""),
            "durationMs": duration,
            "bytesOut": _int(raw.get("bytes")),
            "protocol": protocol,
            "host": vhost or None,
            "forwardedFor": forwarded,
        },
    )


def _row(raw, kind, index, context, *, ts, url, path, query, fields, extra) -> dict[str, Any]:
    plain = decoded(url)
    data = {**raw, **{k: v for k, v in extra.items() if v is not None}, "decodedUrl": plain}
    if script := script_of(plain.partition("?")[0]):
        data["script"] = script
    server = extra.get("server") or "web server"
    row: dict[str, Any] = {
        "recordKind": "event" if ts is not None else "observation",
        "artifactType": kind,
        "eventId": None,
        "ts": ts,
        "observedAt": None,
        "sourceIndex": index,
        "parserVersion": VERSION,
        "provider": "Microsoft-Windows-IIS-Logging" if kind == IIS else f"{server} access log",
        "channel": "IIS W3C log" if kind == IIS else "Web access log",
        "category": f"collection:{kind}",
        "computer": context.get("host"),
        "url": url or None,
        "path": path or None,
        "query": query,
        "data": data,
        **fields,
    }
    client = f" from {row['ipAddress']}" if row.get("ipAddress") else ""
    agent = data.get("userAgent")
    lead = "IIS" if kind == IIS else server
    row["summary"] = f"{lead} {row.get('operation') or '?'} {url or '/'} -> {row.get('status') or '?'}{client}{f' ({agent})' if agent else ''}"[:2000]
    return row
