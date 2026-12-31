"""
Microsoft 365 sessions: which ones someone else used, and everything done with them.

Entra gives each sign-in session an id, and each token it issues another. The sign-in log, the
audit log's sign-ins, and the Exchange, SharePoint and Teams records made with that token carry
them, under different names (docs/sessions.md has the table). This module puts the records of a case
back into their sessions by those identifiers, looks at where each session was used, and says
which uses do not look like the account's owner.

A record joins a session by, in this order:

- **session**: it carries the session's id;
- **token**, **request**: it carries the id of a token of the session, or of the sign-in request
  that issued it (a token's id is the request's GUID, written in base64url);
- **correlation**: it carries the correlation id of a sign-in of that session alone;
- **address**: it carries none of them, but is the same account's, from an address of the session
  that is not one the account usually works from. This rests on place and time only, and says so.

What a session set up can act after it: a device registered in it signs in again, an application
consented to in it reads the mailbox. Those follow by the **device** or **app** id.

Every link names the field that carries the identifier, its value, and the record it leads to.

A session is used from *places*: a network and an operating system. A place is weighed against what
the account did before (``_History``) and against the place the session was opened from. The points
and the reasons are in the result; no verdict comes from an address's network alone. ``attacker``
needs a sign that the network cannot explain (another client on the same session, a kit's user
agent, Entra's own token detections, a rule that hides mail ...); without one the most a place gets
is ``suspect``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import re
import uuid
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from services.reference import ip_networks
from services.reference.ip_networks import GATEWAY, HOSTING, MICROSOFT, OTHER, PRIVATE, UNKNOWN, VPN, Network, network_of

VERSION = 1

ROW_CAP = 400_000  # the records one build reads
STEP_CAP = 500  # the steps shown of one session
ROW_ID_CAP = 20_000  # the row ids listed of one session
QUIET_CAP = 200  # the sessions without a sign that are listed

HOUR = 3_600_000
DAY = 24 * HOUR
FOLD_MS = 10 * 60_000
GROUP_GAP = 12 * HOUR
ADDRESS_REACH = DAY
SHORT_HISTORY_DAYS = 3
QUICK_MS = 2 * HOUR
# a build weighs the sessions again while what it found changes what is usual, at most this many times
PASSES = 8

SUSPECT_AT = 5
ATTACKER_AT = 6
HIGH_AT = 9

# what a build reads of a row, and of its data; the browser posts the same (frontend/src/data/sessions.ts)
ROW_FIELDS = ("id", "evidenceId", "ts", "provider", "operation", "user", "targetUser", "ipAddress", "status", "objectName", "summary", "workstation")
DATA_KEYS = (
    # identifiers
    "sessionId",
    "SessionId",
    "AppAccessContext.AADSessionId",
    "DeviceProperties.SessionId",
    "uniqueTokenIdentifier",
    "AppAccessContext.UniqueTokenId",
    "id",
    "requestId",
    "IntraSystemId",
    "correlationId",
    "InterSystemsId",
    "userId",
    "UserId",
    "deviceId",
    "DeviceId",
    "DeviceProperties.Id",
    "DeviceProperties",
    # where and with what
    "autonomousSystemNumber",
    "country",
    "city",
    "userAgent",
    "UserAgent",
    "ClientInfoString",
    "operatingSystem",
    "browser",
    "DeviceProperties.OS",
    "DeviceProperties.BrowserType",
    "isCompliant",
    "isManaged",
    "trustType",
    "DeviceProperties.IsCompliantAndManaged",
    "DeviceProperties.TrustType",
    # how
    "isInteractive",
    "signInEventTypes",
    "RequestType",
    "authenticationProtocol",
    "originalTransferMethod",
    "authenticationRequirement",
    "appId",
    "AppId",
    "ApplicationId",
    "ClientAppId",
    "ClientApplicationId",
    "AppAccessContext.ClientAppId",
    "appDisplayName",
    "resourceDisplayName",
    # risk
    "riskEventTypes",
    "riskEventType",
    "riskState",
    "riskDetail",
    "riskLevel",
    "riskLevelDuringSignIn",
    # what was done
    "Name",
    "ForwardTo",
    "ForwardAsAttachmentTo",
    "RedirectTo",
    "ForwardingSmtpAddress",
    "ForwardingAddress",
    "DeleteMessage",
    "SoftDeleteMessage",
    "MoveToFolder",
    "MarkAsRead",
    "MailAccessType",
    "FolderItemCount",
    "Target",
    "ObjectId",
)

SESSION_FIELDS = ("sessionId", "AppAccessContext.AADSessionId", "SessionId", "DeviceProperties.SessionId")
TOKEN_FIELDS = ("uniqueTokenIdentifier", "AppAccessContext.UniqueTokenId")
REQUEST_FIELDS = ("id", "requestId", "IntraSystemId")
CORRELATION_FIELDS = ("correlationId", "InterSystemsId")
DEVICE_FIELDS = ("deviceId", "DeviceId", "DeviceProperties.Id")
APP_FIELDS = ("appId", "ApplicationId", "ClientAppId", "ClientApplicationId", "AppAccessContext.ClientAppId", "AppId")

LINK_STRENGTH = {"session": "strong", "token": "strong", "request": "strong", "device": "strong", "app": "strong", "correlation": "medium", "address": "weak"}

# the applications phishing kits ask Entra for (docs/sessions.md names the reports): never a sign alone, everyone uses them
KIT_APPS = {
    "4765445b-32c6-49b0-83e6-1d93765276ca": "OfficeHome",
    "29d9ed98-a469-4536-ade2-f981bc1d605e": "Microsoft Authentication Broker",
    "d3590ed6-52b3-4102-aeff-aad2292ab01c": "Microsoft Office",
    "04b07795-8ddb-461a-bbee-02f9e1bf7b46": "Microsoft Azure CLI",
    "1b730954-1685-4b74-9bfd-dac224a7b894": "Azure Active Directory PowerShell",
}
# programs, not browsers, that a person's sign-in has no reason to come from
_TOOL_UA = re.compile(
    r"(?i)^\s*(axios|node-fetch|undici|node|python-requests|python-httpx|python-urllib|aiohttp|python|go-http-client|fasthttp|curl|wget)(?:[/ ]|$)"
)
# Entra ID Protection's detections that are about a token or a proxied sign-in
_TOKEN_RISKS = {
    "anomaloustoken": "an anomalous token",
    "attackerinthemiddle": "an adversary in the middle",
    "tokenissueranomaly": "an anomalous token issuer",
    "attemptedprtaccess": "an attempt on the device's primary refresh token",
}
_OTHER_RISKS = {
    "unfamiliarfeatures": "unfamiliar sign-in properties",
    "maliciousipaddress": "a malicious address",
    "suspiciousapitraffic": "suspicious API traffic",
    "investigationsthreatintelligence": "Microsoft threat intelligence",
    "anomaloususeractivity": "anomalous user activity",
    "mcasimpossibletravel": "impossible travel",
    "unlikelytravel": "atypical travel",
    "suspiciousinboxforwarding": "suspicious inbox forwarding",
    "mcassuspiciousinboxmanipulationrules": "suspicious inbox manipulation rules",
}

_RULE_OPS = frozenset({"new-inboxrule", "set-inboxrule", "updateinboxrules"})
_CONSENT_OPS = frozenset({"consent to application.", "add oauth2permissiongrant.", "add delegated permission grant.", "add app role assignment grant to user."})
_DEVICE_OPS = frozenset(
    {"add device.", "register device.", "add registered owner to device.", "add registered users to device.", "add registered user to device."}
)
_MFA_OPS = frozenset(
    {"user registered security info.", "user registered all required security info.", "user changed default security info.", "user deleted security info."}
)
_ROLE_OPS = frozenset({"add member to role.", "add eligible member to role."})
_CREDENTIAL_OPS = frozenset({"add service principal credentials.", "update application - certificates and secrets management", "add application."})
_PERMISSION_OPS = frozenset({"add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission"})
_READ_OPS = frozenset({"mailitemsaccessed", "messagebind", "folderbind"})
_SEND_OPS = frozenset({"send", "sendas", "sendonbehalf"})
_FILE_OPS = frozenset({"fileaccessed", "filedownloaded", "filepreviewed", "filesyncdownloadedfull", "fileaccessedextended", "filemodified", "fileuploaded"})
_HIDING_FOLDER = re.compile(r"(?i)rss|archive|deleted|junk|conversation history|historique|notes|corbeille|ind[ée]sirable")

ACT_LABEL = {
    "sign-in": "sign-in",
    "failed-sign-in": "failed sign-in",
    "risk": "Entra ID Protection detection",
    "mail-read": "mail read",
    "mail-sent": "mail sent",
    "files": "files",
    "inbox-rule": "inbox rule",
    "hiding-rule": "inbox rule that forwards or hides mail",
    "forwarding": "mailbox forwarding",
    "consent": "application consent",
    "device": "device registration",
    "mfa": "security information changed",
    "role": "directory role given",
    "credential": "application or credential added",
    "permission": "mailbox permission given",
    "other": "other",
}
# what an intruder does to stay or to hide, which reading one's own mail is not
_SENSITIVE = frozenset({"hiding-rule", "forwarding", "consent", "device", "mfa", "role", "credential", "permission"})

_GUID = re.compile(r"^\{?([0-9a-fA-F]{8})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{12})\}?$")
_GUID_IN = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_NO_GUID = "00000000-0000-0000-0000-000000000000"
# Microsoft's own application ids: consenting to an app names the API it asks for as well
_FIRST_PARTY = re.compile(r"^0000000[0-9a-f]-0000-")


def guid(value: Any) -> str | None:
    """A GUID in lower case with its dashes; None for anything else and for the null one."""
    m = _GUID.match(str(value or "").strip())
    out = "-".join(m.groups()).lower() if m else None
    return out if out != _NO_GUID else None


def token_request(value: Any) -> str | None:
    """The request a token's id names: Entra writes the 16 bytes of the request's GUID in
    base64url (22 characters). None for a value of another form."""
    text = str(value or "").strip()
    if len(text) != 22:
        return None
    try:
        out = str(uuid.UUID(bytes_le=base64.urlsafe_b64decode(text + "==")))
    except (binascii.Error, ValueError):
        return None
    return out if out != _NO_GUID else None


def os_family(value: Any, ua: str = "") -> str:
    """The operating system a sign-in names, or its user agent shows: windows, macos, ios, android,
    linux; empty when neither says."""
    for text in (str(value or "").lower(), ua.lower()):
        if not text:
            continue
        for name, marks in (
            ("ios", ("iphone", "ipad", "ios")),
            ("android", ("android",)),
            ("windows", ("windows", "win32")),
            ("macos", ("macos", "mac os", "macintosh", "mac ")),
            ("linux", ("linux", "ubuntu", "x11")),
        ):
            if any(m in text for m in marks):
                return name
    return ""


# an iPad asks for desktop pages as a Mac, and an Android browser as Linux: neither pair is two devices
_SAME_OS = (frozenset({"ios", "macos"}), frozenset({"android", "linux"}))


def other_os(a: str, b: str) -> bool:
    return bool(a and b and a != b and frozenset((a, b)) not in _SAME_OS)


def browser_family(value: Any) -> str:
    """The browser a sign-in names, without its version; empty for a native application."""
    low = str(value or "").lower()
    return next((b for b in ("edge", "firefox", "chrome", "safari", "opera") if b in low), "")


def _yes(value: Any) -> bool:
    return str(value or "").strip().lower() in ("true", "yes", "1")


def _data(row: dict[str, Any]) -> dict[str, Any]:
    d = row.get("data")
    if isinstance(d, str):
        try:
            d = json.loads(d)
        except ValueError:
            d = None
    if not isinstance(d, dict):
        return {}
    # a case imported before the parser named each device property holds them as one JSON text
    packed = d.get("DeviceProperties")
    if isinstance(packed, str) and packed.startswith("[") and "DeviceProperties.SessionId" not in d:
        try:
            for it in json.loads(packed):
                if isinstance(it, dict) and it.get("Name"):
                    d.setdefault(f"DeviceProperties.{it['Name']}", it.get("Value"))
        except ValueError:
            pass
    return d


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class Rec:
    """One record as a build reads it."""

    id: Any
    evidence: Any
    ts: int
    kind: str  # signin | audit | directory | risk
    op: str
    act: str
    user: str
    ok: bool | None
    ip: str
    net: Network
    country: str
    city: str
    ids: dict[str, tuple[str, str, str]]  # what -> (value compared, field, value as written)
    ua: str
    os: str
    browser: str
    device: str
    managed: bool
    interactive: bool | None
    mfa: bool
    app: str
    app_name: str
    app_field: str
    device_code: bool
    risks: tuple[str, ...]
    confirmed: bool
    summary: str
    named: frozenset[str]  # GUIDs a consent or a device registration names

    @property
    def tool(self) -> str:
        m = _TOOL_UA.match(self.ua)
        return m.group(1).lower() if m and self.kind == "signin" else ""


def _identifier(d: dict[str, Any], fields: Iterable[str], read: Any) -> tuple[str, str, str] | None:
    for f in fields:
        v = d.get(f)
        if v not in (None, "") and (got := read(v)):
            return got, f"data.{f}", str(v).strip()
    return None


def _act(kind: str, op: str, ok: bool | None, d: dict[str, Any]) -> str:
    if kind == "signin":
        return "failed-sign-in" if ok is False else "sign-in"
    if kind == "risk":
        return "risk"
    if op in _RULE_OPS:
        hides = (
            any(d.get(k) for k in ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo"))
            or _yes(d.get("DeleteMessage"))
            or _yes(d.get("SoftDeleteMessage"))
            or bool(_HIDING_FOLDER.search(str(d.get("MoveToFolder") or "")))
        )
        return "hiding-rule" if hides else "inbox-rule"
    if op == "set-mailbox":
        return "forwarding" if d.get("ForwardingSmtpAddress") or d.get("ForwardingAddress") else "other"
    for ops, act in (
        (_CONSENT_OPS, "consent"),
        (_DEVICE_OPS, "device"),
        (_MFA_OPS, "mfa"),
        (_ROLE_OPS, "role"),
        (_CREDENTIAL_OPS, "credential"),
        (_PERMISSION_OPS, "permission"),
        (_READ_OPS, "mail-read"),
        (_SEND_OPS, "mail-sent"),
        (_FILE_OPS, "files"),
    ):
        if op in ops:
            return act
    return "other"


def _kind(provider: str, op: str) -> str | None:
    p = provider.lower()
    if "entra id sign-in" in p:
        return "signin"
    if "entra id audit" in p:
        return "directory"
    if "entra id protection" in p:
        return "risk"
    if "unified audit" in p:
        return "signin" if op in ("userloggedin", "userloginfailed") else "audit"
    return None


def read_record(row: dict[str, Any], stated: dict[str, int] | None = None) -> Rec | None:
    """A row as a record, or None for one that is not of Microsoft 365 or has no time.
    ``stated`` maps an address to the network number a sign-in of the case gave it."""
    op = str(row.get("operation") or "").strip().lower()
    kind = _kind(str(row.get("provider") or ""), op)
    ts = row.get("ts")
    if kind is None or not isinstance(ts, (int, float)) or not ts:
        return None
    d = _data(row)
    status = str(row.get("status") or "").strip().lower()
    if kind == "signin":
        ok = (None if not status else status == "0") if "entra" in str(row.get("provider")).lower() else op == "userloggedin"
    else:
        ok = status not in ("failed", "false", "failure", "timeout")
    ids: dict[str, tuple[str, str, str]] = {}
    for what, fields, read in (
        ("session", SESSION_FIELDS, guid),
        ("token", TOKEN_FIELDS, token_request),
        # a directory audit's or a risk detection's own id is no sign-in request's
        ("request", REQUEST_FIELDS if kind == "signin" else ("requestId",), guid),
        ("correlation", CORRELATION_FIELDS, guid),
    ):
        if got := _identifier(d, fields, read):
            ids[what] = got
    ua = str(d.get("userAgent") or d.get("UserAgent") or "").strip()
    ip = str(row.get("ipAddress") or "").strip()
    try:
        asn = int(d.get("autonomousSystemNumber") or 0) or (stated or {}).get(ip, 0)
    except (TypeError, ValueError):
        asn = 0
    kinds = str(d.get("signInEventTypes") or "").lower()
    request = str(d.get("RequestType") or "").lower()
    interactive: bool | None = None
    if kind == "signin":
        if d.get("isInteractive") not in (None, ""):
            interactive = _yes(d["isInteractive"])
        elif kinds:
            interactive = "noninteractive" not in kinds
        elif request:
            interactive = "token" not in request
    trust = str(d.get("trustType") or d.get("DeviceProperties.TrustType") or "").lower()
    app = _identifier(d, APP_FIELDS, guid)
    risks = tuple(
        dict.fromkeys(
            r.strip().lower()
            for v in (d.get("riskEventTypes"), d.get("riskEventType"))
            for r in str(v or "").strip("[]").replace('"', "").split(",")
            if r.strip()
        )
    )
    act = _act(kind, op, ok, d)
    named = (
        frozenset(g.lower() for v in (d.get("Target"), d.get("ObjectId"), row.get("objectName")) for g in _GUID_IN.findall(str(v or "")))
        if act in ("consent", "device")
        else frozenset()
    )
    device = _identifier(d, DEVICE_FIELDS, guid)
    return Rec(
        id=row.get("id"),
        evidence=row.get("evidenceId"),
        ts=int(ts),
        kind=kind,
        op=str(row.get("operation") or ""),
        act=act,
        user=str(row.get("user") or "").strip().lower(),
        ok=ok,
        ip=ip,
        net=network_of(ip, asn),
        country=str(d.get("country") or "").strip().upper(),
        city=str(d.get("city") or "").strip(),
        ids=ids,
        ua=ua or str(d.get("ClientInfoString") or row.get("workstation") or "").strip(),
        os=os_family(d.get("operatingSystem") or d.get("DeviceProperties.OS"), ua),
        browser=browser_family(d.get("browser") or d.get("DeviceProperties.BrowserType")),
        device=device[0] if device else "",
        managed=_yes(d.get("isCompliant")) or _yes(d.get("isManaged")) or _yes(d.get("DeviceProperties.IsCompliantAndManaged")) or "joined" in trust,
        interactive=interactive,
        mfa="multifactor" in str(d.get("authenticationRequirement") or "").lower(),
        app=app[0] if app else "",
        app_name=str(d.get("appDisplayName") or "").strip(),
        app_field=app[1] if app else "",
        device_code=str(d.get("authenticationProtocol") or "").lower() == "devicecode"
        or str(d.get("originalTransferMethod") or "").lower() == "devicecodeflow",
        risks=risks,
        confirmed=str(d.get("riskState") or "").lower() == "confirmedcompromised" or "confirmedcompromised" in str(d.get("riskDetail") or "").lower(),
        summary=str(row.get("summary") or "")[:300],
        named=named,
    )


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------
@dataclass(slots=True)
class Link:
    """Why a record is in a session: the identifier, the field each side carries it in, and the record it leads to."""

    on: str
    field: str
    value: str
    to: Any = None
    to_field: str = ""
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "on": self.on,
            "strength": LINK_STRENGTH[self.on],
            "field": self.field,
            "value": self.value,
            "to": self.to,
            "toField": self.to_field,
            "note": self.note,
        }


@dataclass(slots=True)
class Place:
    """Where a session was used: a network, and an operating system when a record names one."""

    net: Network
    key: str
    os: str = ""
    recs: list[Rec] = field(default_factory=list)
    ips: Counter[str] = field(default_factory=Counter)
    countries: Counter[str] = field(default_factory=Counter)
    browsers: Counter[str] = field(default_factory=Counter)
    points: int = 0
    reasons: list[dict[str, Any]] = field(default_factory=list)
    corroborated: int = 0
    usual: str = ""
    role: str = "owner"
    verdict: str = "none"

    @property
    def first(self) -> int:
        return self.recs[0].ts

    @property
    def last(self) -> int:
        return self.recs[-1].ts

    @property
    def signins(self) -> list[Rec]:
        return [r for r in self.recs if r.kind == "signin"]

    @property
    def country(self) -> str:
        return self.countries.most_common(1)[0][0] if self.countries else ""

    def says(self, code: str, points: int, text: str, recs: Iterable[Rec] = (), corroborates: bool = False) -> None:
        self.points += points
        self.corroborated += corroborates
        self.reasons.append({"code": code, "points": points, "text": text, "rows": [r.id for r in list(recs)[:20]], "corroborates": corroborates})


@dataclass(slots=True)
class Session:
    """The records of one session, by id, or of one account and network when the evidence names no session."""

    key: str
    sid: str | None
    user: str = ""
    recs: list[tuple[Rec, Link]] = field(default_factory=list)
    places: list[Place] = field(default_factory=list)
    service: list[Rec] = field(default_factory=list)
    risks: list[Rec] = field(default_factory=list)
    followed: list[tuple[Rec, Link]] = field(default_factory=list)
    verdict: str = "none"
    how: str = ""
    certainty: str = ""


def net_key(rec: Rec) -> str:
    """The network of a record's address; its /24 or /48 when no owner is known."""
    if rec.net.asn:
        return f"AS{rec.net.asn}"
    if rec.net.kind == PRIVATE:
        return PRIVATE
    try:
        addr = ipaddress.ip_address(rec.ip)
    except ValueError:
        return rec.ip
    return str(ipaddress.ip_network((addr, 24 if addr.version == 4 else 48), strict=False))


def _places(s: Session) -> None:
    """Split a session's records by place. A record that names no operating system goes with the
    place of its address, else of its network. An audit record from one of Microsoft's own
    addresses says which service acted, not where the person was."""
    s.places, s.service, s.risks = [], [], []
    for rec, _ in s.recs:
        if rec.kind == "risk":
            s.risks.append(rec)
            continue
        if not rec.ip or rec.ok is False:
            continue
        if rec.net.kind == MICROSOFT and rec.kind != "signin":
            s.service.append(rec)
            continue
        key = net_key(rec)
        near = [p for p in s.places if p.key == key]
        place = None
        if rec.os:
            place = next((p for p in near if p.os and not other_os(p.os, rec.os)), None) or next((p for p in near if not p.os), None)
        elif near:
            place = next((p for p in near if rec.ip in p.ips), near[-1])
        if place is None:
            place = Place(net=rec.net, key=key)
            s.places.append(place)
        place.os = place.os or rec.os
        place.recs.append(rec)
        place.ips[rec.ip] += 1
        if rec.country:
            place.countries[rec.country] += 1
        if rec.browser:
            place.browsers[rec.browser] += 1


# ---------------------------------------------------------------------------
# What an account usually does
# ---------------------------------------------------------------------------
class _History:
    """Where each account worked from, day by day. What an attacker did is taken out as it is found
    (``bad``), so a second visit from the same place is not made normal by the first."""

    def __init__(self, recs: list[Rec], settings: dict[str, Any], bad: set[Any]) -> None:
        self.uses: dict[tuple[str, str], dict[tuple[int, str], int]] = defaultdict(dict)  # (day, session) -> first time
        self.trusted: set[tuple[str, str]] = set()
        self.countries: dict[tuple[str, str], int] = {}
        self.first: dict[str, int] = {}
        self.days: dict[str, set[int]] = defaultdict(set)
        self.device_signins: dict[str, list[tuple[int, bool]]] = defaultdict(list)
        by_net: dict[str, dict[str, list[int]]] = defaultdict(dict)  # an account's first two days on a network
        self.expected = {str(c).strip().upper() for c in settings.get("expected_countries") or settings.get("expectedCountries") or [] if c}
        self.internal = []
        for v in settings.get("internal_ips") or settings.get("internalIps") or []:
            try:
                self.internal.append(ipaddress.ip_network(str(v).strip(), strict=False))
            except ValueError:
                continue
        for r in recs:
            if not r.user or not r.ip or r.ok is not True or r.kind == "risk" or r.id in bad:
                continue
            self.first.setdefault(r.user, r.ts)
            if r.net.kind == MICROSOFT and r.kind != "signin":
                continue
            key, day = net_key(r), r.ts // DAY
            self.days[r.user].add(day)
            self.uses[(r.user, key)].setdefault((day, r.ids["session"][0] if "session" in r.ids else ""), r.ts)
            seen = by_net[key].setdefault(r.user, [day])
            if len(seen) == 1 and seen[0] != day:
                seen.append(day)
            if r.country:
                k = (r.user, r.country)
                self.countries[k] = min(self.countries.get(k, r.ts), r.ts)
            if r.kind == "signin":
                self.device_signins[r.user].append((r.ts, r.managed))
                if r.managed:
                    self.trusted.add((r.user, key))

        # the day each account came to a network for the second time, the earliest first
        self.second_day = {key: sorted((days[1], user) for user, days in users.items() if len(days) == 2) for key, users in by_net.items()}

    def short(self, user: str, before: int) -> bool:
        """Whether the evidence holds too few days of the account before a time to know its habits."""
        return before - self.first.get(user, before) < SHORT_HISTORY_DAYS * DAY

    def usual(self, user: str, key: str, ips: Iterable[str], before: int, sid: str | None) -> str:
        """Why a network is one the account works from, in words; empty when nothing says so."""
        for ip in ips:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if any(addr.version == n.version and addr in n for n in self.internal):
                return "an address the case settings list as internal"
        if (user, key) in self.trusted:
            return "a managed or joined device of the account signed in from it"
        uses = self.uses.get((user, key), {})
        days = {day for (day, other), t in uses.items() if t < before and other != (sid or "-")}
        if len(days) >= 2:
            return f"the account used it on {len(days)} earlier days"
        seconds = self.second_day.get(key, [])
        others = sum(1 for _, u in seconds[: bisect_left(seconds, (before // DAY, ""))] if u != user) if len(seconds) >= 3 else 0
        if others >= 3:
            return f"{others} other accounts used it on earlier days"
        if self.short(user, before):
            here = {day for day, other in uses if other != (sid or "-")}
            if len(here) >= 2 and 2 * len(here) >= len(self.days[user]):
                return f"the account used it on {len(here)} of its {len(self.days[user])} days in the evidence"
        return ""

    def new_country(self, user: str, country: str, before: int) -> bool:
        if not country or country in self.expected:
            return False
        first = self.countries.get((user, country))
        if first is not None and first < before:
            return False
        return bool(self.expected) or not self.short(user, before)

    def managed_habit(self, user: str, before: int) -> bool:
        """Whether most of the account's earlier sign-ins came from a managed or joined device."""
        rows = [m for t, m in self.device_signins.get(user, ()) if t < before]
        return len(rows) >= 5 and 2 * sum(rows) >= len(rows)


# ---------------------------------------------------------------------------
# Weighing a place
# ---------------------------------------------------------------------------
@dataclass
class _Known:
    """What the attacker sessions found so far say about the others."""

    ips: dict[str, tuple[str, str]] = field(default_factory=dict)  # address -> (session key, account)
    devices: dict[str, tuple[str, Any]] = field(default_factory=dict)  # device registered in one -> (session key, record)


def _span(ms: int) -> str:
    minutes = max(0, ms) // 60_000
    if minutes < 1:
        return "under a minute"
    if minutes < 120:
        return f"{minutes} min"
    hours = minutes // 60
    return f"{hours} h" if hours < 48 else f"{hours // 24} days"


def _origin(s: Session) -> Place:
    """The place a session was opened from: that of its first interactive sign-in, else its first."""
    return next((p for p in s.places if any(r.interactive for r in p.signins)), s.places[0])


def _weigh_place(s: Session, p: Place, origin: Place, h: _History, known: _Known) -> None:
    p.usual = h.usual(s.user, p.key, p.ips, p.first, s.sid)
    rented = p.net.kind in (HOSTING, VPN)
    signins = p.signins
    moved = p is not origin
    if not p.usual:
        short = h.short(s.user, p.first)
        if rented:
            p.says("rented-network", 3, f"{p.net.label} is a {ip_networks.KIND_LABEL[p.net.kind]} the account had not used before", signins or p.recs)
        elif not short and p.net.kind in (OTHER, UNKNOWN, GATEWAY):
            p.says("new-network", 1, f"{p.net.label or p.key} is a network the account had not used before", signins or p.recs)
        if h.new_country(s.user, p.country, p.first):
            p.says("new-country", 2 if rented else 1, f"first use from {p.country}", [r for r in p.recs if r.country][:3])
        tools = [r for r in signins if r.tool]
        if tools:
            p.says("tool", 4, f"the sign-in was made by a program ({tools[0].tool}), as phishing kits relay them, not by a browser", tools, True)
        code = [r for r in signins if r.device_code]
        if code:
            p.says("device-code", 2, "a device code was redeemed: the person who typed it is not always the one who gets the token", code)
        kit = [r for r in signins if rented and r.app in KIT_APPS]
        if kit:
            p.says("kit-app", 1, f"it asked for {KIT_APPS[kit[0].app]}, an application phishing kits ask for", kit)
        if signins and not any(r.managed or r.device for r in signins) and h.managed_habit(s.user, p.first):
            p.says("no-device", 1, "no known device, where the account usually signs in from a managed one", signins)
    if moved:
        _weigh_move(p, origin)
    if p.usual and not moved:
        return
    for ip in p.ips:
        if (hit := known.ips.get(ip)) and hit[0] != s.key and not p.usual:
            who = "of the same account" if hit[1] == s.user else f"of {hit[1]}"
            p.says("known-address", 4, f"{ip} is the address of an attacker's session {who}", [r for r in p.recs if r.ip == ip], True)
            break
    for r in signins:
        if r.device and (reg := known.devices.get(r.device)) and reg[0] != s.key:
            p.says("attacker-device", 6, f"it signs in as the device {r.device}, registered in an attacker's session", [r], True)
            break


def _weigh_move(p: Place, origin: Place) -> None:
    """One session used from a second place."""
    others = p.key != origin.key
    if others and not p.usual:
        before = [r.ts for r in origin.recs if r.ts <= p.first]
        gap = p.first - (before[-1] if before else origin.first)
        p.says(
            "moved",
            1,
            f"the session was opened from {origin.net.label or origin.key} and used from {p.net.label or p.key} {_span(gap)} after its last use there",
            [origin.recs[0], p.recs[0]],
        )
        if p.country and origin.country and p.country != origin.country and before and gap < QUICK_MS:
            p.says(
                "quick-country", 2 if p.net.kind in (HOSTING, VPN) else 1, f"from {origin.country} to {p.country} in {_span(gap)}", [origin.recs[0], p.recs[0]]
            )
    if other_os(origin.os, p.os):
        a, b = next(r for r in origin.recs if r.os), next(r for r in p.recs if r.os)
        p.says("other-system", 3, f"the same session on {p.os}, after {origin.os}: a session belongs to one device", [a, b], True)
    elif not p.usual and others and p.browsers and origin.browsers and not set(p.browsers) & set(origin.browsers):
        a, b = next(r for r in origin.recs if r.browser), next(r for r in p.recs if r.browser)
        p.says("other-browser", 2, f"the same session in {b.browser}, after {a.browser}", [a, b], True)
    if not p.usual and any(r.device or r.managed for r in origin.signins) and p.signins and not any(r.device or r.managed for r in p.signins):
        p.says("device-lost", 2, "the sign-ins of the session named a device, and no longer do", [origin.signins[0], p.signins[0]], True)


def _weigh_after(s: Session, p: Place) -> None:
    """What the place did, and what Entra said of it: added only where something else already stands out."""
    if p.usual and not p.points:
        return
    recs = [r for r in (*p.recs, *s.risks) if r.kind != "risk" or not r.ip or r.ip in p.ips]
    token = [(r, x) for r in recs for x in r.risks if x in _TOKEN_RISKS]
    if token:
        p.says("token-risk", 4, f"Entra ID Protection reported {_TOKEN_RISKS[token[0][1]]}", [r for r, _ in token], True)
    elif told := [r for r in recs if r.confirmed]:
        p.says("confirmed", 4, "the risk was confirmed as a compromise", told, True)
    elif other := [(r, x) for r in recs for x in r.risks if x in _OTHER_RISKS]:
        p.says("risk", 2, f"Entra ID Protection reported {_OTHER_RISKS[other[0][1]]}", [r for r, _ in other])
    acts: dict[str, list[Rec]] = defaultdict(list)
    for r in p.recs:
        if r.act in _SENSITIVE:
            acts[r.act].append(r)
    if acts and p.points >= 3:
        # an action of the owner's own from a new network is not a sign by itself
        backs = p.net.kind in (HOSTING, VPN) or p.corroborated > 0
        p.says("actions", min(4, 2 * len(acts)), "then: " + ", ".join(ACT_LABEL[a] for a in acts), [r for rs in acts.values() for r in rs], backs)


def _verdict(p: Place) -> str:
    if p.points >= ATTACKER_AT and p.corroborated:
        return "attacker"
    return "suspect" if p.points >= SUSPECT_AT else "none"


def judge(s: Session, h: _History, known: _Known) -> None:
    """Weigh every place of a session, then say what the session is."""
    s.verdict, s.how, s.certainty = "none", "", ""
    if not s.places:
        return
    origin = _origin(s)
    for p in s.places:
        p.points, p.reasons, p.corroborated, p.role, p.verdict = 0, [], 0, "owner", "none"
        _weigh_place(s, p, origin, h, known)
    odd_origin = not origin.usual and (origin.net.kind in (HOSTING, VPN) or any(r.tool for r in origin.signins))
    later = [p for p in s.places if p is not origin and p.key != origin.key and p.first >= origin.first]
    onward = [p for p in later if not p.usual]
    if odd_origin and onward:
        p = onward[0]
        text = f"opened from {origin.net.label or origin.key}, new to the account, and used {_span(p.first - origin.first)} later from {p.net.label or p.key}, also new to it: the path of a relayed sign-in"
        origin.says("relayed", 2, text, [origin.recs[0], p.recs[0]])
        if any(r["code"] in ("other-system", "other-browser") for r in p.reasons):
            origin.says("other-client", 2, "the client that used the session next is not the one that signed in", [origin.recs[0], p.recs[0]], True)
    elif odd_origin and any(p.usual for p in later) and not any(r["code"] == "other-system" for p in later for r in p.reasons):
        # a person who turns a VPN off keeps the session; a relayed one never reaches the person's own network
        origin.says("came-home", -3, "the session then went on from a network the account usually works from", [next(p for p in later if p.usual).recs[0]])
    for p in s.places:
        _weigh_after(s, p)
        p.verdict = _verdict(p)
    bad = [p for p in s.places if p.verdict == "attacker"]
    if bad and origin.verdict != "attacker" and odd_origin and any(p is not origin for p in bad) and not any(r["code"] == "came-home" for r in origin.reasons):
        origin.verdict = "attacker"
        origin.says("relay", 0, "it opened a session an attacker then used", [origin.recs[0]])
    if origin.verdict == "attacker":
        for p in s.places:
            if p.verdict != "attacker" and not p.usual:
                p.verdict = "attacker"
                p.says("same-session", 0, "it used a session an attacker opened", [p.recs[0]])
    # another system on the account's own network is a second device behind the same address, or a
    # stolen session on it: without another sign it stays a question
    for p in s.places:
        p.role = {"attacker": "attacker", "suspect": "suspect"}.get(p.verdict, "owner")
    best = max(s.places, key=lambda p: ({"attacker": 2, "suspect": 1, "none": 0}[p.verdict], p.points))
    s.verdict = best.verdict
    if s.verdict == "none":
        return
    if s.verdict == "attacker":
        s.certainty = "high" if s.sid and best.points >= HIGH_AT and best.corroborated >= 2 else "medium"
    else:
        s.certainty = "low"
    if origin.role != "owner":
        signs = {x for r in (*origin.recs, *s.risks) for x in r.risks}
        proxied = "attackerinthemiddle" in signs or any(r.tool for r in origin.signins) or any(r["code"] == "relayed" for r in origin.reasons)
        if proxied:
            s.how = "aitm"
            origin.role = "relay" if origin.verdict == "attacker" else origin.role
        elif any(r.device_code for r in origin.signins):
            s.how = "device-code"
        elif any(r["code"] == "attacker-device" for r in origin.reasons):
            s.how = "device"
        else:
            s.how = "sign-in"
    else:
        s.how = "replay"


HOW_LABEL = {
    "aitm": "signed in through a phishing proxy (adversary in the middle)",
    "replay": "a session of the account's owner, used by someone else (stolen cookie or token)",
    "device-code": "a token obtained with a device code",
    "device": "signed in as a device the attacker registered",
    "sign-in": "a sign-in that is not the owner's",
}


# ---------------------------------------------------------------------------
# Putting records into sessions
# ---------------------------------------------------------------------------
class _Case:
    def __init__(self, rows: Iterable[dict[str, Any]], settings: dict[str, Any]) -> None:
        rows = list(rows)
        self.settings = settings
        stated: dict[str, int] = {}
        for row in rows:
            d = _data(row)
            row["data"] = d
            if d.get("autonomousSystemNumber") and row.get("ipAddress"):
                try:
                    stated[str(row["ipAddress"]).strip()] = int(d["autonomousSystemNumber"])
                except (TypeError, ValueError):
                    continue
        self.recs = [r for row in rows if (r := read_record(row, stated))]
        self.recs.sort(key=lambda r: (r.ts, str(r.id)))
        # an audit record can name the account by its object id, where the sign-in gives both
        upn = {}
        for row in rows:
            who = str(row.get("user") or "").strip().lower()
            if "@" in who and (oid := guid(row["data"].get("userId"))):
                upn[oid] = who
        for r in self.recs:
            if (oid := guid(r.user)) and oid in upn:
                r.user = upn[oid]
        self.sessions: dict[str, Session] = {}
        self.loose: list[Rec] = []
        self._link()

    def _link(self) -> None:
        by: dict[str, list[Rec]] = defaultdict(list)
        for r in self.recs:
            if "session" in r.ids:
                by[r.ids["session"][0]].append(r)
        requests: dict[str, dict[str, tuple[Rec, str]]] = defaultdict(dict)
        correlations: dict[str, dict[str, tuple[Rec, str]]] = defaultdict(dict)
        for sid, recs in by.items():
            anchor = next((r for r in recs if r.kind == "signin"), recs[0])
            users = Counter(r.user for r in recs if "@" in r.user) or Counter(r.user for r in recs if r.user)
            s = self.sessions[sid] = Session(key=sid, sid=sid, user=users.most_common(1)[0][0] if users else "")
            for r in recs:
                _, name, value = r.ids["session"]
                first = r is anchor
                s.recs.append((r, Link("session", name, value, None if first else anchor.id, "" if first else anchor.ids["session"][1])))
                for what in ("token", "request"):
                    if what in r.ids:
                        requests[r.ids[what][0]].setdefault(sid, (r, r.ids[what][1]))
                if "correlation" in r.ids and r.kind == "signin":
                    correlations[r.ids["correlation"][0]].setdefault(sid, (r, r.ids["correlation"][1]))
        for r in self.recs:
            if "session" in r.ids:
                continue
            if link := self._joins(r, requests, correlations):
                sid, how = link
                self.sessions[sid].recs.append((r, how))
            else:
                self.loose.append(r)
        for s in self.sessions.values():
            s.recs.sort(key=lambda x: (x[0].ts, str(x[0].id)))

    def _joins(self, r: Rec, requests: dict[str, dict[str, tuple[Rec, str]]], correlations: dict[str, dict[str, tuple[Rec, str]]]) -> tuple[str, Link] | None:
        for what in ("token", "request"):
            if what not in r.ids:
                continue
            value, name, written = r.ids[what]
            hit = requests.get(value)
            if hit and len(hit) == 1:
                ((sid, (to, to_field)),) = hit.items()
                mixed = (what == "token") != (to_field.removeprefix("data.") in TOKEN_FIELDS)
                note = "a token's id is the GUID of the request that issued it, in base64url" if mixed else ""
                return sid, Link(what, name, written, to.id, to_field, note)
        if "correlation" in r.ids:
            value, name, written = r.ids["correlation"]
            hit = correlations.get(value)
            if hit and len(hit) == 1:
                ((sid, (to, to_field)),) = hit.items()
                if not r.user or r.user == self.sessions[sid].user or "@" not in r.user:
                    return sid, Link("correlation", name, written, to.id, to_field)
        return None

    # -- records without an identifier --------------------------------------
    def place_loose(self, h: _History) -> tuple[list[Session], int]:
        """Give each record without an identifier to the session it shares an unusual address with,
        or to a group of its account and network; returns the groups, and how many records stay out."""
        at: dict[tuple[str, str], list[tuple[int, Session, Rec]]] = defaultdict(list)
        for s in self.sessions.values():
            s.recs = [(r, k) for r, k in s.recs if k.on != "address"]
            for r, _ in s.recs:
                if r.ip and r.ok is not False:
                    at[(s.user, r.ip)].append((r.ts, s, r))
        for v in at.values():
            v.sort(key=lambda x: x[0])
        usual: dict[tuple[str, str, int], bool] = {}
        groups: dict[tuple[str, str], list[Session]] = defaultdict(list)
        out = 0
        touched: set[str] = set()
        for r in self.loose:
            if not r.user or not r.ip or r.net.kind == PRIVATE or (r.net.kind == MICROSOFT and r.kind != "signin"):
                out += 1
                continue
            key = net_key(r)
            k = (r.user, key, r.ts // DAY)
            if k not in usual:
                usual[k] = bool(h.usual(r.user, key, [r.ip], r.ts, None))
            if usual[k]:
                out += 1
                continue
            near = at.get((r.user, r.ip))
            if near:
                i = bisect_left(near, r.ts, key=lambda x: x[0])
                t, s, to = min(near[max(0, i - 1) : i + 1], key=lambda x: abs(x[0] - r.ts))
                if abs(t - r.ts) <= ADDRESS_REACH:
                    s.recs.append(
                        (
                            r,
                            Link(
                                "address",
                                "ipAddress",
                                r.ip,
                                to.id,
                                "ipAddress",
                                "the record carries no session or token id: same account, same address, near in time",
                            ),
                        )
                    )
                    touched.add(s.key)
                    continue
            mine = groups[(r.user, key)]
            if not mine or r.ts - mine[-1].recs[-1][0].ts > GROUP_GAP:
                digest = hashlib.sha256(f"{r.user}|{key}|{r.ts}".encode()).hexdigest()[:16]
                mine.append(Session(key=f"address-{digest}", sid=None, user=r.user))
            g = mine[-1]
            first = g.recs[0][0] if g.recs else None
            g.recs.append(
                (
                    r,
                    Link(
                        "address",
                        "ipAddress",
                        r.ip,
                        first.id if first else None,
                        "ipAddress" if first else "",
                        "no session or token id in these records: same account, same network, near in time",
                    ),
                )
            )
        for sid in touched:
            self.sessions[sid].recs.sort(key=lambda x: (x[0].ts, str(x[0].id)))
        # a failed sign-in alone, or one action, is no session
        kept = [g for gs in groups.values() for g in gs if any(r.kind == "signin" and r.ok for r, _ in g.recs)]
        out += sum(len(g.recs) for gs in groups.values() for g in gs) - sum(len(g.recs) for g in kept)
        return kept, out

    # -- the whole reading --------------------------------------------------
    def read(self) -> tuple[list[Session], int]:
        bad: set[Any] = set()
        known = _Known()
        groups: list[Session] = []
        left = 0
        for _ in range(PASSES):
            h = _History(self.recs, self.settings, bad)
            groups, left = self.place_loose(h)
            everyone = [*self.sessions.values(), *groups]
            for s in everyone:
                _places(s)
                judge(s, h, known)
            now_bad: set[Any] = set()
            found = _Known()
            for s in sorted(everyone, key=lambda s: s.recs[0][0].ts):
                for p in s.places:
                    if p.verdict != "attacker":
                        continue
                    now_bad.update(r.id for r in p.recs)
                    for ip in p.ips:
                        found.ips.setdefault(ip, (s.key, s.user))
                    for r in p.recs:
                        if r.act == "device":
                            for g in r.named:
                                found.devices.setdefault(g, (s.key, r))
            if now_bad == bad and found.ips.keys() == known.ips.keys() and found.devices.keys() == known.devices.keys():
                break
            bad, known = now_bad, found
        self._follow([s for s in everyone if s.verdict == "attacker"], known)
        return everyone, left

    def _follow(self, attackers: list[Session], known: _Known) -> None:
        """What an attacker's session left behind: the applications it consented to, wherever they act later."""
        apps: dict[str, tuple[Session, Rec]] = {}
        for s in attackers:
            for p in s.places:
                if p.verdict == "attacker":
                    for r in p.recs:
                        if r.act == "consent":
                            for g in r.named:
                                if not _FIRST_PARTY.match(g) and g not in KIT_APPS:
                                    apps.setdefault(g, (s, r))
        if apps:
            for r in self.recs:
                hit = apps.get(r.app) if r.app else None
                if hit and r.ts >= hit[1].ts and not any(x is r for p in hit[0].places for x in p.recs):
                    hit[0].followed.append((r, Link("app", r.app_field, r.app, hit[1].id, "data.Target", "the application this session consented to")))
        for s in attackers:
            for p in s.places:
                for r in p.signins:
                    if r.device and (reg := known.devices.get(r.device)) and reg[0] != s.key:
                        for i, (rec, link) in enumerate(s.recs):
                            if rec is r and link.to is None:
                                s.recs[i] = (
                                    rec,
                                    Link("device", "data.deviceId", r.device, reg[1].id, "data.Target", "the device registered in an attacker's session"),
                                )


# ---------------------------------------------------------------------------
# The result
# ---------------------------------------------------------------------------
def _steps(s: Session) -> Iterator[dict[str, Any]]:
    """A session's records in order, the runs of one operation from one place folded."""
    roles = {id(r): (p.role, i) for i, p in enumerate(s.places) for r in p.recs}
    last: dict[str, Any] | None = None
    fold: tuple[Any, ...] | None = None
    for rec, link in sorted([*s.recs, *s.followed], key=lambda x: (x[0].ts, str(x[0].id))):
        role, place = roles.get(id(rec), ("attacker" if link.on == "app" else "unknown", None))
        key = (rec.op, rec.act, rec.ip, role, link.on, link.field, link.value)
        if last and fold == key and link.to is not None and rec.ts - last["end"] <= FOLD_MS:
            last["count"] += 1
            last["end"] = rec.ts
            if len(last["rows"]) < 50:
                last["rows"].append(rec.id)
            continue
        if last:
            yield last
        fold = key
        last = {
            "ts": rec.ts,
            "end": rec.ts,
            "count": 1,
            "rows": [rec.id],
            "kind": rec.kind,
            "operation": rec.op,
            "act": rec.act,
            "by": role,
            "place": place,
            "ip": rec.ip,
            "app": rec.app_name or KIT_APPS.get(rec.app, ""),
            "summary": rec.summary,
            "link": link.to_dict(),
        }
    if last:
        yield last


def _place_dict(p: Place) -> dict[str, Any]:
    ua = Counter(r.ua for r in p.signins if r.ua)
    return {
        "network": p.net.to_dict(),
        "role": p.role,
        "ips": [ip for ip, _ in p.ips.most_common(20)],
        "ipCount": len(p.ips),
        "country": p.country,
        "city": next((r.city for r in p.recs if r.city), ""),
        "os": p.os,
        "browsers": sorted(p.browsers),
        "userAgent": ua.most_common(1)[0][0][:300] if ua else "",
        "first": p.first,
        "last": p.last,
        "records": len(p.recs),
        "signIns": len(p.signins),
        "usual": p.usual,
        "points": p.points,
        "reasons": p.reasons,
    }


def _session_dict(s: Session, steps: bool = True) -> dict[str, Any]:
    bad = [p for p in s.places if p.verdict == s.verdict] if s.verdict != "none" else []
    theirs = sorted((r for p in bad for r in p.recs), key=lambda r: r.ts)
    follow = [r for r, _ in s.followed]
    ids = {id(r) for r in theirs}
    links = Counter(k.on for r, k in (*s.recs, *s.followed) if id(r) in ids or k.on == "app")
    tokens = sorted({r.ids["token"][2] for r in theirs if "token" in r.ids})
    out: dict[str, Any] = {
        "id": s.key,
        "sessionId": s.sid,
        "user": s.user,
        "verdict": s.verdict,
        "certainty": s.certainty,
        "how": s.how,
        "howLabel": HOW_LABEL.get(s.how, ""),
        "start": s.recs[0][0].ts,
        "end": s.recs[-1][0].ts,
        "records": len(s.recs),
        "service": len(s.service),
        "evidence": sorted({r.evidence for r, _ in s.recs if r.evidence is not None}, key=str),
        "places": [_place_dict(p) for p in s.places],
        "since": theirs[0].ts if theirs else None,
        "until": max((r.ts for r in (*theirs, *follow)), default=None),
        "tokens": tokens[:200],
        "acts": dict(Counter(r.act for r in (*theirs, *follow))),
        "links": dict(links),
        "rowIds": [r.id for r in (*theirs, *follow)][:ROW_ID_CAP],
        "rowCount": len(theirs) + len(follow),
        "followed": len(follow),
    }
    if steps:
        got = []
        cut = 0
        for step in _steps(s):
            if len(got) < STEP_CAP:
                got.append(step)
            else:
                cut += 1
        out["steps"], out["stepsCut"] = got, cut
    return out


def build_sessions(rows: Iterable[dict[str, Any]], settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """The sessions of a case's Microsoft 365 rows, those someone else used first."""
    case = _Case(rows, settings or {})
    everyone, loose = case.read()
    rank = {"attacker": 0, "suspect": 1, "none": 2}
    flagged = sorted((s for s in everyone if s.verdict != "none"), key=lambda s: (rank[s.verdict], s.recs[0][0].ts))
    # a group without an identifier or a sign is only an account at an address
    quiet = [s for s in everyone if s.verdict == "none" and s.sid]
    quiet.sort(key=lambda s: (-len(s.places), -s.recs[-1][0].ts))
    signins = [r for r in case.recs if r.kind == "signin"]
    audits = [r for r in case.recs if r.kind == "audit"]
    named = sum("session" in r.ids for r in signins)
    limits = []
    if signins and not named:
        limits.append(
            "No sign-in in the evidence carries a session id (Microsoft Graph's v1.0 sign-in export leaves it out; the beta export and the audit log's own sign-ins have it): records are joined by address and time only."
        )
    elif not signins and case.recs:
        limits.append("The evidence holds no sign-ins: a session can be followed through the audit log, but not to where it was opened.")
    if signins and not any(r.interactive is False for r in signins):
        limits.append("The evidence holds no non-interactive sign-ins, where a stolen token is usually used again.")
    if audits and not any(r.ids.keys() & {"session", "token"} for r in audits):
        limits.append("No audit record carries a session or token id: what was done in a session is joined by address and time only.")
    if case.recs and case.recs[-1].ts - case.recs[0].ts < SHORT_HISTORY_DAYS * DAY:
        limits.append(f"The evidence covers less than {SHORT_HISTORY_DAYS} days: what is usual for an account is hardly known, so a new network says little.")
    info = ip_networks.table_info()
    return {
        "version": VERSION,
        "sessions": [_session_dict(s) for s in flagged],
        "quiet": [_session_dict(s, steps=False) for s in quiet[:QUIET_CAP]],
        "stats": {
            "rows": len(case.recs),
            "signIns": len(signins),
            "signInsWithSession": named,
            "audits": len(audits),
            "auditsWithSession": sum(bool(r.ids.keys() & {"session", "token"}) for r in audits),
            "sessions": len(case.sessions),
            "attacker": sum(s.verdict == "attacker" for s in flagged),
            "suspect": sum(s.verdict == "suspect" for s in flagged),
            "quiet": len(quiet),
            "unlinked": loose,
            "networkTable": info,
        },
        "limits": limits,
    }


def attacker_sessions(result: dict[str, Any], suspects: bool = False) -> list[dict[str, Any]]:
    """What another part of REMN needs of the sessions an attacker used, from a build's result: the
    account, the ids its records carry, the attacker's addresses, the times, and the rows."""
    out = []
    for s in result["sessions"]:
        if s["verdict"] != "attacker" and not suspects:
            continue
        places = [p for p in s["places"] if p["role"] in ("attacker", "relay", "suspect")]
        out.append(
            {
                "id": s["id"],
                "user": s["user"],
                "sessionId": s["sessionId"],
                "tokens": s["tokens"],
                "addresses": sorted({ip for p in places for ip in p["ips"]}),
                "since": s["since"],
                "until": s["until"],
                "verdict": s["verdict"],
                "certainty": s["certainty"],
                "how": s["how"],
                "rowIds": s["rowIds"],
                "rowCount": s["rowCount"],
            }
        )
    return out


# ---------------------------------------------------------------------------
# A server case
# ---------------------------------------------------------------------------
_PROVIDERS = ("Microsoft 365 Unified Audit Log", "Microsoft Entra ID Sign-in", "Microsoft Entra ID Audit", "Microsoft Entra ID Protection")


def sessions_for_store(store: Any, settings: dict[str, Any] | None = None, cap: int = ROW_CAP) -> dict[str, Any]:
    """Read a server case's Microsoft 365 rows and build its sessions. Past ``cap`` rows the
    sign-ins, directory changes and detections are read first, then the audit records in time order."""
    cur = store.cursor()
    marks = ", ".join("?" for _ in _PROVIDERS)
    total = cur.execute(f'SELECT count(*) FROM events WHERE "provider" IN ({marks})', list(_PROVIDERS)).fetchall()[0][0]
    names = ", ".join(f'"{f}"' for f in ROW_FIELDS)
    paths = [f'$."{k}"' for k in DATA_KEYS]
    order = "CASE WHEN \"provider\" <> ? OR lower(\"operation\") IN ('userloggedin', 'userloginfailed') THEN 0 ELSE 1 END, " if total > cap else ""
    params: list[Any] = [paths, *_PROVIDERS, *([_PROVIDERS[0]] if order else [])]
    cur.execute(
        f'SELECT {names}, json_extract_string("data", ?) FROM events WHERE "provider" IN ({marks}) AND "ts" IS NOT NULL ORDER BY {order}"ts", "id" LIMIT {int(cap)}',
        params,
    )
    rows = []
    while batch := cur.fetchmany(20_000):
        for *head, values in batch:
            row = dict(zip(ROW_FIELDS, head))
            row["data"] = {k: v for k, v in zip(DATA_KEYS, values or ()) if v is not None}
            rows.append(row)
    result = build_sessions(rows, settings)
    result["stats"]["cut"] = max(0, total - cap)
    if total > cap:
        result["limits"].append(f"{total - cap:,} of the case's {total:,} Microsoft 365 records were not read: a build reads {cap:,}, the sign-ins first.")
    return result


__all__ = ["DATA_KEYS", "ROW_FIELDS", "attacker_sessions", "build_sessions", "sessions_for_store"]
