"""What would have stopped it: each step of a story read against the controls that act on it (docs/controls.md).

A pure function over a story's steps and the records behind them, the same for both stores. It says,
for each control and each step the control bears on, one of three things:

- `stops`: the record states what the control refuses (a sign-in that needed one factor only, for MFA);
- `may`: the control acts on such a step, but whether it would have here rests on something the
  records do not state (its configuration, a role, a password, a release date);
- `no`: the control looks as if it would help, and the record shows why it would not have (MFA, on a
  session taken after the MFA prompt).

A control a step gives no reason to weigh is not listed for it. Each verdict carries the code of its
reason (`why`) and its values: the page and the report word it (frontend controls/words.ts).

It also returns what each step needed to happen (`needs`), from the story's sessions, process trees
and hops, so the page can say which later steps fall with a stopped one. What is switched on, since
when and at what cost is the analyst's; the page combines them (controls/replay.ts).

No control here only detects or restores (alerting, log retention, backups): they stop no step.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any

from .chains import _LEGACY_CLIENT_RE, authentication_outcome
from .lineage import host_key, ip_of, is_internal_ip

VERSION = 1
STOPS, MAY, NO = "stops", "may", "no"
# the steps one replay reads, in time order past the ones with a finding
MAX_STEPS = 2_000

_ATTACK = "https://attack.mitre.org/mitigations/"
_LEARN = "https://learn.microsoft.com/en-us/"
# the controls, in the order they are listed: where they are set, ATT&CK's mitigations, the vendor's page
CONTROLS: list[dict[str, Any]] = [
    {"id": "mfa", "group": "identity", "mitigations": ["M1032"], "source": _ATTACK + "M1032/"},
    {"id": "mfa-strong", "group": "identity", "mitigations": ["M1032"], "source": _LEARN + "entra/identity/devices/protecting-tokens-microsoft-entra-id"},
    {"id": "managed-device", "group": "identity", "mitigations": ["M1036"], "source": _LEARN + "entra/identity/conditional-access/concept-conditional-access-grant"},
    {"id": "no-device-code", "group": "identity", "mitigations": ["M1042"], "source": _LEARN + "entra/identity/conditional-access/policy-block-authentication-flows"},
    {"id": "no-legacy-auth", "group": "identity", "mitigations": ["M1015"], "source": _LEARN + "entra/fundamentals/security-defaults"},
    {"id": "app-consent", "group": "identity", "mitigations": ["M1018"], "source": _ATTACK + "M1018/"},
    {"id": "lockout", "group": "identity", "mitigations": ["M1036", "M1027"], "source": _ATTACK + "M1036/"},
    {"id": "security-info", "group": "identity", "mitigations": ["M1032"], "source": _ATTACK + "M1032/"},
    {"id": "role-approval", "group": "identity", "mitigations": ["M1026"], "source": _ATTACK + "M1026/"},
    {"id": "mail-filter", "group": "mail", "mitigations": ["M1049", "M1021"], "source": _ATTACK + "M1049/"},
    {"id": "dmarc", "group": "mail", "mitigations": ["M1054"], "source": _ATTACK + "M1054/"},
    {"id": "attachment-types", "group": "mail", "mitigations": ["M1021"], "source": _ATTACK + "M1021/"},
    {"id": "no-forwarding", "group": "mail", "mitigations": ["M1042"], "source": _LEARN + "defender-office-365/outbound-spam-policies-external-email-forwarding"},
    {"id": "patch", "group": "exposure", "mitigations": ["M1051"], "source": _ATTACK + "M1051/"},
    {"id": "not-exposed", "group": "exposure", "mitigations": ["M1035"], "source": _ATTACK + "M1035/"},
    {"id": "waf", "group": "exposure", "mitigations": ["M1050"], "source": _ATTACK + "M1050/"},
    {"id": "web-write", "group": "exposure", "mitigations": ["M1022"], "source": _ATTACK + "M1022/"},
    {"id": "office", "group": "host", "mitigations": ["M1040", "M1042"], "source": _LEARN + "defender-endpoint/attack-surface-reduction-rules-reference"},
    {"id": "allow-list", "group": "host", "mitigations": ["M1038"], "source": _ATTACK + "M1038/"},
    {"id": "endpoint", "group": "host", "mitigations": ["M1040", "M1049"], "source": _ATTACK + "M1040/"},
    {"id": "tamper", "group": "host", "mitigations": ["M1024"], "source": _ATTACK + "M1024/"},
    {"id": "no-local-admin", "group": "host", "mitigations": ["M1026"], "source": _ATTACK + "M1026/"},
    {"id": "lsass", "group": "host", "mitigations": ["M1043", "M1025"], "source": _LEARN + "windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection"},
    {"id": "service-accounts", "group": "host", "mitigations": ["M1027", "M1041"], "source": _ATTACK + "M1027/"},
    {"id": "laps", "group": "network", "mitigations": ["M1027"], "source": _LEARN + "windows-server/identity/laps/laps-overview"},
    {"id": "remote-exec", "group": "network", "mitigations": ["M1040"], "source": _LEARN + "defender-endpoint/attack-surface-reduction-rules-reference"},
    {"id": "segment", "group": "network", "mitigations": ["M1030"], "source": _ATTACK + "M1030/"},
    {"id": "egress", "group": "network", "mitigations": ["M1037", "M1031"], "source": _ATTACK + "M1037/"},
]  # fmt: skip

# what a record is read for, and nothing else of it leaves the browser (a test compares these with controls/load.ts)
ROW_FIELDS = (
    "id", "ts", "eventId", "provider", "channel", "category", "operation", "status", "computer", "user", "upn", "targetUser", "targetDomain",
    "subjectUser", "logonType", "ipAddress", "workstation", "image", "processName", "parentImage", "parentProcessName", "commandLine",
    "scriptBlockText", "serviceFile", "targetObject", "summary", "auth", "attachments", "fromAddr", "to", "cc", "bcc",
)  # fmt: skip
DATA_KEYS = (
    "authenticationRequirement", "authenticationProtocol", "originalTransferMethod", "clientAppUsed", "isCompliant", "isManaged", "incomingTokenType",
    "ConsentContext.IsAdminConsent", "ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress", "ForwardingAddress",
)  # fmt: skip

_CVE = re.compile(r"(?i)\bcve[-.](\d{4})-(\d{4,7})\b")
_TECHNIQUE = re.compile(r"(?i)^(?:attack\.)?(t\d{4}(?:\.\d{3})?)$")
_SEV = {"critical": 5, "high": 4, "medium": 2, "low": 1}
_OFFICE = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "onenote.exe", "msaccess.exe"})
_REMOTE_PARENTS = frozenset({"psexesvc.exe", "wmiprvse.exe"})
_SHELLS = frozenset({"powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"})
# the attachment types a mail gateway can refuse outright: programs, scripts, shortcuts, disk images
_REFUSED_TYPES = frozenset("exe scr com pif bat cmd ps1 js jse vbs vbe wsf wsh hta lnk iso img vhd vhdx msi msix appx jar chm cpl one reg dll".split())
_PAGE_TYPES = frozenset({"html", "htm", "shtml", "svg"})
# how stories.py and chains.py word a tie to the phishing chain
_IN_CHAIN = "a step of the phishing chain"
_FORWARD_KEYS = ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo", "ForwardingSmtpAddress", "ForwardingAddress")
_ADDRESS = re.compile(r"[\w.+'-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,8})")
_CONSENT_OPS = frozenset({"consent to application.", "consent to application", "add oauth2permissiongrant.", "add app role assignment grant to user."})
_SECURITY_INFO_OPS = frozenset(
    {
        "user registered security info",
        "user registered security info.",
        "user registered all required security info.",
        "user changed default security info.",
        "user updated security info.",
        "admin registered security info.",
        "admin updated security info.",
        "add passkey (device-bound).",
        "add passwordless phone sign-in credential.",
        "register device.",
        "register device",
        "add registered owner to device.",
    }
)
_DEFENDER = re.compile(r"(?i)defender|mppreference|windefend|mpcmdrun")
_SWITCHED_OFF = re.compile(r"(?i)-disable\w{3,40}|disableantispyware|disablerealtimemonitoring|(?:stop|delete|disabled?)\s{1,4}\"?windefend")
_LSASS_DUMP = re.compile(r"(?i)comsvcs|minidump|procdump|sekurlsa")
_PROGRAM_ROOTS = re.compile(r"(?i)^(?:[a-z]:|%\w{1,20}%|\\\?\?\\[a-z]:|\\systemroot)?\\?(windows|program files(?: \(x86\))?)\\")
# folders of Windows a plain user can write to: a path rule that trusts C:\Windows leaves them out
_WINDOWS_WRITABLE = re.compile(r"(?i)\\windows\\(?:temp|tasks|tracing|debug|system32\\spool\\drivers\\color|system32\\tasks)\\")
_EXPLOIT = ("T1190", "T1210", "T1068", "T1203", "T1211", "T1212")
_EGRESS = ("T1071", "T1105", "T1567", "T1572", "T1219", "T1041", "T1095", "T1048", "T1090", "T1102", "T1568", "T1571", "T1573")
_ENDPOINT = ("T1003", "T1055", "T1059", "T1105", "T1204", "T1218", "T1027", "T1486", "T1490", "T1505", "T1543", "T1569", "T1134", "T1574", "T1547")
_ADMIN = ("T1003.001", "T1003.002", "T1003.004", "T1543.003", "T1569.002", "T1685", "T1562", "T1070.001", "T1490", "T1134")

Verdict = tuple[str, str, dict[str, Any]]


def _low(v: Any) -> str:
    return str(v if v is not None else "").strip().lower()


def _flag(v: Any) -> bool | None:
    """A yes or no a record states, None when it does not."""
    return {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}.get(_low(v))


def _base(path: Any) -> str:
    return _low(path).replace("/", "\\").rsplit("\\", 1)[-1].strip('"')


def _data(row: dict[str, Any]) -> dict[str, Any]:
    d = row.get("data")
    return d if isinstance(d, dict) else {}


def _eid(row: dict[str, Any]) -> int:
    try:
        return int(row.get("eventId") or 0)
    except (TypeError, ValueError):
        return 0


def _logon_type(row: dict[str, Any]) -> int:
    try:
        return int(row.get("logonType") or 0)
    except (TypeError, ValueError):
        return 0


def _dicts(v: Any) -> list[dict[str, Any]]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _strings(v: Any) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else []


def _num(v: Any) -> float:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def _own_domains(settings: dict[str, Any]) -> set[str]:
    own = settings.get("internal_domains") or settings.get("internalDomains") or []
    return {_low(d) for d in own if d} if isinstance(own, list) else set()


def _is_own(domain: str, own: set[str]) -> bool:
    return domain in own or any(domain.endswith("." + o) for o in own)


def _outgoing(row: dict[str, Any], own: set[str]) -> bool:
    """A mail one of the organisation's people sent to people outside only."""
    to = [_low(a.get("domain")) for k in ("to", "cc", "bcc") for a in _dicts(row.get(k))]
    return bool(to) and _is_own(_low(row.get("fromAddr")).rsplit("@", 1)[-1], own) and not any(_is_own(d, own) for d in to)


class _Step:
    """A step with what its findings and records say."""

    def __init__(self, st: dict[str, Any], findings: dict[str, dict[str, Any]], rows: dict[str, dict[str, Any]], attacker: set[str], own: set[str]):
        self.id = str(st.get("id") or "")
        self.ts = _num(st.get("ts"))
        self.origin = st.get("origin")
        self.host = st.get("host") or ""
        self.ip = st.get("ip") or ""
        self.phase = st.get("phase")
        self.session = st.get("session")
        self.process = st.get("process")
        self.hops = _strings(st.get("hops"))
        self.accounts = set(_strings(st.get("accounts")))
        self.tie = st.get("tie") if isinstance(st.get("tie"), dict) else {}
        self.refs = _strings(st.get("refs")) or [self.id]
        self.rows = [rows[r] for r in self.refs if r in rows]
        # a folded step is only as sure as the records read of it
        self.unread = len(self.refs) - len(self.rows)
        self.how: set[str] = set()
        self.cves: set[str] = set()
        tech: set[str] = set()
        severe = False
        for f in _dicts(st.get("findings")):
            known = findings.get(str(f.get("key"))) or findings.get(str(f.get("ruleId"))) or {}
            severe = severe or _low(f.get("severity")) in _SEV
            tags = _strings(known.get("tags"))
            for t in _strings(known.get("attack")) + tags:
                if m := _TECHNIQUE.match(t.strip()):
                    tech.add(m.group(1).upper())
            if f.get("ruleId") == "session-theft":
                self.how |= {t for t in tags if t in ("aitm", "replay", "device-code")}
            for text in (str(f.get("title") or ""), *tags):
                self.cves |= {f"CVE-{a}-{b}" for a, b in _CVE.findall(text)}
        self.techniques = tech
        # what the intruder did, not what surrounds it: a flag, a phase from the attacker's address, a step of
        # the phishing chain that is not the person's own (their sign-ins from elsewhere, their reply to the lure)
        theirs = bool(self.ip and self.ip in attacker)
        own_day = st.get("routine") or (self.origin == "cloud" and not theirs) or (self.origin == "mail" and all(_outgoing(r, own) for r in self.rows or [{}]))
        self.attack = severe or (theirs and bool(self.phase)) or (self.tie.get("kind") in ("flag", "chain") and not own_day)
        # a rule that compares two sign-ins cites the owner's too: from elsewhere, on a device the record says is managed
        if self.attack and not theirs and not self.how and self.rows and all(
            _cloud_sign_in(self, r) and _flag(_data(r).get("isCompliant")) for r in self.rows
        ):  # fmt: skip
            self.attack = False
        self.failed = bool(self.rows) and not self.unread and all(authentication_outcome(r) == "failure" for r in self.rows)

    def has(self, *techniques: str) -> bool:
        """One of these techniques, or a sub-technique of one."""
        return any(t == want or t.startswith(want + ".") for t in self.techniques for want in techniques)


class _Case:
    """The story as the controls read it."""

    def __init__(self, steps: list[_Step], lineage: dict[str, Any], settings: dict[str, Any]):
        self.steps = steps
        self.sessions = {str(s.get("id")): s for s in _dicts(lineage.get("sessions"))}
        self.hops = {str(h.get("id")): h for h in _dicts(lineage.get("hops"))}
        self.processes = {str(p.get("id")): p for p in _dicts(lineage.get("processes"))}
        self.domains = _own_domains(settings)
        # the hosts each local account logged on to from another machine
        self.local: dict[str, set[str]] = defaultdict(set)
        for st in steps:
            for r in st.rows:
                if name := _local_logon(r):
                    self.local[name].add(st.host)
        self.failures: list[tuple[float, str, set[str], int]] = [(s.ts, s.ip, s.accounts, len(s.refs)) for s in steps if s.failed]

    def guesses_before(self, st: _Step) -> int:
        """The refused passwords of the same account or address in the day before a sign-in."""
        day = 86_400_000
        return sum(n for ts, ip, who, n in self.failures if 0 <= st.ts - ts <= day and ((ip and ip == st.ip) or who & st.accounts))


def _local_logon(row: dict[str, Any]) -> str:
    """The local account of a logon from another machine: its domain is the host's own name."""
    if _eid(row) != 4624 or _logon_type(row) not in (3, 10):
        return ""
    name, host = _low(row.get("targetUser")), host_key(row.get("computer"))
    return name if name and not name.endswith("$") and name != "anonymous logon" and host and host_key(row.get("targetDomain")) == host else ""


def _cloud_sign_in(st: _Step, row: dict[str, Any]) -> bool:
    return st.origin == "cloud" and authentication_outcome(row) == "success"


def _outside_logon(row: dict[str, Any]) -> int:
    """The logon type of a Windows logon over the network from an internet address, 0 for any other record."""
    kind, ip = _logon_type(row), ip_of(row.get("ipAddress"))
    return kind if _eid(row) == 4624 and kind in (3, 10, 12) and ip and not is_internal_ip(ip) else 0


def _device_code(st: _Step, d: dict[str, Any]) -> bool:
    return "device-code" in st.how or _low(d.get("authenticationProtocol")) == "devicecode" or _low(d.get("originalTransferMethod")) == "devicecodeflow"


def _session_used(st: _Step, d: dict[str, Any]) -> str:
    """How a session was taken when it was not by its password alone: through a relaying page, or replayed."""
    if "aitm" in st.how or st.has("T1557"):
        return "aitm"
    if "replay" in st.how or st.has("T1539", "T1550.004"):
        return "replay"
    return ""


def _requirement(d: dict[str, Any]) -> bool | None:
    r = _low(d.get("authenticationRequirement"))
    return True if "multifactor" in r else False if "singlefactor" in r else None


def _program(row: dict[str, Any]) -> str:
    """The program a record says was started."""
    sysmon = "sysmon" in _low(row.get("provider")) + _low(row.get("channel"))
    return str(row.get("image") or row.get("processName") or "") if _eid(row) == 4688 or (_eid(row) == 1 and sysmon) else ""


# --- the controls: what each says of one record of a step ------------------------------------------


def _mfa(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    d = _data(row)
    if _cloud_sign_in(st, row):
        if _device_code(st, d):
            return NO, "mfa-device-code", {}
        if how := _session_used(st, d):
            return NO, f"mfa-{how}", {}
        met = _requirement(d)
        if met:
            return NO, "mfa-met", {}
        if _LEGACY_CLIENT_RE.match(str(d.get("clientAppUsed") or "")):
            return MAY, "mfa-legacy", {"client": d["clientAppUsed"]}
        return (STOPS, "mfa-single", {}) if met is False else (MAY, "mfa-unknown", {})
    if _outside_logon(row) in (10, 12) or st.has("T1133"):
        return MAY, "mfa-remote", {}
    return None


def _mfa_strong(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    d = _data(row)
    if st.has("T1621"):
        return STOPS, "strong-push", {}
    if not _cloud_sign_in(st, row):
        return None
    if _device_code(st, d):
        return NO, "mfa-device-code", {}
    how = _session_used(st, d)
    if how == "aitm":
        return STOPS, "strong-aitm", {}
    if how == "replay":
        return NO, "mfa-replay", {}
    met = _requirement(d)
    if not met and _LEGACY_CLIENT_RE.match(str(d.get("clientAppUsed") or "")):
        return MAY, "mfa-legacy", {"client": d["clientAppUsed"]}
    if met is False:
        return STOPS, "mfa-single", {}
    return (MAY, "strong-met", {}) if met else (MAY, "mfa-unknown", {})


def _managed_device(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if not _cloud_sign_in(st, row):
        return None
    d = _data(row)
    compliant, managed = _flag(d.get("isCompliant")), _flag(d.get("isManaged"))
    if compliant:
        return NO, "device-managed", {}
    if _session_used(st, d) == "replay":
        return MAY, "device-replay", {}
    if _device_code(st, d):
        return MAY, "device-code", {}
    return (STOPS, "device-unmanaged", {}) if compliant is False and not managed else (MAY, "device-unknown", {})


def _no_device_code(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (STOPS, "device-code-flow", {}) if _cloud_sign_in(st, row) and _device_code(st, _data(row)) else None


def _no_legacy(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    client = str(_data(row).get("clientAppUsed") or "")
    return (STOPS, "legacy", {"client": client}) if _cloud_sign_in(st, row) and _LEGACY_CLIENT_RE.match(client) else None


def _app_consent(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if _low(row.get("operation")) not in _CONSENT_OPS:
        return None
    admin = _flag(_data(row).get("ConsentContext.IsAdminConsent"))
    if admin:
        return NO, "consent-admin", {}
    return (STOPS, "consent-user", {}) if admin is False else (MAY, "consent-unknown", {})


def _lockout(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if authentication_outcome(row) == "success" and (n := case.guesses_before(st)) >= 5:
        return MAY, "guessed", {"n": n}
    return None


def _security_info(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    op = _low(row.get("operation"))
    if op in _SECURITY_INFO_OPS or (op == "update user." and "strongauthentication" in _low(row.get("summary"))):
        return MAY, "security-info", {}
    # a finding over several records names the techniques of them all: the operation says which this one is
    return (MAY, "security-info", {}) if not op and st.has("T1098.005", "T1556.006") else None


def _role_approval(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    op = _low(row.get("operation"))
    return (MAY, "role", {}) if op == "add member to role." or (not op and st.has("T1098.003")) else None


def _mail_filter(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (MAY, "filter", {}) if st.origin == "mail" else None


def _dmarc(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if st.origin != "mail":
        return None
    auth = row.get("auth")
    said = _low(auth.get("dmarc")) if isinstance(auth, dict) else ""
    if said == "fail":
        return STOPS, "dmarc-fail", {}
    return (NO, "dmarc-pass", {}) if said in ("pass", "bestguesspass") else (NO, "dmarc-none", {})


def _attachment_types(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    files = _dicts(row.get("attachments")) if st.origin == "mail" else []
    for kinds, effect, why in ((_REFUSED_TYPES, STOPS, "type-refused"), (_PAGE_TYPES, MAY, "type-page")):
        for f in files:
            ext = next((e for e in (_low(f.get("ext")).lstrip("."), _low(f.get("realExt")).lstrip(".")) if e in kinds), "")
            if ext:
                return effect, why, {"ext": ext}
    if any(str(x).startswith("archive_contains") for f in files for x in f.get("flags") or []):
        return MAY, "type-archive", {}
    return (NO, "type-usual", {}) if any(not f.get("inline") for f in files) else None


def _no_forwarding(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    d = _data(row)
    said = " ".join(str(d[k]) for k in _FORWARD_KEYS if d.get(k))
    if not said:
        return None
    to = {_low(x) for x in _ADDRESS.findall(said)}
    if not to:
        return MAY, "forward-unknown", {}
    own = case.domains | {_low(x) for x in _ADDRESS.findall(f"{row.get('user') or ''} {row.get('upn') or ''}")}
    outside = sorted(x for x in to if not _is_own(x, own))
    return (STOPS, "forward-out", {"domain": outside[0]}) if outside else (NO, "forward-in", {})


def _patch(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    # a named vulnerability is a control of its own (patch:CVE-...), dated by the analyst
    return (MAY, "patch-unnamed", {}) if st.has(*_EXPLOIT) and not st.cves else None


def _not_exposed(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if kind := _outside_logon(row):
        return STOPS, "exposed-smb" if kind == 3 else "exposed-rdp", {"ip": ip_of(row.get("ipAddress"))}
    return (MAY, "exposed-service", {}) if st.has("T1133") else None


def _waf(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (MAY, "waf", {}) if st.has("T1190") else None


def _web_write(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (MAY, "web-write", {}) if st.has("T1505.003") else None


def _office(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if st.origin == "mail":
        for f in _dicts(row.get("attachments")):
            if f.get("category") == "office_macro" or any(str(x).startswith(("macro_", "office_macro")) for x in f.get("flags") or []):
                return STOPS, "macro-mail", {}
        return None
    parent = _base(row.get("parentImage") or row.get("parentProcessName"))
    return (STOPS, "office-child", {"parent": parent}) if _program(row) and parent in _OFFICE else None


def _allow_list(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    path = _program(row)
    if not path and _eid(row) in (7045, 4697):
        path = str(row.get("serviceFile") or "").strip().strip('"')
    if not path or "\\" not in path:
        return None
    name = _base(path)
    if _PROGRAM_ROOTS.match(path) and not _WINDOWS_WRITABLE.search(path):
        return (MAY, "allow-script", {"name": name}) if name.split(" ")[0] in _SHELLS else (NO, "allow-trusted", {"name": name})
    return STOPS, "allow-path", {"name": name}


def _endpoint(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (MAY, "endpoint", {}) if st.origin == "host" and st.has(*_ENDPOINT) else None


def _tamper(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    text = " ".join(str(row.get(k) or "") for k in ("commandLine", "scriptBlockText", "targetObject", "summary", "provider", "channel"))[:20_000]
    if not st.has("T1685", "T1562") or not _DEFENDER.search(text):
        return None
    return (STOPS, "defender-off", {}) if _SWITCHED_OFF.search(text) else (MAY, "defender-changed", {})


def _no_local_admin(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if st.origin != "host":
        return None
    if st.has("T1548.002"):
        return STOPS, "uac", {}
    return (MAY, "needs-admin", {}) if st.has(*_ADMIN) or _eid(row) in (1102, 7045, 4697) else None


def _lsass(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    if not st.has("T1003.001"):
        return None
    command = f"{row.get('commandLine') or ''} {row.get('scriptBlockText') or ''}"[:20_000]
    return (STOPS, "lsass-read", {}) if _eid(row) == 10 or _LSASS_DUMP.search(command) else (MAY, "lsass", {})


def _service_accounts(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (MAY, "roasting", {}) if st.has("T1558.003", "T1558.004") else None


def _laps(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    name = _local_logon(row)
    if not name:
        return None
    hosts = len(case.local[name])
    return (STOPS, "local-reused", {"account": name, "n": hosts}) if hosts > 1 else (MAY, "local-once", {"account": name})


def _remote_exec(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    parent = _base(row.get("parentImage") or row.get("parentProcessName"))
    if _program(row) and parent in _REMOTE_PARENTS:
        return STOPS, "remote-child", {"parent": parent}
    return (MAY, "remote-service", {}) if _eid(row) in (7045, 4697) and any(case.hops.get(h, {}).get("kind") == "remote-service" for h in st.hops) else None


def _segment(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    for hid in st.hops:
        h = case.hops.get(hid) or {}
        src = h.get("from") if isinstance(h.get("from"), dict) else {}
        where = src.get("host") or src.get("ip")
        if where and not src.get("external") and where != h.get("to") and st.host == h.get("to"):
            return MAY, "segment", {"from": where, "to": h.get("to"), "kind": h.get("kind")}
    return None


def _egress(st: _Step, row: dict[str, Any], case: _Case) -> Verdict | None:
    return (MAY, "egress", {}) if st.origin == "host" and st.has(*_EGRESS) else None


_READ: dict[str, Callable[[_Step, dict[str, Any], _Case], Verdict | None]] = {
    "mfa": _mfa,
    "mfa-strong": _mfa_strong,
    "managed-device": _managed_device,
    "no-device-code": _no_device_code,
    "no-legacy-auth": _no_legacy,
    "app-consent": _app_consent,
    "lockout": _lockout,
    "security-info": _security_info,
    "role-approval": _role_approval,
    "mail-filter": _mail_filter,
    "dmarc": _dmarc,
    "attachment-types": _attachment_types,
    "no-forwarding": _no_forwarding,
    "patch": _patch,
    "not-exposed": _not_exposed,
    "waf": _waf,
    "web-write": _web_write,
    "office": _office,
    "allow-list": _allow_list,
    "endpoint": _endpoint,
    "tamper": _tamper,
    "no-local-admin": _no_local_admin,
    "lsass": _lsass,
    "service-accounts": _service_accounts,
    "laps": _laps,
    "remote-exec": _remote_exec,
    "segment": _segment,
    "egress": _egress,
}


def _of_step(control: str, st: _Step, case: _Case) -> Verdict | None:
    """What a control says of a step: what it says of all its records, or `may` when they differ or
    were not all read. A step whose records were not posted is read by its findings alone."""
    read = [_READ[control](st, row, case) for row in st.rows or [{}]]
    said = [v for v in read if v]
    if not said:
        return None
    first = said[0]
    if len({v[0] for v in said}) > 1 or len(said) < len(read):
        best = next((v for want in (STOPS, MAY) for v in said if v[0] == want), None)
        return (MAY, "some-records", {"n": sum(v[0] == best[0] for v in said), "of": len(read)}) if best else first
    if first[0] == STOPS and st.unread:
        return MAY, "unread-records", {"n": st.unread, "of": len(st.refs)}
    return first


# --- what a step needed ----------------------------------------------------------------------------


def needs(case: _Case) -> list[dict[str, Any]]:
    """What led to what among the steps, as the replay follows it. `all`: the later step cannot do
    without the earlier one; otherwise the earlier ones are alternatives, and it falls when all of them
    do. `sure`: a record ties the two (a logon id, a process id); otherwise time, place or an address does."""
    steps = case.steps
    order = {s.id: i for i, s in enumerate(steps)}
    of_ref = {r: s.id for s in steps for r in s.refs}
    out: dict[tuple[str, str], dict[str, Any]] = {}

    def tie(a: str | None, b: str, kind: str, whole: bool, sure: bool) -> None:
        if a and a in order and order[a] < order[b]:
            cur = out.get((a, b))
            if not cur or (whole, sure) > (cur["all"], cur["sure"]):
                out[(a, b)] = {"from": a, "to": b, "kind": kind, "all": whole, "sure": sure}

    heads: dict[str, str] = {}
    for st in steps:
        s = case.sessions.get(str(st.session))
        if s:
            head = heads.setdefault(str(st.session), of_ref.get(str(s.get("logonRef"))) or "")
            tie(head, st.id, "session", True, True)

    def created(p: dict[str, Any]) -> str | None:
        return next((of_ref[r] for r in _strings(p.get("refs")) if r in of_ref), None)

    for st in steps:
        p = case.processes.get(str(st.process))
        if p and created(p) == st.id:
            p = case.processes.get(str(p.get("parent")))
        for _ in range(8):
            if not p:
                break
            if (c := created(p)) and c != st.id:
                tie(c, st.id, "process", True, True)
                break
            p = case.processes.get(str(p.get("parent")))

    def open_on(host: Any, ts: float) -> list[dict[str, Any]]:
        return [
            s for sid in heads
            if heads[sid] and (s := case.sessions[sid]).get("host") == host and _num(s.get("start")) <= ts and (s.get("end") is None or ts <= _num(s.get("end")))
        ]  # fmt: skip

    in_hop: dict[str, list[_Step]] = defaultdict(list)
    for st in steps:
        for hid in st.hops:
            in_hop[hid].append(st)
    for hid, members in in_hop.items():
        h = case.hops.get(hid)
        if not h:
            continue
        first = members[0]
        for st in members[1:]:
            tie(first.id, st.id, "hop", True, h.get("confidence") == "strong")
        src = h["from"].get("host") if isinstance(h.get("from"), dict) else None
        if src and src != h.get("to"):
            who = _base(_low(h.get("account"))).split("@")[0]
            there = [s for s in open_on(src, _num(h.get("ts"))) if _base(_low(s.get("account"))).split("@")[0] == who]
            for s in there[-1:]:
                tie(heads[str(s["id"])], first.id, "source", True, h.get("confidence") == "strong" and len(there) == 1)

    # the ways in from an address, each an alternative to the others; a refused sign-in is none, a new one
    # needs no earlier one, and a Windows logon opens no cloud session
    ways: dict[tuple[str, Any], list[_Step]] = defaultdict(list)
    mails: list[_Step] = []
    for st in steps:
        entered = any(authentication_outcome(r) == "success" for r in st.rows)
        if st.ip and not any(authentication_outcome(r) for r in st.rows):
            for w in ways.get((st.ip, st.origin), ()):
                tie(w.id, st.id, "address", False, st.origin == "cloud" and bool(w.accounts & st.accounts))
        if st.ip and st.attack and entered:
            ways[(st.ip, st.origin)].append(st)
        if st.origin == "mail":
            if st.attack:
                mails.append(st)
            continue
        for m in mails:
            if m.accounts and st.accounts and not m.accounts & st.accounts:
                continue
            basis = str(st.tie.get("basis") or "")
            if st.tie.get("kind") == "chain" or _IN_CHAIN in basis:
                # a file by the attachment's name came with the message; a domain it links to is also reached without it
                tie(m.id, st.id, "mail", False, "mail attachment" in basis)
            elif st.attack and entered:
                # the password may have come from the lure: nothing in the records says so
                tie(m.id, st.id, "lure", False, False)
    # last, time and place: what happened on a host while one of the story's sessions was open there
    tied = {b for _, b in out}
    for st in steps:
        if st.id not in tied and st.origin == "host" and st.host and not st.session:
            for s in open_on(st.host, st.ts)[-1:]:
                tie(heads[str(s["id"])], st.id, "presence", True, False)
    return sorted(out.values(), key=lambda e: (order[e["to"]], order[e["from"]]))


def replay(story: dict[str, Any], findings: Iterable[dict[str, Any]], rows: dict[str, Any], settings: dict[str, Any] | None = None) -> dict[str, Any]:
    """Each control against each step of a story. `rows` holds the records by reference (event:12)."""
    known: dict[str, dict[str, Any]] = {}
    for f in findings:
        for k in ("ruleId", "key"):
            if f.get(k):
                known.setdefault(str(f[k]), f)
    attacker = set(_strings(story.get("attackerAddresses")))
    # posted by the page: an identifier that is not a number or a text is read as absent
    held = {str(k): v if isinstance(v.get("eventId"), (int, str)) else {**v, "eventId": None} for k, v in rows.items() if isinstance(v, dict)}
    own = _own_domains(settings or {})
    subject = story.get("subject") if isinstance(story.get("subject"), dict) else {}
    if not own and "@" in (label := _low(subject.get("label"))):
        # a case whose own domains are not set: the domain of the person the story is about, to tell their mails apart
        own = {label.rsplit("@", 1)[-1]}
    all_steps = sorted((_Step(s, known, held, attacker, own) for s in _dicts(story.get("steps")) if s.get("id")), key=lambda s: (s.ts, s.id))
    kept = all_steps
    if len(all_steps) > MAX_STEPS:
        first = sorted(all_steps, key=lambda s: not s.attack)[:MAX_STEPS]
        ids = {s.id for s in first}
        kept = [s for s in all_steps if s.id in ids]
    lineage = story.get("lineage") if isinstance(story.get("lineage"), dict) else {}
    case = _Case(kept, lineage, settings or {})
    verdicts: list[dict[str, Any]] = []
    used: set[str] = set()
    cves: set[str] = set()
    for st in kept:
        # a password refused at the time needed no control; what surrounds the attack is not judged
        if not st.attack or st.failed:
            continue
        for control in _READ:
            if v := _of_step(control, st, case):
                used.add(control)
                verdicts.append({"control": control, "step": st.id, "effect": v[0], "why": v[1], "args": v[2]})
        for cve in sorted(st.cves):
            cves.add(cve)
            # a fix stops the step only if it existed by then, which the analyst's date says
            verdicts.append({"control": f"patch:{cve}", "step": st.id, "effect": MAY, "why": "patch-undated", "args": {"cve": cve}, "dated": True})
    patch = next(c for c in CONTROLS if c["id"] == "patch")
    controls = [c for c in CONTROLS if c["id"] in used]
    named = [{**patch, "id": f"patch:{c}", "cve": c, "source": f"https://nvd.nist.gov/vuln/detail/{c}"} for c in sorted(cves)]
    return {
        "version": VERSION,
        "controls": controls + named,
        "verdicts": verdicts,
        "needs": needs(case),
        "steps": [{"id": s.id, "attack": s.attack, "failed": s.failed} for s in kept],
        "stats": {
            "steps": len(all_steps),
            "read": len(kept),
            "attack": sum(s.attack and not s.failed for s in kept),
            "failed": sum(s.attack and s.failed for s in kept),
            "withoutRecord": sum(s.attack and not s.rows for s in kept),
        },
    }
