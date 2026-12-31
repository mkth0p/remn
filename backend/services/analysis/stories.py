"""
Stories: what happened to each person and each host, read as ATT&CK phases.

A story is an incident: the records about one person (an identity of the resolver) or, when the
records name no person, one host, over a stretch of time. It starts from what raised a flag: a
finding of medium severity or more, or a phishing mail and what followed it (the mail-led chains),
or low findings of several rules on one person or host within a week that add up (risk-based
alerting). A mail received, or a password guessed wrong, starts no story on its own: it joins the
story of its person when there is one, and otherwise stays with its campaign.

Every step says why it belongs to the story and how surely:

- **strong**: the record names the person by a form a record joined to them, or it is activity
  of their logon session (its logon id), a process started by one in the story, or evidence of
  their way into a host (the service installed through the service manager's pipe their admin
  share connection opened, for one);
- **medium**: the record names the person by a form the organisation rules joined, lineage ties
  it to them by time only (a program WMI started just after their network logon, a service
  installed just after their admin share), it came from an address the story's findings name, or
  it follows the phishing mail's link or attachment (the chains' notes).

A flag whose record ties it to no account or session of anyone's (SYSTEM's, a service's, a
machine's) is the host's, never the person's who was at the host then: the host's story says who
was on and links to theirs.

Weak ties never put a record in a story, and a person's name alone never puts a program they ran
in one: it must run in the story's session or process tree, or carry a finding. One person's
flags that start a story more than two days apart are two incidents; a mail received or a failed
logon joins the nearest, never two. A step reads as a phase from its rule's tactic, else its
technique, else what the record is: a phishing mail is initial access, a log cleared is defense
impairment, a scheduled task is persistence. Routine records (logons, sign-ins, mailbox reads
without a finding) are folded into one step per run. A story past its step cap keeps its flags
and the steps that change what an intruder holds first, then the context rarest in the case, and
says how many it cut. Its score follows the heaviest run of its findings in ATT&CK's order, each
weighing its severity times how far its rule's measure says it can be believed.

Stories that share the attacker's infrastructure (an address, a sender domain, a link domain, an
attachment, a forwarding address, a consented application) form a campaign; so do the mails a
phishing sender sent and the accounts a password spray tried. An address most of the
organisation's users sign in from (its NAT, its VPN) is not the attacker's.
"""

from __future__ import annotations

import hashlib
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable
from functools import lru_cache
from typing import Any

from services.reference.lists import builtin_list

from .chains import _IDENT_SQL, authentication_outcome, build_chains, mail_recipients, netbios_hints, same_org_domain
from .identity import CONFIDENCE_RANK, MEDIUM, STRONG, WEAK, Form, Record, Resolver, account_forms, base_name, event_record, kind_of, mail_record, resolve
from .lineage import Lineage, build_lineage, host_key, ip_of, is_internal_ip, other_credentials
from .lookalike import registrable

VERSION = 1
# ATT&CK v19's tactics in the order an intrusion reads (Defense Evasion is now Stealth and Defense Impairment)
PHASES: list[tuple[str, str]] = [
    ("reconnaissance", "Reconnaissance"),
    ("resource-development", "Resource development"),
    ("initial-access", "Initial access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege escalation"),
    ("stealth", "Stealth"),
    ("defense-impairment", "Defense impairment"),
    ("credential-access", "Credential access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]
PHASE_LABEL = dict(PHASES)
PHASE_ORDER = {p: i for i, (p, _) in enumerate(PHASES)}
# rule tags that name a tactic, beyond the tactic's own name
_TAG_PHASE = {p: p for p, _ in PHASES} | {
    "defense-evasion": "stealth",
    "evasion": "stealth",
    "log-tampering": "defense-impairment",
    "phishing": "initial-access",
    "brute-force": "credential-access",
    "mailbox": "collection",
    "forwarding": "collection",
}
# each technique's tactic, where a technique has several the one it plays in an intrusion story
_TECHNIQUE_PHASE: dict[str, str] = {}
for _phase, _ids in {
    "reconnaissance": "T1589 T1590 T1591 T1592 T1593 T1594 T1595 T1596 T1597 T1598",
    "resource-development": "T1583 T1584 T1585 T1586 T1587 T1588 T1608 T1650",
    "initial-access": "T1078 T1091 T1133 T1189 T1190 T1195 T1199 T1200 T1566 T1659",
    "execution": "T1047 T1059 T1072 T1106 T1129 T1203 T1204 T1559 T1569 T1609 T1610 T1648",
    "persistence": "T1037 T1053 T1098 T1136 T1137 T1176 T1197 T1505 T1542 T1543 T1546 T1547 T1554 T1574",
    "privilege-escalation": "T1068 T1134 T1484 T1548 T1611",
    "stealth": "T1006 T1014 T1027 T1036 T1055 T1070 T1112 T1127 T1140 T1202 T1207 T1211 T1216 T1218 T1220 T1221 T1222 T1480 T1497 T1553 "
    "T1564 T1599 T1600 T1601 T1620 T1622 T1684",
    "defense-impairment": "T1562 T1685 T1686 T1687 T1688 T1689 T1690",
    "credential-access": "T1003 T1040 T1056 T1110 T1111 T1187 T1212 T1528 T1539 T1552 T1555 T1556 T1557 T1558 T1606 T1621 T1649",
    "discovery": "T1007 T1010 T1012 T1016 T1018 T1033 T1046 T1049 T1057 T1069 T1082 T1083 T1087 T1120 T1124 T1135 T1201 T1217 T1482 "
    "T1518 T1526 T1538 T1580 T1613 T1614 T1615 T1619 T1652",
    "lateral-movement": "T1021 T1080 T1210 T1534 T1550 T1563 T1570",
    "collection": "T1005 T1025 T1039 T1074 T1113 T1114 T1115 T1119 T1123 T1125 T1185 T1213 T1530 T1560 T1602",
    "command-and-control": "T1001 T1008 T1071 T1090 T1092 T1095 T1102 T1104 T1105 T1132 T1205 T1219 T1568 T1571 T1572 T1573",
    "exfiltration": "T1011 T1020 T1029 T1030 T1041 T1048 T1052 T1537 T1567",
    "impact": "T1485 T1486 T1489 T1490 T1491 T1495 T1496 T1498 T1499 T1529 T1531 T1561 T1565 T1657",
}.items():
    for _t in _ids.split():
        _TECHNIQUE_PHASE[_t] = _phase

SEV_WEIGHT = {"critical": 5, "high": 4, "medium": 2, "low": 1, "info": 0}
_SEV_NAME = {5: "critical", 4: "high", 2: "medium", 1: "low", 0: "info"}
# what a Unified Audit Log or Entra operation is, as a phase (with no finding on it)
_OP_PHASE = {
    "mailitemsaccessed": ("collection", "mail read"),
    "new-inboxrule": ("collection", "an inbox rule"),
    "set-inboxrule": ("collection", "an inbox rule"),
    "updateinboxrules": ("collection", "an inbox rule"),
    "set-mailbox": ("collection", "mailbox settings changed"),
    "add-mailboxpermission": ("persistence", "mailbox permission granted"),
    "consent to application.": ("credential-access", "consent to an application"),
    "add app role assignment grant to user.": ("credential-access", "consent to an application"),
    "add member to role.": ("privilege-escalation", "a directory role granted"),
    "add user.": ("persistence", "an account created"),
    "reset user password.": ("persistence", "a password reset"),
    "filedownloaded": ("collection", "a file downloaded"),
    "filesyncdownloadedfull": ("collection", "files synced down"),
    "anonymouslinkcreated": ("exfiltration", "an anonymous link created"),
    "update conditional access policy.": ("defense-impairment", "conditional access changed"),
}
_ROUTINE_OPS = {"mailitemsaccessed", "fileaccessed", "filepreviewed", "filemodified", "filedownloaded", "userloggedin", "signin"}
_ROUTINE_EVENTS = {4624, 4625, 4634, 4647, 4672, 4776, 4768, 4769, 5140, 5145, 3, 22, 11, 7, 10}
_ACCOUNT_EVENTS = {4720: "an account created", 4722: "an account enabled", 4724: "a password reset", 4738: "an account changed"}
_GROUP_EVENTS = {4728, 4732, 4756}
_FOLD_MS = 10 * 60_000
_CONTEXT_BEFORE = 60 * 60_000
# what a person does at a host and what Windows logs of it under its own accounts (a service, a
# task, a firewall rule, a handle) fall within minutes of each other
_NEAR_MS = 15 * 60_000
# the sessions a person sits at: at the console, over RDP, with cached credentials
_SEATED = frozenset({2, 10, 11, 12})
# a story's confidence: how many of its flagged steps a record ties to its subject (story_confidence)
STORY_HIGH, STORY_MEDIUM, STORY_LOW = "high", "medium", "low"
# an outside address at least this many people of one organisation sign in from, with no finding, and
# more than half of its people seen signing in from outside, is its own egress (a tenant of three has one)
SHARED_EGRESS_PEOPLE = 2
# what a browser case's identities are read from: the rows it posted around its flags, not the whole case
ROWS_SCOPE = "the rows this build read (not the whole case)"
# an incident joins at most this many stories, the highest-scoring first (Defender XDR caps what
# one incident correlates too); the others stay stories of their own and the incident says so
INCIDENT_CAP = 20
# what an intruder left or used (_marks) joins two stories up to this far apart: a web shell is come
# back to weeks later. An outside address joins stories of two subjects only within the gap: a week
# later it can be someone else's
_RETURN_MS = 30 * 24 * 3600_000
# a host with a sure sign of an intruder and another within the week is one compromise until shown otherwise
_AGAIN_MS = 7 * 24 * 3600_000
# the programs that answer the network: a shell one of them starts is its attacker's, whoever they are
_WORKERS = frozenset(
    "w3wp.exe httpd.exe nginx.exe tomcat.exe tomcat7.exe tomcat8.exe tomcat9.exe tomcat10.exe java.exe php-cgi.exe php.exe sqlservr.exe umworkerprocess.exe ws_tomcatservice.exe".split()
)
_HTTP_METHODS = frozenset({"get", "post", "head", "put", "delete", "options", "patch", "propfind", "connect", "trace", "debug"})
# a remote administration tool's own service: two administrators' use of it is not one intrusion
_TOOL_SERVICES = frozenset({"psexesvc", "paexec", "remcomsvc"})


def _sev(v: Any) -> int:
    return SEV_WEIGHT.get(str(v or "").lower(), 0)


def _eid(ev: dict[str, Any]) -> int:
    try:
        return int(ev.get("eventId") or 0)
    except (TypeError, ValueError):
        return 0


def _ts(row: dict[str, Any]) -> int:
    v = row.get("ts") if row.get("ts") is not None else row.get("date")
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _hid(*parts: Any) -> str:
    return hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def _is_cloud(ev: dict[str, Any]) -> bool:
    p = str(ev.get("provider") or "").lower()
    # the Exchange Online message trace is the tenant's too, though neither audit log nor Entra
    return "unified audit" in p or "entra" in p or "exchange online" in p or str(ev.get("category") or "").lower().startswith(("m365", "entra"))


def _op(ev: dict[str, Any]) -> str:
    return str(ev.get("operation") or "").strip().lower()


def _is_process_creation(ev: dict[str, Any]) -> bool:
    """A program started (4688, Sysmon 1): what a person's routine day is mostly made of."""
    eid = _eid(ev)
    return eid == 4688 or (eid == 1 and "sysmon" in (str(ev.get("provider") or "") + str(ev.get("channel") or "")).lower())


# --- phases ---------------------------------------------------------------------------------------


def finding_phase(f: dict[str, Any]) -> tuple[str | None, str]:
    """A finding's phase: its rule's first tactic tag, else its first technique's tactic."""
    by_technique = None
    for t in f.get("attack") or []:
        m = re.match(r"(?i)(?:attack\.)?(t\d{4})", str(t))
        if m and m.group(1).upper() in _TECHNIQUE_PHASE:
            by_technique = (_TECHNIQUE_PHASE[m.group(1).upper()], f"technique {str(t).upper()}")
            break
    for t in f.get("tags") or []:
        p = _TAG_PHASE.get(str(t).lower())
        if p:
            # ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment: the technique says which
            if str(t).lower() in ("defense-evasion", "evasion") and by_technique and by_technique[0] in ("stealth", "defense-impairment"):
                return by_technique[0], f"rule tag {t}, {by_technique[1]}"
            return p, f"rule tag {t}"
    return by_technique if by_technique else (None, "")


def record_phase(row: dict[str, Any], source: str, attacker: set[str]) -> tuple[str | None, str]:
    """A record's phase from what it is, for a record no finding reads; None for context."""
    if source == "mails":
        return "initial-access", "a phishing mail"
    eid = _eid(row)
    prov = (str(row.get("provider") or "") + str(row.get("channel") or "")).lower()
    ip = ip_of(row.get("ipAddress"))
    if _is_cloud(row):
        op = _op(row)
        outcome = authentication_outcome(row)
        if outcome == "failure":
            return "credential-access", "a failed sign-in"
        if outcome == "success" or op in ("signin", "userloggedin"):
            return ("initial-access", "a sign-in from an address the story's findings name") if ip in attacker else (None, "a sign-in")
        hit = _OP_PHASE.get(op)
        return hit if hit else (None, op or "a cloud record")
    if eid == 4625:
        return "credential-access", "a failed logon"
    if eid == 4624 and (other := other_credentials(row)):
        # runas /netonly, pass-the-hash tooling: the account used on the network is another, as with explicit credentials
        return "lateral-movement", f"used other credentials ({other}) for the network"
    if eid == 4624:
        lt = int(row.get("logonType") or 0)
        if lt in (10, 12):
            return ("initial-access", "an RDP logon from outside") if ip and not is_internal_ip(ip) else ("lateral-movement", "an RDP logon")
        if ip in attacker:
            return "initial-access", "a logon from an address the story's findings name"
        return None, "a logon"
    if eid in (1102, 104):
        return "defense-impairment", "a log cleared"
    if eid in (4698, 4702):
        return "persistence", "a scheduled task"
    if eid in (7045, 4697) and "sysmon" not in prov:
        return "persistence", "a service installed"
    if eid in _GROUP_EVENTS:
        return "persistence", "a member added to a group"
    if eid in _ACCOUNT_EVENTS:
        return "persistence", _ACCOUNT_EVENTS[eid]
    if eid == 4648:
        return "lateral-movement", "explicit credentials"
    if eid in (5140, 5145) and re.search(r"(?i)\\(admin\$|[a-z]\$)$", str(row.get("shareName") or "")):
        return "lateral-movement", "an admin share opened"
    if eid == 4104:
        return "execution", "a PowerShell script block"
    if _is_process_creation(row):
        return "execution", "a program ran"
    return None, ""


# --- steps ----------------------------------------------------------------------------------------


def _title(row: dict[str, Any], source: str) -> str:
    if source == "mails":
        who = ", ".join(mail_recipients(row)[:3])
        return f"Mail from {row.get('fromAddr') or '?'} to {who or '?'}: {row.get('subject') or '(no subject)'}"[:240]
    s = str(row.get("summary") or "").strip()
    if s and not re.fullmatch(r"Event \d+", s):
        return s[:240]
    eid = _eid(row)
    return f"{row.get('description') or ('Event ' + str(eid)) if eid else (row.get('operation') or 'record')}"[:240]


def _fold_key(row: dict[str, Any], source: str, host: str = "") -> str | None:
    """Records that fold into one step when they repeat: logons, sign-ins, mailbox reads, share access."""
    if source == "mails":
        return None
    if _is_cloud(row):
        op = _op(row)
        if op in _ROUTINE_OPS or authentication_outcome(row):
            return f"cloud|{op}|{row.get('ipAddress') or ''}|{authentication_outcome(row) or row.get('status') or ''}"
        return None
    eid = _eid(row)
    if eid in _ROUTINE_EVENTS:
        return f"host|{eid}|{host}|{row.get('ipAddress') or ''}|{row.get('logonType') or ''}|{row.get('shareName') or ''}"
    return None


def _addr_of(forms: list[Form]) -> list[str]:
    return [f.value for f in forms if f.kind == "addr"]


class _Case:
    """What the builder reads: rows, findings and the accounts each record names, the identities and the lineage."""

    def __init__(
        self,
        events: list[dict[str, Any]],
        mails: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        settings: dict[str, Any],
        resolver: Resolver | None = None,
    ):
        self.settings = settings
        self.internal = {str(d).lower().strip(".") for d in (settings.get("internal_domains") or settings.get("internalDomains") or []) if d}
        self.rows: dict[str, tuple[dict[str, Any], str]] = {}
        for e in events:
            if e.get("id") is not None:
                self.rows[f"event:{e['id']}"] = (e, "events")
        for m in mails:
            if m.get("id") is not None:
                self.rows[f"mail:{m['id']}"] = (m, "mails")
        self.f_by_ref: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for f in findings:
            prefix = "mail" if f.get("source") == "mails" else "event"
            for r in f.get("refs") or []:
                ref = f"{prefix}:{r}"
                if ref in self.rows:
                    self.f_by_ref[ref].append(f)
        # the accounts each record names, read once for the resolver and for the stories
        records: dict[str, Record] = {}
        ev_recs, ml_recs = [], []
        for rows, recs, read, prefix in ((events, ev_recs, event_record, "event"), (mails, ml_recs, mail_record, "mail")):
            for row in rows:
                recs.append(rec := read(row))
                if row.get("id") is not None:
                    records[f"{prefix}:{row['id']}"] = rec
        # a server case resolves the whole case's accounts, not only the rows selected around its flags;
        # a browser case posts those rows only, and its joins say so
        self.identity_scope = "case" if resolver else "rows"
        self.resolver = resolver or resolve(
            settings=settings,
            records=ev_recs + ml_recs,
            netbios_pairs=[p for e in events for p in netbios_hints(e)],
            scope=ROWS_SCOPE,
        )
        self.lineage: Lineage = build_lineage(events, settings)
        # the people each record names, and each person's and address's records in time order
        self.named: dict[str, dict[str, tuple[str, str]]] = {}
        self.by_identity: dict[str, list[tuple[int, str]]] = defaultdict(list)
        self.by_ip: dict[str, list[tuple[int, str]]] = defaultdict(list)
        for ref, (row, source) in self.rows.items():
            rec = records[ref]
            got: dict[str, tuple[str, str]] = {}
            for iid, role, conf in self.resolver.of_record(rec):
                if conf != WEAK and self.storied(iid) and (iid not in got or CONFIDENCE_RANK[conf] > CONFIDENCE_RANK[got[iid][0]]):
                    got[iid] = (conf, role)
            self.named[ref] = got
            if source == "events":
                ts = _ts(row)
                for iid in got:
                    self.by_identity[iid].append((ts, ref))
                ip = ip_of(row.get("ipAddress"))
                if ip:
                    self.by_ip[ip].append((ts, ref))
        for lst in (*self.by_identity.values(), *self.by_ip.values()):
            lst.sort()
        # each rule's measure by rule id (build_stories reads rules/measures.json), and the case's rarity counts once a step asks
        self.measures: dict[str, Any] = {}
        self.hosts_with: Callable[[tuple[str, str]], int] | None = None
        self._rarity: _Rarity | None = None
        self._ip_findings: dict[str, list[dict[str, Any]]] | None = None
        self._ip_users: dict[str, set[str]] = {}

    def rarity(self) -> _Rarity:
        if self._rarity is None:
            self._rarity = _Rarity(self)
        return self._rarity

    def kind(self, iid: str) -> str:
        return self.resolver.by_id[iid]["kind"] if iid in self.resolver.by_id else "person"

    def storied(self, iid: str) -> bool:
        """A person or service account the case gives a name: a SID or an object id alone is no one to tell a story of."""
        ident = self.resolver.by_id.get(iid)
        return bool(ident) and ident["kind"] in ("person", "service") and any(f["kind"] in ("addr", "netbios", "dn", "name") for f in ident["forms"])

    def ip_findings(self, ip: str) -> list[dict[str, Any]]:
        """The findings of medium or more that name an address as a source, once each."""
        if self._ip_findings is None:
            by_ip: dict[str, dict[int, dict[str, Any]]] = defaultdict(dict)
            for fs in self.f_by_ref.values():
                for f in fs:
                    if _sev(f.get("severity")) < 2:
                        continue
                    ents = f.get("entities") or {}
                    for k in ("ipAddress", "sourceIp"):
                        if a := ip_of(ents.get(k)):
                            by_ip[a][id(f)] = f
            self._ip_findings = {a: list(fs.values()) for a, fs in by_ip.items()}
        return self._ip_findings.get(ip, [])

    def ip_users(self, ip: str) -> set[str]:
        """The people whose own records come from an address: a sign-in or a logon that worked, or
        what they did from it. A failed one is someone trying their account, not them."""
        if ip not in self._ip_users:
            users: set[str] = set()
            for _, ref in self.by_ip.get(ip, []):
                row, _ = self.rows[ref]
                if authentication_outcome(row) == "failure":
                    continue
                users.update(i for i in self.named.get(ref, {}) if self.kind(i) == "person")
            self._ip_users[ip] = users
        return self._ip_users[ip]

    def internal_addr(self, addr: str) -> bool:
        dom = addr.split("@", 1)[-1]
        return bool(self.internal) and any(same_org_domain(dom, d, self.internal) for d in self.internal)

    def people(self, ref: str) -> list[tuple[str, str, str]]:
        """(identity, confidence, how) for each person a record is about: whom it names, or whose session, process or hop it is."""
        row, source = self.rows[ref]
        named = self.named.get(ref, {})
        if source == "mails":
            # an inbound mail is about the organisation's recipients; a mail they send, about its sender
            rcpts = {i: c for i, (c, role) in named.items() if role == "recipient"}
            inside = {i: c for i, c in rcpts.items() if not self.internal or any(self.internal_addr(a) for a in _addr_of(self.resolver.forms(i)))}
            if self.internal and not inside:
                inside = {i: c for i, (c, role) in named.items() if role == "sender" and any(self.internal_addr(a) for a in _addr_of(self.resolver.forms(i)))}
            return [(i, c, "the mail was sent to them" if i in rcpts else "they sent the mail") for i, c in inside.items()]
        out = [(i, c, f"the record names them ({role})") for i, (c, role) in named.items()]
        if not out:
            out = self._lineage_people(ref, row)
        return out

    def window(self, lst: list[tuple[int, str]], lo: int, hi: int) -> list[str]:
        i = bisect_left(lst, (lo, ""))
        out = []
        while i < len(lst) and lst[i][0] <= hi:
            out.append(lst[i][1])
            i += 1
        return out

    def account(self, user: Any, domain: Any = None, sid: Any = None) -> str | None:
        """The person a session, a process or a hop is of: never a machine account (a client push over ADMIN$) or Windows' own."""
        forms = account_forms(user, domain, sid)
        if not forms:
            return None
        got = [i for i, _, c in self.resolver.of_record(Record([forms], ["target"])) if c != WEAK and self.storied(i)]
        return got[0] if len(got) == 1 else None

    def _lineage_people(self, ref: str, row: dict[str, Any]) -> list[tuple[str, str, str]]:
        """(identity, confidence, how) for each person whose session, process tree or way in a record is
        part of, as surely as lineage ties it there (a program or a service tied by time is medium)."""
        lin = self.lineage
        got: dict[str, tuple[str, str]] = {}

        def add(iid: str | None, conf: str, how: str) -> None:
            # the surest tie of each person; of equal ones, the closest (the process, then the session)
            if iid and (iid not in got or CONFIDENCE_RANK[conf] >= CONFIDENCE_RANK[got[iid][0]]):
                got[iid] = (conf, how)

        for h in lin.hops_of(ref):
            add(self.account(h.get("user"), h.get("domain")), lin.hop_tie(h, ref), f"it is part of their way into {h['to']} ({h['kind']})")
        s = lin.session_of(ref)
        if s:
            how = f"it happened in their logon session {s['logonId']} on {s['host']}"
            add(self.account(s.get("user"), s.get("domain"), s.get("sid")), lin.session_tie(ref), how)
        # a handle opened or a thread created (Sysmon 10, 8) is its source process's doing
        data = row.get("data") if isinstance(row.get("data"), dict) else {}
        p = lin.process_of(ref) or lin.process_of_guid(row.get("processGuid") or data.get("SourceProcessGUID"))
        depth = 0
        while p and depth < 6:
            if p.get("session") and p["session"] in lin.sessions:
                s2 = lin.sessions[p["session"]]
                iid = self.account(s2.get("user"), s2.get("domain"), s2.get("sid"))
                if iid:
                    add(iid, STRONG, f"its process descends from {p['name']} in their session on {p['host']}")
                    break
            p = lin.processes.get(p.get("parent") or "")
            depth += 1
        return [(i, c, how) for i, (c, how) in got.items()]


def _anchor_kind(case: _Case, ref: str) -> str | None:
    """start: a flag that opens a story; support: one that only joins one (a mail received, a failed logon); None: not a flag."""
    row, source = case.rows[ref]
    fs = case.f_by_ref.get(ref, [])
    if not fs or max(_sev(f.get("severity")) for f in fs) < 2:
        return None
    if source == "mails" or authentication_outcome(row) == "failure":
        return "support"
    return "start"


# --- building -------------------------------------------------------------------------------------


def build_stories(
    events: Iterable[dict[str, Any]],
    mails: Iterable[dict[str, Any]],
    findings: Iterable[dict[str, Any]] | None = None,
    settings: dict[str, Any] | None = None,
    *,
    chains: dict[str, Any] | None = None,
    resolver: Resolver | None = None,
    measures: dict[str, Any] | None = None,
    hosts_with: Callable[[tuple[str, str]], int] | None = None,
    gap_hours: float = 48.0,
    max_stories: int = 200,
    max_steps: int = 400,
) -> dict[str, Any]:
    """The stories, incidents, campaigns and unstoried flags of a case (or of the rows selected for it).

    `measures` are the rules' measures by rule id (rules/measures.json when None): how far each
    finding can be believed weighs in its story's score, and a host's flags make a story only on
    evidence (_standing), of which a rule's measure is part. `hosts_with` counts the hosts of the whole
    case that show a mark (_marks); without it the hosts of the rows given are counted."""
    settings = settings or {}
    events = list(events)
    mails = list(mails)
    given = list(findings or [])
    # the records of a finding the analyst marked false positive: no link between stories goes through them
    dismissed = {f"{'mail' if f.get('source') == 'mails' else 'event'}:{r}" for f in given if f.get("status") == "false_positive" for r in f.get("refs") or []}
    findings = [f for f in given if f.get("status") != "false_positive" and f.get("ruleId") != "chain"]
    case = _Case(events, mails, findings, settings, resolver)
    case.measures = rule_measures() if measures is None else measures
    case.hosts_with = hosts_with
    # the phishing chains read the same rows: the page keeps them for the review and the report
    chain_result = chains if chains is not None else build_chains(mails, events, findings, settings)
    chains = chain_result.get("chains") or []
    gap = int(gap_hours * 3600_000)

    flags: dict[str, list[tuple[int, str, str, str]]] = defaultdict(list)  # identity -> (ts, ref, kind, why)
    host_flags: dict[str, list[tuple[int, str, str, str]]] = defaultdict(list)
    nameless: list[tuple[int, str, str]] = []  # (ts, ref, host) of a flag that names no one
    unstoried: dict[str, str] = {}
    ties: dict[tuple[str, str], tuple[str, str]] = {}
    for ref in case.f_by_ref:
        kind = _anchor_kind(case, ref)
        if not kind:
            continue
        row, _ = case.rows[ref]
        people = case.people(ref)
        for iid, conf, how in people:
            flags[iid].append((_ts(row), ref, kind, how))
            ties[(iid, ref)] = (conf, how)
        if not people:
            if kind == "start" and (host := case.lineage.host_key(row.get("computer"))):
                nameless.append((_ts(row), ref, host))
            else:
                unstoried[ref] = "names no person, and no host a story could follow"
    chain_of: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in chains:
        if c.get("kind") == "authentication":
            continue
        iid = case.resolver.of_form(Form("addr", str(c.get("identity") or "").lower()))
        if not iid or not case.storied(iid):
            continue
        chain_of[iid].append(c)
        seed_ref = f"mail:{c['seed']['id']}"
        if seed_ref in case.rows:
            # the chain starts a story when the person did something with the mail (the link
            # resolved, the attachment saved, a reply); a flagged mail and routine activity around
            # it is still a mail received
            kind = "start" if c.get("artifactLinks") else "support"
            flags[iid].append((int(c["seed"]["ts"]), seed_ref, kind, "the phishing mail that starts the chain"))
            ties[(iid, seed_ref)] = (STRONG, "the phishing mail that starts the chain")

    # a flag that names no one is the host's: whoever was on the host then is said, and the host's
    # story links to theirs (_Seats)
    seats = _Seats(case, flags, gap)
    on_host: dict[str, tuple[list[str], str]] = {}  # a host's flag -> the people who were on the host then, and how surely
    for ts, ref, host in nameless:
        how, people, conf = seats.on(host, ts)
        host_flags[host].append((ts, ref, "start", how))
        if people:
            on_host[ref] = (people, conf)

    # an address most of the organisation's users sign in from is its own, not the attacker's
    shared = _shared_egress(case)
    # low findings that add up, by person and by host (risk-based alerting)
    need = _low_thresholds(settings)
    low_people, low_hosts = _low_items(case) if need[0] else ({}, {})
    # each story with the flags that anchor it, so a flag its story cannot keep is still listed
    built: list[tuple[dict[str, Any], list[str]]] = []
    for iid in [*flags, *(i for i in low_people if i not in flags)]:
        fl = sorted(flags.get(iid, []))
        clusters, alone = _clusters(fl, gap)
        lows, alone = _low_incidents(clusters, alone, low_people.get(iid, []), gap, need, "them", ties, iid)
        for _, ref, _, _ in alone:
            unstoried.setdefault(ref, "a mail received or a failed logon, and nothing more of this person's in the same days")
        for cluster in clusters:
            story = _person_story(case, iid, cluster, chain_of.get(iid, []), ties, gap, max_steps, shared)
            built.append((story, [ref for _, ref, _, _ in cluster]))
        for cluster, n in lows:
            story = _accumulated(_person_story(case, iid, cluster, chain_of.get(iid, []), ties, gap, max_steps, shared), n, need[0])
            built.append((story, [ref for _, ref, _, _ in cluster]))
    for host in [*host_flags, *(h for h in low_hosts if h not in host_flags)]:
        clusters = _clusters(sorted(host_flags.get(host, [])), gap)[0]
        lows, _ = _low_incidents(clusters, [], low_hosts.get(host, []), gap, need, "it")
        for cluster in clusters:
            built.append((_host_story(case, host, cluster, max_steps), [ref for _, ref, _, _ in cluster]))
        for cluster, n in lows:
            built.append((_accumulated(_host_story(case, host, cluster, max_steps), n, need[0]), [ref for _, ref, _, _ in cluster]))
    # the stories that are one intrusion link; a host's flags are a story only on evidence of their own
    # or a link to a person's story, and otherwise a lead listed with the flags in no story (low findings
    # that add up are that evidence: they met their own bar of rules and tactics)
    links = _links(case, [s for s, _ in built], gap, dismissed, on_host, shared)
    persons = {s["id"] for s, _ in built if s["kind"] == "person"}
    standing = [
        (
            s,
            anchors,
            "low findings of several rules and tactics that add up"
            if s["kind"] == "host" and s["startKind"] == "accumulated"
            else _standing(s, case.measures, links, persons),
        )
        for s, anchors in built
    ]
    standing = _stand_together(standing, links)
    leads = 0
    for story, anchors, why in standing:
        if story["kind"] == "host" and not why:
            leads += 1
            for ref in anchors:
                unstoried.setdefault(ref, "a host's lone lead")
        story["standing"] = why
    built = [(s, anchors) for s, anchors, why in standing if s["kind"] != "host" or why]
    built.sort(key=lambda b: (-b[0]["score"], b[0]["start"]))
    truncated = len(built) > max_stories
    stories = [s for s, _ in built[:max_stories]]
    incidents = _incidents(stories, links)
    # what is storied is what the kept stories hold: the flags of a story cut, or cut from its story's steps, are listed
    storied = {r for s in stories for st in s["steps"] for r in st["refs"]}
    lost: dict[str, str] = {}
    for n, (_, anchors) in enumerate(built):
        why = (
            f"its story passed {max_steps} steps and this one was cut"
            if n < max_stories
            else f"its story was cut: a case keeps its {max_stories} highest-scoring stories"
        )
        for ref in anchors:
            if ref not in storied:
                lost.setdefault(ref, why)
    campaigns = _campaigns(case, stories, unstoried, gap)
    by_id = {s["id"]: s for s in stories}
    for camp in campaigns:
        for sid in camp["stories"]:
            by_id[sid]["campaigns"].append(camp["id"])
    idents = sorted({s["subject"]["id"] for s in stories if s["kind"] == "person"} | {i for c in campaigns for i in c["people"]})
    hosts = sorted({h for s in stories for h in s["hosts"]})
    un = [
        {"ref": ref, "why": why, "findings": sorted({f.get("ruleId") for f in case.f_by_ref.get(ref, [])})[:5]}
        for ref, why in sorted({**unstoried, **lost}.items())
        if ref not in storied
    ]
    return {
        "version": VERSION,
        "stories": stories,
        "incidents": incidents,
        "campaigns": campaigns,
        "chains": chain_result,
        "identities": [case.resolver.by_id[i] for i in idents if i in case.resolver.by_id],
        "hosts": [case.lineage.hosts[h] for h in hosts if h in case.lineage.hosts],
        "unstoried": un[:2000],
        "stats": {
            "events": len(events),
            "mails": len(mails),
            "findings": len(findings),
            "identities": len(case.resolver.identities),
            # who is who was read from the whole case ("case") or only from the rows posted for the build ("rows")
            "identityScope": case.identity_scope,
            "sessions": len(case.lineage.sessions),
            "hops": len(case.lineage.hops),
            "processes": len(case.lineage.processes),
            "stories": len(stories),
            "storiesTruncated": int(truncated),
            # the stories that passed max_steps: each says how many of its steps it cut
            "stepsTruncated": sum(1 for s in stories if s["stepsTruncated"]),
            # the stories low findings of several rules started, none of medium severity or more
            "accumulated": sum(1 for s in stories if s["startKind"] == "accumulated"),
            "campaigns": len(campaigns),
            "unstoried": len(un),
            # host flags that joined the story of the person at the host, host stories left as leads
            "hostLeads": leads,
            "incidents": len(incidents),
            # the incidents that joined more stories than INCIDENT_CAP: each names those it left out
            "incidentsCut": sum(1 for i in incidents if i["cut"]),
        },
    }


def _clusters(flags: list[tuple[int, str, str, str]], gap: int) -> tuple[list[list[tuple[int, str, str, str]]], list[tuple[int, str, str, str]]]:
    """One person's flags (in time order) as incidents, and the supporting flags near none.

    The flags that start a story are cut where two follow each other by more than the gap; a
    supporting flag (a mail received, a failed logon) then joins the incident nearest it, within
    the gap. Supports never bridge two incidents: a spray's daily failures between two intrusions
    three weeks apart leave them two stories."""
    out: list[list[tuple[int, str, str, str]]] = []
    for f in flags:
        if f[2] != "start":
            continue
        if out and f[0] - out[-1][-1][0] <= gap:
            out[-1].append(f)
        else:
            out.append([f])
    spans = [(c[0][0], c[-1][0]) for c in out]
    alone = []
    for f in flags:
        if f[2] == "start":
            continue
        near = min(range(len(spans)), key=lambda i: max(spans[i][0] - f[0], f[0] - spans[i][1], 0), default=None)
        if near is not None and max(spans[near][0] - f[0], f[0] - spans[near][1], 0) <= gap:
            out[near].append(f)
        else:
            alone.append(f)
    for c in out:
        c.sort()
    return out, alone


class _Members(dict):
    """The records of a story, each with the tie that put it there; the surest tie wins."""

    def take(self, ref: str, tie: str, conf: str, basis: str, notes: Iterable[str] = ()) -> None:
        cur = self.get(ref)
        notes = [n for n in notes if n]
        if cur and (cur["tie"] in ("flag", "chain") or CONFIDENCE_RANK[cur["confidence"]] >= CONFIDENCE_RANK[conf]):
            # a flag keeps its own reason; a surer tie found later raises its confidence and is added to it
            if CONFIDENCE_RANK[conf] > CONFIDENCE_RANK[cur["confidence"]]:
                cur["confidence"] = conf
                cur["also"] = basis
            cur["notes"].extend(n for n in notes if n not in cur["notes"])
            return
        self[ref] = {"tie": tie, "confidence": conf, "basis": basis, "notes": notes + [n for n in (cur["notes"] if cur else []) if n not in notes]}


def _person_story(
    case: _Case,
    iid: str,
    cluster: list[tuple[int, str, str, str]],
    chains: list[dict[str, Any]],
    ties: dict[tuple[str, str], tuple[str, str]],
    gap: int,
    max_steps: int,
    shared: Collection[str] = frozenset(),
) -> dict[str, Any]:
    ident = case.resolver.by_id[iid]
    start, end = cluster[0][0], cluster[-1][0]
    members = _Members()

    def mine(ref: str) -> bool:
        """A record in this person's story names them, or no person at all."""
        named = case.named.get(ref, {})
        return not named or iid in named

    for _, ref, _kind, how in cluster:
        conf, basis = ties.get((iid, ref), (STRONG, how))
        members.take(ref, "flag", conf, basis)
    # the phishing chains of this person in this incident: the steps with a finding, a link to the mail or weight
    used_chains = []
    for c in chains:
        if not (start - gap <= int(c["start"]) <= end + gap):
            continue
        used_chains.append(c)
        for st in c.get("steps", []):
            links = [a for a in st.get("artifacts", []) if a and (a.startswith("mail ") or "engaged" in a or a == "same thread")]
            if not (st.get("findings") or links or int(st.get("weight") or 0) >= 3):
                continue
            prefix = "mail" if st.get("source") == "mails" else "event"
            for r in st.get("refs") or ([st["id"]] if st.get("id") is not None else []):
                ref = f"{prefix}:{r}"
                if ref in case.rows and mine(ref):
                    members.take(ref, "chain", STRONG if links else MEDIUM, "a step of the phishing chain" + (f": {links[0]}" if links else ""), links)
        start, end = min(start, int(c["start"])), max(end, int(c["end"]))
    # the addresses the story's findings name as a source, the attacker's only where the evidence ties
    # them beyond one finding, and never the organisation's own shared egress
    named: set[str] = set()
    for ref in list(members):
        for f in case.f_by_ref.get(ref, []):
            if _sev(f.get("severity")) < 2:
                continue
            ents = f.get("entities") or {}
            for k in ("ipAddress", "sourceIp"):
                ip = ip_of(ents.get(k))
                if ip and not is_internal_ip(ip):
                    named.add(ip)
    named_shared = named & set(shared)
    attacker: dict[str, str] = {}
    untied: set[str] = set()
    for ip in sorted(named - named_shared):
        why = _attacker_basis(case, iid, ip)
        if why:
            attacker[ip] = why
        else:
            untied.add(ip)
    _lineage_context(case, members)
    lin = case.lineage
    # the story's logon sessions and processes: a program run with no finding belongs to it only through them
    sessions = {s["id"] for ref in members if (s := lin.session_of(ref))}
    procs = {p["id"] for ref in members if (p := _process(case, ref))}
    lo, hi = start - _CONTEXT_BEFORE, end + gap // 2
    # the person's own records in the window: from those addresses, or that are something (a task, a rule, a clear)
    for ref in case.window(case.by_identity.get(iid, []), lo, hi):
        if ref in members:
            continue
        row, source = case.rows[ref]
        ip = ip_of(row.get("ipAddress"))
        phase, basis = record_phase(row, source, attacker)
        conf = case.named[ref][iid][0]
        if ip and ip in attacker:
            members.take(ref, "address", MEDIUM, f"it came from {ip}, a source the story's findings name ({attacker[ip]})")
        elif phase and (_eid(row) not in (4624, 4625) or other_credentials(row)) and not _is_routine_cloud(row):
            if _is_process_creation(row) and not case.f_by_ref.get(ref):
                # a person's name alone does not make every program of their day part of the incident
                how = _in_story_tree(case, ref, sessions, procs)
                if not how:
                    continue
                basis = f"{basis}, {how}"
                if p := _process(case, ref):
                    procs.add(p["id"])
            members.take(ref, "identity", conf, f"it names {ident['label']}: {basis}")
    # what else those addresses did in the window: the other accounts they tried, the flags they raised
    for ip in sorted(attacker):
        for ref in case.window(case.by_ip.get(ip, []), lo, hi):
            if ref in members:
                continue
            row, _ = case.rows[ref]
            if authentication_outcome(row) == "failure" or case.f_by_ref.get(ref):
                if mine(ref) or authentication_outcome(row) == "failure":
                    members.take(
                        ref,
                        "address",
                        MEDIUM,
                        f"the same source, {ip}, in the same days ({attacker[ip]})" + ("; it tried another account" if not mine(ref) else ""),
                    )
    steps, cut = _steps(case, members, set(attacker), max_steps)
    subject = {"kind": "person", "id": iid, "label": ident["label"], "org": ident.get("org")}
    return _story(case, "person", subject, steps, set(attacker), used_chains, cut=cut, shared=named_shared, untied=untied)


def _is_routine_cloud(row: dict[str, Any]) -> bool:
    return _is_cloud(row) and (_op(row) in _ROUTINE_OPS or bool(authentication_outcome(row)))


def _process(case: _Case, ref: str) -> dict[str, Any] | None:
    row, source = case.rows[ref]
    if source != "events":
        return None
    return case.lineage.process_of(ref) or case.lineage.process_of_guid(row.get("processGuid"))


def _in_story_tree(case: _Case, ref: str, sessions: set[str], procs: set[str]) -> str | None:
    """How a program run with no finding is part of a story: it ran in one of the story's logon
    sessions, or it is, or descends from, one of the story's processes. None when only its name ties it."""
    lin = case.lineage
    s = lin.session_of(ref)
    if s and s["id"] in sessions:
        return f"in the story's logon session {s['logonId']} on {s['host']}"
    p = _process(case, ref)
    depth = 0
    while p and depth < 6:
        if p["id"] in procs:
            return "a process of the story" if depth == 0 else f"its process descends from {p['name']}, a process of the story"
        p = lin.processes.get(p.get("parent") or "")
        depth += 1
    return None


def _attacker_basis(case: _Case, iid: str, ip: str) -> str | None:
    """Why an outside address a story's finding names is the attacker's, or None when one finding is
    all that says so: a finding of high severity or more names it, findings of two rules or more do,
    or no one else in the case uses it (a failed sign-in to their account is not their use). An
    office's address that one medium finding names, a false positive among them, ties nothing."""
    fs = case.ip_findings(ip)
    worst = max(fs, key=lambda f: _sev(f.get("severity")), default=None)
    if worst and _sev(worst.get("severity")) >= 3:
        return f"a {worst.get('severity')} finding names it: {str(worst.get('title') or worst.get('ruleId'))[:80]}"
    rules = sorted({str(f.get("ruleId") or f.get("title")) for f in fs})
    if len(rules) >= 2:
        return f"findings of {len(rules)} rules name it: {', '.join(rules[:3])}"
    if not case.ip_users(ip) - {iid}:
        return "no one else in the case signs in or acts from it"
    return None


def _shared_egress(case: _Case) -> set[str]:
    """Outside addresses most of an organisation's users sign in from (an office's NAT, a VPN's egress).

    An address is shared when at least two people of one organisation signed in from it with no
    finding on any of their records from it, and they are more than half of that organisation's
    people seen signing in from outside: a tenant of three has its office address shared. It is
    then no attacker's infrastructure: it ties no record to a story and joins no stories into a
    campaign."""
    signers: dict[Any, set[str]] = defaultdict(set)  # organisation -> people who signed in from an outside address
    clean: dict[str, set[str]] = defaultdict(set)  # address -> people who signed in from it
    flagged: dict[str, set[str]] = defaultdict(set)  # address -> people with a finding on a record from it
    for ip, lst in case.by_ip.items():
        if is_internal_ip(ip):
            continue
        for _, ref in lst:
            row, _ = case.rows[ref]
            fs = any(_sev(f.get("severity")) >= 2 for f in case.f_by_ref.get(ref, []))
            ok = authentication_outcome(row) == "success"
            for iid in case.named.get(ref, {}):
                if fs:
                    flagged[ip].add(iid)
                if ok:
                    clean[ip].add(iid)
                    signers[case.resolver.by_id.get(iid, {}).get("org")].add(iid)
    out = set()
    for ip, people in clean.items():
        by_org: dict[Any, int] = defaultdict(int)
        for iid in people - flagged[ip]:
            by_org[case.resolver.by_id.get(iid, {}).get("org")] += 1
        if any(n >= SHARED_EGRESS_PEOPLE and 2 * n > len(signers[org]) for org, n in by_org.items()):
            out.add(ip)
    return out


def _lineage_context(case: _Case, members: _Members) -> None:
    """Add what lineage ties to the members: the logon of their session (both logons of a split token),
    the rest of their hop, the processes that started theirs; each as surely as lineage ties it."""
    lin = case.lineage
    for ref in list(members):
        s = lin.session_of(ref)
        if s:
            conf = lin.session_tie(ref)
            if s.get("logonRef") and s["logonRef"] != ref and s["logonRef"] in case.rows:
                members.take(s["logonRef"], "session", conf, f"the logon of session {s['logonId']} on {s['host']}, in which it happened")
            # an administrator's logon is two sessions, the elevated token's and the filtered one's
            other = lin.sessions.get(s.get("linked") or "")
            if other and other.get("logonRef") and other["logonRef"] != ref and other["logonRef"] in case.rows:
                what = f"the other logon of session {s['logonId']} on {s['host']} (its linked token {other['logonId']}), in which it happened"
                members.take(other["logonRef"], "session", conf, what)
        for h in lin.hops_of(ref):
            mine = lin.hop_tie(h, ref)
            for r in h["refs"][:10]:
                if r != ref and r in case.rows:
                    conf = min(mine, lin.hop_tie(h, r), key=CONFIDENCE_RANK.__getitem__)
                    members.take(r, "hop", conf, f"part of the same way into {h['to']} ({h['kind']}: {h['basis']})")
        p = lin.process_of(ref)
        depth = 0
        while p and p.get("parent") and depth < 3:
            p = lin.processes.get(p["parent"])
            depth += 1
            if p and p["refs"][0] in case.rows:
                members.take(p["refs"][0], "process", STRONG, f"the process that started it ({p['name']})")


def _host_story(case: _Case, host: str, cluster: list[tuple[int, str, str, str]], max_steps: int) -> dict[str, Any]:
    members = _Members()
    for _, ref, _, why in cluster:
        members.take(ref, "flag", STRONG, why or f"a finding on {host}")
    _lineage_context(case, members)
    name = case.lineage.hosts.get(host, {}).get("name") or host
    steps, cut = _steps(case, members, set(), max_steps)
    return _story(case, "host", {"kind": "host", "id": host, "label": name, "org": None}, steps, set(), [], cut=cut)


# --- one intrusion: a host's flags, links between stories, incidents ------------------------------------

_HOP_WORDS = {
    "rdp": "RDP",
    "admin-share": "admin share",
    "remote-service": "remote service",
    "remote-action": "remote action",
    "wmi": "WMI",
    "winrm": "WinRM",
    "explicit-credentials": "explicit credentials",
    "connection": "a connection",
}
# records of one moment are not always written in order (lineage's slack)
_MOMENT_MS = 5_000


def _label(case: _Case, iid: str) -> str:
    return str(case.resolver.by_id.get(iid, {}).get("label") or iid)


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _span_words(ms: int) -> str:
    m = ms / 60_000
    return "under a minute" if m < 1 else f"{round(m)} min" if m < 90 else f"{m / 60:.1f} h"


class _Seats:
    """Who was at a host at a time: the people whose console or RDP session was open there, and those
    whose own flagged steps there (a program run, a service or a task created, a script block: not a
    logon or a share opened, which every domain logon makes on a domain controller) are near.

    A flag that names no one (SYSTEM's, a service's, a Sysmon handle with no user) is never theirs:
    its record ties it to no account or session of anyone's. It is the host's, and says who was on.
    The host's story links to the story of the one person who was on when they raised a flag of
    their own within the gap (one intrusion, by time and place: medium), and weakly to each of
    several, or to one who raised none."""

    def __init__(self, case: _Case, flags: dict[str, list[tuple[int, str, str, str]]], gap: int):
        self.case, self.gap = case, gap
        self.seated: dict[str, list[tuple[int, int, str, str, str]]] = defaultdict(list)  # host -> (start, end, person, logon id, bound)
        for s in case.lineage.sessions.values():
            if not s.get("logonSeen") or not (s.get("type") in _SEATED or s.get("rdp")):
                continue
            iid = case.account(s.get("user"), s.get("domain"), s.get("sid"))
            if iid:
                if s.get("end") is not None:
                    end, bound = s["end"], ""
                else:
                    # a session whose logoff is not in the evidence is open as far as its own records go, no further
                    end = max(s["start"], int(s.get("last") or 0))
                    bound = f" (its logoff is not in the evidence: taken as open to its last record, {_span_words(end - s['start'])} after its logon)"
                self.seated[s["host"]].append((s["start"], end, iid, s["logonId"], bound))
        self.hands: dict[str, list[tuple[int, str]]] = defaultdict(list)  # host -> (ts, person) of what a person did there
        self.starts: dict[str, list[int]] = {}
        for iid, fl in flags.items():
            self.starts[iid] = sorted(ts for ts, _, kind, _ in fl if kind == "start")
            for ts, ref, kind, _ in fl:
                row, source = case.rows[ref]
                host = case.lineage.host_key(row.get("computer"))
                if kind == "start" and source == "events" and host and not _is_cloud(row) and _eid(row) not in _ROUTINE_EVENTS:
                    self.hands[host].append((ts, iid))
        for lst in self.hands.values():
            lst.sort()

    def on(self, host: str, ts: int) -> tuple[str, list[str], str]:
        """Why a flag that names no one is the host's, the people who were on the host then, and how
        surely the host's story is one intrusion with theirs (medium for one person with a flag of
        their own within the gap, weak otherwise)."""
        case = self.case
        on: dict[str, str] = {}
        for start, end, iid, lid, bound in self.seated.get(host, ()):
            if start - _MOMENT_MS <= ts <= end + _MOMENT_MS:
                on.setdefault(iid, f"while {_label(case, iid)}'s session {lid} was open{bound}")
        lst = self.hands.get(host, [])
        i = bisect_left(lst, (ts - _NEAR_MS, ""))
        while i < len(lst) and lst[i][0] <= ts + _NEAR_MS:
            iid = lst[i][1]
            on.setdefault(iid, f"within {_NEAR_MS // 60_000} minutes of {_label(case, iid)}'s own flagged steps there, and no one else's")
            i += 1
        if not on:
            return "", [], WEAK
        if len(on) == 1:
            [(iid, how)] = on.items()
            starts = self.starts.get(iid, [])
            j = bisect_left(starts, ts - self.gap)
            if j < len(starts) and starts[j] <= ts + self.gap:
                return f"a finding on {host} {how}; its record ties it to no account or session of theirs", [iid], MEDIUM
            return f"a finding on {host}; {_label(case, iid)} was on it then but raised no flag of their own within {self.gap // 3_600_000} hours", [iid], WEAK
        names = sorted(_label(case, i) for i in on)
        return f"a finding on {host} while {_and(names)} were on it (a session open, or their own flagged steps there): no one person's", sorted(on), WEAK


def _links(
    case: _Case,
    stories: list[dict[str, Any]],
    gap: int,
    dismissed: Collection[str],
    on_host: dict[str, tuple[list[str], str]],
    shared: Collection[str] = frozenset(),
) -> dict[tuple[str, str], dict[str, Any]]:
    """The links between stories that are one intrusion, the surest of each pair of stories:

    - hop, credentials: a way into a host (lineage's hops) by one story's person or from its host, to
      another story's host (the hop no earlier than an hour before its first flag, as a story reads
      the hour before its first flag), or with another story's account (explicit credentials);
    - process: a program of one story started by a process of another story's flags, or of its
      person's session;
    - record: one event names both people (a password reset of one by the other);
    - session: the people who were at a host when its flags were raised; medium for the one person on
      it who raised flags of their own within the gap, weak for each of several or for one who raised none;
    - mark: what the intruder left or used is flagged in both (_marks): the same outside address, domain,
      file, service or task, or the same network-facing program starting the shells of one host;
    - again: a host with a sure sign of an intruder (_sure) has another, past the gap but within a week.

    A hop links as surely as it is, and a host's flags after a hop by time and place only (medium),
    unless the host story holds the hop's own records; a connection to a remote-access port is weak.
    Never across organisations, and never through a record of a finding marked false positive (as
    Defender XDR never correlates through an alert so marked)."""
    lin = case.lineage
    persons: dict[str, list[dict[str, Any]]] = defaultdict(list)
    hosts: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in stories:
        (persons if s["kind"] == "person" else hosts)[s["subject"]["id"]].append(s)
    held: dict[str, set[str]] = {}
    out: dict[tuple[str, str], dict[str, Any]] = {}
    # the people who were on a host story's host when its flags were raised, no one of them alone
    shared_seat = {
        s["id"]: {i for st in s["steps"] for r in st["refs"] if r in on_host and on_host[r][1] == WEAK for i in on_host[r][0]}
        for s in stories
        if s["kind"] == "host"
    }

    def refs_of(s: dict[str, Any]) -> set[str]:
        if s["id"] not in held:
            held[s["id"]] = {r for st in s["steps"] for r in st["refs"]}
        return held[s["id"]]

    def add(a: dict[str, Any], b: dict[str, Any], kind: str, basis: str, conf: str, refs: list[str]) -> None:
        if a["id"] == b["id"]:
            return
        oa, ob = a["subject"].get("org"), b["subject"].get("org")
        if (oa and ob and oa != ob) or any(r in dismissed for r in refs):
            return
        key = (a["id"], b["id"]) if a["id"] < b["id"] else (b["id"], a["id"])
        cur = out.get(key)
        if cur is None or CONFIDENCE_RANK[conf] > CONFIDENCE_RANK[cur["confidence"]]:
            out[key] = {"kind": kind, "basis": basis[:300], "confidence": conf, "refs": list(dict.fromkeys(refs))[:10]}

    def near(s: dict[str, Any], ts: int) -> bool:
        """A time the story reads: a person's from the hour before its first step to half the gap after its last, a host's within minutes."""
        if s["kind"] == "person":
            return s["start"] - _CONTEXT_BEFORE <= ts <= s["end"] + gap // 2
        return s["start"] - _NEAR_MS <= ts <= s["end"] + _NEAR_MS

    # the people who were at a host when its flags were raised: the one person who was on it and raised
    # flags of their own (medium), or no one of them alone (weak, and said first, since it says best
    # why a way in of one of them is no surer)
    for b in stories:
        if b["kind"] != "host":
            continue
        for st in b["steps"]:
            for r in st["refs"]:
                people, conf = on_host.get(r, ([], WEAK))
                for iid in people:
                    for a in persons.get(iid, []):
                        if near(a, st["ts"]):
                            add(a, b, "session", st["tie"]["basis"], conf, [r])

    for h in lin.hops.values():
        ts, to, src = h["ts"], h["to"], h["from"].get("host")
        refs = [r for r in h["refs"] if r in case.rows]
        acct = case.account(h.get("user"), h.get("domain"))
        # who took the way in: whoever used explicit credentials (4648's subject), else the account that came in
        used = {i for r in refs if _eid(case.rows[r][0]) == 4648 for i, (_, role) in case.named.get(r, {}).items() if role == "subject"}
        doers = used or ({acct} if acct else set())
        how = f"{_HOP_WORDS.get(h['kind'], h['kind'])}: {h['basis']}"
        weak = h["kind"] == "connection"
        sources = [(s, True) for i in sorted(doers) for s in persons.get(i, []) if near(s, ts)]
        sources += [(s, False) for s in hosts.get(src or "", []) if near(s, ts)]
        if not sources:
            continue
        for b in hosts.get(to, []):
            if not b["start"] - _CONTEXT_BEFORE <= ts <= b["end"]:
                continue
            conf = WEAK if weak else h["confidence"] if refs_of(b).intersection(refs) else min(h["confidence"], MEDIUM, key=CONFIDENCE_RANK.__getitem__)
            if doers & shared_seat.get(b["id"], set()):
                # its flags were left the host's since others were on it too: coming in makes no one's the more
                conf = WEAK
            when = f"{_span_words(b['start'] - ts)} before its first flag there" if ts < b["start"] else "while its flags were raised there"
            for a, person in sources:
                who = a["subject"]["label"] if person else f"from {src}, while its flags were raised, {h['account'] or 'an account'}"
                add(a, b, "credentials" if used else "hop", f"{who} reached {to} {when} ({how})", conf, refs)
        if acct and acct not in doers:
            for b in persons.get(acct, []):
                if not near(b, ts):
                    continue
                for a, person in sources:
                    basis = (
                        f"{a['subject']['label']} used {b['subject']['label']}'s account to reach {to} ({how})"
                        if person
                        else f"{b['subject']['label']}'s account reached {to} from {src} while its flags were raised ({how})"
                    )
                    add(a, b, "credentials", basis, WEAK if weak else h["confidence"], refs)

    # a program of one story started by a process of another's flags, or of another person's session
    flagged_procs: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in stories:
        for st in s["steps"]:
            if st["tie"]["kind"] == "flag" and st["process"] and s["kind"] == "host":
                flagged_procs[st["process"]].append(s)
    for b in stories:
        seen: set[str] = set()
        for st in b["steps"]:
            p = lin.processes.get(st["process"] or "")
            if not p or p["id"] in seen:
                continue
            seen.add(p["id"])
            q, depth = lin.processes.get(p.get("parent") or ""), 0
            while q and depth < 6:
                owners = list(flagged_procs.get(q["id"], ()))
                ses = lin.sessions.get(q.get("session") or "")
                iid = case.account(ses.get("user"), ses.get("domain"), ses.get("sid")) if ses else None
                owners += [s for s in persons.get(iid or "", []) if near(s, st["ts"])]
                for a in owners:
                    basis = f"{p['name']} on {p['host']}, in the story of {b['title']}, descends from {q['name']}, in the story of {a['title']}"
                    add(a, b, "process", basis, STRONG, [st["id"], *q["refs"][:1]])
                q = lin.processes.get(q.get("parent") or "")
                depth += 1

    # one event that names two people of two stories: a password reset of one by the other, explicit credentials
    holders: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in stories:
        if s["kind"] == "person":
            for r in refs_of(s):
                if r.startswith("event:"):
                    holders[r].append(s)
    for r, ss in holders.items():
        named = case.named.get(r, {})
        for i, a in enumerate(ss):
            for b in ss[i + 1 :]:
                ia, ib = a["subject"]["id"], b["subject"]["id"]
                if ia == ib or ia not in named or ib not in named:
                    continue
                conf = min(named[ia][0], named[ib][0], key=CONFIDENCE_RANK.__getitem__)
                row, source = case.rows[r]
                basis = (
                    f"one record names both, {a['subject']['label']} ({named[ia][1]}) and {b['subject']['label']} ({named[ib][1]}): {_title(row, source)[:120]}"
                )
                add(a, b, "record", basis, conf, [r])

    _mark_links(case, stories, gap, shared, add)
    _again_links(case, stories, gap, add)
    return out


_MARK_WORDS = {
    "ip": "the outside address {}",
    "domain": "the outside domain {}",
    "file": "the file {}",
    "hash": "a program of SHA-256 {}",
    "service": "the service {}",
    "task": "the scheduled task {}",
    "worker": "{} starting the flagged programs",
}


@lru_cache(maxsize=1)
def _most_visited() -> frozenset[str]:
    return frozenset(builtin_list("tranco_10k") or ())


def _attempt(row: dict[str, Any]) -> bool:
    """A knock on the door that did not open it: a failed logon, a web request refused (4xx). A
    scanner knocks on every server; its address on two of them says nothing of one intrusion."""
    if authentication_outcome(row) == "failure":
        return True
    return _op(row) in _HTTP_METHODS and bool(re.fullmatch(r"4\d\d", str(row.get("status") or "").strip()))


def _own_file(path: Any) -> str:
    """A file by its path, or '' for one of Windows' or an installed program's: those are on every host.
    A command line keeps its program only, and a profile's folder no name, so one file dropped in two
    people's Downloads is one mark."""
    p = str(path or "").strip().lower().replace("/", "\\")
    m = re.match(r'^"([^"]+)"', p) or re.match(r"^(.+?\.(?:exe|dll|sys|ps1|bat|cmd|vbs|js|hta|aspx|ashx|asmx|jsp|php))(?=\s|$)", p)
    p = m.group(1) if m else p
    if "\\" not in p or p.startswith(("\\systemroot", "%systemroot%", "%windir%", "system32\\")):
        return ""
    if re.match(r"^(?:[a-z]:|%systemdrive%)\\(?:windows\\(?!temp\\)|program files)", p):
        return ""
    return re.sub(r"^([a-z]:\\users\\)(?!public\\)[^\\]+\\", r"\1*\\", p)


def _marks(case: _Case, row: dict[str, Any]) -> set[tuple[str, str]]:
    """What an event shows that an intruder brings along: an outside domain (never one of the most
    visited), a file that is not Windows' or an installed program's and its digest, a service or a
    task, an outside address connected to, and the network-facing program that started a program."""
    rarity = case.rarity()
    out: set[tuple[str, str]] = set()
    eid = _eid(row)
    sysmon = "sysmon" in (str(row.get("provider") or "") + str(row.get("channel") or "")).lower()
    if (sysmon and eid in (3, 22)) or eid == 3008:
        dom = rarity.outside(case, _query_name(row)) if _query_name(row) else None
        if dom and dom not in _most_visited():
            out.add(("domain", dom))
    if sysmon and eid == 3:
        ip = ip_of(row.get("destinationIp"))
        if ip and not is_internal_ip(ip) and not _query_name(row):
            out.add(("ip", ip))
    if _is_process_creation(row):
        image = row.get("image") or row.get("processName")
        if f := _own_file(image):
            out.add(("file", f))
            if m := re.search(r"(?i)sha256=([0-9a-f]{64})", str(row.get("hashes") or "")):
                out.add(("hash", m.group(1).lower()))
        parent = _program(row.get("parentImage") or row.get("parentProcessName"))
        if parent in _WORKERS and _program(image) != parent:
            out.add(("worker", parent))
    elif sysmon and eid == 11 and (f := _own_file(row.get("targetFilename"))):
        out.add(("file", f))
    elif eid in (7045, 4697) and not sysmon:
        name = str(row.get("serviceName") or "").strip().lower()
        if name and name not in _TOOL_SERVICES:
            out.add(("service", name))
            if f := _own_file(row.get("serviceFile")):
                out.add(("file", f))
    elif eid in (4698, 4702):
        name = str(row.get("taskName") or "").strip().lower()
        if name and not name.startswith("\\microsoft\\"):
            out.add(("task", name))
    return out


def _mark_links(case: _Case, stories: list[dict[str, Any]], gap: int, shared: Collection[str], add: Any) -> None:
    """Link the stories whose own flags show one mark of the intruder (medium: what they share is
    theirs by its rarity, not by a record that names both).

    A mark counts when a finding of medium or more, of a rule not seen firing on clean machines, is on
    the record that shows it, and at least half of the hosts it is on have it flagged: an agent on
    forty hosts one rule flagged on two is the organisation's. One flagged in more than INCIDENT_CAP
    subjects' stories says less of an intrusion than of the rule, and joins none. An address counts
    when it did something, not when it was turned away."""
    flagged: dict[tuple[str, str], dict[str, str]] = defaultdict(dict)  # mark -> story -> the record that shows it
    on: dict[tuple[str, str], set[str]] = defaultdict(set)  # mark -> the hosts whose flags show it
    by_id = {s["id"]: s for s in stories}
    for s in stories:
        for st in s["steps"]:
            if st["tie"]["kind"] not in ("flag", "chain") or st["source"] != "events":
                continue
            for ref in st["refs"]:
                fs = [f for f in case.f_by_ref.get(ref, []) if _sev(f.get("severity")) >= 2 and not _noisy(case.measures.get(str(f.get("ruleId"))))]
                row, _ = case.rows[ref]
                if not fs or _attempt(row):
                    continue
                marks = _marks(case, row)
                ip = ip_of(row.get("ipAddress"))
                if ip and not is_internal_ip(ip) and (ip in s["attackerAddresses"] or (s["kind"] == "host" and _attacker_basis(case, "", ip))):
                    marks.add(("ip", ip))
                for m in marks:
                    if m[0] == "ip" and m[1] in shared:
                        continue
                    if m[0] == "worker":
                        m = (m[0], f"{m[1]}|{st['host']}")
                    flagged[m].setdefault(s["id"], ref)
                    on[m].add(st["host"] or "")
    several = {m: held for m, held in flagged.items() if len(held) > 1}
    if not several:
        return
    seen: dict[tuple[str, str], set[str]] = defaultdict(set)
    for row, source in case.rows.values():
        if source == "events" and (host := case.lineage.host_key(row.get("computer"))):
            for m in _marks(case, row):
                if m in several:
                    seen[m].add(host)
    for mark, held in sorted(several.items()):
        kind, value = mark
        subjects = {by_id[i]["subject"]["id"] for i in held}
        if len(subjects) > INCIDENT_CAP:
            continue
        everywhere = case.hosts_with(mark) if case.hosts_with and kind != "worker" else 0
        if 2 * len(on[mark]) < max(everywhere, len(seen[mark])):
            continue
        what = _MARK_WORDS[kind].format(value.split("|", 1)[0])
        before: list[dict[str, Any]] = []
        for b in sorted((by_id[i] for i in held), key=lambda s: (s["start"], s["id"])):
            # each joins the nearest before it of its own subject and of another's: a chain, not every pair
            for same in (True, False):
                near = [a for a in before if (a["subject"]["id"] == b["subject"]["id"]) is same]
                a = max(near, key=lambda s: (s["end"], s["id"]), default=None)
                if a is None:
                    continue
                apart = max(0, b["start"] - a["end"])
                if apart > (gap if kind == "ip" and not same else _RETURN_MS):
                    continue
                when = f"{_days_words(apart)} apart" if apart else "at the same time"
                where = f"on {a['title']}" if same else f"of {a['title']} and of {b['title']}"
                add(a, b, "mark", f"{what} is in flagged records {where}, {when}", MEDIUM, [held[a["id"]], held[b["id"]]])
            before.append(b)


def _sure(case: _Case, f: dict[str, Any]) -> bool:
    """A finding that says intrusion by itself: critical, or of high severity from a rule measured to detect and not seen firing on clean machines."""
    m = case.measures.get(str(f.get("ruleId")))
    sev = _sev(f.get("severity"))
    return not _noisy(m) and (sev >= 5 or (sev >= 4 and _quiet_detection(m)))


def _again_links(case: _Case, stories: list[dict[str, Any]], gap: int, add: Any) -> None:
    """Link a host's story to the nearest before it, its own or a person's, whose flags show the same
    host in an intruder's hands (medium: by place, and by how sure each side is alone). Within the gap
    the host's flags were read with who was on it then (_Seats), which says more: nothing is added."""
    sure: dict[str, list[tuple[int, int, dict[str, Any], str]]] = defaultdict(list)  # host -> (first, last, story, record)
    for s in stories:
        at: dict[str, tuple[int, int, str]] = {}
        for st in s["steps"]:
            if st["tie"]["kind"] == "flag" and st["host"] and any(_sure(case, f) for f in st["findings"]):
                first, _, ref = at.get(st["host"], (st["ts"], 0, st["id"]))
                at[st["host"]] = (first, st["tsEnd"], ref)
        for host, (first, last, ref) in at.items():
            sure[host].append((first, last, s, ref))
    for host, held in sure.items():
        held.sort(key=lambda x: (x[0], x[2]["id"]))
        for i, (first, _, b, ref) in enumerate(held):
            prior = [x for x in held[:i] if gap < first - x[1] <= _AGAIN_MS and "host" in (b["kind"], x[2]["kind"])]
            if not prior:
                continue
            _, last, a, was = max(prior, key=lambda x: (x[1], x[2]["id"]))
            name = case.lineage.hosts.get(host, {}).get("name") or host
            add(a, b, "again", f"{name} shows an intruder twice in one week, {_days_words(first - last)} apart", MEDIUM, [was, ref])


def _days_words(ms: int) -> str:
    d = ms / 86_400_000
    return f"{d:.1f} days" if d >= 2 else _span_words(ms)


def _stand_together(
    standing: list[tuple[dict[str, Any], list[str], str | None]], links: dict[tuple[str, str], dict[str, Any]]
) -> list[tuple[dict[str, Any], list[str], str | None]]:
    """A host's lone lead that shows a mark of the intruder of a story that stands is no lone lead: it stands on that link."""
    why = {s["id"]: w or ("" if s["kind"] == "host" else "a person's") for s, _, w in standing}
    more = True
    while more:
        more = False
        for (a, b), link in links.items():
            if link["kind"] != "mark" or bool(why[a]) == bool(why[b]):
                continue
            why[a if why[b] else b] = f"a link to another story: {link['basis']}"
            more = True
    return [(s, anchors, w or (why[s["id"]] if s["kind"] == "host" else None) or None) for s, anchors, w in standing]


def _quiet_detection(m: Any) -> bool:
    """A rule measured to detect what it looks for (it fires on recordings of it) and never seen firing on the clean machines that log what it reads."""
    if not isinstance(m, dict) or m.get("changed") or m.get("settings") or not int(m.get("hits") or 0):
        return False
    clean = m.get("clean")
    return isinstance(clean, dict) and int(clean.get("scope") or 0) > 0 and not int(clean.get("findings") or 0)


def _noisy(m: Any) -> bool:
    """A rule seen firing on the logs of clean machines (ruleMeasures.ts marks it the same way)."""
    if not isinstance(m, dict) or m.get("changed"):
        return False
    clean = m.get("clean")
    return isinstance(clean, dict) and int(clean.get("scope") or 0) > 0 and int(clean.get("findings") or 0) > 0


def _standing(
    story: dict[str, Any],
    measures: dict[str, Any] | None,
    links: dict[tuple[str, str], dict[str, Any]],
    persons: Collection[str] = frozenset(),
) -> str | None:
    """What a host story stands on; None when its flags are a lone lead. A person's story needs no more than its flags.

    A host's flags name no one, and a rule that fires on clean machines fires on a host's own
    maintenance too (Windows updating its built-in tasks, DSC's script blocks, a console's handle
    on its shell). They make a story when one of them is critical, when one is of a rule measured to
    detect what it looks for and not seen firing on clean machines, when findings of medium or more
    of rules not seen firing on clean machines fall in two phases or more, or when the story links to
    a person's story. A rule never measured on clean machines counts toward the phases, not as a
    measured detection."""
    if story["kind"] != "host":
        return None
    measures = measures or {}
    fs = [(st, f) for st in story["steps"] if st["tie"]["kind"] == "flag" for f in st["findings"] if _sev(f.get("severity")) >= 2]
    crit = next((f for _, f in fs if _sev(f.get("severity")) >= 5), None)
    if crit:
        return f"a critical finding: {crit.get('title') or crit.get('ruleId')}"
    quiet = next((f for _, f in fs if _quiet_detection(measures.get(str(f.get("ruleId"))))), None)
    if quiet:
        return f"{quiet.get('title') or quiet.get('ruleId')}: its rule detects what it looks for on recorded attacks and was not seen firing on clean machines"
    phases = sorted({st["phase"] for st, f in fs if st["phase"] and not _noisy(measures.get(str(f.get("ruleId"))))}, key=PHASE_ORDER.__getitem__)
    if len(phases) >= 2:
        return f"findings of medium or more in {len(phases)} phases ({', '.join(PHASE_LABEL[p].lower() for p in phases)}), of rules not seen firing on clean machines"
    for (a, b), link in sorted(links.items(), key=lambda kv: -CONFIDENCE_RANK[kv[1]["confidence"]]):
        if story["id"] in (a, b) and link["confidence"] != WEAK and (b if a == story["id"] else a) in persons:
            return f"a link to a person's story: {link['basis']}"
    return None


def _incidents(stories: list[dict[str, Any]], links: dict[tuple[str, str], dict[str, Any]], cap: int = INCIDENT_CAP) -> list[dict[str, Any]]:
    """Give each story its links to the stories kept, and group the stories strong or medium links
    join into incidents: one intrusion, at most `cap` stories, the highest-scoring first; an incident
    that joined more says how many it left out, and those stay stories of their own."""
    by_id = {s["id"]: s for s in stories}
    parent = {i: i for i in by_id}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for (a, b), link in sorted(links.items()):
        if a not in by_id or b not in by_id:
            continue
        by_id[a]["links"].append({"story": b, **link})
        by_id[b]["links"].append({"story": a, **link})
        if link["confidence"] != WEAK:
            parent[find(b)] = find(a)
    for s in stories:
        s["links"].sort(key=lambda lk: (-CONFIDENCE_RANK[lk["confidence"]], by_id[lk["story"]]["start"], lk["story"]))
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in stories:
        groups[find(s["id"])].append(s)
    out = []
    for members in groups.values():
        if len(members) < 2:
            continue
        ranked = sorted(members, key=lambda s: (-s["score"], s["start"], s["id"]))
        kept, left = ranked[:cap], ranked[cap:]
        if len(kept) < 2:
            continue
        iid = "incident-" + _hid(*sorted(s["id"] for s in kept))
        for s in kept:
            s["incident"] = iid
        # what it is about, each once: a host's stories days apart carry one name
        titles = list(dict.fromkeys(s["title"] for s in ranked if s in kept))
        label = (
            titles[0] if len(titles) == 1 else f"{titles[0]} and {titles[1]}" if len(titles) == 2 else f"{titles[0]}, {titles[1]} and {len(titles) - 2} more"
        )
        out.append(
            {
                "id": iid,
                "label": label,
                "stories": [s["id"] for s in sorted(kept, key=lambda s: (s["start"], s["id"]))],
                "start": min(s["start"] for s in kept),
                "end": max(s["end"] for s in kept),
                "severity": max((s["severity"] for s in kept), key=lambda v: SEV_WEIGHT.get(v, 0)),
                "score": max(s["score"] for s in kept),
                "people": sorted({s["subject"]["label"] for s in kept if s["kind"] == "person"}),
                "hosts": sorted({h for s in kept for h in s["hosts"]}),
                # the stories its links joined past the cap: each stays a story of its own
                "cut": len(left),
                "cutStories": [s["id"] for s in left],
            }
        )
    out.sort(key=lambda i: (-i["score"], i["start"]))
    return out


def _phase_of(case: _Case, row: dict[str, Any], source: str, fs: list[dict[str, Any]], m: dict[str, Any], attacker: set[str]) -> tuple[str | None, str]:
    own, own_basis = record_phase(row, source, attacker)
    if source == "mails" and m["tie"] not in ("flag", "chain"):
        return None, "a mail"
    # a successful logon is initial access or lateral movement whatever the brute force before it reads as
    if authentication_outcome(row) == "success" and own:
        return own, own_basis
    phase, basis = None, ""
    for f in sorted(fs, key=lambda f: -_sev(f.get("severity"))):
        phase, basis = finding_phase(f)
        if phase:
            break
    if phase == "lateral-movement" and ip_of(row.get("ipAddress")) and not is_internal_ip(ip_of(row.get("ipAddress"))):
        return "initial-access", f"{basis}, from an address outside the network (external remote services)"
    if phase:
        return phase, basis
    if any(n.startswith("mail ") for n in m["notes"]):
        return "execution", "the phishing mail's link or attachment reached the host (user execution)"
    return own, own_basis


def _steps(case: _Case, members: _Members, attacker: set[str], max_steps: int) -> tuple[list[dict[str, Any]], int]:
    """The members as steps in time order, folded where they repeat, and how many were cut past max_steps."""
    lin = case.lineage
    rarity = case.rarity()
    raw = []
    for ref, m in members.items():
        row, source = case.rows[ref]
        fs = case.f_by_ref.get(ref, [])
        top = max((_sev(f.get("severity")) for f in fs), default=0)
        phase, basis = _phase_of(case, row, source, fs, m, attacker)
        s = lin.session_of(ref)
        p = lin.process_of(ref) or lin.process_of_guid(row.get("processGuid"))
        named = case.named.get(ref, {})
        # a sign-in from an Entra device named like a host of the case happened on that host
        dev = lin.device_of(row) if source == "events" and _is_cloud(row) else None
        where = [
            f"from the Entra device {dev['name']}"
            + (f" ({', '.join(dev['trustTypes'])})" if dev["trustTypes"] else "")
            + ("" if dev.get("host") else ", a device the case has no logs of")
        ] if dev else []  # fmt: skip
        raw.append(
            {
                "id": ref,
                "refs": [ref],
                "source": source,
                "ts": _ts(row),
                "tsEnd": _ts(row),
                "count": 1,
                "title": _title(row, source),
                "host": lin.host_key(row.get("computer")) or (dev["host"] if dev else None),
                "ip": ip_of(row.get("ipAddress")) or None,
                "origin": "mail" if source == "mails" else "cloud" if _is_cloud(row) else "host",
                "phase": phase,
                "phaseBasis": basis,
                "findings": [{"ruleId": f.get("ruleId"), "title": f.get("title"), "severity": f.get("severity"), "key": f.get("key")} for f in fs][:8],
                "severity": _SEV_NAME.get(top) if fs else None,
                "tie": {"kind": m["tie"], "basis": m["basis"] + (f"; also {m['also']}" if m.get("also") else ""), "confidence": m["confidence"]},
                "notes": (m["notes"] + where)[:6],
                "accounts": sorted(named)[:10],
                "session": s["id"] if s else None,
                "process": p["id"] if p else None,
                "hops": [h["id"] for h in lin.hops_of(ref)][:5],
                # how common its program pair, logon path or outside domain is in the case
                "rarity": rarity.of_step(case, ref, row, source, p),
                "routine": not fs and m["tie"] != "flag" and _fold_key(row, source) is not None,
                "_fold": _fold_key(row, source, lin.host_key(row.get("computer"))),
            }
        )
    raw.sort(key=lambda s: (s["ts"], s["id"]))
    entered: dict[str, str] = {}
    for st in raw:
        ip = st["ip"]
        if not ip or st["origin"] != "host":
            continue
        if st["phase"] == "initial-access" and "outside the network" in st["phaseBasis"] and ip in entered and entered[ip] != st["host"]:
            st["phase"], st["phaseBasis"] = (
                "lateral-movement",
                f"{st['phaseBasis'].split(', from an address')[0]}; the same outside source was already in on {entered[ip]}",
            )
        elif st["phase"] == "initial-access":
            entered.setdefault(ip, st["host"] or "")
    steps: list[dict[str, Any]] = []
    last: dict[tuple[str, str, str], dict[str, Any]] = {}
    for st in raw:
        key = (st["_fold"], st["tie"]["kind"], ",".join(sorted({f["ruleId"] or "" for f in st["findings"]}))) if st["_fold"] else None
        prev = last.get(key) if key else None
        if prev and st["ts"] - prev["tsEnd"] <= _FOLD_MS:
            prev["refs"].append(st["id"])
            prev["count"] += 1
            prev["tsEnd"] = st["ts"]
            prev["accounts"] = sorted(set(prev["accounts"]) | set(st["accounts"]))[:50]
            continue
        steps.append(st)
        if key:
            last[key] = st
    for st in steps:
        st.pop("_fold", None)
    cut = max(0, len(steps) - max_steps)
    if cut:
        keep = sorted(steps, key=lambda s: (_keep_rank(s), -max((_sev(f["severity"]) for f in s["findings"]), default=0), s["ts"]))[:max_steps]
        ids = {id(s) for s in keep}
        steps = [s for s in steps if id(s) in ids]
    return steps, cut


# the phases a story keeps first when it has too many steps: what changes what an intruder holds
# (a way in, a foothold, privileges, credentials, another host, the logs, the data)
_KEEP_FIRST = {"initial-access", "persistence", "privilege-escalation", "defense-impairment", "credential-access", "lateral-movement", "exfiltration", "impact"}


def _keep_rank(st: dict[str, Any]) -> tuple[int, float]:
    """Which steps a story past max_steps keeps first: its flags; persistence, privilege, credential and
    lateral steps and the like; its sessions, hops, process parents and sources; other steps with a
    phase (a program run with no finding among them); and last routine records and context. Within
    each group of context (sessions and after), the rarest in the case first: a parent and child
    program seen on one host of forty before one seen on all (NoDoze); a step the case cannot
    compare counts as common."""
    if st["findings"] or st["tie"]["kind"] in ("flag", "chain"):
        return 0, 0.0
    if st["phase"] in _KEEP_FIRST:
        return 1, 0.0
    r = st.get("rarity")
    common = r["seen"] / r["of"] if r else 1.0
    if st["tie"]["kind"] in ("session", "hop", "process", "address"):
        return 2, common
    if st["phase"] and not st["routine"]:
        return 3, common
    return 4, common


# --- weight and score -------------------------------------------------------------------------------

# what a finding weighs by its severity: a critical finding outweighs three mediums
_SCORE_POINTS = {5: 10, 4: 6, 2: 3, 1: 1, 0: 0}
# how far a finding can be believed, from its rule's measure (rules/measures.json): a rule seen to
# detect what it looks for on recorded attacks, one never measured (its logic changed since, it needs
# settings, it is the analyst's own or another tool's), a lead never seen to, one that misses its own sample
_PRECISION = {"detects": 1.0, "unmeasured": 0.8, "lead": 0.6, "misses": 0.5}
# a score's points: per unit of weight on the run in ATT&CK's order, per unit of the other techniques
# (at most OTHER_CAP: breadth adds, it does not lead), and a mail-led chain
RUN_POINTS = 3
OTHER_CAP = 20
CHAIN_POINTS = 10


def rule_measures() -> dict[str, Any]:
    """The rules' measures by rule id (rules/measures.json); empty when the rules were never measured
    or outside the server (a tool that builds stories without its settings)."""
    try:
        from services.rules import measures as M

        rules = M.load().get("rules")
    except Exception:  # noqa: BLE001 - no Django settings, no measures file: every finding is unmeasured
        return {}
    return rules if isinstance(rules, dict) else {}


def measure_verdict(m: Any) -> tuple[str, bool, float]:
    """(verdict, noisy, precision) of a rule's measure, read as ruleMeasures.ts reads it: detects,
    lead (measured, never seen to detect what it looks for), misses (not its own sample) or
    unmeasured. A rule that fired on the logs of clean machines is noisy: that costs a quarter of
    its weight, and half when it fired on every one of them."""
    if not isinstance(m, dict) or m.get("changed") or m.get("settings"):
        verdict = "unmeasured"
    elif m.get("hits"):
        verdict = "detects"
    elif m.get("own") is False:
        verdict = "misses"
    else:
        verdict = "lead"
    clean = (m.get("clean") if isinstance(m, dict) else None) or {}
    noisy = bool(clean.get("findings"))
    precision = _PRECISION[verdict]
    if noisy:
        share = min(1.0, (clean.get("machines") or 0) / clean["of"]) if clean.get("of") else 1.0
        precision *= 0.75 - 0.25 * share
    return verdict, noisy, round(precision, 3)


def _technique(f: dict[str, Any]) -> str | None:
    """A finding's first ATT&CK technique (T1021.002), or None."""
    for t in f.get("attack") or []:
        m = re.match(r"(?i)(?:attack\.)?(t\d{4}(?:\.\d{3})?)\b", str(t))
        if m:
            return m.group(1).upper()
    return None


def _score(case: _Case, steps: list[dict[str, Any]], chains: list[dict[str, Any]]) -> tuple[int, dict[str, Any], list[dict[str, Any]]]:
    """A story's score, its parts, and each of its findings as weighed.

    After RapSheet (IEEE S&P 2020): the score follows the heaviest run of the story's findings whose
    phases come in ATT&CK's order as time goes, one technique per phase, each finding weighing its
    severity (critical 10, high 6, medium 3, low 1) times how far its rule can be believed. A finding
    out of that order is not part of the run: noise does not climb the kill chain. The other
    techniques add their weight up to a cap, each counted once however many findings one rule raised;
    a mail-led chain adds ten."""
    weighed: list[dict[str, Any]] = []
    seen: set[int] = set()
    for st in steps:
        for ref in st["refs"]:
            for f in case.f_by_ref.get(ref, []):
                sev = _sev(f.get("severity"))
                # a finding that cites many records counts once, at its first step
                if id(f) in seen or not sev:
                    continue
                seen.add(id(f))
                verdict, noisy, precision = measure_verdict(f["measured"] if "measured" in f else case.measures.get(str(f.get("ruleId") or "")))
                tech = _technique(f)
                weighed.append(
                    {
                        "ts": st["ts"],
                        "phase": st["phase"],
                        "technique": tech,
                        "key": tech or f"rule:{f.get('ruleId')}",
                        "ruleId": f.get("ruleId"),
                        "severity": _SEV_NAME[sev],
                        "verdict": verdict,
                        "noisy": noisy,
                        "precision": precision,
                        "weight": round(_SCORE_POINTS[sev] * precision, 2),
                        "step": st["id"],
                    }
                )
    weighed.sort(key=lambda w: (w["ts"], PHASE_ORDER.get(w["phase"] or "", 99), -w["weight"], w["key"], str(w["ruleId"])))
    # the heaviest run whose phases rise in ATT&CK's order: best[k] is the heaviest ending in phase k so far
    best = [0.0] * len(PHASES)
    last: list[int | None] = [None] * len(PHASES)
    prev: dict[int, int | None] = {}
    for i, w in enumerate(weighed):
        if not w["phase"]:
            continue
        k = PHASE_ORDER[w["phase"]]
        j = max(range(k), key=best.__getitem__, default=None)
        before = best[j] if j is not None else 0.0
        if w["weight"] + before > best[k]:
            best[k] = w["weight"] + before
            last[k] = i
            prev[i] = last[j] if j is not None and before else None
    run: list[dict[str, Any]] = []
    at = last[max(range(len(PHASES)), key=best.__getitem__)]
    while at is not None:
        run.append(weighed[at])
        at = prev[at]
    run.reverse()
    on_run = {w["key"] for w in run}
    others: dict[str, dict[str, Any]] = {}
    for w in weighed:
        if w["key"] not in on_run and (w["key"] not in others or w["weight"] > others[w["key"]]["weight"]):
            others[w["key"]] = w
    surest: dict[str, float] = {}  # each technique's best precision
    for w in weighed:
        surest[w["key"]] = max(surest.get(w["key"], 0.0), w["precision"])
    run_points = round(RUN_POINTS * sum(w["weight"] for w in run))
    other_points = min(OTHER_CAP, round(sum(w["weight"] for w in others.values())))
    chain_points = CHAIN_POINTS if chains else 0
    parts = {
        "run": [{k: w[k] for k in ("phase", "technique", "ruleId", "severity", "verdict", "precision", "weight", "step")} for w in run],
        "runPoints": run_points,
        "techniques": len(surest),
        "others": len(others),
        "otherPoints": other_points,
        "chainPoints": chain_points,
        # techniques whose findings all come from leads, unmeasured rules or rules noisy on clean machines
        "weighedDown": sum(1 for p in surest.values() if p < 1),
    }
    return min(100, run_points + other_points + chain_points), parts, weighed


def _firm(weighed: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings that can raise a story to high: medium or more, in a phase, from a rule that is
    neither a lead nor noisy on clean machines; once per technique, phase and step (the page
    restates a story's severity from these when the analyst disputes a step or merges stories)."""
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for w in weighed:
        if w["phase"] and SEV_WEIGHT[w["severity"]] >= 2 and w["verdict"] not in ("lead", "misses") and not w["noisy"]:
            k = (w["key"], w["phase"], w["step"])
            if k not in seen:
                seen.add(k)
                out.append({"key": w["key"], "phase": w["phase"], "step": w["step"]})
    return out


def _three_in_three(firm: list[dict[str, Any]]) -> bool:
    """Three distinct techniques or more, in three phases or more, each with a finding of medium or
    more from a rule that is neither a lead nor noisy on clean machines (`_firm`): techniques matched
    to phases one to one (augmenting paths; a story has a few dozen techniques at most)."""
    phases_of: dict[str, set[str]] = defaultdict(set)
    for w in firm:
        phases_of[w["key"]].add(w["phase"])
    owner: dict[str, str] = {}

    def assign(key: str, tried: set[str]) -> bool:
        for p in sorted(phases_of[key]):
            if p in tried:
                continue
            tried.add(p)
            if p not in owner or assign(owner[p], tried):
                owner[p] = key
                return True
        return False

    return sum(1 for key in sorted(phases_of) if assign(key, set())) >= 3


def _score_text(score: int, parts: dict[str, Any]) -> str:
    """The score in a sentence: what it is made of."""
    run = parts["run"]
    if len(run) > 1:
        what = f"{' → '.join(PHASE_LABEL[w['phase']].lower() for w in run)} in ATT&CK's order, {parts['runPoints']}"
    elif run:
        what = f"its heaviest finding ({PHASE_LABEL[run[0]['phase']].lower()}), {parts['runPoints']}"
    else:
        what = "no finding in a phase"
    if parts["others"]:
        what += f"; {parts['others']} other technique{'s' if parts['others'] != 1 else ''}, {parts['otherPoints']}"
    if parts["chainPoints"]:
        what += f"; a phishing chain, {parts['chainPoints']}"
    text = f"Score {score}: {what}."
    if parts["weighedDown"]:
        n, of = parts["weighedDown"], parts["techniques"]
        why = "its rule is a lead, unmeasured or noisy" if n == 1 else "their rules are leads, unmeasured or noisy"
        text += f" {n} of its {of} techniques weigh{'s' if n == 1 else ''} less: {why} on clean machines."
    return text


# --- low findings that add up ----------------------------------------------------------------------

# a person's or a host's low findings start a story when, within LOW_DAYS, they come from LOW_RULES
# rules or more covering LOW_TACTICS tactics or more, or from LOW_RULES_ANY rules whatever their
# tactics (Splunk ES's risk-based alerting). The case settings stories_low_days, stories_low_rules,
# stories_low_tactics and stories_low_rules_any change them; a window of 0 days turns it off.
LOW_DAYS = 7
LOW_RULES = 3
LOW_TACTICS = 2
LOW_RULES_ANY = 4


def _low_thresholds(settings: dict[str, Any]) -> tuple[int, int, int, int]:
    """(days, rules, tactics, rules whatever their tactics) from the case settings, snake or camel case."""
    out = []
    for name, default in (
        ("stories_low_days", LOW_DAYS),
        ("stories_low_rules", LOW_RULES),
        ("stories_low_tactics", LOW_TACTICS),
        ("stories_low_rules_any", LOW_RULES_ANY),
    ):
        camel = re.sub(r"_([a-z])", lambda m: m.group(1).upper(), name)
        v = settings.get(name, settings.get(camel))
        try:
            out.append(max(0, int(v)) if v is not None else default)
        except (TypeError, ValueError):
            out.append(default)
    return out[0], out[1], out[2], out[3]


# a person's or a host's record with only low findings: (ts, ref, rules, tactics, confidence, how it is theirs)
_LowItem = tuple[int, str, frozenset[str], frozenset[str], str, str]


def _low_items(case: _Case) -> tuple[dict[str, list[_LowItem]], dict[str, list[_LowItem]]]:
    """Each person's and each host's records whose worst finding is low, in time order, with the rules and tactics of those findings."""
    people: dict[str, list[_LowItem]] = defaultdict(list)
    hosts: dict[str, list[_LowItem]] = defaultdict(list)
    for ref, fs in case.f_by_ref.items():
        if max((_sev(f.get("severity")) for f in fs), default=0) != 1:
            continue
        row, source = case.rows[ref]
        # a mail received and a password guessed wrong start nothing, however many rules read them
        if source == "mails" or authentication_outcome(row) == "failure":
            continue
        low = [f for f in fs if _sev(f.get("severity")) == 1]
        rules = frozenset(str(f.get("ruleId")) for f in low)
        tactics = frozenset(p for f in low if (p := finding_phase(f)[0]))
        if not tactics:
            own = record_phase(row, source, set())[0]
            tactics = frozenset([own] if own else [])
        who = case.people(ref)
        for iid, conf, how in who:
            people[iid].append((_ts(row), ref, rules, tactics, conf, how))
        host = case.lineage.host_key(row.get("computer"))
        if not who and host:
            hosts[host].append((_ts(row), ref, rules, tactics, STRONG, ""))
    for lst in (*people.values(), *hosts.values()):
        lst.sort(key=lambda x: (x[0], x[1]))
    return people, hosts


def _adds_up(rules: Counter[str], tactics: Counter[str], need: tuple[int, int, int, int]) -> bool:
    _, n_rules, n_tactics, n_any = need
    return bool(n_rules and len(rules) >= n_rules and len(tactics) >= n_tactics) or bool(n_any and len(rules) >= n_any)


def _accrue(items: list[_LowItem], need: tuple[int, int, int, int]) -> list[list[_LowItem]]:
    """The runs of low items (in time order) that add up: every item of a window of `need[0]` days
    whose findings come from enough rules and tactics; windows within that time of each other are one run."""
    win = need[0] * 86_400_000
    rules: Counter[str] = Counter()
    tactics: Counter[str] = Counter()

    def drop(c: Counter[str], keys: Iterable[str]) -> None:
        for k in keys:
            c[k] -= 1
            if not c[k]:
                del c[k]

    marked = [False] * len(items)
    lo = done = 0
    for hi, item in enumerate(items):
        rules.update(item[2])
        tactics.update(item[3])
        while item[0] - items[lo][0] > win:
            drop(rules, items[lo][2])
            drop(tactics, items[lo][3])
            lo += 1
        if _adds_up(rules, tactics, need):
            for k in range(max(lo, done), hi + 1):
                marked[k] = True
            done = hi + 1
    runs: list[list[_LowItem]] = []
    for k, item in enumerate(items):
        if not marked[k]:
            continue
        if runs and item[0] - runs[-1][-1][0] <= win:
            runs[-1].append(item)
        else:
            runs.append([item])
    return runs


def _low_incidents(
    clusters: list[list[tuple[int, str, str, str]]],
    alone: list[tuple[int, str, str, str]],
    items: list[_LowItem],
    gap: int,
    need: tuple[int, int, int, int],
    who: str,
    ties: dict[tuple[str, str], tuple[str, str]] | None = None,
    iid: str = "",
) -> tuple[list[tuple[list[tuple[int, str, str, str]], int]], list[tuple[int, str, str, str]]]:
    """The incidents low findings make of one person or host, each with how many rules it holds, and
    the supporting flags left alone. Low findings near one of its incidents start nothing: that
    story reads the records around it already. Away from them, a run that adds up is an incident
    of its own, and a mail received or a failed logon within the gap of it joins it."""
    if not items:
        return [], alone
    spans = [(c[0][0], c[-1][0]) for c in clusters]
    free = [x for x in items if not any(a - gap <= x[0] <= b + gap for a, b in spans)]
    out: list[tuple[list[tuple[int, str, str, str]], int]] = []
    for run in _accrue(free, need):
        n = len({r for x in run for r in x[2]})
        basis = f"findings of {n} rules on {who} within {need[0]} days"
        cluster = []
        for ts, ref, _, _, conf, how in run:
            why = f"{basis}: {how}" if how else basis
            cluster.append((ts, ref, "start", why))
            if ties is not None:
                ties[(iid, ref)] = (conf, why)
        out.append((cluster, n))
    left = []
    for f in alone:
        near = next((c for c, _ in out if c[0][0] - gap <= f[0] <= c[-1][0] + gap), None)
        if near is None:
            left.append(f)
        else:
            near.append(f)
    for c, _ in out:
        c.sort()
    return out, left


def _accumulated(story: dict[str, Any], rules: int, days: int) -> dict[str, Any]:
    """Mark a story low findings started, and say so first."""
    story["startKind"] = "accumulated"
    said = f"No finding of medium severity or more: low findings of {rules} rules within {days} days add up to this story."
    story["summary"] = f"{said} {story['summary']}"[:900]
    return story


# --- rarity in the case -----------------------------------------------------------------------------


def _query_name(row: dict[str, Any]) -> str:
    if _op(row) in _HTTP_METHODS:
        return ""  # a web log's query is a request's, not a name looked up
    data = row.get("data") if isinstance(row.get("data"), dict) else {}
    return str(row.get("query") or data.get("QueryName") or row.get("destinationHostname") or "").strip().rstrip(".").lower()


def _logon_source(lin: Lineage, row: dict[str, Any]) -> str:
    """Where a logon came from: the workstation it names, else its address; '' for a local one."""
    src = lin.host_key(row.get("workstation")) or ip_of(row.get("ipAddress"))
    return "" if src == lin.host_key(row.get("computer")) else src


class _Rarity:
    """How common a step's parent and child programs, logon path and outside domain are in the rows
    the build has (NoDoze's prevalence, read on the case): on how many hosts each pair of programs
    ran and each outside domain was looked up or reached, and how many accounts logged on to each
    host from each source. One pass over the rows and processes, counted in sets."""

    def __init__(self, case: _Case):
        lin = case.lineage
        self.pairs: dict[tuple[str, str], set[str]] = defaultdict(set)
        proc_hosts: set[str] = set()
        for p in lin.processes.values():
            proc_hosts.add(p["host"])
            parent = _program(p.get("parentImage"))
            if parent and p.get("name"):
                self.pairs[(parent, str(p["name"]).lower())].add(p["host"])
        self.proc_hosts = len(proc_hosts)
        self.logons: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.logged_on: dict[str, set[str]] = defaultdict(set)
        self.domains: dict[str, set[str]] = defaultdict(set)
        dns_hosts: set[str] = set()
        self._domain: dict[str, str | None] = {}
        for ref, (row, source) in case.rows.items():
            host = lin.host_key(row.get("computer")) if source == "events" else ""
            if not host:
                continue
            if _eid(row) == 4624:
                src = _logon_source(lin, row)
                for iid in case.named.get(ref, {}):
                    self.logged_on[host].add(iid)
                    if src:
                        self.logons[(src, host)].add(iid)
            name = _query_name(row)
            if name:
                dns_hosts.add(host)
                dom = self.outside(case, name)
                if dom:
                    self.domains[dom].add(host)
        self.dns_hosts = len(dns_hosts)

    def outside(self, case: _Case, name: str) -> str | None:
        """The registrable domain of a name outside the organisation, or None (an internal name, a host of the case, an address)."""
        if name not in self._domain:
            inside = (
                "." not in name
                or name.endswith((".arpa", ".local", ".lan", ".internal", ".localdomain", ".home"))
                or bool(ip_of(name))
                or case.lineage.host_key(name) in case.lineage.hosts
                or any(same_org_domain(name, d) for d in case.internal)
            )
            self._domain[name] = None if inside else registrable(name) or name
        return self._domain[name]

    def of_step(self, case: _Case, ref: str, row: dict[str, Any], source: str, proc: dict[str, Any] | None) -> dict[str, Any] | None:
        """{kind, value, seen, of, unit, text} for a program started, a logon or a domain looked up; None when the case has one host to compare."""
        if source != "events":
            return None
        host = case.lineage.host_key(row.get("computer"))
        if proc and _is_process_creation(row):
            parent, child = _program(proc.get("parentImage")), str(proc.get("name") or "").lower()
            seen = len(self.pairs.get((parent, child), ()))
            if parent and child and seen and self.proc_hosts > 1:
                return _rare("process", f"{parent} → {child}", seen, self.proc_hosts, "hosts")
        if _eid(row) == 4624 and host:
            src, of = _logon_source(case.lineage, row), len(self.logged_on.get(host, ()))
            seen = len(self.logons.get((src, host), ())) if src else 0
            if seen and of > 1:
                return _rare("logon", f"{src} → {host}", seen, of, f"accounts that log on to {host}")
        name = _query_name(row)
        dom = self.outside(case, name) if name and host else None
        if dom and self.dns_hosts > 1:
            return _rare("domain", dom, len(self.domains.get(dom, ())), self.dns_hosts, "hosts")
        return None


def _program(path: Any) -> str:
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _rare(kind: str, value: str, seen: int, of: int, unit: str) -> dict[str, Any]:
    where = f"for {seen} of the {of} {unit}" if kind == "logon" else f"on {seen} of {of} {unit}"
    return {"kind": kind, "value": value, "seen": seen, "of": of, "unit": unit, "text": f"{value}: seen {where}"}


def story_confidence(strong: list[bool]) -> tuple[str, str]:
    """How surely a story's flagged steps are its subject's, with why: high when a record states
    the tie of every one (it names the person, or it is their session's, their process tree's or
    their way in's), medium when it does for half of them or more, low when for fewer; the others
    rest on naming rules, time and place, or an address. Its subject is that sure, not the intrusion."""
    n, k = len(strong), sum(strong)
    if not n:
        return STORY_LOW, "no step of it carries a flag"
    level = STORY_HIGH if k == n else STORY_MEDIUM if 2 * k >= n else STORY_LOW
    basis = f"a record states the tie of {k} of its {n} flagged steps"
    return level, basis + (f"; {n - k} rest{'s' if n - k == 1 else ''} on naming rules, time and place, or an address" if k < n else "")


def _story(
    case: _Case,
    kind: str,
    subject: dict[str, Any],
    steps: list[dict[str, Any]],
    attacker: set[str],
    chains: list[dict[str, Any]],
    *,
    cut: int = 0,
    shared: Collection[str] = frozenset(),
    untied: Collection[str] = frozenset(),
) -> dict[str, Any]:
    lin = case.lineage
    refs = [r for s in steps for r in s["refs"]]
    start = min((s["ts"] for s in steps), default=0)
    end = max((s["tsEnd"] for s in steps), default=0)
    by_phase: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for s in steps:
        if s["phase"]:
            by_phase[s["phase"]].append(s)
    phases = []
    for p, ss in sorted(by_phase.items(), key=lambda kv: (min(s["ts"] for s in kv[1]), PHASE_ORDER[kv[0]])):
        top = max((_sev(f["severity"]) for s in ss for f in s["findings"]), default=0)
        phases.append(
            {
                "phase": p,
                "label": PHASE_LABEL[p],
                "first": min(s["ts"] for s in ss),
                "last": max(s["tsEnd"] for s in ss),
                "steps": len(ss),
                "records": sum(s["count"] for s in ss),
                "findings": len({f["key"] or f["ruleId"] for s in ss for f in s["findings"]}),
                "severity": _SEV_NAME.get(top) if top else None,
            }
        )
    fkeys = sorted({f["key"] or f["ruleId"] for s in steps for f in s["findings"] if f.get("key") or f.get("ruleId")})
    top = max((_sev(f["severity"]) for s in steps for f in s["findings"]), default=0)
    score, parts, weighed = _score(case, steps, chains)
    severity = _SEV_NAME.get(top) or "low"
    # three techniques in three phases, each with a finding of medium or more from a rule that can be
    # believed, is an intrusion however each rule reads alone
    firm = _firm(weighed)
    if SEV_WEIGHT[severity] < 4 and _three_in_three(firm):
        severity = "high"
    confidence, confidence_basis = story_confidence([s["tie"]["confidence"] == STRONG for s in steps if s["tie"]["kind"] in ("flag", "chain")])
    hosts = sorted({s["host"] for s in steps if s["host"]})
    accounts = sorted({a for s in steps for a in s["accounts"]})
    lineage = lin.to_dict(refs=refs, hosts=hosts)
    gaps = [lim for h in lineage["hosts"] for lim in h["limits"]]
    if cut:
        gaps.append(
            f"The story keeps {len(steps)} of its {len(steps) + cut} steps: its flags first, then persistence, privilege, credential and "
            "lateral steps, then its sessions, hops and sources; the programs run with no finding and the routine records are cut first, "
            "so a step absent from it is not a negative result."
        )
    anchor = min((r for s in steps if s["tie"]["kind"] in ("flag", "chain") for r in s["refs"]), default=str(start))
    headline, summary = _describe(subject, steps, phases, attacker, hosts, shared, why_score=_score_text(score, parts), untied=untied)
    story = {
        "id": "story-" + _hid(kind, subject["id"], anchor),
        "kind": kind,
        "subject": subject,
        "title": subject["label"],
        "headline": headline,
        "summary": summary,
        "start": start,
        "end": end,
        "severity": severity,
        "score": score,
        # why the score is what it is: the run of phases in ATT&CK's order, the other techniques, a mail-led chain
        "scoreParts": parts,
        # the findings that can raise it to high, by technique, phase and step
        "firm": firm,
        # what started it: a flag (a finding of medium or more, a phishing mail acted on) or low findings that add up
        "startKind": "flag",
        "confidence": confidence,
        "confidenceBasis": confidence_basis,
        "phases": phases,
        "steps": steps,
        "records": len(refs),
        "hosts": hosts,
        "accounts": accounts,
        "ips": sorted({s["ip"] for s in steps if s["ip"]}),
        "attackerAddresses": sorted(attacker),
        # addresses the findings name that most of the organisation's users sign in from: no tie, no campaign
        "sharedAddresses": sorted(shared),
        # the outside addresses its findings name that the evidence ties no further than one finding
        "untiedAddresses": sorted(untied),
        "chains": [c["id"] for c in chains if c.get("id")],
        "findings": fkeys,
        "campaigns": [],
        # the other stories of the same intrusion, and the incident they make (_incidents)
        "links": [],
        "incident": None,
        # a host story: the evidence it stands on (_standing)
        "standing": None,
        "gaps": gaps,
        "stepsTruncated": cut,
        "lineage": {"sessions": lineage["sessions"], "hops": lineage["hops"], "processes": lineage["processes"]},
    }
    # the few steps a reader takes in at a glance: from the way in to the worst of it
    story.update(_spine(case, story, chains))
    return story


def _describe(
    subject: dict[str, Any],
    steps: list[dict[str, Any]],
    phases: list[dict[str, Any]],
    attacker: set[str],
    hosts: list[str],
    shared: Collection[str] = frozenset(),
    *,
    why_score: str = "",
    untied: Collection[str] = frozenset(),
) -> tuple[str, str]:
    """A headline (the worst finding of each phase, in order) and a few plain sentences, from the story's own steps only."""
    parts = []
    for p in phases:
        cands = [s for s in steps if s["phase"] == p["phase"] and s["findings"]]
        if not cands:
            continue
        best = max(cands, key=lambda s: (max(_sev(f["severity"]) for f in s["findings"]), -s["ts"]))
        f = max(best["findings"], key=lambda f: _sev(f["severity"]))
        t = str(f.get("title") or f.get("ruleId") or "")
        if t and t not in parts:
            parts.append(t)
    headline = " → ".join(parts[:4]) + (f" → {len(parts) - 4} more" if len(parts) > 4 else "") if parts else "No phase is flagged"
    lines = []
    first = next((s for s in steps if s["tie"]["kind"] in ("flag", "chain")), steps[0] if steps else None)
    if first:
        lines.append(f"It starts with: {first['title'][:180]}.")
    flagged = [s for s in steps if s["findings"]]
    if phases:
        lines.append(f"{len(phases)} phase{'s' if len(phases) != 1 else ''}: {', '.join(p['label'].lower() for p in phases)}.")
    if flagged:
        lines.append(f"{len(flagged)} of its {len(steps)} steps carry findings.")
    if why_score:
        lines.append(why_score)
    if attacker:
        lines.append(f"The findings name {', '.join(sorted(attacker)[:3])} as a source.")
    if shared:
        lines.append(f"Most of the organisation's users sign in from {', '.join(sorted(shared)[:3])}, which the findings name: it ties nothing to the story.")
    if untied:
        lines.append(
            f"The findings also name {', '.join(sorted(untied)[:3])}, which others in the case use and no high finding or second rule names: it ties nothing to the story."
        )
    if hosts:
        lines.append(f"Hosts: {', '.join(hosts[:5])}{' and more' if len(hosts) > 5 else ''}.")
    return headline[:300], " ".join(lines)[:900]


# --- spine ----------------------------------------------------------------------------------------

# the steps a spine keeps at most: a sequence read at a glance, the full timeline holds the rest
SPINE_MAX = 15


def _spine(case: _Case, story: dict[str, Any], chains: list[dict[str, Any]]) -> dict[str, Any]:
    """The story's spine: the few steps that carry it from the way in to the worst of it.

    DEPIMPACT (USENIX Security 2022) cuts a provenance graph down to what joins an alert to the
    ways into the system, and RapSheet keeps a skeleton of the alerts and what connects them; the
    spine does the same over the story's own steps and ties (_spine_ties). From the step of its
    worst finding the ties are walked back to the way in, an initial access step; from the way in
    they are walked forward to the story's flagged steps. The spine is the steps on those paths,
    reached both back from a flag and forward from the way in, a flag repeated on its host (the
    same findings again) once, at most SPINE_MAX in time order; each keeps the tie that put it in
    the story. When the ties reach no way in, the spine starts at the story's earliest flag and
    follows from there, from the anchor and from as far back as the anchor's ties go, and says
    the way in is not in the evidence."""
    steps = story["steps"]
    if not steps:
        return {"spine": [], "spineBasis": None}
    by_id = {s["id"]: s for s in steps}
    order = {s["id"]: i for i, s in enumerate(steps)}  # the steps are in time order
    edges = _spine_ties(case, story, chains)
    back: dict[str, set[str]] = defaultdict(set)
    for a, bs in edges.items():
        for b in bs:
            back[b].add(a)

    def reach(start: Iterable[str], graph: dict[str, set[str]]) -> set[str]:
        seen = set(start)
        todo = list(seen)
        while todo:
            for y in graph.get(todo.pop(), ()):
                if y not in seen:
                    seen.add(y)
                    todo.append(y)
        return seen

    def way_in(st: dict[str, Any]) -> bool:
        return st["phase"] == "initial-access"

    def worst(st: dict[str, Any]) -> int:
        return max((_sev(f["severity"]) for f in st["findings"]), default=0)

    flags = [s for s in steps if _flag_step(s)] or [s for s in steps if s["tie"]["kind"] in ("flag", "chain")] or steps
    # the anchor: the worst finding; of equal ones, what was done once in (not a way in itself), then
    # what changes what an intruder holds, then the first; of the ten first, one whose ties lead back
    # to a way in
    ranked = sorted(flags, key=lambda s: (-worst(s), way_in(s), s["phase"] not in _KEEP_FIRST, order[s["id"]]))
    anchor, behind = ranked[0], reach([ranked[0]["id"]], back)
    for st in ranked[:10]:
        b = reach([st["id"]], back)
        if any(way_in(by_id[x]) for x in b):
            anchor, behind = st, b
            break
    ways = sorted((x for x in behind if way_in(by_id[x])), key=order.__getitem__)
    if ways:
        # forward from the ways in; the first are those no other way in the ties reach leads to
        start, walk = ways[0], ways
        firsts = [w for w in ways if not (reach([w], back) - {w}) & set(ways)]
    else:
        start = min(flags, key=lambda s: order[s["id"]])["id"]
        walk = [start, anchor["id"], *(x for x in behind if not back.get(x, set()) & behind)]
        firsts = []
    ahead = reach(walk, edges)
    targets = {anchor["id"]} | {x for x in ahead if _flag_step(by_id[x])}
    must = {start, anchor["id"]}
    paths = sorted(must | {x for x in ahead & reach(targets, back) if order[x] >= order[start]}, key=order.__getitem__)
    # a flag repeated on its host (the same findings: the service installed each time PsExec ran) is read once
    keep, seen = [], set()
    for x in paths:
        st = by_id[x]
        if _flag_step(st):
            again = (st["host"] or st["origin"], st["phase"], tuple(sorted({f["ruleId"] or "" for f in st["findings"]})))
            if again in seen and x not in must:
                continue
            seen.add(again)
        keep.append(x)
    # past SPINE_MAX it keeps the way in and the anchor; the flags that change what an intruder holds
    # and the steps that lead to them; then the other flags; then what else joins them
    core = must | {x for x in keep if _flag_step(by_id[x]) and by_id[x]["phase"] in _KEEP_FIRST}
    to_core = set(keep) & reach(core, back)

    def rank(x: str) -> tuple[int, int, int]:
        kind = 0 if x in must else 1 if x in core else 2 if x in to_core else 3 if _flag_step(by_id[x]) else 4
        return kind, -worst(by_id[x]), order[x]

    chosen: list[str] = []
    for x in sorted(keep, key=rank):
        if len(chosen) == SPINE_MAX:
            break
        # a step that only joins others is kept when what it leads to is
        if x in must or _flag_step(by_id[x]) or reach([x], edges) & set(chosen):
            chosen.append(x)
    spine = sorted(chosen, key=order.__getitem__)
    return {
        "spine": spine,
        "spineBasis": _spine_basis(anchor, [by_id[x] for x in firsts], by_id[start], any(way_in(s) for s in steps), len(paths) - len(spine)),
    }


def _spine_ties(case: _Case, story: dict[str, Any], chains: list[dict[str, Any]]) -> dict[str, set[str]]:
    """What led to what among a story's steps, by its ties: a logon before what happened in its
    session, a program before those it started, the first record of a hop before the rest of it and
    the source host's session before the hop, the way in from an attacker's address before what else
    came from it, the phishing mail before what its link or attachment reached and before a way in
    from an address the story's findings name. A record none of these reaches, on a host where its
    person had a session open then, follows that session's logon (the engine's tie by time and place)."""
    from .chains import is_link

    steps = story["steps"]
    lin = case.lineage
    by_id = {s["id"]: s for s in steps}
    order = {s["id"]: i for i, s in enumerate(steps)}
    of_ref = {r: s["id"] for s in steps for r in s["refs"]}
    attacker = set(story["attackerAddresses"])
    edges: dict[str, set[str]] = defaultdict(set)

    def tie(a: str | None, b: str | None) -> None:
        if a and b and a != b:
            edges[a].add(b)

    # sessions: the logon (both logons of a split token), else the session's first step, before the rest
    heads: dict[str, str] = {}
    for st in steps:
        s = lin.sessions.get(st["session"] or "")
        if not s:
            continue
        if s["id"] not in heads:
            heads[s["id"]] = of_ref.get(s.get("logonRef") or "") or st["id"]
        tie(heads[s["id"]], st["id"])
        other = lin.sessions.get(s.get("linked") or "")
        if other:
            tie(of_ref.get(other.get("logonRef") or ""), st["id"])
    who = {sid: case.account(lin.sessions[sid].get("user"), lin.sessions[sid].get("domain"), lin.sessions[sid].get("sid")) for sid in heads}

    def open_on(host: str, ts: int) -> list[dict[str, Any]]:
        """The story's sessions open on a host at a time."""
        out = []
        for sid in heads:
            s = lin.sessions[sid]
            if s["host"] == host and s["start"] <= ts and (s["end"] is None or ts <= s["end"]):
                out.append(s)
        return out

    # process trees: the nearest ancestor the story holds the creation of
    def created(p: dict[str, Any]) -> str | None:
        return next((of_ref[r] for r in p["refs"] if r in of_ref), None)

    for st in steps:
        p = lin.processes.get(st["process"] or "")
        if not p:
            continue
        q = lin.processes.get(p.get("parent") or "") if created(p) == st["id"] else p
        depth = 0
        while q and depth < 6:
            if (c := created(q)) and c != st["id"]:
                tie(c, st["id"])
                break
            q = lin.processes.get(q.get("parent") or "")
            depth += 1
    # hops, and where each came from: the source host's session open then (the hop's person's first)
    in_hop: dict[str, list[str]] = defaultdict(list)
    for st in steps:
        for hid in st["hops"]:
            in_hop[hid].append(st["id"])
    for hid, ids in in_hop.items():
        first = min(ids, key=order.__getitem__)
        for x in ids:
            tie(first, x)
        h = lin.hops.get(hid)
        src = h["from"].get("host") if h else None
        if not h or not src or src == h["to"]:
            continue
        mine = case.account(h.get("user"), h.get("domain"))
        there = open_on(src, h["ts"])
        if there:
            tie(heads[max(there, key=lambda s: (bool(mine) and who[s["id"]] == mine, s["start"]))["id"]], first)
        else:
            tie(next((x["id"] for x in reversed(steps) if x["host"] == src and x["ts"] <= h["ts"] and _flag_step(x)), None), first)
    # an attacker's address
    for ip in attacker:
        mine_ip = [st for st in steps if st["ip"] == ip]
        for i, a in enumerate(mine_ip):
            if a["phase"] == "initial-access":
                for b in mine_ip[i + 1 :]:
                    tie(a["id"], b["id"])
    # a phishing chain
    for c in chains:
        seed = of_ref.get(f"mail:{c['seed']['id']}")
        if not seed:
            continue
        for cst in c.get("steps", []):
            prefix = "mail" if cst.get("source") == "mails" else "event"
            for r in cst.get("refs") or ([cst["id"]] if cst.get("id") is not None else []):
                x = by_id.get(of_ref.get(f"{prefix}:{r}") or "")
                if not x or order[x["id"]] < order[seed]:
                    continue
                if any(is_link(a) for a in cst.get("artifacts") or []) or (x["phase"] == "initial-access" and x["ip"] in attacker):
                    tie(seed, x["id"])
    # last, time and place: a host record none of the above reaches, of the person of a session open there
    reached = {b for bs in edges.values() for b in bs}
    for st in steps:
        if st["id"] in reached or st["session"] or st["origin"] != "host" or not st["host"]:
            continue
        there = [s for s in open_on(st["host"], st["ts"]) if who[s["id"]] and who[s["id"]] in st["accounts"]]
        if there:
            tie(heads[max(there, key=lambda s: s["start"])["id"]], st["id"])
    return edges


def _flag_step(st: dict[str, Any]) -> bool:
    """A step with a finding of medium or more: what raises a flag in a story."""
    return any(_sev(f["severity"]) >= 2 for f in st["findings"])


def _spine_basis(anchor: dict[str, Any], ways: list[dict[str, Any]], first: dict[str, Any], any_way: bool, cut: int) -> dict[str, Any]:
    """What a spine was anchored on and where it starts, in words for the page and the report."""
    top = max(anchor["findings"], key=lambda f: _sev(f["severity"]), default=None)
    what = str(top.get("title") or top.get("ruleId")) if top else anchor["title"]
    text = f"Anchored on {what[:120]}{' on ' + anchor['host'] if anchor.get('host') else ''}."
    if ways and ways[0] is anchor:
        text += " It is the way in: the spine follows the story's ties forward from it to its flagged steps."
    elif ways:
        text += f" The story's ties lead back from it to the way in: {ways[0]['title'][:120]}."
    elif any_way:
        text += f" Its ties lead back to none of the story's initial access steps: the spine starts at the earliest flag, {first['title'][:120]}."
    else:
        text += f" The way in is not in the evidence: the spine starts at the earliest flag, {first['title'][:120]}."
    if cut:
        text += f" {cut} more step{'s' if cut != 1 else ''} on these paths {'are' if cut != 1 else 'is'} in the full timeline."
    return {"anchor": anchor["id"], "wayIn": [w["id"] for w in ways], "tied": bool(ways), "cut": cut, "text": text}


def _campaigns(case: _Case, stories: list[dict[str, Any]], unstoried: dict[str, str], gap: int) -> list[dict[str, Any]]:
    """Stories that share the attacker's infrastructure, with the accounts the same sources reached outside any story around them."""
    arts_of = {s["id"]: _artifacts(case, s) for s in stories}
    artifacts: dict[tuple[str, str], set[str]] = defaultdict(set)
    for sid, arts in arts_of.items():
        for a in arts:
            artifacts[a].add(sid)
    parent = {s["id"]: s["id"] for s in stories}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for ids in artifacts.values():
        first, *rest = sorted(ids)
        for other in rest:
            parent[find(other)] = find(first)
    groups: dict[str, list[str]] = defaultdict(list)
    for s in stories:
        groups[find(s["id"])].append(s["id"])
    by_id = {s["id"]: s for s in stories}
    out = []
    for members in groups.values():
        mset = set(members)
        arts = sorted({a for m in members for a in arts_of[m]})
        shared = [(a, sorted(artifacts[a])) for a in arts if len(artifacts[a]) > 1]
        people = {s["subject"]["id"] for m in members if (s := by_id[m])["kind"] == "person"}
        # an address can be someone else's a week later (a proxy, a reassigned lease): what it reached counts near the stories only
        spans = [(by_id[m]["start"] - gap, by_id[m]["end"] + gap) for m in members]
        targets = _targets(case, arts, people, unstoried, spans)
        if len(members) < 2 and not targets:
            continue
        ss = sorted((by_id[m] for m in members), key=lambda s: s["start"])
        # named by what the stories share, else by what reached the targets
        label_art = (
            max(shared, key=lambda a: (len(a[1]), a[0][0] == "ip"))[0]
            if shared
            else next(
                (a for a in arts if a[0] in ("ip", "sender-domain") and any(a[1] in t["via"] for t in targets)), arts[0] if arts else ("story", ss[0]["title"])
            )
        )
        out.append(
            {
                "id": "campaign-" + _hid(*sorted(members)),
                "label": label_art[1],
                "labelKind": label_art[0],
                "artifacts": [{"kind": k, "value": v, "stories": sorted(artifacts[(k, v)] & mset)} for k, v in arts][:40],
                "stories": [s["id"] for s in ss],
                "people": sorted(people),
                "targets": targets[:300],
                "start": min(s["start"] for s in ss),
                "end": max(s["end"] for s in ss),
                "severity": max((s["severity"] for s in ss), key=lambda v: SEV_WEIGHT.get(v, 0)),
            }
        )
    # flags in no story and no campaign above: mails from one sender domain, failed logons from one address
    covered = {r for c in out for t in c["targets"] for r in t["refs"]} | {r for s in stories for st in s["steps"] for r in st["refs"]}
    loose: dict[tuple[str, str], list[str]] = defaultdict(list)
    for ref in sorted(unstoried):
        if ref in covered:
            continue
        row, source = case.rows[ref]
        if source == "mails":
            frm = str(row.get("fromAddr") or "").lower()
            if "@" in frm:
                loose[("sender-domain", frm.split("@", 1)[1])].append(ref)
        elif ip_of(row.get("ipAddress")):
            loose[("ip", ip_of(row.get("ipAddress")))].append(ref)
    for (k, v), refs in sorted(loose.items()):
        targets: dict[str, dict[str, Any]] = {}
        for ref in refs:
            row, source = case.rows[ref]
            how = "received a flagged mail" if source == "mails" else "failed logon" if authentication_outcome(row) == "failure" else "flagged record"
            for iid, _, _ in case.people(ref) or [(i, None, None) for i in case.named.get(ref, {})]:
                t = targets.setdefault(iid, {"id": iid, "account": case.resolver.by_id[iid]["label"], "how": [how], "via": [v], "refs": []})
                if how not in t["how"]:
                    t["how"].append(how)
                if len(t["refs"]) < 20:
                    t["refs"].append(ref)
        if not targets:
            continue
        times = [_ts(case.rows[r][0]) for r in refs]
        out.append(
            {
                "id": "campaign-" + _hid(k, v),
                "label": v,
                "labelKind": k,
                "artifacts": [{"kind": k, "value": v, "stories": []}],
                "stories": [],
                "people": [],
                "targets": sorted(targets.values(), key=lambda t: t["account"])[:300],
                "start": min(times),
                "end": max(times),
                "severity": _SEV_NAME.get(max(_sev(f.get("severity")) for r in refs for f in case.f_by_ref.get(r, [])), "low"),
            }
        )
    out.sort(key=lambda c: (-len(c["stories"]), -len(c["targets"]), c["start"]))
    return out


def _artifacts(case: _Case, story: dict[str, Any]) -> list[tuple[str, str]]:
    """The attacker's infrastructure a story's flags show: addresses, sender and link domains, attachments, forwarding addresses, applications."""
    out: list[tuple[str, str]] = [("ip", ip) for ip in story["attackerAddresses"]]
    for s in story["steps"]:
        if s["tie"]["kind"] not in ("flag", "chain"):
            continue
        row, source = case.rows[s["id"]]
        if source == "mails":
            frm = str(row.get("fromAddr") or "").lower()
            if "@" in frm and not case.internal_addr(frm) and s["findings"]:
                out.append(("sender-domain", frm.split("@", 1)[1]))
            if not s["findings"]:
                continue
            for u in row.get("urls") or []:
                d = str(u.get("domain") if isinstance(u, dict) else "").lower()
                if d and not any(same_org_domain(d, i, case.internal) for i in case.internal):
                    out.append(("link-domain", d))
            for a in row.get("attachments") or []:
                h = a.get("sha256") if isinstance(a, dict) else None
                if h:
                    out.append(("attachment", str(h).lower()))
        else:
            text = str(row.get("summary") or "")
            for m in re.finditer(r"(?i)(?:forwardto|forwardingsmtpaddress|redirectto)=(?:smtp:)?([\w.+-]+@[\w.-]+)", text):
                out.append(("forwarding", m.group(1).lower()))
            if _op(row) in ("consent to application.", "add app role assignment grant to user.") and row.get("objectName"):
                out.append(("application", str(row["objectName"])))
    return sorted(set(out))


def _targets(case: _Case, arts: list[tuple[str, str]], people: set[str], unstoried: dict[str, str], spans: list[tuple[int, int]]) -> list[dict[str, Any]]:
    """Accounts outside the campaign's stories that its sources reached within the gap of one of them:
    the recipients of its mails, the accounts its addresses tried."""
    ips = {v for k, v in arts if k == "ip"}
    senders = {v for k, v in arts if k == "sender-domain"}
    out: dict[str, dict[str, Any]] = {}

    def near(ts: int) -> bool:
        return any(lo <= ts <= hi for lo, hi in spans)

    def add(iid: str, how: str, via: str, ref: str) -> None:
        if iid in people:
            return
        t = out.setdefault(
            iid, {"id": iid, "account": case.resolver.by_id[iid]["label"] if iid in case.resolver.by_id else iid, "how": set(), "via": set(), "refs": []}
        )
        t["how"].add(how)
        t["via"].add(via)
        if len(t["refs"]) < 20:
            t["refs"].append(ref)

    for ip in sorted(ips):
        for ts, ref in case.by_ip.get(ip, []):
            if not near(ts):
                continue
            row, _ = case.rows[ref]
            outcome = authentication_outcome(row)
            if outcome is None and not case.f_by_ref.get(ref):
                continue
            how = "failed logon" if outcome == "failure" else "logged on" if outcome == "success" else "flagged record"
            for iid in case.named.get(ref, {}):
                add(iid, how, ip, ref)
    for ref in unstoried:
        row, source = case.rows[ref]
        if source != "mails":
            continue
        frm = str(row.get("fromAddr") or "").lower()
        if "@" in frm and frm.split("@", 1)[1] in senders and near(_ts(row)):
            for iid, _, _ in case.people(ref):
                add(iid, "received a flagged mail", frm.split("@", 1)[1], ref)
    return sorted(({**t, "how": sorted(t["how"]), "via": sorted(t["via"])} for t in out.values()), key=lambda t: t["account"])


# --- selecting the rows of a case ------------------------------------------------------------------

# events read per build (each selection below); beyond it the stats say the stories were cut
EVENT_CAP = 50_000
MAIL_CAP = 5_000
# before and after a flag, the time whose records a story may hold
WINDOW_BEFORE_MS = 24 * 3600_000
WINDOW_AFTER_MS = 72 * 3600_000
# the records lineage reads on a flagged host: logons and sessions, processes, shares, services, tasks, RDP
LINEAGE_EVENT_IDS = (
    1, 3, 21, 23, 24, 25, 104, 1102, 1116, 1117, 1149, 4624, 4625, 4634, 4647, 4648, 4672, 4688, 4697, 4698, 4702,
    4720, 4722, 4724, 4728, 4732, 4738, 4756, 4778, 4779, 4781, 5140, 5145, 7045,
)  # fmt: skip
# and, by channel, WinRM's session records, WMI's failed calls and the DNS client's answers; the
# script blocks that name a remote computer; the DNS answers that give a private address (their own
# cap); the DHCP server's leases (no time, so case-wide)
LINEAGE_CHANNEL_EVENTS = (("winrm", (6, 91)), ("wmi-activity", (5858,)), ("dns-client", (3008,)))
REMOTE_SCRIPT = r"-computername|-cn\s|enter-pssession|/node:"
PRIVATE_ANSWER = r"(^|;)\s*(::ffff:)?(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)"
DNS_CAP = 20_000
DHCP_CAP = 20_000
# the domain controllers' records a selection reads around the flags (a ticket-granting ticket, a
# service ticket, an NTLM validation), for the accounts, hosts and client addresses of the flags
# (dc_selection_keys): hops and sessions read which ticket a logon came with and from where
DC_AUTH_EVENT_IDS = (4768, 4769, 4776)
DC_CAP = 20_000
# the account names, flagged hosts and outside addresses a selection reads around the flags
NAME_KEYS = 2_000
HOST_KEYS = 500
ADDRESS_KEYS = 500
# a selection past its cap reads first the records that are something (a task, a service, an account
# or group changed, a log cleared, explicit credentials, a mailbox rule or permission, a consent),
# then the records nearest a flag, so a late phase is not what a cut loses first
WEIGHTY_EVENT_IDS = (104, 1102, 4648, 4697, 4698, 4702, 4720, 4722, 4724, 4728, 4732, 4738, 4756, 4781, 7045)
WEIGHTY_OPERATIONS = tuple(sorted(op for op in _OP_PHASE if op not in _ROUTINE_OPS))


def _lineage_extra_sql() -> str:
    """The records beyond LINEAGE_EVENT_IDS lineage reads on a flagged host, as SQL (stories.ts has the same test)."""
    parts = [
        f"(\"eventId\" IN ({', '.join(str(i) for i in ids)}) AND strpos(lower(coalesce(\"channel\", '')), '{chan}') > 0)"
        for chan, ids in LINEAGE_CHANNEL_EVENTS
    ]
    parts.append(f"(\"eventId\" = 4104 AND regexp_matches(lower(coalesce(\"scriptBlockText\", '')), '{REMOTE_SCRIPT}'))")
    return " OR ".join(parts)


def flagged_refs(findings: Iterable[dict[str, Any]]) -> tuple[list[int], list[int]]:
    """The event and mail ids the findings cite."""
    ev, ml = set(), set()
    for f in findings:
        if f.get("status") == "false_positive" or f.get("ruleId") == "chain":
            continue
        for r in f.get("refs") or []:
            try:
                (ml if f.get("source") == "mails" else ev).add(int(r))
            except (TypeError, ValueError):
                continue
    return sorted(ev), sorted(ml)


def windows(times: Iterable[int], before: int = WINDOW_BEFORE_MS, after: int = WINDOW_AFTER_MS, most: int = 40) -> list[tuple[int, int]]:
    """The flags' times widened and merged; too many windows become one from the first to the last."""
    spans: list[list[int]] = []
    for t in sorted(t for t in times if t):
        if spans and t - before <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], t + after)
        else:
            spans.append([t - before, t + after])
    if len(spans) > most:
        spans = [[spans[0][0], spans[-1][1]]]
    return [(a, b) for a, b in spans]


def selection_keys(
    rows: Iterable[dict[str, Any]], mails: Iterable[dict[str, Any]], findings: Iterable[dict[str, Any]], settings: dict[str, Any]
) -> dict[str, list[str]]:
    """What to read around the flags: the account names the flagged records name, the outside addresses the findings name, the flagged hosts.

    Past its cap a kind keeps the keys the most flags name, and "cut" names each kind that was cut
    (name-keys, host-keys, address-keys)."""
    names: Counter[str] = Counter()
    hosts: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    for row in rows:
        # with the account a NewCredentials logon uses on the network (event_record's "network" group)
        for g in event_record(row).groups:
            names.update(_account_names(g))
        if row.get("computer"):
            hosts[str(row["computer"]).lower()] += 1
        ip = ip_of(row.get("ipAddress"))
        if ip and not is_internal_ip(ip):
            ips[ip] += 1
    for m in mails:
        for a in mail_recipients(m) + [str(m.get("fromAddr") or "").lower()]:
            if "@" in a:
                names[a.split("@", 1)[0]] += 1
    for f in findings:
        if _sev(f.get("severity")) >= 2:
            ip = ip_of((f.get("entities") or {}).get("ipAddress"))
            if ip and not is_internal_ip(ip):
                ips[ip] += 1

    def top(c: Counter[str], most: int) -> list[str]:
        return sorted(sorted(c, key=lambda k: (-c[k], k))[:most])

    kinds = (("names", "name-keys", names, NAME_KEYS), ("hosts", "host-keys", hosts, HOST_KEYS), ("ips", "address-keys", ips, ADDRESS_KEYS))
    out = {key: top(c, most) for key, _, c, most in kinds}
    out["cut"] = [cut for _, cut, c, most in kinds if len(c) > most]
    return out


def _account_names(forms: Iterable[Any]) -> list[str]:
    """The account names a selection reads by: no machine account, no Windows' own."""
    out = []
    for f in forms:
        n = base_name(f)
        if n and not n.endswith("$") and len(n) > 1 and kind_of(f) not in ("builtin", "machine"):
            out.append(n)
    return out


def dc_selection_keys(rows: Iterable[dict[str, Any]], keys: dict[str, list[str]]) -> dict[str, list[str]]:
    """What to read of the domain controllers' records (DC_AUTH_EVENT_IDS) around the flags, from the
    rows selected so far: the accounts (the flagged people's, those that logged on to a flagged host
    over the network, the network account of a NewCredentials logon), the flagged hosts (a ticket for
    a host's own account, an NTLM validation from it) and the client addresses (the outside addresses
    the findings name, a flagged host's own, those its network logons came from). The domain
    controllers need not be flagged: they are the hosts that write these records."""
    hosts = {host_key(h) for h in keys.get("hosts") or []} - {""}
    names, ips = set(keys.get("names") or []), set(keys.get("ips") or [])
    for row in rows:
        eid = _eid(row)
        on = host_key(row.get("computer")) in hosts
        ip = ip_of(row.get("ipAddress"))
        if eid == 4624:
            if on and str(row.get("logonType") or "") in ("3", "8"):
                names.update(_account_names(account_forms(row.get("targetUser"), row.get("targetDomain"))))
                if ip:
                    ips.add(ip)
            if ip and is_internal_ip(ip) and host_key(row.get("workstation")) in hosts:
                ips.add(ip)
            names.update(_account_names(account_forms(row.get("targetOutboundUser"), row.get("targetOutboundDomain"))))
        elif on and eid == 3 and "sysmon" in str(row.get("provider") or "").lower() and str(row.get("initiated") or "").lower() in ("true", "1"):
            src = ip_of(row.get("sourceIp"))
            if src and is_internal_ip(src):
                ips.add(src)
        elif row.get("artifactType") == "dhcp" and ip:
            data = row.get("data") if isinstance(row.get("data"), dict) else {}
            if host_key(row.get("workstation") or data.get("Host Name")) in hosts:
                ips.add(ip)
    return {"names": sorted(names), "hosts": sorted(hosts), "ips": sorted(ips)}


# a workstation name as host_key reads it, in SQL: WS-001 for \\WS-001, ws-001.northstar.example and WS-001$
_WORKSTATION_SQL = "split_part(rtrim(trim(lower(coalesce(\"workstation\", '')), '\\ '), '$'), '.', 1)"


def _dc_where(dc: dict[str, list[str]]) -> tuple[str, list[Any], str, list[Any]]:
    """The SQL of the domain controllers' records a selection reads (dc_selection_keys), with its
    parameters, and the order that reads those naming a flagged account or host before those only
    from a client address."""
    keyed: list[str] = []
    params: list[Any] = []

    def ph(values: list[str]) -> str:
        return ", ".join("?" for _ in values)

    if dc["names"]:
        keyed.append(_IDENT_SQL.format(col='"targetUser"') + f" IN ({ph(dc['names'])})")
        params += dc["names"]
    if dc["hosts"]:
        keyed.append(f'lower("serviceName") IN ({ph(dc["hosts"])})')
        params += [h + "$" for h in dc["hosts"]]
        keyed.append(f'("eventId" = 4776 AND {_WORKSTATION_SQL} IN ({ph(dc["hosts"])}))')
        params += dc["hosts"]
    if not keyed and not dc["ips"]:
        return "", [], "", []
    key = " OR ".join(keyed) or "FALSE"
    addr = f'"ipAddress" IN ({ph(dc["ips"])})' if dc["ips"] else "FALSE"
    where = f'"eventId" IN ({", ".join(str(i) for i in DC_AUTH_EVENT_IDS)}) AND (({key}) OR {addr})'
    return where, params + dc["ips"], f"CASE WHEN {key} THEN 0 ELSE 1 END", params


def _sql_str(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _nearest_first(table: str, col: str, where: str, first: str = "0") -> str:
    """SELECT the ids of a table's rows matching `where`, those `first` ranks 0 before the others,
    then the nearest a flag's time before the farther: the flags' times are the first parameter, a
    list. Each row finds the flag before it and the flag after it by an ASOF join, so the order costs
    a sort, not a comparison with every flag. Only the ids are read and sorted: whole rows held until
    the sort ends do not fit the store's memory on a large case."""
    return (
        f'WITH flag_times AS (SELECT DISTINCT unnest(?::BIGINT[]) AS t), found AS (SELECT id, "{col}" AS at, {first} AS rank FROM {table} WHERE {where}) '
        "SELECT r.id FROM found r ASOF LEFT JOIN flag_times fb ON r.at >= fb.t ASOF LEFT JOIN flag_times fa ON r.at <= fa.t "
        f"ORDER BY r.rank, least(coalesce(r.at - fb.t, {2**62}), coalesce(fa.t - r.at, {2**62})), r.at, r.id"
    )


# the columns that show a mark, for counting the hosts of a case that have it
_MARK_COLUMNS = {
    "ip": ("destinationIp",),
    "domain": ("query", "destinationHostname"),
    "file": ("image", "processName", "targetFilename", "serviceFile"),
    "hash": ("hashes",),
    "service": ("serviceName",),
    "task": ("taskName",),
}


def _hosts_with(cur: Any, mark: tuple[str, str]) -> int:
    """How many hosts of a server case show a mark, whether or not a rule flagged it there."""
    kind, value = mark
    whole = kind in ("ip", "service", "task")
    # a file in a profile is counted in every profile
    needle = value.split("*", 1)[-1] if kind == "file" else value
    tests = [f'lower("{c}") = ?' if whole else f"strpos(replace(lower(\"{c}\"), '/', '\\'), ?) > 0" for c in _MARK_COLUMNS[kind]]
    cur.execute(f'SELECT count(DISTINCT lower("computer")) FROM events WHERE {" OR ".join(tests)}', [needle] * len(tests))
    return int(cur.fetchone()[0] or 0)


def select_for_store(
    store: Any, settings: dict[str, Any], findings: list[dict[str, Any]], seed_min_risk: int = 45
) -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]], dict[str, int]]:
    """The flagged records of a server case and what surrounds them, by SQL: events and mails by id, and what a cap cut."""
    import json as _json

    from services.store import queries as Q
    from services.store.casestore import rows_to_dicts

    ev_ids, ml_ids = flagged_refs(findings)
    cur = store.cursor()
    truncated: dict[str, int] = {}
    events: dict[int, dict[str, Any]] = {}

    def add(ids: Iterable[int]) -> None:
        """Read the events of these ids that are not read yet, in this order."""
        new = [i for i in dict.fromkeys(ids) if i not in events]
        for at in range(0, len(new), 10_000):
            part = new[at : at + 10_000]
            cur.execute("SELECT * FROM events WHERE id IN (SELECT unnest(?::BIGINT[]))", [part])
            rows = {r["id"]: r for r in rows_to_dicts(cur)}
            for i in part:
                r = rows.get(i)
                if r is None:
                    continue
                if isinstance(r.get("data"), str):
                    try:
                        r["data"] = _json.loads(r["data"])
                    except ValueError:
                        pass
                events[i] = r

    def select(sql: str, params: list[Any], cap: int, name: str) -> list[int]:
        """The ids a query gives, up to a cap."""
        cur.execute(f"{sql} LIMIT {cap + 1}", params)
        ids = [i for (i,) in cur.fetchall()]
        if len(ids) > cap:
            truncated[name] = 1
        return ids[:cap]

    add(ev_ids[:EVENT_CAP])
    if len(ev_ids) > EVENT_CAP:
        truncated["flagged"] = 1
    mails = {}
    if ml_ids:
        for m in Q.search(store, "mails", {"conditions": [{"field": "id", "op": "in", "value": ml_ids[:MAIL_CAP]}]}, limit=MAIL_CAP, full=True)["rows"]:
            mails[m["id"]] = m
    seeds = Q.search(
        store,
        "mails",
        {"conditions": [{"field": "risk", "op": "gte", "value": seed_min_risk}]},
        limit=300,
        sort={"field": "risk", "dir": "desc"},
        full=True,
    )["rows"]
    for m in seeds:
        mails.setdefault(m["id"], m)
    keys = selection_keys(events.values(), mails.values(), findings, settings)
    for name in keys["cut"]:
        truncated[name] = 1
    times = [int(r.get("ts") or 0) for r in events.values()] + [int(m.get("date") or 0) for m in mails.values()]
    flag_times = sorted({t for t in times if t})
    spans = windows(times)
    if spans:
        when = " OR ".join("ts BETWEEN ? AND ?" for _ in spans)
        wparams: list[Any] = [x for s in spans for x in s]
        names = keys["names"] or ["__no_name__"]
        ph = ", ".join("?" for _ in names)
        ident = " OR ".join(_IDENT_SQL.format(col=f'"{c}"') + f" IN ({ph})" for c in ("targetUser", "subjectUser", "user", "upn"))
        picks = [(f"({ident})", names * 4, "identities")]
        if keys["ips"]:
            picks.append((f'"ipAddress" IN ({", ".join("?" for _ in keys["ips"])})', list(keys["ips"]), "addresses"))
        if keys["hosts"]:
            hph = ", ".join("?" for _ in keys["hosts"])
            picks.append(
                (
                    f'lower("computer") IN ({hph}) AND ("eventId" IN ({", ".join(str(i) for i in LINEAGE_EVENT_IDS)}) OR {_lineage_extra_sql()})',
                    list(keys["hosts"]),
                    "hosts",
                )
            )
            picks.append(
                (
                    f'lower("computer") IN ({hph}) AND "eventId" = 22 AND strpos(lower(coalesce("provider", \'\')), \'sysmon\') > 0 '
                    f"AND regexp_matches(coalesce(\"queryResults\", ''), '{PRIVATE_ANSWER}')",
                    list(keys["hosts"]),
                    "dns",
                )
            )
        weighty = (
            f'CASE WHEN "eventId" IN ({", ".join(str(i) for i in WEIGHTY_EVENT_IDS)}) '
            f"OR lower(coalesce(\"operation\", '')) IN ({', '.join(_sql_str(op) for op in WEIGHTY_OPERATIONS)}) THEN 0 ELSE 1 END"
        )
        for cond, params, name in picks:
            cap = DNS_CAP if name == "dns" else EVENT_CAP
            add(select(_nearest_first("events", "ts", f"({when}) AND ({cond})", weighty), [flag_times, *wparams, *params], cap, name))
        # the DHCP server's leases: they have no time, so they are read whatever the windows
        add(select('SELECT id FROM events WHERE "artifactType" = \'dhcp\' AND "ipAddress" IS NOT NULL ORDER BY id', [], DHCP_CAP, "dhcp"))
        # the domain controllers' Kerberos and NTLM records of the flagged people and hosts, by what
        # the rows read so far name: those naming an account or a host first, then the nearest a flag
        dc_where, dc_params, dc_first, dc_first_params = _dc_where(dc_selection_keys(events.values(), keys))
        if dc_where:
            sql = _nearest_first("events", "ts", f"({when}) AND ({dc_where})", dc_first)
            add(select(sql, [flag_times, *dc_first_params, *wparams, *dc_params], DC_CAP, "dc"))
        # replies: mails the flagged people sent in the windows
        mph = ", ".join("?" for _ in names)
        sender = _IDENT_SQL.format(col='"fromAddr"')
        near = _nearest_first("mails", "date", f"({when.replace('ts BETWEEN', 'date BETWEEN')}) AND {sender} IN ({mph})")
        wanted = [i for i in select(near, [flag_times, *wparams, *names], MAIL_CAP, "replies") if i not in mails]
        if wanted:
            cur.execute("SELECT * FROM mails WHERE id IN (SELECT unnest(?::BIGINT[]))", [wanted])
            found = {m["id"]: m for m in Q._parse_json_cols(rows_to_dicts(cur), "mails")}
            for i in wanted:
                if i in found:
                    mails[i] = found[i]
    return events, mails, truncated


def stories_for_store(store: Any, settings: dict[str, Any] | None, findings: list[dict[str, Any]] | None = None, **opts: Any) -> dict[str, Any]:
    """Select the flagged records of a server case and what surrounds them by SQL, then build its stories."""
    from .identity import records_for_store

    settings = settings or {}
    findings = [f for f in (findings or []) if f.get("status") != "false_positive" and f.get("ruleId") != "chain"]
    events, mails, truncated = select_for_store(store, settings, findings, int(opts.get("seed_min_risk", 45)))
    cur = store.cursor()
    # who is who is read on the whole case: a bare name is judged against every account of that name,
    # and a SID in a script block's header joins its account whatever logon stated the two together
    records, pairs, istats = records_for_store(store)
    if istats["truncated"]:
        # the rarest combinations were cut: the selected rows' own are read too, so each names someone
        truncated["accounts"] = 1
        resolver = resolve(
            events.values(),
            mails.values(),
            settings,
            records=records,
            netbios_pairs=pairs,
            scope="the case's most frequent account forms and the rows this build read",
        )
    else:
        resolver = resolve(settings=settings, records=records, netbios_pairs=pairs)
    result = build_stories(
        list(events.values()),
        list(mails.values()),
        findings,
        settings,
        resolver=resolver,
        measures=opts["measures"] if opts.get("measures") is not None else rule_measures(),
        hosts_with=lambda mark: _hosts_with(cur, mark),
        **{k: v for k, v in opts.items() if k in ("gap_hours", "max_stories", "max_steps")},
    )
    result["stats"]["truncated"] = sorted(truncated)
    return result


def stories_for_rows(body: dict[str, Any]) -> dict[str, Any]:
    """The API's entry for a browser case: rows, findings and settings posted by the page."""
    return build_stories(body.get("events") or [], body.get("mails") or [], body.get("findings") or [], body.get("settings") or {}, measures=rule_measures())


__all__ = ["PHASES", "PHASE_LABEL", "build_stories", "finding_phase", "record_phase", "stories_for_rows", "stories_for_store"]
