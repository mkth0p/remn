"""Who was behind flagged activity on a host, and how it started."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from services.analysis.lineage import ip_of, is_internal_ip
from services.analysis.stories import PHASE_LABEL, finding_phase

from .evidence import COLLECT, DAY, HOUR, MINUTE, SEVERITY, Evidence, base, data_of, host_name, num
from .model import AGAINST, CONTRADICTS, FOR, OPEN, Matter, Question, Rival, stable_id
from .signs import RARE, WEB_WORKERS, downloaded, hostile, ordinary, said, text_of, typed

GAP = 15 * MINUTE
SITTING = 30 * MINUTE
INTRUDER, STAFF, SOFTWARE = "intruder", "staff", "software"
# different acts in different tactics, close together: two are more than software does by itself, and
# three more than one job of an administrator's
SOFTWARE_LIMIT, STAFF_LIMIT = 2, 3
_MAIL_FILES = re.compile(r"content\.outlook|\\inetcache\\.{0,200}outlook|\\outlook temp|\\olk\\attachments", re.I)
_ARCHIVE = re.compile(r"\\(?:7z[^\\]*|rar\$[^\\]*|temp\d*_[^\\]+\.zip)\\", re.I)
_BROWSERS = {"chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "opera.exe", "brave.exe"}
_REMOTE_PARENTS = {"wmiprvse.exe": "WMI", "wsmprovhost.exe": "PowerShell remoting", "psexesvc.exe": "PsExec", "winrshost.exe": "WinRM"}


def activities(ev: Evidence) -> list[tuple[str, list[int]]]:
    """The flagged records of each host, cut where nothing was flagged for a quarter of an hour."""
    per: dict[str, list[int]] = defaultdict(list)
    for r in ev.by_ref:
        row = ev.rows[r]
        if row.get("computer") and num(row.get("eventId")) and num(row.get("eventId")) not in (4625, 4771, 4776):
            per[ev.host(row)].append(r)
    out = []
    for host, refs in per.items():
        refs.sort(key=lambda r: (ev.ts(ev.rows[r]), r))
        # what installed software caused is read apart from the rest: one must not hide in the other
        own = [r for r in refs if not hostile(ev, ev.rows[r]) and ordinary(ev, ev.rows[r])]
        for part in (own, [r for r in refs if r not in set(own)]):
            for i, r in enumerate(part):
                if not i or ev.ts(ev.rows[r]) - ev.ts(ev.rows[part[i - 1]]) > GAP:
                    out.append((host, []))
                out[-1][1].append(r)
    return out


def _quiet(ev: Evidence, rule: Any) -> bool:
    m = ev.measures.get(str(rule)) or {}
    clean = m.get("clean") or {}
    return bool(m.get("hits")) and not m.get("changed") and num(clean.get("scope")) > 0 and not num(clean.get("findings"))


def _together(seen: list[tuple[int, int, str, str]]) -> list[tuple[int, int, str, str]]:
    """The acts of the half hour that holds the most tactics: over a long day, unrelated ones add up."""
    best: list[tuple[int, int, str, str]] = []
    most, a = 0, 0
    count: dict[str, int] = defaultdict(int)
    for b, x in enumerate(seen):
        count[x[2]] += 1
        while x[0] - seen[a][0] > SITTING:
            count[seen[a][2]] -= 1
            a += 1
        n = sum(v > 0 for v in count.values())
        if n > most:
            most, best = n, seen[a : b + 1]
    return best


def who(ev: Evidence, host: str, refs: list[int]) -> Matter:
    rows = [ev.rows[r] for r in refs]
    start, end = ev.ts(rows[0]), ev.ts(rows[-1])
    name = host_name(ev, host)
    accounts = sorted({a for r in rows if (a := _account(ev, r))})
    m = Matter(
        id=stable_id("m", "who", host, rows[0].get("recordId") or refs[0], start),
        kind="who",
        ask=f"Who or what is behind the flagged activity on {name}?",
        host=host,
        account=accounts[0] if len(accounts) == 1 else None,
        start=start,
        end=end,
        rivals=[
            Rival(INTRUDER, "An intruder, or someone testing with an intruder's tools"),
            Rival(STAFF, "Someone who works here: an administrator or the machine's user"),
            Rival(SOFTWARE, "Windows or installed software, by itself"),
        ],
        refs=refs,
    )
    intruder, staff, software = m.rivals

    # 1. signs neither a colleague nor software leaves
    signs: dict[str, tuple[str, list[int]]] = {}
    for r, row in zip(refs, rows, strict=True):
        for sid, why in hostile(ev, row):
            signs.setdefault(sid, (why, []))[1].append(r)
    m.signs = [{"id": s, "text": t, "refs": rr} for s, (t, rr) in signs.items()]
    rare = {s: signs.pop(s) for s in list(signs) if s in RARE}
    for why, rr in rare.values():
        intruder.check(FOR, _cap(why) + ".", rr)
        staff.check(AGAINST, f"An administrator seldom does this: {why}.", rr)
        software.check(AGAINST, f"Installed software seldom does this: {why}.", rr)
    for why, rr in signs.values():
        intruder.check(FOR, _cap(why) + ".", rr)
        staff.check(CONTRADICTS, f"Ordinary work does not do this: {why}.", rr)
        software.check(CONTRADICTS, f"No installed software does this: {why}.", rr)

    # 2. acts of an attack that a colleague could do one at a time
    seen: list[tuple[int, int, str, str]] = []
    for r in refs:
        for f in ev.by_ref[r]:
            phase, _ = finding_phase(f)
            if phase and SEVERITY.get(str(f.get("severity")), 0) >= 3 and _quiet(ev, f.get("ruleId")):
                seen.append((ev.ts(ev.rows[r]), r, phase, str(f.get("title"))))
    acts: dict[str, dict[str, list[int]]] = defaultdict(dict)
    for _, r, phase, title in _together(seen):
        acts[phase].setdefault(title, []).append(r)
    kinds = [(p, t, rr) for p, ts in acts.items() for t, rr in list(ts.items())[:1]]
    cited = {r for _, _, rr in kinds for r in rr[:1]}
    n = min(len(kinds), len(cited))
    if not signs and n >= SOFTWARE_LIMIT:
        listed = "; ".join(f"{PHASE_LABEL[p].lower()} ({t})" for p, t, _ in kinds[:5])
        rr = [rr[0] for _, _, rr in kinds]
        times = [ev.ts(ev.rows[r]) for r in rr]
        where = f"within {_span(max(times) - min(times))} on {name}"
        intruder.check(FOR, f"The steps of an attack follow one another {where}: {listed}.", rr)
        software.check(CONTRADICTS, f"No installed software does all of this {where}: {listed}.", rr)
        if n >= STAFF_LIMIT:
            staff.check(CONTRADICTS, f"Any one of these could be someone's work; {len(kinds)} different kinds {where} are not: {listed}.", rr)
        else:
            staff.check(AGAINST, f"An administrator could do both of these for one job, and seldom does: {listed}.", rr)
    elif not signs:
        for p, t, rr in kinds[:4]:
            intruder.check(FOR, f"{t}: seen in recorded attacks and never on the clean machines the rule was measured on ({PHASE_LABEL[p].lower()}).", rr)
            software.check(AGAINST, f'The rule "{t}" did not fire on the clean machines it was measured on.', rr)

    # 3. does each flagged record have a cause of its own?
    caused: dict[str, list[int]] = defaultdict(list)
    left = []
    for r, row in zip(refs, rows, strict=True):
        (caused[c] if (c := ordinary(ev, row)) else left).append(r)
    explained = len(refs) - len(left)
    for c, rr in sorted(caused.items(), key=lambda kv: -len(kv[1]))[:6]:
        software.check(
            FOR,
            f"{_n(len(rr), 'flagged record')} {'is' if len(rr) == 1 else 'are'} the work of {c}, by the programs that led to {'it' if len(rr) == 1 else 'them'}.",
            rr,
        )
    if left and not signs:
        software.check(
            AGAINST, f"Nothing in the records says what caused {_n(len(left), 'flagged record')} of {len(refs)}, {said(ev.rows[left[0]])} first.", left
        )

    # 4. a person at the machine
    hands = [(r, t) for r, row in zip(refs, rows, strict=True) if (t := typed(ev, row))]
    if hands:
        first = hands[0]
        text = f"Someone was at a prompt: {said(ev.rows[first[0]])}, {first[1][0]}."
        software.check(CONTRADICTS, text, [r for r, _ in hands] + [num(x.split(":")[1]) for x in (first[1][1] or {}).get("refs", [])[:1]])
        if not signs:
            staff.check(FOR, text, [r for r, _ in hands])
    got = [(r, p) for r, row in zip(refs, rows, strict=True) if (p := downloaded(ev, row))]
    if got and not signs:
        software.check(CONTRADICTS, f"A person fetched and opened a program: {got[0][1]}.", [r for r, _ in got])
        staff.check(FOR, f"{base(got[0][1])} was opened from the user's own folder, as when someone installs a program.", [r for r, _ in got])
    admins = {str(a).split("\\")[-1].split("@")[0].lower() for a in ev.settings.get("admin_accounts") or ev.settings.get("adminAccounts") or []}
    known = [a for a in accounts if a.split("\\")[-1].split("@")[0].lower() in admins]
    if known and not signs:
        staff.check(
            FOR,
            f"{known[0]} is one of the administrators listed in the case's settings.",
            [r for r, row in zip(refs, rows, strict=True) if _account(ev, row) == known[0]],
        )

    # 5. the only thing that rules an intruder out: every record has another cause, and what an intruder would run would have been logged
    state, covers = ev.recorded("programs", host, start, end)
    if not left and not signs and not hands:
        if state == "yes":
            intruder.check(
                CONTRADICTS,
                f"All {_n(len(refs), 'flagged record')} have another cause, and the programs started on {name} were being logged: none of them is an intruder's.",
                refs,
                covers,
            )
            staff.check(
                CONTRADICTS,
                f"The programs that led to the {_n(len(refs), 'flagged record')} were started by Windows or by software, not by a person.",
                refs,
                covers,
            )
        else:
            q = _question(ev, m, "programs", state, host, start, end, f"Which programs ran on {name} at that time?")
            q.if_found = "If every program is Windows' or installed software's, the intruder and the colleague fall."
            q.if_not = "Without it, an intruder's programs could have run and left no trace."
            intruder.check(OPEN, f"Nothing says an intruder was there, and nothing would: {_why(state, 'the programs started')} on {name}.", [], question=q.id)
    elif not signs and explained and state != "yes":
        q = _question(
            ev,
            m,
            "programs",
            state,
            host,
            start,
            end,
            f"Which program caused {said(ev.rows[left[0]])}, and what started it?" if left else f"Which programs ran on {name} at that time?",
        )
        q.refs = left[:12]
        q.if_found = "A program of Windows or of installed software explains the record; a shell or an unknown program points to a person."
        q.if_not = "The record keeps two explanations or more."
        software.check(OPEN, f"What caused the records left over cannot be read: {_why(state, 'the programs started')} on {name}.", left, question=q.id)

    # 6. only a person can say that it was planned
    if intruder.stands and staff.stands and (left or hands):
        by = f"{' and '.join(accounts[:3])}" if accounts else "whoever looks after it"
        lead = ev.rows[(left or refs)[0]]
        q = Question(
            id=stable_id("q", "planned", host, rows[0].get("recordId") or refs[0], start),
            ask=f"Did {by} do this on {name}: {said(lead)}?",
            aspect=None,
            sources=[],
            reason="ask",
            host=host,
            account=accounts[0] if accounts else None,
            start=start,
            end=end,
            if_found="If it was planned work, the intruder falls.",
            if_not="If nobody did it, it was not a colleague.",
            refs=(left or refs)[:12],
        )
        m.questions.append(q)
        answer = ev.answers.get(q.id) or {}
        note = f" ({answer['note']})" if answer.get("note") else ""
        if answer.get("value") == "yes":
            intruder.check(CONTRADICTS, f"The analyst records that it was planned work{note}.", refs, question=q.id)
            software.check(CONTRADICTS, f"The analyst records that a person did it{note}.", refs, question=q.id)
            staff.check(FOR, f"The analyst records that it was planned work{note}.", refs, question=q.id)
        elif answer.get("value") == "no":
            staff.check(CONTRADICTS, f"The analyst records that nobody here did it{note}.", refs, question=q.id)
            intruder.check(FOR, f"The analyst records that nobody here did it{note}.", refs, question=q.id)
        else:
            staff.check(OPEN, "The logs cannot tell planned work from an intruder using the same commands: someone has to be asked.", [], question=q.id)
    return m


def started(ev: Evidence, matter: Matter) -> Matter:
    """How an intruder's activity began, from what led to its first sign."""
    first = min((r for s in matter.signs for r in s["refs"]), key=lambda r: (ev.ts(ev.rows[r]), r), default=None)
    if first is None:
        first = matter.refs[0]
    host, row = str(matter.host), ev.rows[first]
    t, name = ev.ts(row), host_name(ev, host)
    chain, images = ev.chain(row), ev.images(row)
    names = [base(i) for i in images]
    crefs = [first] + [num(p["refs"][0].split(":")[1]) for p in chain if p.get("refs")]
    m = Matter(
        id=stable_id("m", "start", host, row.get("recordId") or first, t),
        kind="start",
        ask=f"How did it start on {name}?",
        host=host,
        account=_account(ev, row),
        start=t,
        end=t,
        rivals=[
            Rival("mail", "A mail: its attachment or link was opened"),
            Rival("opened", "A file a user opened that did not come by mail (a download, a USB key)"),
            Rival("web", "The web server: a request made it run a command"),
            Rival("outside", "A remote logon from outside, with a valid account"),
            Rival("inside", "Another machine of the organisation, already in the intruder's hands"),
            Rival("desk", "Someone at the machine's own keyboard or screen"),
            Rival("before", "Something left on the machine before the evidence begins"),
        ],
        refs=list(dict.fromkeys(crefs)),
    )
    mail, opened, web, outside, inside, desk, before = m.rivals

    def only(keep: Rival, text: str, refs: list[int], *spare: Rival) -> None:
        """What led to the first sign is known: the other ways in fall with it."""
        keep.check(FOR, text, refs)
        for r in m.rivals:
            if r is not keep and r not in spare:
                r.check(CONTRADICTS, f"The first sign came another way. {text}", refs)

    worker = next((n for n in names if n in WEB_WORKERS), None)
    remote = next((_REMOTE_PARENTS[n] for n in names if n in _REMOTE_PARENTS), None)
    hop, session = _way_in(ev, first, chain)
    mailed = any(n == "outlook.exe" for n in names) or bool(
        _MAIL_FILES.search(" ".join([*images, text_of(row), *(str(p.get("commandLine") or "") for p in chain)]))
    )
    document = next((n for n in names if n in ("winword.exe", "excel.exe", "powerpnt.exe", "onenote.exe", "acrord32.exe")), None)
    browser = next((n for n in names if n in _BROWSERS), None)
    desktop = "explorer.exe" in names
    if worker:
        only(web, f"The first sign on {name} descends from {worker}, the web server.", crefs)
    elif hop and hop["ip"]:
        side, other = (inside, outside) if hop["internal"] else (outside, inside)
        only(
            side, f"The first sign on {name} is part of a {hop['kind']} that {hop['user'] or 'an account'} opened from {hop['source']}.", [first, *hop["refs"]]
        )
        del other
    elif remote:
        text = f"The first sign on {name} was started through {remote}, which runs what another machine asks."
        inside.check(FOR, text, crefs)
        for r in (mail, opened, web, desk):
            r.check(CONTRADICTS, f"No user opened a file here. {text}", crefs)
        state, covers = ev.recorded("logons", host, t - HOUR, t)
        near = [s for s in ev.lineage.sessions_near(host, t - 10 * MINUTE, t) if s.get("ip") and s.get("type") in (3, 10)]
        if near:
            s = near[-1]
            ref = [num(s["logonRef"].split(":")[1])] if s.get("logonRef") else []
            internal = is_internal_ip(s["ip"])
            only(
                inside if internal else outside,
                f"{s.get('user')} logged on to {name} from {s['ip']} just before the first sign, which was started through {remote}.",
                [*crefs, *ref],
            )
        elif state != "yes":
            q = _question(ev, m, "logons", state, host, t - HOUR, t, f"Who logged on to {name} over the network just before, and from which address?")
            q.refs, q.if_found, q.if_not = (
                [first],
                "The address says whether it was another machine of the organisation or one outside.",
                "Where the command came from stays unknown.",
            )
            outside.check(OPEN, f"The address it came from is not known: {_why(state, 'the logons')} on {name}.", [first], question=q.id)
        before.check(AGAINST, text, crefs)
    elif mailed or document or browser or desktop:
        lid = next((p.get("session") for p in chain if p.get("session")), None)
        local = session or ev.lineage.sessions.get(lid or "")
        if not (local and local.get("logonSeen") and local.get("type") in (2, 7, 11)):
            # a desktop can be a Remote Desktop session's: which it was, only the logon says
            state, _ = ev.recorded("logons", host, t - HOUR, t)
            q = _question(
                ev,
                m,
                "logons",
                "outside" if state == "yes" else state,
                host,
                t - DAY,
                t,
                f"Did {m.account or 'the user'} log on to {name} at its keyboard or over Remote Desktop, and from which address?",
            )
            q.refs, q.if_found, q.if_not = [first], "A remote address makes it a remote logon; a local logon rules that out.", "A remote logon stays possible."
            for r in (outside, inside):
                r.check(
                    OPEN,
                    f"The desktop it was started from may have been a remote one: the logon of that session on {name} is not in the evidence.",
                    [first],
                    question=q.id,
                )
        else:
            for r in (outside, inside):
                r.check(CONTRADICTS, f"{local.get('user')} was logged on at {name} itself, not from another machine.", [num(local["logonRef"].split(":")[1])])
        hand = typed(ev, row)
        if hand and not (mailed or document or browser):
            text = f"The first sign on {name} was typed: {hand[0]}."
            desk.check(FOR, text, crefs)
            for r in (mail, opened, web, before):
                r.check(CONTRADICTS, text, crefs)
            return m
        how = "Outlook" if mailed else document or browser or "the desktop"
        text = f"The first sign on {name} was started from {how}, by the user logged on there."
        for r in (web, desk, before):
            r.check(CONTRADICTS, text, crefs)
        found = _mail_with(ev, row, images, chain, t)
        if mailed:
            mail.check(FOR, f"The first sign on {name} was opened from Outlook.", crefs)
            text = f"The file came by mail: it was opened from Outlook on {name}."
            opened.check(CONTRADICTS, text, crefs)
            _not_remote(outside, inside, text, crefs)
        elif found:
            text = f"The file that started it on {name} has the name of an attachment received by mail before: {found}."
            mail.check(FOR, text, crefs)
            opened.check(CONTRADICTS, text, crefs)
            _not_remote(outside, inside, text, crefs)
        elif browser:
            opened.check(FOR, text, crefs)
            mail.check(AGAINST, f"It came through {browser}: a link in a mail would look the same.", crefs)
            _ask_mail(ev, m, mail, first, t)
        else:
            opened.check(FOR, text, crefs)
            _ask_mail(ev, m, mail, first, t)
    else:
        top = chain[-1] if chain else None
        state, _ = ev.recorded("programs", host, t - HOUR, t)
        if top is None:
            said_ = f"What started {said(row)} on {name} is not in the evidence"
        else:
            said_ = f"The trail stops at {base(top.get('image'))} on {name}: what started it is not in the evidence"
        reason = "outside" if state == "yes" else state
        q = _question(
            ev, m, "programs", reason, host, t - DAY, t, f"What started {base(top.get('image')) if top else said(row)} on {name}, and who was logged on?"
        )
        q.refs = m.refs[:12]
        q.if_found = "The program at the start of the chain says which way it came in: Outlook or a document, a browser, the web server, a remote logon."
        q.if_not = "Every way in stays possible."
        for r in m.rivals:
            r.check(OPEN, f"{said_}.", m.refs, question=q.id)
    return m


def _not_remote(outside: Rival, inside: Rival, text: str, refs: list[int]) -> None:
    """What came by mail did not come through a logon, wherever its reader sat."""
    for r in (outside, inside):
        r.checks = [c for c in r.checks if c["result"] != OPEN]
        r.check(CONTRADICTS, text, refs)


def _way_in(ev: Evidence, ref: int, chain: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """The remote logon a record is part of, by its hop or by the session its programs run in."""
    lin = ev.lineage
    keys = [f"event:{ref}", *(x for p in chain for x in p.get("refs", []))]
    for k in keys:
        for h in lin.hops_of(k):
            ip = ip_of((h.get("from") or {}).get("ip"))
            src = (h.get("from") or {}).get("host")
            if ip or src:
                internal = bool(src) or is_internal_ip(ip)
                rr = [num(x.split(":")[1]) for x in h.get("refs", [])[:6]]
                return {
                    "ip": ip or src,
                    "internal": internal,
                    "kind": "remote logon",
                    "user": h.get("user"),
                    "source": f"{host_name(ev, src)} ({ip})" if src and ip else ip or host_name(ev, src),
                    "refs": rr,
                }, None
    for s in [lin.session_of(k) for k in keys] + [lin.sessions.get(p.get("session") or "") for p in chain]:
        if s and s.get("ip") and s.get("type") in (3, 8, 10) and ip_of(s["ip"]) not in ("127.0.0.1", "::1"):
            kind = "Remote Desktop session" if s["type"] == 10 else "network logon"
            rr = [num(s["logonRef"].split(":")[1])] if s.get("logonRef") else []
            return {"ip": s["ip"], "internal": is_internal_ip(s["ip"]), "kind": kind, "user": s.get("user"), "source": s["ip"], "refs": rr}, s
    return None, None


def _mail_with(ev: Evidence, row: dict[str, Any], images: list[str], chain: list[dict[str, Any]], t: int) -> str | None:
    """The mail of the week before whose attachment has the name of a file that led to the sign."""
    # a first sign that is a file being written names it itself: no program has run it yet
    written = str(row.get("targetFilename") or data_of(row).get("TargetFilename") or "")
    text = " ".join([written, *images, *(str(p.get("commandLine") or "") for p in chain)]).lower()
    for m in ev.mails:
        if not 0 <= t - num(m.get("date")) <= 7 * DAY:
            continue
        for a in m.get("attachments") or []:
            n = str(a.get("name") or "").lower()
            if len(n) > 5 and n in text:
                return f"{a['name']}, from {m.get('fromAddr')}"
    return None


def _ask_mail(ev: Evidence, m: Matter, mail: Rival, first: int, t: int) -> None:
    if ev.mails:
        mail.check(AGAINST, "No mail in the case carries a file of that name in the week before.", [first])
    who_ = m.account or "the user"
    q = Question(
        id=stable_id("q", "mail", m.host, first, t),
        ask=f"Did {who_} receive a mail with that file or a link to it in the week before?",
        aspect="mail-sent",
        sources=COLLECT["mail-sent"],
        reason="absent",
        host=m.host,
        account=m.account,
        start=t - 7 * DAY,
        end=t,
        if_found="It started with a mail.",
        if_not="The file came another way: a download or a USB key.",
        refs=[first],
        scope="tenant",
    )
    m.questions.append(q)
    mail.check(OPEN, "The mailbox was not read for a mail that brought the file.", [first], question=q.id)


def _question(ev: Evidence, m: Matter, aspect: str, state: str, host: str, start: int, end: int, ask: str) -> Question:
    from .evidence import RECORDERS

    q = Question(
        id=stable_id("q", m.kind, aspect, host, start),
        ask=ask,
        aspect=aspect,
        sources=COLLECT[aspect],
        reason=state,
        host=host,
        account=m.account,
        start=start - 5 * MINUTE,
        end=end + 5 * MINUTE,
        look={"eventIds": sorted({i for _, _, ids in RECORDERS.get(aspect, []) for i in ids})},
        refs=m.refs[:12],
    )
    m.questions.append(q)
    return q


def _account(ev: Evidence, row: dict[str, Any]) -> str | None:
    """The person a record names as the one who acted; Windows' own accounts are no one."""
    p = ev.process(row)
    for v in (row.get("user"), row.get("subjectUser"), (p or {}).get("user"), row.get("targetUser") if num(row.get("eventId")) in (4624, 4648) else None):
        s = str(v or "").strip()
        low = s.split("\\")[-1].lower()
        if (
            s
            and not low.endswith("$")
            and low not in ("-", "system", "local service", "network service", "anonymous logon", "n/a")
            and not low.startswith(("s-1-", "dwm-", "umfd-"))
        ):
            return s
    return None


def _why(state: str, what: str) -> str:
    return {
        "absent": f"the case holds no log that records {what}",
        "not-recorded": f"the log is there, but {what} were not being recorded",
        "outside": f"the log of {what} does not cover that time",
    }.get(state, f"{what} are not known")


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _n(n: int, what: str) -> str:
    return f"{n} {what}{'' if n == 1 else 's'}"


def _span(ms: int) -> str:
    return "a minute" if ms < 2 * MINUTE else f"{ms // MINUTE} minutes" if ms < 2 * HOUR else f"{ms // HOUR} hours"


__all__ = ["activities", "data_of", "started", "who"]
