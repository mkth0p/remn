"""Failed logons: someone guessing, a program with an old password, or the owner mistyping; and whether one got in."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from typing import Any

from services.analysis.lineage import ip_of

from .evidence import COLLECT, DAY, HOUR, MINUTE, Evidence, base, data_of, host_name, num
from .model import AGAINST, CONTRADICTS, FOR, OPEN, Matter, Question, Rival, stable_id

LEAST = 5  # fewer failures than this raise no question
_NO_SUCH = {"0xc0000064", "0x6"}
_ENTRA_BAD = {"50126", "50053", "50034", "50055", "50056"}
_STORED = {4: "a scheduled task", 5: "a service"}
_PASSWORD_CHANGED = {4723, 4724}


def _account(row: dict[str, Any]) -> str:
    v = str(row.get("targetUser") or row.get("upn") or row.get("user") or "").strip()
    return v.split("\\")[-1].split("@")[0].lower()


def _cloud(row: dict[str, Any]) -> bool:
    return "entra" in str(row.get("provider") or "").lower() or str(row.get("provider") or "").startswith("Microsoft 365")


def outcome(row: dict[str, Any]) -> tuple[str, bool] | None:
    """(failure or success, whether the account does not exist) when the record is an attempt to log on."""
    eid = num(row.get("eventId"))
    codes = {str(row.get(k) or "").lower() for k in ("status", "subStatus")}
    if _cloud(row):
        op = str(row.get("operation") or "").lower()
        if op not in ("signin", "userloggedin", "userloginfailed", "") and "sign" not in op:
            return None
        d = data_of(row)
        code = str(d.get("errorCode") or d.get("status.errorCode") or row.get("subStatus") or row.get("status") or "")
        if op == "userloginfailed" or code in _ENTRA_BAD:
            return "failure", code == "50034"
        return ("success", False) if op == "userloggedin" or code in ("0", "success", "Success") else None
    if eid == 4625:
        return "failure", bool(codes & _NO_SUCH)
    if eid == 4771:
        return "failure", False
    if eid == 4776:
        ok = not codes - {"", "0x0"}
        return ("success" if ok else "failure"), bool(codes & _NO_SUCH)
    if eid == 4768:
        bad = codes - {"", "0x0"}
        return ("failure", "0x6" in codes) if bad else ("success", False)
    if eid == 4624:
        return "success", False
    return None


def _source(row: dict[str, Any]) -> str:
    ip = ip_of(row.get("ipAddress"))
    if ip and ip not in ("127.0.0.1", "::1"):
        return ip
    ws = str(row.get("workstation") or "").strip("\\- ").upper()
    return ws or str(row.get("computer") or "").upper() or "an unknown source"


def matters(ev: Evidence) -> list[Matter]:
    failed: dict[str, list[tuple[int, int, str, bool]]] = defaultdict(list)
    worked: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
    changed: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for i, row in ev.rows.items():
        t = ev.ts(row)
        if num(row.get("eventId")) in _PASSWORD_CHANGED and not _cloud(row):
            changed[_account(row)].append((t, i))
        got = outcome(row)
        who = _account(row)
        if not got or not t or not who or who.endswith("$") or who == "anonymous logon":
            continue
        if got[0] == "failure":
            failed[_source(row)].append((t, i, who, got[1]))
        else:
            worked[_source(row)].append((t, i, who))
    out: list[Matter] = []
    for source, tries in failed.items():
        tries.sort()
        run: list[tuple[int, int, str, bool]] = []
        for x in [*tries, None]:
            if x is not None and (not run or x[0] - run[-1][0] <= DAY):
                run.append(x)
                continue
            if len(run) >= LEAST and (ev.scope is None or any(r[1] in ev.scope for r in run)):
                out += _read(ev, source, run, sorted(worked.get(source, [])), changed)
            run = [x] if x is not None else []
    return out


def _read(
    ev: Evidence, source: str, run: list[tuple[int, int, str, bool]], worked: list[tuple[int, int, str]], changed: dict[str, list[tuple[int, int]]]
) -> list[Matter]:
    start, end, refs = run[0][0], run[-1][0], [r[1] for r in run]
    row = ev.rows[refs[0]]
    cloud = _cloud(row)
    host = None if cloud else ev.host(row)
    names = Counter(r[2] for r in run)
    place = "the Microsoft 365 tenant" if cloud else host_name(ev, host or "")
    one = next(iter(names)) if len(names) == 1 else None
    m = Matter(
        id=stable_id("m", "failed", source, host, start),
        kind="failed-logons",
        ask=f"What are the {len(run)} failed logons from {source} on {place}?",
        host=host,
        account=one,
        start=start,
        end=end,
        rivals=[
            Rival("guess", "Someone guessing passwords"),
            Rival("stale", "A program or a device that kept an old password"),
            Rival("typo", "The account's owner typing it wrong"),
        ],
        refs=refs,
    )
    guess, stale, typo = m.rivals

    # accounts that were at home at this source before, and got in again right after failing
    home = {w[2] for w in worked if w[0] < start}
    back = {w[2]: w[1] for w in worked if w[2] in home and any(r[2] == w[2] and 0 <= w[0] - r[0] <= 10 * MINUTE for r in run)}
    if len(names) > 1 and set(back) == set(names):
        text = f"All {len(names)} accounts already logged on from {source} before, and each got in within minutes of failing."
        typo.check(FOR, text, back.values())
        guess.check(CONTRADICTS, f"{source} is a machine they share, not a stranger's. {text}", back.values())
        stale.check(CONTRADICTS, f"A stored password that is wrong does not become right. {text}", back.values())
        return [m]

    unknown = {r[2]: r[1] for r in run if r[3]}
    if len(unknown) >= 3:
        text = f"{len(unknown)} of the names tried do not exist: whoever tried was guessing names as well."
        guess.check(FOR, text, unknown.values())
        stale.check(CONTRADICTS, f"A stored password belongs to an account that exists; {len(unknown)} of the names tried do not.", unknown.values())
        typo.check(CONTRADICTS, f"A person mistypes their own name, not {len(unknown)} names that do not exist.", unknown.values())
    burst = _most_accounts(run, 10 * MINUTE)
    # a few accounts at once may be the morning's mistakes on a machine they share: only the logons of the day before say it is not
    got = ev.log.get((str(host), "Security", 4624))
    known = cloud and any(w[0] < start - HOUR for w in worked) or bool(got and got["first"] <= start - 12 * HOUR)
    if 4 <= len(burst) < 12 and not known and len(unknown) < 3:
        text = f"{len(burst)} different accounts were tried from {source} within ten minutes."
        guess.check(FOR, text, burst.values())
        stale.check(CONTRADICTS, f"A program keeps the password of its own account, not of {len(burst)}.", burst.values())
        aspect = "signins" if cloud else "logons"
        q = Question(
            id=stable_id("q", "shared", source, host, start),
            ask=f"Did these accounts log on from {source} in the days before?",
            aspect=aspect,
            sources=COLLECT[aspect],
            reason="outside" if got else "not-recorded",
            host=host,
            start=start - 2 * DAY,
            end=start,
            look={"operations": ["UserLoggedIn"]} if cloud else {"eventIds": [4624]},
            if_found="It is a machine they share, and they mistyped.",
            if_not="A stranger's address was trying them one after the other.",
            refs=list(burst.values()),
            scope="tenant" if cloud else "host",
        )
        m.questions.append(q)
        typo.check(OPEN, f"{source} may be a machine they share: the logons of the days before are not in the evidence.", burst.values(), question=q.id)
    elif len(burst) >= 4:
        text = f"{len(burst)} different accounts were tried from {source} within ten minutes."
        guess.check(FOR, text, burst.values())
        typo.check(CONTRADICTS, f"One person does not mistype for {len(burst)} accounts in ten minutes.", burst.values())
        stale.check(CONTRADICTS, f"A program keeps the password of its own account, not of {len(burst)}.", burst.values())
    fast = _fastest(run, MINUTE)
    if len(fast) >= 15:
        typo.check(CONTRADICTS, f"{len(fast)} attempts in one minute: nobody types that fast.", fast)
        guess.check(FOR, f"{len(fast)} attempts in one minute from {source}, as a guessing tool makes them.", fast)
        if one:
            stale.check(AGAINST, f"A program with an old password seldom tries {len(fast)} times in a minute, though a badly written one does.", fast)
    kinds = Counter(num(ev.rows[r].get("logonType")) for r in refs)
    kind, n = kinds.most_common(1)[0]
    if kind in _STORED and n == len(run):
        text = f"Every attempt is a logon of type {kind}: Windows starting {_STORED[kind]} with the password it was given."
        stale.check(FOR, text, refs)
        guess.check(CONTRADICTS, f"Nobody was trying: {text[0].lower()}{text[1:]}", refs)
        typo.check(CONTRADICTS, f"Nobody was typing: {text[0].lower()}{text[1:]}", refs)
    if one:
        before = [w for w in worked if w[2] == one and w[0] < start]
        reset = [c for c in changed.get(one, []) if start - 30 * DAY <= c[0] <= start and any(w[0] < c[0] for w in before)]
        after = next((w for w in worked if w[2] == one and 0 <= w[0] - end <= 10 * MINUTE), None)
        every = _regular(run)
        if reset:
            c = reset[-1]
            text = f"{source} logged on as {one} until the password was changed, and has failed since."
            rr = [before[-1][1], c[1], refs[0]]
            stale.check(FOR, text, rr)
            guess.check(CONTRADICTS, f"{source} knew the password before it was changed: it was not guessing. {text}", rr)
            if len(run) > 10:
                typo.check(CONTRADICTS, f"The failures go on {len(run)} times after the change: a person stops or gets it right.", refs)
        if every and end - start >= HOUR:
            stale.check(FOR, f"The attempts come every {_every(every)}, {len(run)} times: a program's clock.", refs)
            typo.check(CONTRADICTS, f"The attempts come every {_every(every)}, {len(run)} times: no person does that.", refs)
            guess.check(AGAINST, f"A guessing tool tries many passwords fast; this one tried every {_every(every)}.", refs)
        if after and len(run) <= 10 and end - start <= 10 * MINUTE:
            text = f"{one} then logged on from {source}, {max(1, (after[0] - end) // 1000)} seconds after the last failure."
            typo.check(FOR, text, [refs[-1], after[1]])
            stale.check(CONTRADICTS, f"A stored password that is wrong does not become right: {text}", [refs[-1], after[1]])
            if before:
                guess.check(CONTRADICTS, f"{source} was already used by {one} before the failures: it is their own machine.", [before[-1][1], after[1]])
            else:
                guess.check(AGAINST, f"Only {len(run)} attempts before the right one.", [refs[-1], after[1]])
    program = Counter(base(ev.rows[r].get("processName")) for r in refs if ev.rows[r].get("processName")).most_common(1)
    if program and program[0][1] == len(run) and program[0][0] not in ("lsass.exe", "svchost.exe", "winlogon.exe", "services.exe", "-", ""):
        stale.check(FOR if one else AGAINST, f"Every attempt was made by {program[0][0]} on {place}.", refs)

    if sum(r.stands for r in m.rivals) > 1:
        q = Question(
            id=stable_id("q", "failed", source, host, start),
            ask=f"What is {source}, and does something there use the account {one or 'names that were tried'}?",
            aspect=None,
            sources=[],
            reason="ask",
            host=host,
            account=one,
            start=start,
            end=end,
            if_found="A device or a service with a stored password explains the failures.",
            if_not="An address nobody knows was guessing.",
            refs=refs,
            scope="tenant" if cloud else "host",
        )
        m.questions.append(q)
        value, note = (ev.answers.get(q.id) or {}).get("value"), (ev.answers.get(q.id) or {}).get("note")
        extra = f" ({note})" if note else ""
        if value == "yes":
            stale.check(FOR, f"The analyst records that something there uses the account{extra}.", refs, question=q.id)
            guess.check(CONTRADICTS, f"The analyst records that the source is known{extra}.", refs, question=q.id)
            typo.check(CONTRADICTS, f"The analyst records that a stored password made the attempts{extra}.", refs, question=q.id)
        elif value == "no":
            stale.check(CONTRADICTS, f"The analyst records that nothing there uses the account{extra}.", refs, question=q.id)
        else:
            stale.check(OPEN, f"What {source} is cannot be read from the logs.", [], question=q.id)
    out = [m]
    if guess.stands:
        out.append(_worked(ev, m, source, host, place, cloud, run, worked))
    return out


def _worked(
    ev: Evidence, m: Matter, source: str, host: str | None, place: str, cloud: bool, run: list[tuple[int, int, str, bool]], worked: list[tuple[int, int, str]]
) -> Matter:
    """Whether one of the attempts was followed by a logon that worked."""
    tried = {r[2]: r[0] for r in reversed(run)}
    start, end = run[0][0], run[-1][0]
    known = {w[2] for w in worked if w[0] < start}
    hits = [w for w in worked if w[2] in tried and tried[w[2]] <= w[0] <= end + DAY]
    new = [w for w in hits if w[2] not in known]
    w = Matter(
        id=stable_id("m", "found", source, host, start),
        kind="password-found",
        ask=f"After these failures, did a logon from {source} work?",
        host=host,
        account=new[0][2] if new else None,
        start=start,
        end=end,
        rivals=[Rival("in", "Yes: an account that had failed got in"), Rival("out", "No: nothing got in from there")],
        refs=[r[1] for r in run],
    )
    yes, no = w.rivals
    if new:
        text = f"{new[0][2]} logged on from {source} after failing from it, and never had before."
        yes.check(FOR, text, [new[0][1]])
        no.check(CONTRADICTS, text, [new[0][1]])
        return w
    if hits:
        no.check(AGAINST, f"{hits[0][2]} logged on from {source} after failing, as they already did before.", [hits[0][1]])
        yes.check(AGAINST, f"{source} was already used by {hits[0][2]} before the attempts.", [hits[0][1]])
    # the period to have covered runs past the last attempt; a log that goes on after it was still recording
    if cloud:
        ok = [r for r, x in ev.rows.items() if _cloud(x) and (outcome(x) or ("",))[0] == "success"]
        state, covers = ("yes", []) if ok and max(ev.ts(ev.rows[r]) for r in ok) >= end else ("outside", [])
    else:
        got = ev.log.get((str(host), "Security", 4624))
        state = (
            "absent"
            if (str(host), "Security", 0) not in ev.log
            else "not-recorded"
            if not got
            else "yes"
            if got["first"] <= end and got["last"] >= end
            else "outside"
        )
        covers = [{"source": "security", "log": "Security log", "host": host, "from": got["first"], "to": got["last"], "count": got["count"]}] if got else []
    if state == "yes" and not hits:
        text = f"Logons that worked were being recorded on {place} during and after the attempts, and none came from {source}."
        no.check(FOR, text, [run[-1][1]], covers)
        yes.check(CONTRADICTS, text, [run[-1][1]], covers)
    elif not hits:
        aspect = "signins" if cloud else "logons"
        q = Question(
            id=stable_id("q", "found", source, host, start),
            ask=f"Did a logon from {source} on {place} work, during the attempts or in the day after?",
            aspect=aspect,
            sources=COLLECT[aspect],
            reason=state,
            host=host,
            start=start,
            end=end + DAY,
            look={"operations": ["UserLoggedIn"]} if cloud else {"eventIds": [4624, 4768, 4776]},
            if_found="The right password was given: if it was a guess, the account is in someone else's hands.",
            if_not="With the logons recorded and none from there, nothing got in.",
            refs=[run[-1][1]],
            scope="tenant" if cloud else "host",
        )
        w.questions.append(q)
        yes.check(OPEN, f"No logon that worked is seen from {source}, and none would be: they are not recorded for that time on {place}.", [], question=q.id)
    return w


def _most_accounts(run: list[tuple[int, int, str, bool]], width: int) -> dict[str, int]:
    """The accounts tried in the busiest stretch of that length, each with a record."""
    best: dict[str, int] = {}
    seen: Counter[str] = Counter()
    a = 0
    for b, x in enumerate(run):
        seen[x[2]] += 1
        while x[0] - run[a][0] > width:
            seen[run[a][2]] -= 1
            seen += Counter()
            a += 1
        if len(seen) > len(best):
            best = {y[2]: y[1] for y in run[a : b + 1]}
    return best


def _fastest(run: list[tuple[int, int, str, bool]], width: int) -> list[int]:
    a, best = 0, (0, 0)
    for b in range(len(run)):
        while run[b][0] - run[a][0] > width:
            a += 1
        if b - a > best[1] - best[0]:
            best = (a, b)
    return [r[1] for r in run[best[0] : best[1] + 1]]


def _regular(run: list[tuple[int, int, str, bool]]) -> int | None:
    """The interval of attempts that come by the clock."""
    gaps = [b[0] - a[0] for a, b in zip(run, run[1:], strict=False) if b[0] - a[0] > 1000]
    if len(gaps) < 8:
        return None
    mid = statistics.median(gaps)
    close = sum(abs(g - mid) <= 0.1 * mid + 2000 for g in gaps)
    return int(mid) if mid >= 30_000 and close >= 0.8 * len(gaps) else None


def _every(ms: int) -> str:
    return f"{round(ms / 1000)} seconds" if ms < 2 * MINUTE else f"{round(ms / MINUTE)} minutes" if ms < 2 * HOUR else f"{round(ms / HOUR)} hours"


__all__ = ["matters", "outcome"]
