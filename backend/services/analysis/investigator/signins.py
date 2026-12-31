"""A Microsoft 365 session used from an unusual place: the owner, or someone who got in, and how."""

from __future__ import annotations

from typing import Any

from .evidence import COLLECT, DAY, HOUR, Evidence, num
from .model import AGAINST, CONTRADICTS, FOR, OPEN, Matter, Question, Rival, stable_id

# what cannot be the owner: the same session on a second system, a program relaying the sign-in, Entra's own detections...
_NOT_OWNER = {"other-system", "tool", "token-risk", "confirmed", "attacker-device", "known-address"}


def matters(ev: Evidence) -> list[Matter]:
    out = []
    for s in ev.sessions.get("sessions") or []:
        rows = [num(r) for r in s.get("rowIds") or []]
        if s.get("verdict") in ("attacker", "suspect") and (ev.scope is None or any(r in ev.scope for r in rows)):
            out.append(_read(ev, s, rows))
    return out


def _read(ev: Evidence, s: dict[str, Any], rows: list[int]) -> Matter:
    user, places = str(s["user"]), s.get("places") or []
    odd = [p for p in places if p["role"] != "owner"]
    origin = next((p for p in places if p["signIns"]), places[0])
    where = " and ".join(dict.fromkeys(_place(p) for p in odd[:2]))
    m = Matter(
        id=stable_id("m", "session", s["id"]),
        kind="session",
        ask=f"Who used the session of {user} from {where}?",
        host=None,
        account=user,
        start=num(s.get("since") or s["start"]),
        end=num(s.get("until") or s["end"]),
        rivals=[
            Rival("owner", "The account's owner: travelling, on a VPN or on another device"),
            Rival("relay", "Someone else, through a phishing page that relayed the sign-in"),
            Rival("replay", "Someone else, with a session or token taken from the owner's device"),
            Rival("code", "Someone else, with a device code the owner was talked into typing"),
            Rival("password", "Someone else, who knew the password"),
            Rival("left", "Someone who had got in before, by a way back they had left (a device they registered)"),
        ],
        refs=rows,
    )
    owner, relay, replay, code, password, left = m.rivals
    reasons = [(p, r) for p in places for r in p["reasons"]]
    codes = {r["code"]: r["rows"] for _, r in reasons}

    for p, r in reasons:
        if p["role"] == "owner" or r["points"] <= 0:
            continue
        text = _sentence(r["text"])
        if r["code"] in _NOT_OWNER:
            owner.check(CONTRADICTS, text, r["rows"])
        else:
            owner.check(AGAINST, text, r["rows"])
    if "came-home" in codes:
        owner.check(FOR, "The session went on from a network the account usually works from, as when a person turns a VPN off.", codes["came-home"])

    opened_by_owner = origin["role"] == "owner"
    first = [r for r in (origin.get("reasons") or [{}])[0].get("rows", [])] or rows[:1]
    if "attacker-device" in codes:
        text = next(_sentence(r["text"]) for _, r in reasons if r["code"] == "attacker-device")
        left.check(FOR, text, codes["attacker-device"])
        for r in (relay, replay, code, password):
            r.check(CONTRADICTS, f"No new lure or theft was needed. {text}", codes["attacker-device"])
        return m
    left.check(CONTRADICTS, "No device or application registered by an intruder was used.", first)
    if opened_by_owner:
        usual = f" ({origin['usual']})" if origin["usual"] else ""
        text = f"The session was opened from {_place(origin)}{usual}, then used elsewhere."
        replay.check(FOR, text, [*first, *next((r["rows"] for p, r in reasons if p in odd), [])])
        for r in (relay, code, password):
            r.check(CONTRADICTS, f"Whoever used it did not sign in: {text[0].lower()}{text[1:]}", first)
    else:
        if s.get("sessionId"):
            replay.check(CONTRADICTS, f"The session was opened from {_place(origin)} itself: nothing was taken over after the owner signed in.", first)
        else:
            # without the session's id, what was opened elsewhere and used here looks opened here
            q = Question(
                id=stable_id("q", "linked", s["id"]),
                ask=f"Which session of {user} do the records from {where} belong to?",
                aspect="signins",
                sources=COLLECT["signins"],
                reason="not-recorded",
                account=user,
                start=m.start - 7 * DAY,
                end=m.end,
                look={"operations": ["SignIn", "UserLoggedIn"]},
                if_found="A session the owner had opened was stolen; one opened there was a new sign-in.",
                if_not="A stolen session and a new sign-in stay possible.",
                refs=first,
                scope="tenant",
            )
            m.questions.append(q)
            replay.check(OPEN, "The export does not say which session these records belong to (the beta sign-in export does).", first, question=q.id)
        if "device-code" in codes:
            text = "The sign-in was made with a device code."
            code.check(FOR, text, codes["device-code"])
            for r in (relay, password):
                r.check(CONTRADICTS, f"{text} No page was relayed and no password was typed there.", codes["device-code"])
        else:
            code.check(CONTRADICTS, "No device code was used to sign in.", first)
            relayed = [c for c in ("tool", "relayed", "relay", "other-client") if c in codes]
            if s.get("how") == "aitm" and relayed:
                rr = [x for c in relayed for x in codes[c]]
                text = next(_sentence(r["text"]) for _, r in reasons if r["code"] == relayed[0])
                relay.check(FOR, text, rr)
                password.check(CONTRADICTS, f"A person who only knew the password signs in from their own machine and stays there. {text}", rr)
            else:
                q = Question(
                    id=stable_id("q", "lure", s["id"]),
                    ask=f"Did {user} receive a mail with a sign-in link, or approve a sign-in, just before?",
                    aspect="mail-sent",
                    sources=COLLECT["mail-sent"],
                    reason="absent",
                    account=user,
                    start=m.start - 2 * DAY,
                    end=m.start + HOUR,
                    if_found="It was a phishing page: look for the others who received it.",
                    if_not="The password was known some other way.",
                    refs=first,
                    scope="tenant",
                )
                m.questions.append(q)
                relay.check(OPEN, "Nothing in the sign-in says whether a page relayed it.", first, question=q.id)
    if owner.stands:
        q = Question(
            id=stable_id("q", "owner", s["id"]),
            ask=f"Was {user} using the account from {where} then?",
            aspect=None,
            sources=[],
            reason="ask",
            account=user,
            start=m.start,
            end=m.end,
            if_found="It was the owner: the other explanations fall.",
            if_not="Someone else is in the account.",
            refs=rows,
            scope="tenant",
        )
        m.questions.append(q)
        got = ev.answers.get(q.id) or {}
        note = f" ({got['note']})" if got.get("note") else ""
        if got.get("value") == "yes":
            owner.check(FOR, f"The analyst records that it was the owner{note}.", rows, question=q.id)
            for r in m.rivals[1:]:
                r.check(CONTRADICTS, f"The analyst records that it was the owner{note}.", rows, question=q.id)
        elif got.get("value") == "no":
            owner.check(CONTRADICTS, f"The analyst records that it was not the owner{note}.", rows, question=q.id)
        else:
            owner.check(OPEN, "None of this is impossible for the owner: they have to be asked.", [], question=q.id)
    return m


def _place(p: dict[str, Any]) -> str:
    bits = [p["network"]["label"] or ", ".join(p["ips"][:1]) or "an unknown network"]
    if p.get("country") and p["country"] not in bits[0]:
        bits.append(p["country"])
    return f"{bits[0]} ({', '.join([*p['ips'][:1], *bits[1:]])})" if p["ips"][:1] != bits[:1] else bits[0]


def _sentence(s: str) -> str:
    return f"{s[:1].upper()}{s[1:]}{'' if s.endswith('.') else '.'}"


__all__ = ["matters"]
