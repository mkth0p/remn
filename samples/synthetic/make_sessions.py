"""
A synthetic Microsoft 365 tenant whose sessions are labelled: thirty days of ordinary work, and
sessions someone else used, each record marked with who made it.

    python samples/synthetic/make_sessions.py [out_dir] [--seed 1] [--users 40] [--days 30]

It writes entra_signins.json (Graph beta sign-in objects), ual.json (AuditData objects) and
truth.json (session id or record id -> what happened). Everything is invented: the accounts are
of contoso.com, the addresses are of the ranges kept for documentation and benchmarks, and each
names the network a sign-in would state for it.

The ordinary part holds what looks like a stolen session and is not: a phone that moves from
Wi-Fi to its carrier, an iPad asking for desktop pages, dual-stack homes, a commercial VPN turned
on in the middle of the day, a trip abroad, an administrator on a cloud server, a device code used
for a meeting room, an inbox rule of the owner's own.

The attacks: a phishing proxy whose session goes on in the operator's browser (aitm), one that
passes the victim's own user agent on (aitm-quiet), a relay made by a program (aitm-kit), a
stolen browser cookie (replay), a device code given away (device-code), a device registered in a
stolen session that signs in again a week later (device), and an application consented to in one
that then reads the mailbox (consent).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

T0 = datetime(2026, 9, 1, tzinfo=UTC)
_NS = uuid.UUID("0d1c7b0e-0f0e-4d8f-9b11-0a6b3f4f2c55")
EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36 Edg/139.0.0.0"
CHROME_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:141.0) Gecko/20100101 Firefox/141.0"
CHROME_LINUX = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
OFFICE_HOME = "4765445b-32c6-49b0-83e6-1d93765276ca"
OUTLOOK_WEB = "00000002-0000-0ff1-ce00-000000000000"
OUTLOOK_MOBILE = "27922004-5251-4030-b22d-91ecd9a37ea4"
BROKER = "29d9ed98-a469-4536-ade2-f981bc1d605e"
AZURE_CLI = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
HOMES = ((3215, "FR"), (12322, "FR"), (15557, "FR"), (5410, "FR"))
CARRIERS = ((3215, "FR"), (51207, "FR"), (15557, "FR"))


class Client:
    def __init__(self, os_name: str, browser: str, ua: str, device: str = "", managed: bool = False) -> None:
        self.os, self.browser, self.ua, self.device, self.managed = os_name, browser, ua, device, managed


class Net:
    def __init__(self, ip: str, asn: int, country: str) -> None:
        self.ip, self.asn, self.country = ip, asn, country


class Tenant:
    def __init__(self, seed: int = 1, users: int = 40, days: int = 30, linked: str = "full") -> None:
        """linked: "full" exports carry every identifier; "v1" is Graph's v1.0 sign-in export, without
        session or token ids; "none" also strips them from the audit log."""
        self.rng = random.Random(seed)
        self.seed, self.days, self.linked = seed, days, linked
        self.signins: list[dict[str, Any]] = []
        self.ual: list[dict[str, Any]] = []
        self.truth: dict[str, dict[str, Any]] = {}  # session -> {attack, user, since}
        self.records: dict[str, str] = {}  # record id -> attack ("" for the owner's)
        self.n = 0
        self.nets = 0
        self.users = [f"user{i:02d}@contoso.com" for i in range(users)]

    # -- pieces
    def gid(self, *parts: Any) -> str:
        self.n += 1
        return str(uuid.uuid5(_NS, "-".join(map(str, (self.seed, self.n, *parts)))))

    def net(self, asn: int, country: str) -> Net:
        self.nets += 1
        return Net(f"198.{18 + self.nets // 62500}.{self.nets // 250 % 250}.{self.nets % 250 + 1}", asn, country)

    def signin(
        self, t: datetime, user: str, net: Net, client: Client, sid: str, attack: str = "", app: str = OUTLOOK_WEB, interactive: bool = True, **extra: Any
    ) -> str:
        rid = self.gid("signin")
        token = base64.urlsafe_b64encode(uuid.UUID(rid).bytes_le).decode().rstrip("=")
        s = {
            "id": rid,
            "createdDateTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "userPrincipalName": user,
            "userId": str(uuid.uuid5(_NS, user)),
            "appId": app,
            "appDisplayName": {OFFICE_HOME: "OfficeHome", BROKER: "Microsoft Authentication Broker", AZURE_CLI: "Microsoft Azure CLI"}.get(
                app, "Office 365 Exchange Online"
            ),
            "resourceDisplayName": "Office 365 Exchange Online",
            "ipAddress": net.ip,
            "autonomousSystemNumber": net.asn,
            "clientAppUsed": "Browser" if client.browser else "Mobile Apps and Desktop clients",
            "userAgent": client.ua,
            "correlationId": self.gid("correlation"),
            "isInteractive": interactive,
            "signInEventTypes": ["interactiveUser" if interactive else "nonInteractiveUser"],
            "authenticationRequirement": "multiFactorAuthentication",
            "status": {"errorCode": 0, "failureReason": "Other."},
            "deviceDetail": {
                "deviceId": client.device,
                "operatingSystem": client.os,
                "browser": client.browser,
                "isCompliant": client.managed,
                "isManaged": client.managed,
                "trustType": "Hybrid Azure AD joined" if client.managed else "",
            },
            "location": {"city": "", "state": "", "countryOrRegion": net.country},
            "sessionId": sid,
            "uniqueTokenIdentifier": token,
            **extra,
        }
        if self.linked != "full":
            del s["sessionId"], s["uniqueTokenIdentifier"]
        self.signins.append(s)
        self.records[rid] = attack
        # the audit log's own record of the same sign-in
        if interactive:
            props = [{"Name": "OS", "Value": client.os}, {"Name": "BrowserType", "Value": client.browser.split(" ")[0]}]
            if self.linked != "none":
                props.append({"Name": "SessionId", "Value": sid})
            self.audit(
                t,
                user,
                net,
                "UserLoggedIn",
                "AzureActiveDirectory",
                attack,
                IntraSystemId=rid,
                InterSystemsId=s["correlationId"],
                ApplicationId=app,
                DeviceProperties=props,
                ExtendedProperties=[{"Name": "UserAgent", "Value": client.ua}, {"Name": "RequestType", "Value": "OAuth2:Authorize"}],
            )
        return token

    def audit(self, t: datetime, user: str, net: Net, op: str, workload: str, attack: str = "", sid: str = "", token: str = "", **extra: Any) -> str:
        rid = self.gid(op)
        a = {
            "Id": rid,
            "CreationTime": t.strftime("%Y-%m-%dT%H:%M:%S"),
            "Operation": op,
            "Workload": workload,
            "RecordType": 50,
            "ResultStatus": "Succeeded",
            "UserId": user,
            "ClientIP": net.ip,
            **extra,
        }
        if sid and self.linked != "none":
            a["AppAccessContext"] = {"AADSessionId": sid, **({"UniqueTokenId": token} if token else {})}
            if workload == "Exchange":
                a["SessionId"] = sid
        self.ual.append(a)
        self.records[rid] = attack
        return rid

    def read_mail(self, t: datetime, user: str, net: Net, sid: str, token: str, n: int, attack: str = "", **extra: Any) -> None:
        for i in range(n):
            self.audit(
                t + timedelta(minutes=i * 1.5),
                user,
                net,
                "MailItemsAccessed",
                "Exchange",
                attack,
                sid,
                token,
                MailboxOwnerUPN=user,
                OperationProperties=[{"Name": "MailAccessType", "Value": "Bind"}],
                Folders=[{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": f"<m{self.n}@contoso.com>"}]}],
                **extra,
            )

    def mark(self, sid: str, attack: str, user: str, since: datetime) -> str:
        self.truth[sid] = {"attack": attack, "user": user, "since": int(since.timestamp() * 1000)}
        return sid

    # -- ordinary work
    def ordinary(self) -> None:
        rng = self.rng
        offices = [self.net(3215, "FR") for _ in range(2)]
        for n, user in enumerate(self.users):
            asn, country = HOMES[n % len(HOMES)]
            home = self.net(asn, country)
            home6 = Net(f"2001:db8:{n + 1:x}::{rng.randrange(1, 65000):x}", asn, country)
            c_asn, _ = CARRIERS[n % len(CARRIERS)]
            pc = Client("Windows10", "Edge 139.0.0", EDGE, self.gid("device"), True) if n % 3 else Client("MacOs", "Chrome 139.0.0", CHROME_MAC)
            phone = Client("Ios 18.5", "Mobile Safari 18.5", IPHONE)
            phone_sid = self.gid("session")
            abroad = range(12, 16) if n % 10 == 4 else range(0)
            for day in range(self.days):
                at = T0 + timedelta(days=day)
                if at.weekday() >= 5 and rng.random() < 0.8:
                    continue
                trip = day in abroad
                hotel = self.net(3352, "ES") if trip else None
                place = hotel or (offices[n % 2] if rng.random() < 0.6 else home)
                start = at + timedelta(hours=7, minutes=rng.randrange(120))
                # a browser session, or the device's own, lasts a few days
                if day % 3 == 0 or day == 0 or not hasattr(pc, "sid"):
                    pc.sid = self.gid("session")  # type: ignore[attr-defined]
                sid = pc.sid  # type: ignore[attr-defined]
                token = self.signin(start, user, place, pc, sid)
                for h in range(1, rng.randrange(3, 6)):
                    net = place if place is not home or rng.random() < 0.5 else home6
                    token = self.signin(start + timedelta(hours=h, minutes=rng.randrange(50)), user, net, pc, sid, interactive=False)
                self.read_mail(start + timedelta(minutes=9), user, place, sid, token, rng.randrange(2, 6))
                for f in range(rng.randrange(0, 4)):
                    self.audit(
                        start + timedelta(hours=2, minutes=f),
                        user,
                        place,
                        "FileAccessed",
                        "SharePoint",
                        "",
                        sid,
                        token,
                        ObjectId=f"https://contoso.sharepoint.com/f{f}.xlsx",
                    )
                # the phone, on Wi-Fi then on the carrier's network, minutes apart
                carrier = self.net(c_asn, "FR")
                for h in (8, 9, 13, 18):
                    net = carrier if h in (9, 18) else place
                    self.signin(at + timedelta(hours=h, minutes=rng.randrange(59)), user, net, phone, phone_sid, app=OUTLOOK_MOBILE, interactive=False)
                # a commercial VPN turned on in the middle of a session
                if n % 13 == 5 and day in (9, 20):
                    vpn = self.net(9009 if day == 9 else 212238, "FR" if day == 9 else "NL")
                    self.signin(start + timedelta(hours=3), user, vpn, pc, sid, interactive=False)
                # an administrator on a cloud server, from the first days on
                if n == 7 and day % 2 == 0:
                    server = Net("198.19.200.7", 16276, "FR")
                    self.signin(start + timedelta(hours=4), user, server, Client("Windows Server 2022", "Edge 139.0.0", EDGE), self.gid("session"))
                # a device code for a meeting room's screen, on the office's network
                if n == 11 and day == 14:
                    self.signin(
                        start + timedelta(hours=2),
                        user,
                        offices[n % 2],
                        Client("Android", "", ""),
                        self.gid("session"),
                        app=BROKER,
                        authenticationProtocol="deviceCode",
                    )
                # the owner's own rule
                if n % 9 == 2 and day == 10:
                    self.audit(
                        start + timedelta(hours=1),
                        user,
                        place,
                        "New-InboxRule",
                        "Exchange",
                        "",
                        sid,
                        token,
                        ObjectId="Newsletters",
                        Parameters=[{"Name": "Name", "Value": "Newsletters"}, {"Name": "MoveToFolder", "Value": "Newsletters"}],
                    )
            if n % 10 == 6:
                # an iPad that asks for desktop pages now and then
                ipad = self.gid("session")
                self.signin(T0 + timedelta(days=8, hours=20), user, home, Client("Ios 18.5", "Mobile Safari 18.5", IPHONE), ipad)
                self.signin(T0 + timedelta(days=8, hours=21), user, home, Client("MacOs", "Safari 18.5", CHROME_MAC), ipad, interactive=False)

    # -- attacks
    def hide(self, t: datetime, user: str, net: Net, sid: str, token: str, attack: str) -> None:
        self.audit(
            t,
            user,
            net,
            "New-InboxRule",
            "Exchange",
            attack,
            sid,
            token,
            ObjectId=".",
            Parameters=[{"Name": "Name", "Value": "."}, {"Name": "MoveToFolder", "Value": "RSS Feeds"}, {"Name": "SubjectContainsWords", "Value": "invoice"}],
        )

    def aitm(self, user: str, day: int, attack: str = "aitm") -> None:
        t = T0 + timedelta(days=day, hours=10, minutes=self.rng.randrange(50))
        sid = self.mark(self.gid("session"), attack, user, t)
        proxy = self.net(self.rng.choice((14061, 45102, 24940, 63949)), "US")
        victim = Client("Windows10", "Edge 139.0.0", EDGE)
        operator = self.net(self.rng.choice((9009, 29465, 60068)), "NG")
        if attack == "aitm-kit":
            victim = Client("", "", "axios/1.15.2")
        theirs = Client("Windows10", "Firefox 141.0", FIREFOX) if attack == "aitm" else Client("Windows10", "Edge 139.0.0", EDGE)
        self.signin(t, user, proxy, victim, sid, attack, app=OFFICE_HOME)
        token = self.signin(t + timedelta(minutes=14), user, operator, theirs, sid, attack, interactive=False)
        self.read_mail(t + timedelta(minutes=16), user, operator, sid, token, 25, attack)
        self.hide(t + timedelta(minutes=55), user, operator, sid, token, attack)
        self.audit(t + timedelta(hours=2), user, operator, "Send", "Exchange", attack, sid, token)

    def replay(self, user: str, day: int, attack: str = "replay") -> tuple[str, str, Net, datetime]:
        # the session is one the account opened that day; the thief uses its cookie from elsewhere
        own = [
            s
            for s in self.signins
            if s["userPrincipalName"] == user and s["createdDateTime"][:10] == (T0 + timedelta(days=day)).strftime("%Y-%m-%d") and s["isInteractive"]
        ]
        if not own:
            return self.replay(user, day + 1, attack)
        sid = (
            next(p["Value"] for a in self.ual if a.get("IntraSystemId") == own[0]["id"] for p in a["DeviceProperties"] if p["Name"] == "SessionId")
            if self.linked != "none"
            else self.gid("session")
        )
        t = datetime.fromisoformat(own[0]["createdDateTime"].replace("Z", "+00:00")) + timedelta(hours=1, minutes=11)
        self.mark(sid, attack, user, t)
        net = self.net(self.rng.choice((212238, 53667, 20473)), "NL")
        token = self.signin(t, user, net, Client("Linux", "Chrome 138.0.0", CHROME_LINUX), sid, attack, interactive=False)
        self.read_mail(t + timedelta(minutes=2), user, net, sid, token, 30, attack)
        for i in range(12):
            self.audit(
                t + timedelta(minutes=50 + i),
                user,
                net,
                "FileDownloaded",
                "SharePoint",
                attack,
                sid,
                token,
                ObjectId=f"https://contoso.sharepoint.com/finance/{i}.xlsx",
            )
        return sid, token, net, t

    def device(self, user: str, day: int) -> None:
        sid, token, net, t = self.replay(user, day, "replay")
        device = self.gid("device")
        self.audit(
            t + timedelta(hours=2),
            user,
            net,
            "Add registered owner to device.",
            "AzureActiveDirectory",
            "replay",
            sid,
            token,
            Target=[{"ID": f"Device_{device}", "Type": 2}, {"ID": device, "Type": 2}],
        )
        later = t + timedelta(days=7)
        again = self.mark(self.gid("session"), "device", user, later)
        other = self.net(7922, "US")
        token = self.signin(later, user, other, Client("Windows10", "Edge 139.0.0", EDGE, device), again, "device", app=BROKER)
        self.read_mail(later + timedelta(minutes=5), user, other, again, token, 10, "device")

    def device_code(self, user: str, day: int) -> None:
        t = T0 + timedelta(days=day, hours=14)
        sid = self.mark(self.gid("session"), "device-code", user, t)
        net = self.net(14061, "US")
        token = self.signin(t, user, net, Client("", "", "python-requests/2.32.4"), sid, "device-code", app=BROKER, authenticationProtocol="deviceCode")
        self.read_mail(t + timedelta(minutes=4), user, net, sid, token, 20, "device-code")

    def consent(self, user: str, day: int) -> None:
        sid, token, net, t = self.replay(user, day, "replay")
        app = self.gid("application")
        self.audit(
            t + timedelta(hours=1),
            user,
            net,
            "Consent to application.",
            "AzureActiveDirectory",
            "replay",
            sid,
            token,
            ObjectId="Mail Sync Pro",
            Target=[{"ID": app, "Type": 2}, {"ID": "Mail Sync Pro", "Type": 1}],
        )
        # the application reads the mailbox for days, from its own server and without the session
        server = self.net(16509, "US")
        for d in range(1, 5):
            self.read_mail(t + timedelta(days=d), user, server, "", "", 5, "consent", ClientAppId=app)

    def attacks(self) -> None:
        u = self.users
        for i, day in ((1, 12), (12, 17), (23, 20)):
            self.aitm(u[i], day)
        for i, day in ((3, 13), (16, 21)):
            self.aitm(u[i], day, "aitm-quiet")
        for i, day in ((9, 15), (27, 22)):
            self.aitm(u[i], day, "aitm-kit")
        for i, day in ((8, 14), (21, 16), (33, 23)):
            self.replay(u[i], day)
        self.device(u[14], 15)
        self.device_code(u[19], 18)
        self.device_code(u[30], 24)
        self.consent(u[25], 16)

    def rows(self) -> list[dict[str, Any]]:
        """The rows the parser makes of the two exports, numbered as a case numbers them."""
        from services.parsers import m365

        rows = [m365.entra_row(s) for s in self.signins] + [m365.ual_row(a) for a in self.ual]
        for i, r in enumerate(rows, 1):
            r["id"], r["evidenceId"] = i, 1 if i <= len(self.signins) else 2
        return rows

    def labels(self) -> dict[int, str]:
        """row number -> the attack it is part of, "" for the owner's."""
        ids = [s["id"] for s in self.signins] + [a["Id"] for a in self.ual]
        return {i: self.records[x] for i, x in enumerate(ids, 1)}


def tenant(seed: int = 1, users: int = 40, days: int = 30, attacks: bool = True, linked: str = "full") -> Tenant:
    t = Tenant(seed, users, days, linked)
    t.ordinary()
    if attacks:
        t.attacks()
    return t


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", nargs="?", default=os.path.join(os.path.dirname(__file__), "..", "m365"))
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--users", type=int, default=40)
    ap.add_argument("--days", type=int, default=30)
    args = ap.parse_args()
    t = tenant(args.seed, args.users, args.days)
    os.makedirs(args.out, exist_ok=True)
    for name, value in (
        ("entra_signins.json", t.signins),
        ("ual.json", t.ual),
        ("truth.json", {"sessions": t.truth, "records": {k: v for k, v in t.records.items() if v}}),
    ):
        path = os.path.join(args.out, f"sessions_{name}")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(value, fh, indent=1)
        print(path, len(value))


if __name__ == "__main__":
    main()
