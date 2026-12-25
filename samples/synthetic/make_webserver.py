"""A compromised IIS server for the tests: its W3C log and the Sysmon records of the same minutes.

A site with ordinary visitors, a scanner, and an attacker who uploads a web shell through a form,
runs commands through its address, then through request bodies, and fetches an archive. The log and
the host's records are written as the two would write them (whole seconds and the time each request
ended in one, milliseconds in the other), with each action's true request beside it, so how often a
tie names the right one can be counted. Every host, address and account is invented.

    python samples/synthetic/make_webserver.py OUT_DIR      # web.zip, to drop into a case
"""

from __future__ import annotations

import io
import json
import random
import sys
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

HOST = "WEB-LAB-01"
SERVER_IP = "192.0.2.10"
ATTACKER = "198.51.100.23"
SCANNER = "203.0.113.99"
SITE = r"C:\inetpub\wwwroot"
SHELL = "/uploads/logo.aspx"
W3WP = r"C:\Windows\System32\inetsrv\w3wp.exe"
START = 1_796_896_800_000  # 2026-12-10 10:00 UTC
FIELDS = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status sc-bytes cs-bytes time-taken"
BROWSER = "Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36"
COMMANDS = ("whoami", "ipconfig /all", "net user", "net localgroup administrators", "tasklist /v", "dir C:\\inetpub", "systeminfo", "quser")


class Lab:
    def __init__(self, seed: int = 1, per_minute: int = 60, minutes: int = 30, timed: bool = True) -> None:
        self.rng = random.Random(seed)
        self.timed = timed
        self.requests: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.truth: list[dict[str, Any]] = []  # each action's time, class and true request
        self._visitors(per_minute, minutes)
        self._scan()
        self._attack()
        self.requests.sort(key=lambda r: r["end"])
        self.events.sort(key=lambda e: e["ts"])

    def request(
        self,
        start: int,
        took: int,
        method: str,
        stem: str,
        query: str = "",
        client: str = ATTACKER,
        status: int = 200,
        size: int = 5_000,
        referer: str = "-",
        agent: str = BROWSER,
    ) -> dict[str, Any]:
        r = {
            "start": start,
            "end": start + took,
            "took": took,
            "method": method,
            "stem": stem,
            "query": query,
            "client": client,
            "status": status,
            "size": size,
            "referer": referer,
            "agent": agent,
        }
        self.requests.append(r)
        return r

    def _visitors(self, per_minute: int, minutes: int) -> None:
        rng = self.rng
        clients = [f"203.0.113.{n}" for n in range(1, 60)]
        pages = ("/default.aspx", "/products.aspx", "/search.aspx", "/cart.aspx", "/api/items.ashx", "/account/login.aspx")
        for _ in range(per_minute * minutes):
            at = START + rng.randrange(minutes * 60_000)
            took = int(rng.lognormvariate(4.5, 1.0))
            client = rng.choice(clients)
            if rng.random() < 0.5:
                self.request(
                    at,
                    max(1, took // 8),
                    "GET",
                    rng.choice(("/css/site.css", "/img/logo.png", "/js/app.js")),
                    client=client,
                    referer="https://shop.example.test/default.aspx",
                )
            else:
                page = rng.choice(pages)
                method = "POST" if page.endswith(("login.aspx", "cart.aspx")) and rng.random() < 0.6 else "GET"
                self.request(
                    at,
                    max(3, took),
                    method,
                    page,
                    f"id={rng.randrange(900)}" if rng.random() < 0.5 else "",
                    client,
                    referer="https://shop.example.test/default.aspx",
                )

    def _scan(self) -> None:
        for n in range(60):
            self.request(
                START + 60_000 + n * 700,
                4,
                "GET",
                f"/backup{n}.zip" if n % 2 else f"/admin{n}/",
                client=SCANNER,
                status=404,
                size=1_200,
                agent="Mozilla/5.0+zgrab/0.x",
            )
        for n in range(6):
            self.request(START + 120_000 + n * 900, 6, "GET", "/download.aspx", "f=..%2f..%2f..%2fwindows%2fwin.ini", SCANNER, 404, 1_200)

    def _sysmon(self, event_id: int, ts: int, **data: Any) -> dict[str, Any]:
        e = {"id": event_id, "ts": ts, "data": data}
        self.events.append(e)
        return e

    def _guid(self) -> str:
        return "{%08X-1111-2222-3333-%012X}" % (self.rng.getrandbits(32), self.rng.getrandbits(48))

    def process(self, ts: int, image: str, command: str, parent: str, parent_guid: str, parent_command: str = "") -> str:
        guid = self._guid()
        self._sysmon(
            1, ts, UtcTime=_iso(ts).replace("T", " ")[:-1], ProcessGuid=guid, ProcessId=self.rng.randrange(1_000, 60_000), Image=image, CommandLine=command, CurrentDirectory="C:\\windows\\system32\\inetsrv\\",
            User="IIS APPPOOL\\DefaultAppPool", LogonId="0x51f3a", IntegrityLevel="High", Hashes="SHA256=" + "0" * 64, ParentProcessGuid=parent_guid, ParentProcessId=4312, ParentImage=parent, ParentCommandLine=parent_command,
        )  # fmt: skip
        return guid

    def did(self, ts: int, kind: str, request: dict[str, Any]) -> None:
        self.truth.append({"ts": ts, "class": kind, "request": request})

    def _attack(self) -> None:
        rng = self.rng
        worker = self._guid()
        pool = 'c:\\windows\\system32\\inetsrv\\w3wp.exe -ap "DefaultAppPool" -v "v4.0" -l "webengine4.dll"'
        t = START + 5 * 60_000 + rng.randrange(60_000)
        self.request(t - 20_000, 9, "GET", SHELL, status=404, size=1_200)
        up = self.request(t, 140, "POST", "/account/avatar.aspx", "action=save")
        self._sysmon(
            11,
            t + 90,
            UtcTime=_iso(t + 90),
            ProcessGuid=worker,
            ProcessId=4312,
            Image=W3WP,
            TargetFilename=SITE + SHELL.replace("/", "\\"),
            CreationUtcTime=_iso(t + 90),
            User="IIS APPPOOL\\DefaultAppPool",
        )
        self.did(t + 90, "upload", up)
        t += 15_000
        first = self.request(t, 900, "GET", SHELL)
        csc = self.process(
            t + 60,
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
            '"csc.exe" /t:library /utf8output @"C:\\Windows\\Microsoft.NET\\x.cmdline"',
            W3WP,
            worker,
            pool,
        )
        self.process(
            t + 200,
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe",
            "cvtres.exe /NOLOGO",
            r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
            csc,
        )
        self.did(t + 60, "first request to the shell", first)
        for command in COMMANDS:
            t += rng.randrange(8_000, 40_000)
            took = rng.randrange(80, 1_500)
            asked = self.request(t, took, "GET", SHELL, "cmd=" + quote_plus(command))
            self._run(t + rng.randrange(20, 60), command, worker, pool)
            self.did(self.events_last_root, "command in the address", asked)
        for command in COMMANDS:
            t += rng.randrange(8_000, 40_000)
            asked = self.request(t, rng.randrange(80, 1_500), "POST", SHELL)
            self._run(t + rng.randrange(20, 60), command, worker, pool)
            self.did(self.events_last_root, "command in the body", asked)
        for n in range(8):
            # code run through the application itself, with no file and no text to see: only time ties it
            t += rng.randrange(8_000, 40_000)
            asked = self.request(t, rng.randrange(80, 1_500), "POST", "/api/items.ashx", client=ATTACKER, referer="https://shop.example.test/")
            self._run(t + rng.randrange(20, 60), COMMANDS[n], worker, pool)
            self.did(self.events_last_root, "no trace in the request", asked)
        self.request(t + 60_000, 45_000, "GET", "/uploads/site.zip", size=187_000_000)

    def _run(self, ts: int, command: str, worker: str, pool: str) -> None:
        self.events_last_root = ts
        shell = self.process(ts, r"C:\Windows\System32\cmd.exe", f'"cmd.exe" /c {command}', W3WP, worker, pool)
        name = command.split(" ")[0]
        if name != "dir":
            self.process(ts + 15, rf"C:\Windows\System32\{name}.exe", command, r"C:\Windows\System32\cmd.exe", shell)

    # --- as the server writes them
    def iis_log(self) -> str:
        fields = FIELDS if self.timed else FIELDS.replace(" time-taken", "")
        out = [f"#Software: Microsoft Internet Information Services 10.0\r\n#Version: 1.0\r\n#Date: 2026-12-10 10:00:00\r\n#Fields: {fields}"]
        for r in self.requests:
            when = _iso(r["end"])
            line = f"{when[:10]} {when[11:19]} {SERVER_IP} {r['method']} {r['stem']} {r['query'] or '-'} 443 - {r['client']} {r['agent']} {r['referer']} {r['status']} 0 0 {r['size']} 612"
            out.append(line + (f" {r['took']}" if self.timed else ""))
        return "\r\n".join(out) + "\r\n"

    def sysmon_xml(self) -> str:
        from xml.sax.saxutils import escape

        out = []
        for n, e in enumerate(self.events, 1):
            data = "".join(f"<Data Name='{k}'>{escape(str(v))}</Data>" for k, v in e["data"].items())
            out.append(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>"
                f"<EventID>{e['id']}</EventID><Version>5</Version><Level>4</Level><Task>{e['id']}</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='{_iso(e['ts'])}'/>"
                f"<EventRecordID>{n}</EventRecordID><Correlation/><Execution ProcessID='2600' ThreadID='3300'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>{HOST}</Computer>"
                f"<Security UserID='S-1-5-18'/></System><EventData>{data}</EventData></Event>"
            )
        return "\n".join(out) + "\n"

    def package(self) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("collection-manifest.json", json.dumps({"host": HOST, "collector": "synthetic"}))
            z.writestr("LogFiles/W3SVC1/u_ex261210.log", self.iis_log())
            z.writestr("Sysmon.xml", self.sysmon_xml())
        return out.getvalue()


def _iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


if __name__ == "__main__":
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "web.zip").write_bytes(Lab().package())
    print(folder / "web.zip")
