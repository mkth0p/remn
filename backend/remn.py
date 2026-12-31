"""
REMN from the command line: evidence in; findings, stories and a report out, without the web
interface. Also serves a case to an outside agent over the Model Context Protocol (MCP).

    python backend/remn.py analyze <files or folders> --out <new folder>
    python backend/remn.py mcp <that folder>

A case is analysed by the application's own code. Most of that is the web interface's (TypeScript),
built for Node by `npm run build:cli` in frontend/; the rest is this server's. So this script reads
the arguments, starts the server on a loopback port with a token of its own, and runs the built code
against it. The server and its temporary files end with the command. See docs/cli.md.
"""

from __future__ import annotations

import argparse
import atexit
import json
import logging
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILT = ROOT / "frontend" / "dist-cli" / "remn.js"
NODE_MAJOR = 22
SEVERITIES = ["critical", "high", "medium", "low", "info"]
STATE = "state.ndjson"


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="remn", description="REMN from the command line. See docs/cli.md.")
    sub = p.add_subparsers(dest="command", required=True, metavar="command")

    def command(name: str, text: str) -> argparse.ArgumentParser:
        c = sub.add_parser(name, help=text, description=text)
        c.add_argument("--quiet", action="store_true", help="only warnings and errors on standard error")
        return c

    def report_options(c: argparse.ArgumentParser) -> None:
        c.add_argument("--language", choices=["en", "fr"], help="language of the report's fixed texts")
        c.add_argument("--min-severity", choices=SEVERITIES, help="leave findings below this severity out of the report")

    a = command("analyze", "Read evidence, run the rules, build the stories and write a report.")
    a.add_argument("paths", nargs="+", metavar="path", help="evidence files, or folders (read as a dropped folder)")
    a.add_argument("--out", required=True, metavar="DIR", help="folder for the results: new, or empty")
    a.add_argument("--name", help="name of the case (default: the first path's name)")
    a.add_argument(
        "--store",
        choices=["server", "browser"],
        default="server",
        help="how the case is kept; browser makes a bundle that a browser-only instance can open (default: server)",
    )
    a.add_argument("--level", type=int, choices=[1, 2, 3, 4, 5], help="detection level, as in the case settings")
    a.add_argument("--settings", metavar="FILE", help="JSON object of case settings: internalDomains, vips, businessHours...")
    a.add_argument("--rules", action="append", default=[], metavar="FILE", help="a rule of your own, in YAML (repeatable)")
    a.add_argument("--pack", action="append", default=[], metavar="ID", help="turn a rule pack on (repeatable)")
    a.add_argument("--no-pack", action="append", default=[], metavar="ID", help="turn a rule pack off (repeatable)")
    report_options(a)
    a.add_argument("--docx", action="store_true", help="also write the report as a Word document")
    a.add_argument("--exports", action="store_true", help="also write the findings as a Timesketch timeline and an ATT&CK Navigator layer")
    a.add_argument("--no-bundle", action="store_true", help="do not write the case bundle (case.remn.ndjson)")
    a.add_argument("--fail-on", choices=SEVERITIES, help="exit with 3 when a finding of this severity or above exists")
    a.add_argument("--json", action="store_true", help="print the summary as JSON")

    r = command("report", "Write the report of a case again, in another language or as a Word document.")
    r.add_argument("case", help="output folder of analyze, or a case bundle")
    r.add_argument("--out", required=True, metavar="FILE", help="a new .html or .docx file")
    report_options(r)
    r.add_argument(
        "--sign", dest="sign_key", metavar="KEY", help="write a signed file anyone can check, with this P-256 private key (PEM); see docs/verifiable-report.md"
    )
    r.add_argument("--signer", metavar="NAME", help="with --sign: who signs, as the reader will see it")
    r.add_argument("--quote-bodies", action="store_true", help="with --sign: quote the bodies of the messages that a rule read")

    q = command("query", "Run one read-only query on a case and print its JSON. Real names, nothing is sent anywhere.")
    q.add_argument("case", help="output folder of analyze, or a case bundle")
    q.add_argument("tool", help="name of the query, for example list_findings or search_events")
    q.add_argument("arguments", nargs="?", default="{}", help="its arguments, as a JSON object")

    m = command("mcp", "Serve a case to an outside agent over MCP, on standard input and output. Read-only, with pseudonyms, by default.")
    m.add_argument("case", help="output folder of analyze, or a case bundle")
    m.add_argument("--no-pseudonyms", action="store_true", help="give the agent the real names")
    m.add_argument("--term", action="append", default=[], metavar="WORD", help="a name that must never leave: a client, a project (repeatable)")
    m.add_argument("--keep", action="append", default=[], metavar="WORD", help="a word that is not a name and must stay readable (repeatable)")
    m.add_argument("--external", action="store_true", help="also replace the names, domains and addresses of outside parties")
    m.add_argument("--strict", action="store_true", help="also replace a name found inside a longer word")
    m.add_argument("--proposals", metavar="FILE", help="offer the propose tools, and write a copy of the case with the proposals to this new bundle")
    m.add_argument("--log", metavar="FILE", help="add a line of JSON per call to this file")

    v = command("reveal", "Put the real names back in a text that an agent wrote about a case served with pseudonyms.")
    v.add_argument("case", help="the case, as it was given to mcp")
    v.add_argument("file", nargs="?", help="the text (default: standard input)")
    return p


def stop(message: str, code: int = 2) -> None:
    print(f"error: {message}", file=sys.stderr)
    sys.exit(code)


def case_folder(target: Path) -> Path | None:
    """The folder that holds a case written by analyze (caseFolder in frontend/src/cli/session.ts)."""
    return next((d for d in (target, target / "case") if (d / STATE).is_file()), None)


def request(args: argparse.Namespace) -> tuple[dict, Path | None]:
    """What the built code is asked, and the folder of the DuckDB stores when the case keeps them."""
    r = {k: v for k, v in vars(args).items() if v is not None}
    for key in ("out", "settings", "case", "file", "proposals", "log", "sign_key"):
        if key in r:
            r[key] = str(Path(r[key]).resolve())
    if args.command == "analyze":
        out = Path(r["out"])
        if out.exists() and (not out.is_dir() or any(out.iterdir())):
            stop(f"{out} exists and is not an empty folder: results are never written over")
        for p in args.paths:
            if not Path(p).exists():
                stop(f"{p} does not exist")
            if Path(p).is_dir() and out.is_relative_to(Path(p).resolve()):
                stop(f"{out} is inside {p}, which is read as evidence: choose a folder elsewhere")
        clash = set(args.pack) & set(args.no_pack)
        if clash:
            stop(f"--pack and --no-pack both name {', '.join(sorted(clash))}")
        # links are followed for a path that was typed, and only there
        r["paths"] = [str(Path(p).resolve()) for p in args.paths]
        r["rules"] = [str(Path(p).resolve()) for p in args.rules]
        r["packs"] = {**dict.fromkeys(args.pack, True), **dict.fromkeys(args.no_pack, False)}
        r.setdefault("name", Path(r["paths"][0]).name)
        r["bundle"] = not r.pop("no_bundle")
        r["failOn"] = r.pop("fail_on", None)
        r["minSeverity"] = r.pop("min_severity", None)
        r.pop("pack"), r.pop("no_pack")
        out.mkdir(parents=True, exist_ok=True, mode=0o700)
        return r, out / "case" / "store"
    if not Path(r["case"]).exists():
        stop(f"{r['case']} does not exist")
    if args.command == "report":
        r["minSeverity"] = r.pop("min_severity", None)
        if Path(r["out"]).suffix.lower() not in (".html", ".docx"):
            stop("--out must end in .html or .docx")
        if Path(r["out"]).exists():
            stop(f"{r['out']} exists: results are never written over")
        if "sign_key" in r:
            if Path(r["out"]).suffix.lower() != ".html":
                stop("a signed report is an .html file")
            if not Path(r["sign_key"]).is_file():
                stop(f"{r['sign_key']} does not exist")
            if not r.get("signer", "").strip():
                stop("--sign needs --signer: who signs, as the reader will see it")
        elif "signer" in r or r["quote_bodies"]:
            stop("--signer and --quote-bodies go with --sign")
        r["signKey"], r["quoteBodies"] = r.pop("sign_key", None), r.pop("quote_bodies")
    if args.command == "mcp":
        r["pseudonyms"] = not r.pop("no_pseudonyms")
        r["terms"] = r.pop("term")
    folder = case_folder(Path(r["case"])) if Path(r["case"]).is_dir() else None
    return r, folder / "store" if folder else None


def node() -> str:
    found = shutil.which("node")
    if not found:
        stop(f"Node.js {NODE_MAJOR} or later is needed and `node` was not found", 1)
    said = subprocess.run([found, "--version"], capture_output=True, text=True, check=False).stdout
    version = re.match(r"v(\d+)", said)
    if not version or int(version[1]) < NODE_MAJOR:
        stop(f"Node.js {NODE_MAJOR} or later is needed, and `node` is {said.strip() or 'not answering'}", 1)
    if not BUILT.is_file():
        stop("the command line is not built: run `npm ci` and `npm run build:cli` in frontend/", 1)
    return found


def serve(stores: Path, work: Path) -> tuple[str, str]:
    """The REMN server in a thread of this process: its address, and the token it asks for."""
    token = secrets.token_urlsafe(32)
    # set before the settings load, and so before an installation's own .env, which does not replace them
    os.environ.update(
        {
            "DJANGO_SETTINGS_MODULE": "forensic.settings",
            "FORENSIC_AUTH_TOKEN": token,
            "FORENSIC_BROWSER_ONLY": "0",
            "FORENSIC_CASES_DIR": str(stores),
            "FORENSIC_TMP_DIR": str(work),
            "FORENSIC_DEBUG": "0",
        }
    )
    os.environ.setdefault("FORENSIC_LOG_LEVEL", "ERROR")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import django
    from django.conf import settings

    # an installation's accounts would refuse this run's token, and its audit log is not this run's
    settings.FORENSIC_ACCOUNTS_FILE = work / "accounts.json"
    settings.FORENSIC_AUDIT_LOG = work / "audit.log"
    django.setup()
    from waitress import create_server

    # sets the logging up again, so what follows comes after it
    from forensic.wsgi import application

    # a case store asked for before it exists is a 404, which is normal here and logged as a warning
    logging.getLogger("django.request").setLevel(logging.ERROR)
    tempfile.tempdir = str(work)
    server = create_server(
        application,
        host="127.0.0.1",
        port=0,
        threads=8,
        channel_timeout=3600,
        max_request_body_size=settings.FORENSIC_MAX_UPLOAD_MB * 1024 * 1024 + 1024 * 1024,
    )
    threading.Thread(target=server.run, daemon=True).start()
    return f"http://127.0.0.1:{server.effective_port}", token


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    # before anything is created: a missing build must not leave an output folder behind
    runtime = node()
    asked, stores = request(args)
    env = {**os.environ, "REMN_CLI_REQUEST": json.dumps(asked)}
    if args.command != "reveal":
        work = Path(tempfile.mkdtemp(prefix="remn-cli-"))
        atexit.register(shutil.rmtree, work, ignore_errors=True)
        env["REMN_CLI_SERVER"], env["REMN_CLI_TOKEN"] = serve(stores or work / "cases", work)
        # a proxy set for this machine is not the way to its own loopback
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1"
    # the case is held in the memory of that process: let it use most of the machine's
    child = subprocess.Popen([runtime, f"--max-old-space-size={memory_mb()}", str(BUILT)], env=env)

    def end(*_: object) -> None:
        child.terminate()

    signal.signal(signal.SIGTERM, end)
    try:
        code = child.wait()
    except KeyboardInterrupt:
        child.terminate()
        child.wait()
        code = 130
    if args.command == "analyze" and code not in (0, 3, 4):
        # the folder was empty when this began, so what is in it is this run's unfinished work
        for left in Path(asked["out"]).iterdir():
            shutil.rmtree(left, ignore_errors=True) if left.is_dir() else left.unlink(missing_ok=True)
    return code if code >= 0 else 1


def memory_mb() -> int:
    try:
        total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // (1024 * 1024)
    except (AttributeError, ValueError, OSError):
        return 8192
    return max(2048, total * 3 // 4)


if __name__ == "__main__":
    sys.exit(main())
