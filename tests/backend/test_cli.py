"""The command line's launcher (backend/remn.py): what it refuses before anything starts, and one
analysis from the evidence to the report when Node and the built command line are there (CI builds
it in the attack samples job; `npm run build:cli` in frontend/ does the same here)."""

import base64
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

import remn

built = pytest.mark.skipif(not (shutil.which("node") and remn.BUILT.is_file()), reason="the command line is not built (npm run build:cli)")


def ask(*argv: str) -> tuple[dict, Path | None]:
    return remn.request(remn.parser().parse_args(list(argv)))


@pytest.fixture
def evidence(tmp_path):
    f = tmp_path / "in" / "mail.eml"
    f.parent.mkdir()
    f.write_text(
        "From: Accounts <billing@supplier.example>\nTo: ann.lee@client.example\nSubject: Invoice\nDate: Mon, 01 Sep 2025 09:00:00 +0000\n"
        "Message-ID: <1@supplier.example>\n\nPlease open http://198.51.100.7/login and sign in.\n"
    )
    return f


def test_results_are_never_written_over(tmp_path, evidence, capsys):
    out = tmp_path / "out"
    out.mkdir()
    (out / "kept.txt").write_text("x")
    with pytest.raises(SystemExit) as e:
        ask("analyze", str(evidence), "--out", str(out))
    assert e.value.code == 2 and "never written over" in capsys.readouterr().err
    assert [p.name for p in out.iterdir()] == ["kept.txt"]
    report = tmp_path / "r.html"
    report.write_text("x")
    with pytest.raises(SystemExit):
        ask("report", str(tmp_path), "--out", str(report))


def test_the_output_is_not_put_among_the_evidence(tmp_path, evidence, capsys):
    with pytest.raises(SystemExit):
        ask("analyze", str(evidence.parent), "--out", str(evidence.parent / "out"))
    assert "read as evidence" in capsys.readouterr().err
    assert not (evidence.parent / "out").exists()


def test_an_agent_reads_with_pseudonyms_and_nothing_else_unless_asked(tmp_path):
    asked, stores = ask("mcp", str(tmp_path))
    assert asked["pseudonyms"] is True and "proposals" not in asked and stores is None
    asked, _ = ask("mcp", str(tmp_path), "--no-pseudonyms", "--proposals", str(tmp_path / "p.ndjson"))
    assert asked["pseudonyms"] is False and asked["proposals"].endswith("p.ndjson")


def test_the_case_is_found_in_the_output_folder_or_named_itself(tmp_path):
    (tmp_path / "case").mkdir()
    (tmp_path / "case" / "state.ndjson").write_text("{}\n")
    assert ask("query", str(tmp_path), "get_case_summary")[1] == tmp_path / "case" / "store"
    assert ask("query", str(tmp_path / "case"), "get_case_summary")[1] == tmp_path / "case" / "store"


def test_a_missing_build_is_said_before_a_folder_is_made(tmp_path, evidence, monkeypatch, capsys):
    monkeypatch.setattr(remn, "BUILT", tmp_path / "none.js")
    monkeypatch.setattr(remn.shutil, "which", lambda _: "/usr/bin/node")
    monkeypatch.setattr(remn.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "v22.1.0\n", ""))
    with pytest.raises(SystemExit):
        remn.main(["analyze", str(evidence), "--out", str(tmp_path / "out")])
    assert "npm run build:cli" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def run(*argv: str, text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "backend" / "remn.py"), *argv],
        input=text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=240,
        check=False,
        env={**os.environ, "PYTHONUTF8": "1"},
    )


@built
@pytest.mark.parametrize("store", ["server", "browser"])
def test_evidence_in_findings_and_report_out_then_served(tmp_path, evidence, store):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"internalDomains": ["client.example"]}))
    (evidence.parent / "notes.xyz").write_text("nothing REMN reads")
    out = tmp_path / "out"
    # a file of an unknown kind is reported, and the exit code says the analysis is not whole
    done = run(
        "analyze",
        str(evidence),
        str(evidence.parent / "notes.xyz"),
        "--out",
        str(out),
        "--store",
        store,
        "--settings",
        str(settings),
        "--name",
        "Lab",
        "--json",
        "--quiet",
    )
    assert done.returncode == 4, done.stderr
    summary = json.loads(done.stdout)
    assert summary["counts"]["mails"] == 1
    assert any("notes.xyz" in p for p in summary["problems"])
    assert "Lab" in (out / "report.html").read_text(encoding="utf-8")
    assert json.loads((out / "findings.json").read_text(encoding="utf-8"))["format"] == "remn-findings"

    for case in (out, out / "case.remn.ndjson"):
        found = run("query", str(case), "search_mails", '{"filter":{}}', "--quiet")
        assert json.loads(found.stdout)["rows"][0]["subject"] == "Invoice", found.stderr

    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_mail", "arguments": {"id": "mail:1", "includeBody": True}}}
    served = run("mcp", str(out), text=json.dumps(call) + "\n")
    # standard output is the protocol's alone
    [line] = served.stdout.splitlines()
    text = json.loads(line)["result"]["content"][0]["text"]
    assert "supplier.example" in text
    assert "client.example" not in text and "ann.lee" not in text
    assert "ann.lee@client.example" in run("reveal", str(out), text=text).stdout


def test_signing_is_refused_before_anything_starts_when_it_cannot_be_done(tmp_path, capsys):
    key = tmp_path / "key.pem"
    key.write_text("x")
    html = str(tmp_path / "r.html")
    for argv, why in [
        (("--out", str(tmp_path / "r.docx"), "--sign", str(key), "--signer", "A"), "is an .html file"),
        (("--out", html, "--sign", str(tmp_path / "none.pem"), "--signer", "A"), "does not exist"),
        (("--out", html, "--sign", str(key), "--signer", " "), "needs --signer"),
        (("--out", html, "--signer", "A"), "go with --sign"),
        (("--out", html, "--quote-bodies"), "go with --sign"),
    ]:
        with pytest.raises(SystemExit) as e:
            ask("report", str(tmp_path), *argv)
        assert e.value.code == 2 and why in capsys.readouterr().err


@built
@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl makes the key and checks the signature")
def test_a_signed_report_is_checked_by_openssl_alone(tmp_path):
    out, key, signed = tmp_path / "out", tmp_path / "key.pem", tmp_path / "signed.html"
    log = ROOT / "tests" / "fixtures" / "evtx" / "lab-Defender.evtx"
    assert run("analyze", str(log), "--out", str(out), "--quiet").returncode == 0
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)], check=True, capture_output=True)
    done = run("report", str(out), "--out", str(signed), "--sign", str(key), "--signer", "A. Analyst")
    assert done.returncode == 0, done.stderr
    page = signed.read_text(encoding="utf-8")
    assert key.read_text().splitlines()[1] not in page
    part = {n: base64.b64decode(re.search(f'id="remn-{n}">([A-Za-z0-9+/=]+)<', page).group(1)) for n in ("payload", "signature", "key")}
    (tmp_path / "payload").write_bytes(gzip.decompress(part["payload"]))
    (tmp_path / "sig").write_bytes(part["signature"])
    (tmp_path / "pub.der").write_bytes(part["key"])
    subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(tmp_path / "pub.der"), "-out", str(tmp_path / "pub.pem")], check=True)
    checked = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(tmp_path / "pub.pem"), "-signature", str(tmp_path / "sig"), str(tmp_path / "payload")],
        capture_output=True,
        text=True,
    )
    assert checked.stdout.strip() == "Verified OK"
    payload = json.loads((tmp_path / "payload").read_text(encoding="utf-8"))
    assert payload["signer"]["name"] == "A. Analyst"
    # no --min-severity given: the findings are there, not cut at a severity nobody named
    assert [c for c in payload["claims"] if c["kind"] == "finding"]
    assert "null severity" not in payload["report"]["html"]


@built
def test_a_file_that_is_not_what_its_name_says_is_named(tmp_path):
    bad = tmp_path / "x.evtx"
    bad.write_bytes(b"not an event log")
    done = run("analyze", str(bad), "--out", str(tmp_path / "out"), "--json", "--quiet")
    assert done.returncode == 4, done.stderr
    assert any(p.startswith("x.evtx: ") for p in json.loads(done.stdout)["problems"])


@built
def test_a_failed_analysis_leaves_nothing_behind(tmp_path):
    unknown = tmp_path / "x.xyz"
    unknown.write_text("nothing REMN reads")
    out = tmp_path / "out"
    done = run("analyze", str(unknown), "--out", str(out))
    assert done.returncode == 1 and "none of the files could be read" in done.stderr
    assert list(out.iterdir()) == []
