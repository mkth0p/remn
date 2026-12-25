"""Access logs of Apache, nginx and Tomcat, and the rules over web logs: every layout read into the
same fields, and each rule beside the request most like the one it looks for that it must leave
alone. Every address and host is invented for the test."""

from __future__ import annotations

import gzip
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from services.ingest.package import PackageSource
from services.parsers.mail.common import ParseContext
from services.store.casestore import StoreRegistry
from services.store.rules import run_rules
from services.store.writers import EventWriter

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples" / "synthetic"))

from web_requests import CASES, CLIENT, many, request  # noqa: E402

RULES = [
    doc
    for doc in yaml.safe_load_all((Path(__file__).resolve().parents[2] / "rules" / "collection" / "web-server.yaml").read_text(encoding="utf-8"))
    if isinstance(doc, dict)
]


def ms(text: str) -> int:
    return int(datetime.fromisoformat(text).replace(tzinfo=UTC).timestamp() * 1000)


def read(tmp_path, name: str, body: bytes | str):
    """A file dropped on its own, as the case gets it."""
    path = tmp_path / "upload"
    path.write_bytes(body.encode() if isinstance(body, str) else body)
    source = PackageSource(name, path, None, str(tmp_path), ParseContext(analyze_attachments=False))
    return [r for r in source if r.get("type") == "event"], source.files


# --- layouts -----------------------------------------------------------------------------------
def test_a_combined_line_is_read_in_utc_with_what_it_says(tmp_path):
    line = '198.51.100.7 - alice [10/Dec/2026:13:00:05 +0100] "POST /a%2Fb/view.php?q=%2527x HTTP/1.1" 302 1024 "https://shop.example.test/" "curl/8.0"\n'
    rows, _ = read(tmp_path, "access.log", line + request("/index.html"))
    r = rows[0]
    assert (r["artifactType"], r["ts"], r["operation"], r["ipAddress"], str(r["status"])) == ("web-access", ms("2026-12-10 12:00:05"), "POST", CLIENT, "302")
    assert r["data"]["decodedUrl"] == "/a/b/view.php?q='x", "a value encoded twice is read as the application would"
    assert (r["data"]["script"], r["data"]["userAgent"], r["data"]["referer"], int(r["data"]["bytesOut"])) == (
        "/a/b/view.php",
        "curl/8.0",
        "https://shop.example.test/",
        1024,
    )
    assert len(rows) == 2


@pytest.mark.parametrize("name", ["access.log", "access.log.1", "access_log", "access_log-20261210", "ssl_access_log", "localhost_access_log.2026-12-10.txt"])
def test_the_names_servers_and_logrotate_give_are_read(tmp_path, name):
    rows, files = read(tmp_path, name, request("/a") * 3)
    assert len(rows) == 3, files
    assert rows[0]["artifactType"] == "web-access"


def test_a_compressed_rotated_log_is_read_on_its_own(tmp_path):
    rows, files = read(tmp_path, "access.log.2.gz", gzip.compress((request("/a") * 5).encode()))
    assert len(rows) == 5, files


def test_a_virtual_host_and_an_nginx_time_are_kept(tmp_path):
    vhost, _ = read(tmp_path, "other_vhosts_access.log", ("shop.example.test:443 " + request("/a")) * 3)
    assert "shop.example.test" in str(vhost[0]["data"]["host"])
    timed, _ = read(tmp_path, "access.log", request("/a").rstrip("\n") + ' "203.0.113.4" rt=1.250\n')
    assert timed[0]["data"]["durationMs"] == 1250
    assert timed[0]["data"]["forwardedFor"] == "203.0.113.4"


def test_a_line_that_is_no_request_is_counted_and_not_invented(tmp_path):
    rows, files = read(tmp_path, "access.log", request("/a") * 3 + "not a request at all\n" + request("/b"))
    assert [r["path"] for r in rows] == ["/a", "/a", "/a", "/b"]
    assert "1" in str(files[0].get("note") or files[0].get("reason") or files[0])


def test_text_that_only_mentions_requests_is_not_an_access_log(tmp_path):
    rows, _ = read(tmp_path, "notes.txt", "The attacker sent GET /shell.php HTTP/1.1 at noon.\nThen left.\n")
    assert not [r for r in rows if r.get("artifactType") == "web-access"]


# --- rules -------------------------------------------------------------------------------------
def fired(tmp_path, lines: str) -> dict[str, dict]:
    rows, _ = read(tmp_path, "access.log", lines)
    registry = StoreRegistry()
    registry.configure(tmp_path / f"cases-{uuid.uuid4()}")
    store = registry.get(str(uuid.uuid4()))
    writer = EventWriter(store, 1)
    for i, r in enumerate(rows, 1):
        writer.add({**r, "id": i})
    writer.flush()
    out = run_rules(store, RULES, {})
    assert not out["errors"], out["errors"]
    return {f["ruleId"].removeprefix("collection-web-"): f for f in out["findings"]}


def test_every_web_rule_has_a_case():
    assert {r["id"].removeprefix("collection-web-") for r in RULES if r["id"].startswith("collection-web-")} == set(CASES)


@pytest.mark.parametrize("rule", CASES)
def test_a_rule_finds_its_request_and_leaves_the_nearest_one(tmp_path, rule):
    hit, miss = CASES[rule]
    assert rule in fired(tmp_path, hit)
    assert rule not in fired(tmp_path, miss)


def test_an_accepted_wordpress_sign_in_after_guessing_raises_the_finding(tmp_path):
    guesses = many(30, lambda i: "/wp-login.php", method="POST")
    assert fired(tmp_path, guesses)["login-guessing"]["severity"] == "medium"
    assert fired(tmp_path, guesses + request("/wp-login.php", 302, "POST", at="12:00:40"))["login-guessing"]["severity"] == "high"
