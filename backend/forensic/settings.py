"""
Django settings for the forensic backend.

The server keeps no database and no sessions. It parses uploaded evidence in
memory / temp files, streams results to the browser (which stores everything in
IndexedDB, or in a DuckDB file per case on the server) and proxies Ollama and the
optional reputation providers. With accounts (forensic/accounts.py) it also keeps
one accounts file and an audit log under the data directory.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
ROOT_DIR = BASE_DIR.parent  # project root

load_dotenv(ROOT_DIR / ".env")


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, "1" if default else "0").strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# stateless server (no sessions, no signed cookies): a per-process random key when none is configured
SECRET_KEY = os.environ.get("FORENSIC_SECRET_KEY") or secrets.token_urlsafe(48)
DEBUG = _env_bool("FORENSIC_DEBUG", False)

# Comma-separated extra hosts for remote/home-server deployments, e.g.
# FORENSIC_ALLOWED_HOSTS=remn.example.com,100.64.0.12
ALLOWED_HOSTS = ["127.0.0.1", "localhost"] + [h.strip() for h in os.environ.get("FORENSIC_ALLOWED_HOSTS", "").split(",") if h.strip()]

# Shared access token for remote deployments. When set, every /api request must
# send it as the X-Forensic-Client header value; when unset (local use), the
# header only needs to be present (cookie-less CSRF protection). Once accounts exist
# (FORENSIC_ACCOUNTS_FILE), every request sends a personal token and this one is not accepted.
FORENSIC_AUTH_TOKEN = os.environ.get("FORENSIC_AUTH_TOKEN", "").strip()
# backend/run.py does not start on an address other machines can reach unless a token is set. This
# says that running there without one is intended: a proxy, a VPN or a firewall in front decides
# who gets in, or the instance is browser-only and open by design.
FORENSIC_ALLOW_NO_TOKEN = _env_bool("FORENSIC_ALLOW_NO_TOKEN", False)
# For a container: the host address its port is published on. The server inside listens on every
# interface of the container and cannot see how the port is published, so the compose file passes
# it in, and backend/run.py judges this address in place of the one it listens on.
FORENSIC_PUBLISHED_ON = os.environ.get("FORENSIC_PUBLISHED_ON", "").strip()
# Wrong tokens a minute from one client address (one /64 for IPv6) before that address gets 429
# for every request that carries a token, the right one included. 0 turns the limit off.
FORENSIC_AUTH_FAILURES_PER_MIN = _env_int("FORENSIC_AUTH_FAILURES_PER_MIN", 10)

# Browser-only ingestion mode, for an instance open to people you do not know: the server parses
# evidence and returns rows, and keeps nothing. The server store, jobs, reputation lookups and the
# server-side model transports answer 403; parsing, chunked uploads (the staging area a large file
# needs to reach the parser), correlation and rule conversion stay open. See docs/security.md.
FORENSIC_BROWSER_ONLY = _env_bool("FORENSIC_BROWSER_ONLY", False)
# Behind a reverse proxy the peer address is the proxy's; with this on, the client address is the
# rightmost X-Forwarded-For entry, the one the proxy itself added. Only set it when a proxy you
# control is the only way in.
FORENSIC_TRUST_PROXY = _env_bool("FORENSIC_TRUST_PROXY", False)
# Requests a minute per client address (per /64 for IPv6) on the heavy paths (parsing,
# correlation, conversion, lookups, models, store writes). 0 turns the budget off.
FORENSIC_RATE_LIMIT_PER_MIN = _env_int("FORENSIC_RATE_LIMIT_PER_MIN", 0)
# What the deployment around this process guarantees, for the notice a visitor reads before their
# first upload. docker-compose.public.yml sets "public": staging on a RAM-backed tmpfs, no network
# route off the host. Empty claims nothing beyond what the code itself does.
FORENSIC_PROFILE = os.environ.get("FORENSIC_PROFILE", "").strip().lower()
# Worker threads of backend/run.py (waitress); run.py sets it from --threads.
FORENSIC_THREADS = _env_int("FORENSIC_THREADS", 8)
# Heavy requests (parses, correlation, conversion) in flight at once, overall and per client
# address. A streamed parse to a client that stops reading holds a thread until it disconnects, so
# an instance open to strangers keeps two threads free for the page and everything else, and lets
# no single client hold more than two. 0 turns a cap off.
FORENSIC_MAX_HEAVY_REQUESTS = _env_int("FORENSIC_MAX_HEAVY_REQUESTS", max(1, FORENSIC_THREADS - 2) if FORENSIC_BROWSER_ONLY else 0)
FORENSIC_MAX_HEAVY_PER_CLIENT = _env_int("FORENSIC_MAX_HEAVY_PER_CLIENT", 2 if FORENSIC_BROWSER_ONLY else 0)
# JSON bodies (correlation, enrichment) being worked on at once, in MiB. Parsing one takes about
# seventeen times its size, so this bounds what they can take together. One body is always let
# through on its own, whatever its size under DATA_UPLOAD_MAX_MEMORY_SIZE. 0 turns it off.
FORENSIC_MAX_JSON_INFLIGHT_MB = _env_int("FORENSIC_MAX_JSON_INFLIGHT_MB", 64 if FORENSIC_BROWSER_ONLY else 0)

INSTALLED_APPS = ["api"]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # outside the token check, so that it sees the requests the check refuses
    "forensic.middleware.AuditMiddleware",
    "forensic.middleware.ApiClientHeaderMiddleware",
    "forensic.middleware.ModeGuardMiddleware",
    "forensic.middleware.RateLimitMiddleware",
    "forensic.middleware.ConcurrencyGuardMiddleware",
    "forensic.middleware.AccessMiddleware",
    "forensic.middleware.JsonErrorsMiddleware",
    "forensic.middleware.SecurityHeadersMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "django.middleware.common.CommonMiddleware",
]

ROOT_URLCONF = "forensic.urls"
WSGI_APPLICATION = "forensic.wsgi.application"

TEMPLATES: list = []

# No database at all: evidence never touches the server disk beyond the
# request-scoped upload temp file.
DATABASES: dict = {}

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True

# ---------------------------------------------------------------------------
# Uploads
# ---------------------------------------------------------------------------
FILE_UPLOAD_TEMP_DIR = Path(os.environ.get("FORENSIC_TMP_DIR", BASE_DIR / "tmp"))
FILE_UPLOAD_TEMP_DIR.mkdir(parents=True, exist_ok=True)
FILE_UPLOAD_MAX_MEMORY_SIZE = 2_621_440  # 2.5 MB, above that Django streams to FILE_UPLOAD_TEMP_DIR
# Our handler creates temp files that can be re-opened by path on Windows (see forensic/uploads.py)
FILE_UPLOAD_HANDLERS = [
    "django.core.files.uploadhandler.MemoryFileUploadHandler",
    "forensic.uploads.ForensicTemporaryFileUploadHandler",
]
DATA_UPLOAD_MAX_MEMORY_SIZE = 64 * 1024 * 1024  # JSON bodies (AI tool results can be large)
DATA_UPLOAD_MAX_NUMBER_FIELDS = 10_000

# Application-level cap checked against Content-Length before parsing (single multipart request).
FORENSIC_MAX_UPLOAD_MB = _env_int("FORENSIC_MAX_UPLOAD_MB", 2048)
# Chunked uploads (large evidence): per-file cap and chunk size.
FORENSIC_MAX_CHUNKED_GB = _env_int("FORENSIC_MAX_CHUNKED_GB", 64)
FORENSIC_CHUNK_MB = _env_int("FORENSIC_CHUNK_MB", 16)

# The staging area holds evidence only while it is being parsed, but an abandoned upload holds
# disk until something removes it. An instance open to strangers keeps that window short.
FORENSIC_UPLOAD_MAX_AGE_S = _env_int("FORENSIC_UPLOAD_MAX_AGE_S", 1800 if FORENSIC_BROWSER_ONLY else 6 * 3600)
# How often the sweeper runs. 0 disables the periodic sweep (it still runs at startup).
FORENSIC_UPLOAD_SWEEP_S = _env_int("FORENSIC_UPLOAD_SWEEP_S", 300)
# How long one ingest request may parse before its stream is ended with what it has. The rate
# limiter shapes arrivals, not concurrent work, and the server cannot reap a request already in
# flight, so without this a handful of slow parses hold every worker thread for as long as they
# like. Off on a private instance; an instance open to strangers gets thirty minutes.
FORENSIC_INGEST_MAX_S = _env_int("FORENSIC_INGEST_MAX_S", 1800 if FORENSIC_BROWSER_ONLY else 0)
# Total bytes the staging area may hold. A new upload is refused above it, after a sweep, so a
# stream of abandoned uploads cannot fill the disk however short the lifetime is. 0 is the free
# space of the disk under FORENSIC_TMP_DIR, less a tenth of that disk (at most 10 GiB) kept for the
# case stores and the system: a fixed 4 GiB under a 64 GiB chunked-upload limit refused every
# larger mailbox or collection. An instance open to strangers keeps a fixed total.
FORENSIC_TMP_MAX_GB = _env_int("FORENSIC_TMP_MAX_GB", 4 if FORENSIC_BROWSER_ONLY else 0)
# The largest single message (eml, msg, or one message of an mbox) that is parsed. Parsing holds
# about a dozen copies of a message in memory, so a 128 MiB message inside a 128 KiB zip took the
# parser past 1.7 GiB. A larger message gets an error row that says why it was not read.
FORENSIC_MAX_MESSAGE_MB = _env_int("FORENSIC_MAX_MESSAGE_MB", 48 if FORENSIC_BROWSER_ONLY else 256)
# Each parse of uploaded evidence runs in a process of its own (services/ingest/isolation.py, and
# docs/security.md for what each system enforces). 0 parses inside the server process, for
# debugging only: a parser bug in a hostile file then reaches the access token, the provider keys
# and every case store, and the memory and processor-time limits below no longer apply.
FORENSIC_PARSE_ISOLATION = _env_bool("FORENSIC_PARSE_ISOLATION", True)
# The memory one parse process may use, in MiB; past it the parse stops with what it had read.
# A message is held about a dozen times over while it is parsed, so this sits well above twelve
# times FORENSIC_MAX_MESSAGE_MB. 0 is no limit.
FORENSIC_PARSE_MAX_MB = _env_int("FORENSIC_PARSE_MAX_MB", 1024 if FORENSIC_BROWSER_ONLY else 4096)
# The processor time one parse process may use, in seconds, where the system enforces it (Linux and
# macOS). It stops a parser caught in a loop on a server without FORENSIC_INGEST_MAX_S. 0 is no limit.
FORENSIC_PARSE_MAX_CPU_S = _env_int("FORENSIC_PARSE_MAX_CPU_S", 6 * 3600)
# The decoders a parse of a long event log (32 MiB and more) into a server store is shared between;
# 0 is one fewer than the processors, eight at most, and 1 reads every log in one process.
FORENSIC_PARSE_WORKERS = _env_int("FORENSIC_PARSE_WORKERS", 0)
# An account (name or number) the parse processes run as when the server runs as root on Linux or
# macOS. Empty runs them as the server's own account. A name the system does not know stops the
# server here rather than every parse later.
FORENSIC_PARSE_UID = os.environ.get("FORENSIC_PARSE_UID", "").strip()
if FORENSIC_PARSE_UID and not FORENSIC_PARSE_UID.isdigit() and os.name == "posix":
    import pwd

    try:
        pwd.getpwnam(FORENSIC_PARSE_UID)
    except KeyError:
        raise ImproperlyConfigured(f"FORENSIC_PARSE_UID: no account named {FORENSIC_PARSE_UID!r} on this system") from None
# Advisory threshold (MB) above which the UI suggests the server store instead of IndexedDB.
FORENSIC_STORE_THRESHOLD_MB = _env_int("FORENSIC_STORE_THRESHOLD_MB", 150)
# Folders of this server whose disk images can be added to a case by their path, read in place and
# never written to, separated as in PATH (":" on Linux and macOS, ";" on Windows). Everyone who may
# write to a case can read every image in them. Empty leaves disk images off.
FORENSIC_EVIDENCE_DIRS = [d.strip() for d in os.environ.get("FORENSIC_EVIDENCE_DIRS", "").split(os.pathsep) if d.strip()]
# Files smaller than this are handled fully in memory by the parsers.
FORENSIC_IN_MEMORY_MB = _env_int("FORENSIC_IN_MEMORY_MB", 256)

# ---------------------------------------------------------------------------
# Frontend (Vite build output)
# ---------------------------------------------------------------------------
FRONTEND_DIST = ROOT_DIR / "frontend" / "dist"

# ---------------------------------------------------------------------------
# Ollama
# ---------------------------------------------------------------------------
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
# The model used when the analyst picks none. Empty: the first model the Ollama lists, named in the answer.
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "").strip()
OLLAMA_NUM_CTX = _env_int("OLLAMA_NUM_CTX", 32768)
OLLAMA_TIMEOUT = _env_int("OLLAMA_TIMEOUT", 600)
# Hayabusa, Sigma over EVTX, as an optional detection engine. Found on PATH or at HAYABUSA_PATH,
# with its rules beside the binary or at HAYABUSA_RULES. Every ingested event log is handed to
# it when present; HAYABUSA_ENABLED=0 keeps it out of ingest without uninstalling it.
HAYABUSA_ENABLED = _env_bool("HAYABUSA_ENABLED", True)
HAYABUSA_PATH = os.environ.get("HAYABUSA_PATH", "").strip()
HAYABUSA_RULES = os.environ.get("HAYABUSA_RULES", "").strip()
HAYABUSA_MIN_LEVEL = os.environ.get("HAYABUSA_MIN_LEVEL", "low").strip() or "low"
HAYABUSA_MAX_S = _env_int("HAYABUSA_MAX_S", 300)
# Memory one engine run may reach before it is killed, and how many may run at once. Size the
# product of the two under the container's memory limit with room for the parser itself.
HAYABUSA_MAX_MB = _env_int("HAYABUSA_MAX_MB", 1536)
HAYABUSA_CONCURRENCY = _env_int("HAYABUSA_CONCURRENCY", 1)
# How long an ingest waits for a free slot before carrying on without the engine.
HAYABUSA_WAIT_S = _env_int("HAYABUSA_WAIT_S", 20)
# Replaces the option set wholesale for a release whose flags moved; see services/analysis/hayabusa.py
HAYABUSA_ARGS = os.environ.get("HAYABUSA_ARGS", "").strip()
# Claude Code connector: the server runs the local "claude" command line as the analyst model,
# with the sign-in of the account that runs the server, for every analyst who picks it; evidence
# excerpts leave the machine for Anthropic. Off unless an operator turns it on.
CLAUDE_CODE_ENABLED = _env_bool("CLAUDE_CODE_ENABLED", False)
CLAUDE_CODE_BIN = os.environ.get("CLAUDE_CODE_BIN", "").strip()
CLAUDE_CODE_TIMEOUT = _env_int("CLAUDE_CODE_TIMEOUT", 600)

# ---------------------------------------------------------------------------
# Reputation providers (all optional, all opt-in from the UI)
# ---------------------------------------------------------------------------
REPUTATION_KEYS = {
    "abusech": os.environ.get("ABUSECH_AUTH_KEY", ""),  # URLhaus + MalwareBazaar
    "virustotal": os.environ.get("VIRUSTOTAL_API_KEY", ""),
    "abuseipdb": os.environ.get("ABUSEIPDB_API_KEY", ""),
    "greynoise": os.environ.get("GREYNOISE_API_KEY", ""),
    "ipinfo": os.environ.get("IPINFO_TOKEN", ""),
    "spamhaus_dqs": os.environ.get("SPAMHAUS_DQS_KEY", ""),
    "safebrowsing": os.environ.get("GOOGLE_SAFEBROWSING_KEY", ""),
}
REPUTATION_TIMEOUT = _env_int("REPUTATION_TIMEOUT", 15)
REPUTATION_CACHE_TTL = _env_int("REPUTATION_CACHE_TTL", 6 * 3600)

# Local data (offline block lists, YARA rules, GeoLite2 database)
DATA_DIR = Path(os.environ.get("FORENSIC_DATA_DIR", BASE_DIR / "data"))
OFFLINE_LISTS_DIR = DATA_DIR / "lists"
YARA_RULES_DIR = DATA_DIR / "yara"
# Server-side case stores (DuckDB, one folder per case) for gigabyte-scale evidence.
CASES_DIR = Path(os.environ.get("FORENSIC_CASES_DIR", DATA_DIR / "cases"))
# Accounts and the cases each may open (forensic/accounts.py): while this file holds no account the
# server has none, and FORENSIC_AUTH_TOKEN, when set, is the one shared token. `manage.py accounts`
# writes it. The audit log of a server with accounts sits beside it (forensic/audit.py).
FORENSIC_ACCOUNTS_FILE = DATA_DIR / "accounts.json"
FORENSIC_AUDIT_LOG = DATA_DIR / "audit.log"
# The key that chains the audit log's entries. Empty: a random key written beside the log at first
# use. Set here, it stays out of the data directory, so a copy of that directory alone cannot be
# rewritten to pass a check; whoever runs the server can still read it.
FORENSIC_AUDIT_KEY = os.environ.get("FORENSIC_AUDIT_KEY", "").strip()
# Memory (MiB) and worker threads each open case store may use; 0 threads is one fewer than the
# processors, between 2 and 8. Every open store has its own, so the memory of the stores open at
# once adds up: keep it under what the machine or container gives REMN.
FORENSIC_STORE_MEMORY_MB = _env_int("FORENSIC_STORE_MEMORY_MB", 2048)
FORENSIC_STORE_THREADS = _env_int("FORENSIC_STORE_THREADS", 0)
# A store nobody has used for this many seconds is closed, and its memory released, as soon as no
# request or job holds it; its next use opens it again. 0 keeps every store open until the server stops.
FORENSIC_STORE_IDLE_S = _env_int("FORENSIC_STORE_IDLE_S", 600)
# How long one query on a server store (search, count, aggregate, stack, timeline, facets, pivot,
# row, summary, SQL) may run, and one rule of a rule run, before it is stopped and the analyst is
# told so. 0 is no limit.
FORENSIC_STORE_QUERY_MAX_S = _env_int("FORENSIC_STORE_QUERY_MAX_S", 60)
FORENSIC_STORE_RULE_MAX_S = _env_int("FORENSIC_STORE_RULE_MAX_S", 300)

# Bundled detection rules (YAML)
RULES_DIR = ROOT_DIR / "rules"

# ---------------------------------------------------------------------------
# Logging: never log evidence content, only operational messages.
# ---------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"std": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}},
    "filters": {"redact": {"()": "forensic.logfilter.RedactEvidence"}},
    # Exceptions from the parsing code and from requests are logged by type and place, not text.
    # FORENSIC_DEBUG keeps the text and the traceback for a developer on their own machine, and
    # never does on a browser-only instance.
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "std", "filters": [] if DEBUG and not FORENSIC_BROWSER_ONLY else ["redact"]}},
    "root": {"handlers": ["console"], "level": os.environ.get("FORENSIC_LOG_LEVEL", "INFO")},
    "loggers": {
        "django.request": {"level": "WARNING"},
        "httpx": {"level": "WARNING"},
        "httpcore": {"level": "WARNING"},
    },
}

# Browser hardening for the served app (also applied when the Vite dev server proxies /api)
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"
X_FRAME_OPTIONS = "DENY"
