"""
Minimal CSRF-style protection for a cookie-less local API.

Every request under /api/ must carry the custom header ``X-Forensic-Client``.
A third-party web page cannot add a custom header without a CORS preflight,
and this server never answers preflights, so drive-by requests from other
origins are rejected with 403. The one exception is a GET of the health route,
which answers such a caller with nothing but the fact that the server is up.

When ``FORENSIC_AUTH_TOKEN`` is set (remote/home-server deployments), the
header value must equal the token; a wrong value gets 401 with code "auth"
so the frontend can prompt for the token. Wrong values are counted per client
address, and past ``FORENSIC_AUTH_FAILURES_PER_MIN`` the address gets 429.

When the accounts file holds an account (forensic/accounts.py), the header value
must be a personal token instead, the shared token is no longer accepted, and the
request carries its account to the access check and the audit log.
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
import re
import threading
import time

from django.conf import settings
from django.http import JsonResponse
from django.urls import Resolver404, resolve

from forensic import audit
from forensic.access import case_key, check, declared, level_of, recorded
from forensic.accounts import accounts_on, store

HEADER_NAME = "HTTP_X_FORENSIC_CLIENT"
# Answered without the header: a container health check or a load balancer probes with a plain GET
# and cannot be made to send one. The view tells such a caller that the server is up and no more.
LIVENESS_PATH = "/api/health"
# What the page sends before it holds a token, and what the documented commands send. Refused when a
# token is set, but not counted as a wrong token: they are one fixed value, never a guess, and the
# page sends them on every load of a token-protected instance until the analyst enters the token.
PLACEHOLDERS = frozenset({"remn", "1"})
# under "api.", so the log filter reduces an exception recorded here to its type and place
log = logging.getLogger("api.errors")


def client_address(request) -> str:
    """The client's address, for the per-address request budget.

    With a trusted proxy in front, the address is the RIGHTMOST X-Forwarded-For entry: the one the
    immediately-upstream proxy observed and appended itself. The leftmost entry is whatever the
    client sent, so reading it makes the budget bypassable by anyone who adds a header. Caddy's
    default happens to replace the header rather than append, which hid this, but that is a
    property of one proxy's configuration and not something to depend on: put a CDN in front, or
    set trusted_proxies, and the leftmost entry becomes attacker-controlled.

    With FORENSIC_TRUST_PROXY unset the header is ignored entirely and the peer address is used.
    """
    if settings.FORENSIC_TRUST_PROXY:
        forwarded = [part.strip() for part in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if part.strip()]
        if forwarded:
            return forwarded[-1]
    return request.META.get("REMOTE_ADDR", "") or "?"


def client_key(request) -> str:
    """The unit a budget is kept per: the address, or its /64 for IPv6.

    One host on IPv6 is normally given a whole /64, 2^64 addresses it can send from, so a budget
    kept per address gives it a fresh one for every request."""
    addr = client_address(request)
    if ":" in addr:
        try:
            return str(ipaddress.IPv6Network(f"{addr}/64", strict=False))
        except ValueError:
            return addr
    return addr


class ApiClientHeaderMiddleware:
    # per client address: the failed token attempts it has left, and when that was last reckoned
    _lock = threading.Lock()
    _failures: dict[str, tuple[float, float]] = {}

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def reset(cls) -> None:
        with cls._lock:
            cls._failures.clear()

    def _limited(self, request, right: bool) -> JsonResponse | None:
        """The 429 for an address that has used up its failed attempts, or None; counts this one when it is wrong.

        FORENSIC_AUTH_FAILURES_PER_MIN wrong tokens a minute, refilled continuously, so the token
        cannot be guessed at the speed the server answers. While an address is limited the right
        token is refused as well: were it let through, every guess would still be answered."""
        limit = int(settings.FORENSIC_AUTH_FAILURES_PER_MIN or 0)
        if limit <= 0:
            return None
        addr = client_key(request)
        now = time.monotonic()
        with self._lock:
            left, last = self._failures.get(addr, (float(limit), now))
            left = min(float(limit), left + (now - last) * limit / 60.0)
            if left < 1.0:
                self._failures[addr] = (left, now)
                resp = JsonResponse({"error": "too many failed access token attempts from this address, try again shortly", "code": "rate"}, status=429)
                resp["Retry-After"] = str(int((1.0 - left) * 60.0 / limit) + 1)
                return resp
            if not right:
                self._failures[addr] = (left - 1.0, now)
                if len(self._failures) > 10_000:
                    for k in [k for k, (_, t) in self._failures.items() if now - t > 600]:
                        del self._failures[k]
        return None

    def __call__(self, request):
        if request.path.startswith("/api/"):
            if request.method == "OPTIONS":
                return JsonResponse({"error": "preflight not supported"}, status=403)
            value = request.META.get(HEADER_NAME, "")
            if not value:
                if request.method == "GET" and request.path == LIVENESS_PATH:
                    return self.get_response(request)
                return JsonResponse({"error": "missing X-Forensic-Client header"}, status=403)
            token = settings.FORENSIC_AUTH_TOKEN
            accounts = store()
            if accounts.enabled():
                # a personal token, counted against the same allowance as a wrong shared token
                account, claimed = accounts.authenticate(value)
                if (limited := self._limited(request, account is not None or value in PLACEHOLDERS)) is not None:
                    return limited
                if account is None:
                    if value not in PLACEHOLDERS:
                        # for the audit log: the account the token names, when it names one
                        request.remn_auth_failed = claimed or ""
                    return JsonResponse(
                        {"error": "this server has accounts: a valid personal access token is required", "code": "auth", "accounts": True}, status=401
                    )
                request.account = account
            elif token:
                right = hmac.compare_digest(value.encode("utf-8", "surrogateescape"), token.encode("utf-8"))
                if (limited := self._limited(request, right or value in PLACEHOLDERS)) is not None:
                    return limited
                if not right:
                    return JsonResponse({"error": "invalid access token", "code": "auth"}, status=401)
            # for the health view: this caller sent the header, and the token when one is configured
            request.forensic_client = True
        return self.get_response(request)


class AccessMiddleware:
    """With accounts on, refuses a request before its view runs when its account lacks what the
    route declares (forensic/access.py), and refuses every request to a route that declares nothing.
    With accounts off it does nothing."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        # the one request without the client header that gets this far is the health probe
        if not request.path.startswith("/api/") or not getattr(request, "forensic_client", False) or not accounts_on():
            return None
        need = declared(view_func)
        if need is None:
            log.error("refused a request to %s: the route declares no permission", request.path_info)
            request.remn_refused = True
            return JsonResponse({"error": "this route declares no permission, so it is refused while accounts are on", "code": "undeclared"}, status=403)
        answer = check(request, need, view_kwargs)
        if answer is not None:
            request.remn_refused = True
        return answer


class AuditMiddleware:
    """With accounts on, appends to the audit log (forensic/audit.py) every failed authentication,
    every request the access check refused, and every request to a route that records its requests:
    those that change something, bring evidence in or take it out, or send it to a model or a
    provider. The status recorded is the one the request was answered with; a streamed answer that
    fails part-way is recorded as begun. With accounts off nothing is written."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        resp = self.get_response(request)
        if request.path.startswith("/api/") and accounts_on():
            try:
                self._record(request, resp)
            except Exception as exc:  # noqa: BLE001
                # the request has been answered and cannot be undone; the operator is told the entry is missing
                log.error("the audit log could not record %s %s (%s)", request.method, request.path_info, type(exc).__name__)
        return resp

    @staticmethod
    def _record(request, resp) -> None:
        failed = getattr(request, "remn_auth_failed", None)
        refused = getattr(request, "remn_refused", False)
        account = getattr(request, "account", None)
        match = request.resolver_match
        if match is None:
            try:
                match = resolve(request.path_info)
            except Resolver404:
                match = None
        need = declared(match.func) if match else None
        key = case_key(request, need, match.kwargs) if need and match else None
        if failed is None and not refused and not (account and need and recorded(request, need, level_of(request, need, key))):
            return
        outcome = "failed authentication" if failed is not None else "refused" if refused else "ok" if resp.status_code < 400 else "error"
        audit.log().append(
            account=account.name if account else (failed or None),
            role=account.role if account else None,
            address=client_address(request),
            method=request.method,
            route="/" + match.route if match else None,
            path=request.path_info,
            case=key,
            status=resp.status_code,
            outcome=outcome,
        )


# What the built index.html declares in its <meta> tag, plus frame-ancestors (header only).
def _csp(connect: str) -> str:
    return (
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
        f"img-src 'self' data: blob:; font-src 'self' data:; connect-src {connect}; worker-src 'self' blob:; "
        "frame-src 'self' blob: data: about:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )


# An operator's own instance may point the browser-direct model transport at any address on their
# network, so connect-src stays open there.
CSP = _csp("'self' http: https:")

# An instance open to strangers holds evidence in the visitor's browser, and an open connect-src
# would give any script injection an unrestricted channel to send it somewhere. A page served over
# HTTPS can only reach loopback anyway (anything else is mixed content), so narrowing to loopback
# costs that deployment nothing and removes the channel.
CSP_BROWSER_ONLY = _csp("'self' http://localhost:* http://127.0.0.1:* https://localhost:* https://127.0.0.1:*")


class SecurityHeadersMiddleware:
    """Hardening headers on every response: no framing, no MIME sniffing, no referrer leaks,
    a Content Security Policy for the app pages, and no cross-origin embedding of API bodies."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        resp = self.get_response(request)
        resp.setdefault("X-Content-Type-Options", "nosniff")
        resp.setdefault("Referrer-Policy", "no-referrer")
        resp.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        resp.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        resp.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        ct = str(resp.get("Content-Type", ""))
        if request.path.startswith("/api/"):
            # API bodies are data: nothing in them may run, embed or be framed
            resp.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
        elif ct.startswith("text/html") or ct.startswith("text/javascript") or ct.startswith("application/javascript"):
            # the app pages, and the scripts: a web worker takes its policy from its own script's response,
            # so the hashing and ingest workers must get the page's policy (wasm, connect-src), not the API one
            resp.setdefault("Content-Security-Policy", CSP_BROWSER_ONLY if settings.FORENSIC_BROWSER_ONLY else CSP)
        return resp


# Paths that keep state on the server, reach out to third parties or run a model on the server's
# account: closed in browser-only mode. Parsing, correlation, rule conversion, rule packs and the
# prompt bundle for the browser-direct model stay open.
# /api/ingest/package is open. It was closed when reconciling a collection was quadratic in
# attacker-controlled input, which it no longer is, and when nothing bounded how many decoder
# subprocesses one package could spawn, which MAX_NATIVE_DECODES now does. What remains is a
# parse, like the other ingest paths, under the same per-address budget.
#
# /api/upload is NOT closed. A browser-store case has to get its evidence to the parser somehow,
# and the alternative is one request carrying the whole file, which proxies refuse well before the
# server's own limit. The chunked path writes the same transient bytes the multipart path already
# writes to the temp directory, bounded by FORENSIC_MAX_UPLOAD_MB in this mode, rate limited on
# init, and swept after 24 hours.
BROWSER_ONLY_CLOSED = (
    "/api/store",
    "/api/jobs",
    "/api/reputation",
    "/api/ai/chat",
    "/api/ai/query",
    "/api/ai/models",
    "/api/ai/claude",
)


class ModeGuardMiddleware:
    """Browser-only mode: the server answers 403 with code "browserOnly" on every stateful or costly path."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if settings.FORENSIC_BROWSER_ONLY and request.path.startswith(BROWSER_ONLY_CLOSED):
            return JsonResponse({"error": "not available on this server: browser-only mode", "code": "browserOnly"}, status=403)
        return self.get_response(request)


# The heavy paths: parsing, correlation, enrichment, conversion, lookups, models, store writes and
# queries that run rules or SQL. Health, meta, rule packs, chunk PUTs and plain store reads are not budgeted.
BUDGETED = re.compile(
    r"^/api/(ingest/|analyze/|chains/|stories/|webserver/|sessions/|investigation/|infrastructure/|controls/|attack-rules/|relationships/|enrich/|rules/convert/|reputation/|ai/|upload/init$|store/[^/]+/(ingest|import|export|rules/run|sql|reputation|images/probe|images/register)$)"
)


class RateLimitMiddleware:
    """A token bucket per client address over the heavy paths: FORENSIC_RATE_LIMIT_PER_MIN requests a
    minute, refilled continuously. Over budget gets 429 with a Retry-After. 0 turns it off."""

    _lock = threading.Lock()
    _buckets: dict[str, tuple[float, float]] = {}

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def reset(cls) -> None:
        with cls._lock:
            cls._buckets.clear()

    def __call__(self, request):
        limit = int(settings.FORENSIC_RATE_LIMIT_PER_MIN or 0)
        if limit > 0 and BUDGETED.match(request.path):
            addr = client_key(request)
            now = time.monotonic()
            with self._lock:
                tokens, last = self._buckets.get(addr, (float(limit), now))
                tokens = min(float(limit), tokens + (now - last) * limit / 60.0)
                if tokens < 1.0:
                    self._buckets[addr] = (tokens, now)
                    resp = JsonResponse({"error": "too many requests from this address, try again shortly", "code": "rate"}, status=429)
                    resp["Retry-After"] = str(int((1.0 - tokens) * 60.0 / limit) + 1)
                    return resp
                self._buckets[addr] = (tokens - 1.0, now)
                if len(self._buckets) > 10_000:
                    for k in [k for k, (_, t) in self._buckets.items() if now - t > 600]:
                        del self._buckets[k]
        return self.get_response(request)


# The paths whose requests hold a worker thread for as long as they run: parsing (its response is
# streamed for the whole parse), correlation and conversion. Chunk uploads, health, meta and packs
# return at once and are not counted.
HEAVY = re.compile(
    r"^/api/(ingest/|analyze/|chains/|stories/|webserver/|sessions/|investigation/|infrastructure/|controls/|attack-rules/|relationships/|enrich/|rules/convert/|reputation/lookup|ai/(chat|query)|store/[^/]+/(ingest|import|export|rules/run|sql))"
)


def _busy(reason: str) -> JsonResponse:
    resp = JsonResponse({"error": reason, "code": "busy"}, status=503)
    resp["Retry-After"] = "30"
    return resp


class ConcurrencyGuardMiddleware:
    """A cap on heavy requests in flight, overall and per client.

    The rate limit shapes how often requests arrive, not how long they last. A streamed response to
    a client that stops reading holds its worker thread for as long as the connection stays open:
    waitress blocks the thread once the output buffer is full. With nothing else in the way, as many
    such clients as there are threads take every thread, and the site, the page included, stops
    answering. The overall cap keeps threads free for everything else; the per-client cap stops one
    client, or one IPv6 /64, from taking all the slots the cap leaves. Past either, the answer is
    503 with a Retry-After. A slot is given back when the response is closed: at its end, or when
    the client goes away."""

    _lock = threading.Lock()
    _total = 0
    _json_bytes = 0
    _per_client: dict[str, int] = {}

    def __init__(self, get_response):
        self.get_response = get_response

    @classmethod
    def in_flight(cls) -> int:
        with cls._lock:
            return cls._total

    def __call__(self, request):
        total_cap = int(settings.FORENSIC_MAX_HEAVY_REQUESTS or 0)
        client_cap = int(settings.FORENSIC_MAX_HEAVY_PER_CLIENT or 0)
        json_cap = int(settings.FORENSIC_MAX_JSON_INFLIGHT_MB or 0) * 1024 * 1024
        if (total_cap <= 0 and client_cap <= 0 and json_cap <= 0) or request.method != "POST" or not HEAVY.match(request.path):
            return self.get_response(request)
        key = client_key(request)
        # A JSON body becomes about seventeen times its size in Python objects while it is parsed, so
        # the bodies being worked on at once are budgeted by size as well as by count.
        json_bytes = 0
        if str(request.META.get("CONTENT_TYPE", "")).startswith("application/json"):
            try:
                json_bytes = max(0, int(request.META.get("CONTENT_LENGTH") or 0))
            except ValueError:
                json_bytes = 0
        cls = type(self)
        with cls._lock:
            if client_cap > 0 and cls._per_client.get(key, 0) >= client_cap:
                return _busy(f"this address already has {client_cap} parses running; wait for one to finish")
            if total_cap > 0 and cls._total >= total_cap:
                return _busy("the server is busy with other parses; try again in a moment")
            if json_cap > 0 and json_bytes and cls._json_bytes + json_bytes > json_cap and cls._json_bytes > 0:
                return _busy("the server is busy correlating other cases; try again in a moment")
            cls._total += 1
            cls._json_bytes += json_bytes
            cls._per_client[key] = cls._per_client.get(key, 0) + 1
        released = False

        def release() -> None:
            nonlocal released
            with cls._lock:
                if released:
                    return
                released = True
                cls._total -= 1
                cls._json_bytes -= json_bytes
                left = cls._per_client.get(key, 1) - 1
                if left > 0:
                    cls._per_client[key] = left
                else:
                    cls._per_client.pop(key, None)

        try:
            resp = self.get_response(request)
        except BaseException:
            release()
            raise
        if getattr(resp, "streaming", False):
            # held until the server closes the response: after the last line, or on disconnect
            resp._resource_closers.append(release)
        else:
            release()
        return resp


class JsonErrorsMiddleware:
    """An API client reads JSON: a body over DATA_UPLOAD_MAX_MEMORY_SIZE gets a 413 that says so,
    not Django's HTML 400, which the pages could only show as "400 Bad Request". A view that raises
    gets a JSON 500 that names a reference and not the exception, in place of Django's HTML page."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_exception(self, request, exception):
        from django.core import signals
        from django.core.exceptions import BadRequest, PermissionDenied, RequestDataTooBig, SuspiciousOperation
        from django.http import Http404
        from django.http.multipartparser import MultiPartParserError

        from api.errors import failure

        if not request.path.startswith("/api/"):
            return None
        if isinstance(exception, RequestDataTooBig):
            mib = settings.DATA_UPLOAD_MAX_MEMORY_SIZE // (1024 * 1024)
            return JsonResponse({"error": f"request larger than the server accepts ({mib} MiB)", "code": "tooLarge"}, status=413)
        if isinstance(exception, (Http404, PermissionDenied, BadRequest, SuspiciousOperation, MultiPartParserError)):
            return None  # Django answers these with their own 4xx status
        # as Django does for an exception nothing handled: error reporting and the test client listen for it
        signals.got_request_exception.send(sender=None, request=request)
        return JsonResponse(failure("the request", exception, log), status=500)
