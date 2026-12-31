"""The investigator: rival explanations of a case's evidence, tested against its records (docs/investigator.md)."""

from __future__ import annotations

import json
import logging

from django.conf import settings as django_settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from api.errors import failure
from api.views.store import REFUSED, _limit, _stopped, refused
from forensic.access import permission
from services.analysis import investigator as I
from services.analysis.sessions import build_sessions
from services.analysis.stories import rule_measures
from services.store.casestore import QueryStopped, registry

log = logging.getLogger(__name__)

_ROWS = ("events", "mails", "findings", "sessionEvents")


@permission("read", case="body")
@require_POST
def build(request: HttpRequest):
    """Body: {storeKey, settings, findings, answers, scope} for a server case; a browser case posts its rows
    instead of the key: {events, mails, sessionEvents, coverage, ...}. Nothing is kept."""
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({"error": "expected a JSON object"}, status=400)
    body = {k: v for k, v in body.items() if v is not None}
    rows = {k: body.get(k, []) for k in _ROWS}
    if any(not isinstance(v, list) or any(not isinstance(x, dict) for x in v) for v in rows.values()):
        return JsonResponse({"error": f"{', '.join(_ROWS)} must be lists of objects"}, status=400)
    settings, answers, coverage = (body.get(k, {}) for k in ("settings", "answers", "coverage"))
    if not all(isinstance(v, dict) for v in (settings, answers, coverage)) or any(not isinstance(v, dict) for v in answers.values()):
        return JsonResponse({"error": "settings, coverage and answers must be objects, each answer an object too"}, status=400)
    scope = body.get("scope")
    if scope is not None and (not isinstance(scope, list) or any(isinstance(i, bool) or not isinstance(i, int) for i in scope)):
        return JsonResponse({"error": "scope must be a list of record ids"}, status=400)
    try:
        if body.get("storeKey"):
            if django_settings.FORENSIC_BROWSER_ONLY:
                return JsonResponse({"error": "server stores are unavailable in browser-only mode", "code": "browserOnly"}, status=403)
            try:
                store = registry.get(str(body["storeKey"]), create=False)
            except (ValueError, FileNotFoundError):
                return JsonResponse({"error": "unknown case store"}, status=404)
            except REFUSED as exc:
                return refused(exc)
            try:
                with _limit():
                    result = I.investigate_for_store(store, settings, rows["findings"], answers, scope)
            except QueryStopped as exc:
                return _stopped(exc)
        else:
            result = I.investigate(
                rows["events"],
                rows["mails"],
                rows["findings"],
                settings,
                coverage=coverage,
                measures=rule_measures(),
                sessions=build_sessions(rows["sessionEvents"], settings) if rows["sessionEvents"] else None,
                answers=answers,
                scope=scope,
            )
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the investigation", exc, log), status=500)
    return JsonResponse(result)
