"""Web server: what a web server's process did on the host, tied to the requests of its log. Built from a
server case store, or from the rows and the counts a browser-stored case posts."""

from __future__ import annotations

import json
import logging

from django.conf import settings as django_settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from api.errors import failure
from api.views.store import REFUSED, _limit, _stopped, refused
from forensic.access import permission
from services.analysis import webserver as W
from services.store.casestore import QueryStopped, registry

log = logging.getLogger(__name__)


@permission("read", case="body")
@require_POST
def build(request: HttpRequest):
    """Body: {storeKey, settings, findings} for a server case, or {events, stats, findings, settings}."""
    try:
        body = json.loads(request.body or b"{}")
        if not isinstance(body, dict):
            raise ValueError("expected a JSON object")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    settings, findings = body.get("settings") or {}, body.get("findings") or []
    if not isinstance(settings, dict) or not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        return JsonResponse({"error": "settings must be an object and findings a list of objects"}, status=400)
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
                    result = W.build_for_store(store, findings, settings)
            except QueryStopped as exc:
                return _stopped(exc)
        else:
            events, stats = body.get("events") or [], body.get("stats") or {}
            if not isinstance(events, list) or not isinstance(stats, dict):
                return JsonResponse({"error": "events must be a list and stats an object"}, status=400)
            result = W.build(events, findings, stats, settings)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the web server build", exc, log), status=500)
    return JsonResponse(result)
