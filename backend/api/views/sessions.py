"""Microsoft 365 sessions: read them from a server case store, or from the rows a browser-stored case posts."""

from __future__ import annotations

import json
import logging

from django.conf import settings as django_settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from api.errors import failure
from api.views.store import REFUSED, _limit, _stopped, refused
from forensic.access import permission
from services.analysis import sessions as S
from services.store.casestore import QueryStopped, registry

log = logging.getLogger(__name__)


@permission("read", case="body")
@require_POST
def build(request: HttpRequest):
    """Body: {storeKey, settings} for a server case, or {events, settings}."""
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({"error": "expected a JSON object"}, status=400)
    settings, events = body.get("settings", {}), body.get("events", [])
    if not isinstance(settings, dict) or not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
        return JsonResponse({"error": "settings must be an object and events a list of objects"}, status=400)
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
                    result = S.sessions_for_store(store, settings)
            except QueryStopped as exc:
                return _stopped(exc)
        else:
            result = S.build_sessions(events, settings)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the session build", exc, log), status=500)
    return JsonResponse(result)
