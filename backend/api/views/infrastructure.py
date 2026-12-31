"""An attacker's infrastructure, compared across cases: what a value is worth as a link, and whether a server case holds it."""

from __future__ import annotations

import json
import logging

from django.conf import settings as django_settings
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from api.errors import failure
from api.views.store import REFUSED, _limit, _stopped, refused
from forensic.access import permission
from services.analysis import infrastructure as I
from services.store.casestore import QueryStopped, registry

log = logging.getLogger(__name__)


@permission("read", case="body")
@require_POST
def assess(request: HttpRequest):
    """Body: {values: [{kind, value}], storeKey?}. Response: {values, seen}; `seen` is the values that store holds."""
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    values = body.get("values") if isinstance(body, dict) else None
    if not isinstance(values, list) or any(not isinstance(v, dict) or v.get("kind") not in I.KINDS or not isinstance(v.get("value"), str) for v in values):
        return JsonResponse({"error": f"values must be a list of objects with a value and a kind among {', '.join(I.KINDS)}"}, status=400)
    if len(values) > I.MAX_VALUES:
        return JsonResponse({"error": f"at most {I.MAX_VALUES} values in one request"}, status=400)
    seen: list[dict] = []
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
                    seen = I.recall(store, values)
            except QueryStopped as exc:
                return _stopped(exc)
        return JsonResponse({"values": I.assess(values), "seen": seen})
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the comparison of infrastructure", exc, log), status=500)
