"""Rules proposed from a confirmed attack: built from the records the page posts, whichever store the case is in."""

from __future__ import annotations

import json
import logging

from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from api.errors import failure
from forensic.access import permission
from services.analysis.attackrules import propose

log = logging.getLogger(__name__)


def _body(request: HttpRequest, lists: tuple[str, ...], objects: tuple[str, ...]) -> dict | JsonResponse:
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({"error": "expected a JSON object"}, status=400)
    if any(not isinstance(body.get(k, []), list) for k in lists) or any(not isinstance(body.get(k, {}), dict) for k in objects):
        return JsonResponse({"error": f"{', '.join(lists)} must be lists and {', '.join(objects)} objects"}, status=400)
    return body


@permission("signed-in")
@require_POST
def build(request: HttpRequest):
    """Body: {steps, names, settings}, see services/analysis/attackrules/propose.build. Nothing is kept."""
    body = _body(request, ("steps", "names"), ("settings",))
    if isinstance(body, JsonResponse):
        return body
    if any(not isinstance(s, dict) or not isinstance(s.get("id"), str) or not isinstance(s.get("rows", []), list) for s in body.get("steps", [])):
        return JsonResponse({"error": "each step needs an id and its rows"}, status=400)
    try:
        return JsonResponse(propose.build(body))
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the search for rules in the attack", exc, log), status=500)


@permission("signed-in")
@require_POST
def test(request: HttpRequest):
    """Body: {rule, rows, names, settings}: the tests of one rule."""
    body = _body(request, ("rows", "names"), ("rule", "settings"))
    if isinstance(body, JsonResponse):
        return body
    rule = body.get("rule") or {}
    if not rule.get("id") or rule.get("source") != "events":
        return JsonResponse({"error": "rule must be an events rule with an id"}, status=400)
    try:
        return JsonResponse(propose.retest(body))
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the test of the rule", exc, log), status=500)
