"""What would have stopped a story: its steps and the records behind them, posted by the page, read against each control."""

from __future__ import annotations

import json
import logging

from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from api.errors import failure
from forensic.access import permission
from services.analysis import controls as C

log = logging.getLogger(__name__)


@permission("signed-in")
@require_POST
def replay(request: HttpRequest):
    """Body: {story: {steps, lineage, attackerAddresses}, findings, rows: {"event:12": {...}}, settings}. Nothing is kept."""
    try:
        body = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"error": "invalid JSON"}, status=400)
    if not isinstance(body, dict):
        return JsonResponse({"error": "expected a JSON object"}, status=400)
    story, findings, rows, settings = body.get("story"), body.get("findings", []), body.get("rows", {}), body.get("settings", {})
    if not isinstance(story, dict) or not isinstance(rows, dict) or not isinstance(settings, dict):
        return JsonResponse({"error": "story, rows and settings must be objects"}, status=400)
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        return JsonResponse({"error": "findings must be a list of objects"}, status=400)
    try:
        return JsonResponse(C.replay(story, findings, rows, settings))
    except Exception as exc:  # noqa: BLE001
        return JsonResponse(failure("the replay", exc, log), status=500)
