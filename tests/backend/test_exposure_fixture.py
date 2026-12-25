"""The rows the exposure test of the browser reads are what the parsers give today, on the server store too."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import exposure_fixture as X  # noqa: E402

from services.parsers import m365  # noqa: E402


def test_the_parsers_give_the_frozen_rows():
    assert X.build() == X.load(), "review the change, then run tools/exposure_fixture.py --write"


def test_items_without_a_message_id_are_counted():
    rec = {"Operation": "MailItemsAccessed", "Folders": [{"Path": "\\Inbox", "FolderItems": [{"InternetMessageId": "<a@b>"}, {"SizeInBytes": 3}]}]}
    data = m365.flatten_audit(rec)
    assert (data["InternetMessageId"], data["InternetMessageId.missing"], data["FolderItemCount"]) == ("<a@b>", 1, 2)
    del rec["Folders"][0]["FolderItems"][1]
    assert "InternetMessageId.missing" not in m365.flatten_audit(rec)
