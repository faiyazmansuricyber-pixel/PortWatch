"""Tests for the editable offline OS fingerprint catalog and confidence matcher."""

import json

from portwatch.os_fingerprint import load_fingerprints, match_fingerprint


def test_bundled_fingerprint_catalog_has_requested_platforms() -> None:
    entries = load_fingerprints()
    assert len(entries) >= 30
    families = {entry["family"] for entry in entries}
    assert {"Windows", "Windows Server", "Linux", "macOS", "FreeBSD", "Cisco IOS", "Home router", "Printer", "Android", "iOS"} <= families


def test_fingerprint_match_returns_top_three_heuristic_guesses() -> None:
    entries = [{"name": "Linux test", "family": "Linux", "ttl": 64, "window": 29200, "options": ["MSS", "SACK", "Timestamp", "NOP", "WS"], "mss": 1460, "df": True}]
    result = match_fingerprint({"ttl": 63, "icmp_ttl": 63, "window": 29200, "options": ["MSS", "SACK", "Timestamp", "NOP", "WS"], "mss": 1460, "df": True}, entries)
    assert result["status"] == "likely"
    assert result["guesses"][0]["name"] == "Linux test"
    assert 0 < result["confidence"] <= 95
    assert len(result["guesses"]) == 1


def test_low_or_missing_evidence_is_unknown_and_custom_file_loads(tmp_path) -> None:
    custom = tmp_path / "custom-fingerprints.json"
    custom.write_text(json.dumps({"fingerprints": [{"name": "Custom router", "family": "Router", "ttl": 64, "window": 1000, "options": ["MSS"], "mss": 1200, "df": False}]}), encoding="utf-8")
    entries = load_fingerprints(custom)
    assert entries[0]["name"] == "Custom router"
    result = match_fingerprint({}, entries)
    assert result["status"] == "unknown"
    assert result["confidence"] == 0