"""Heuristic OS/device fingerprint matching from SYN-ACK and ICMP observations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FINGERPRINTS_FILE = Path(__file__).with_name("fingerprints.json")
WEIGHTS = {"ttl": 0.20, "icmp_ttl": 0.05, "window": 0.25, "options": 0.25, "mss": 0.15, "df": 0.10}


def load_fingerprints(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load user fingerprints from the workspace or the bundled catalog."""
    selected = Path(path) if path else Path.cwd() / "fingerprints.json"
    if not selected.exists():
        selected = FINGERPRINTS_FILE
    try:
        raw = json.loads(selected.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot load OS fingerprints from {selected}: {exc}") from exc
    entries = raw.get("fingerprints") if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        raise ValueError(f"Fingerprint file {selected} must contain a 'fingerprints' list.")
    required = {"name", "ttl", "window", "options", "mss", "df"}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not required.issubset(entry):
            raise ValueError(f"Fingerprint {index + 1} must define {', '.join(sorted(required))}.")
    return entries


def match_fingerprint(
    evidence: dict[str, Any], fingerprints: list[dict[str, Any]] | None = None,
    min_confidence: int = 45,
) -> dict[str, Any]:
    """Return the top three weighted matches and mark weak observations unknown."""
    entries = fingerprints if fingerprints is not None else load_fingerprints()
    ranked = []
    for entry in entries:
        weighted = 0.0
        present_weight = 0.0
        for field, weight in WEIGHTS.items():
            actual = evidence.get(field)
            expected = entry.get(field)
            if actual is None or expected is None:
                continue
            present_weight += weight
            weighted += weight * _field_similarity(field, actual, expected)
        confidence = 0 if present_weight == 0 else min(95, round(100 * weighted * min(1.0, present_weight / sum(WEIGHTS.values()))))
        ranked.append({"name": entry["name"], "confidence": confidence, "family": entry.get("family", "unknown")})
    ranked.sort(key=lambda item: (-item["confidence"], item["name"]))
    top = ranked[:3]
    best = top[0]["confidence"] if top else 0
    return {
        "method": "SYN/IP fingerprint (heuristic)",
        "status": "likely" if best >= min_confidence else "unknown",
        "confidence": best if best >= min_confidence else 0,
        "guesses": top,
    }


def _field_similarity(field: str, actual: Any, expected: Any) -> float:
    """Score one fingerprint field without claiming exact OS identification."""
    if field in {"ttl", "icmp_ttl"}:
        observed_base = _initial_ttl(int(actual))
        expected_base = int(expected)
        return 1.0 if observed_base == expected_base else max(0.0, 1.0 - abs(observed_base - expected_base) / 255)
    if field == "window":
        actual_number, expected_number = int(actual), int(expected)
        return 1.0 if actual_number == expected_number else max(0.0, 1.0 - abs(actual_number - expected_number) / max(actual_number, expected_number, 1))
    if field == "mss":
        return 1.0 if int(actual) == int(expected) else 0.0
    if field == "df":
        return 1.0 if bool(actual) == bool(expected) else 0.0
    if field == "options":
        actual_options, expected_options = list(actual), list(expected)
        if not actual_options or not expected_options:
            return 0.0
        equal_positions = sum(left == right for left, right in zip(actual_options, expected_options))
        return equal_positions / max(len(actual_options), len(expected_options))
    return 0.0


def _initial_ttl(observed: int) -> int:
    """Estimate the common initial TTL from a received TTL after network hops."""
    for candidate in (32, 64, 128, 255):
        if observed <= candidate:
            return candidate
    return observed