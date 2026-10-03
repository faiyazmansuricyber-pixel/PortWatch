"""Informational, local banner/version substring matching for CVE records."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CVE_HINTS_PATH = Path(__file__).with_name("cve_hints.json")
POSSIBLE_MATCH_WORDING = "possible match based on version string, not confirmed"


def load_cve_hints(path: str | Path = CVE_HINTS_PATH) -> list[dict[str, str]]:
    """Load and validate the bundled local CVE hint catalog."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    hints = data.get("hints", [])
    required = {"substring", "cve_id", "summary"}
    if not isinstance(hints, list) or not all(isinstance(item, dict) and required <= item.keys() for item in hints):
        raise ValueError("CVE hint catalog has an invalid schema.")
    if any(not item["cve_id"].startswith("CVE-") for item in hints):
        raise ValueError("CVE hint catalog contains an invalid CVE identifier.")
    return hints


def match_cve_hints(port_result: dict[str, Any], hints: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    """Return possible-match records for literal substrings in observed service text."""
    if port_result.get("state") != "open":
        return []
    observed = " ".join(str(port_result.get(key) or "") for key in ("service", "version", "banner")).casefold()
    matches = []
    seen: set[str] = set()
    for hint in hints if hints is not None else load_cve_hints():
        cve_id = hint["cve_id"]
        if cve_id in seen or hint["substring"].casefold() not in observed:
            continue
        seen.add(cve_id)
        matches.append({
            "cve_id": cve_id,
            "substring": hint["substring"],
            "summary": hint["summary"],
            "message": POSSIBLE_MATCH_WORDING,
            "url": f"https://www.cve.org/CVERecord?id={cve_id}",
        })
    return matches