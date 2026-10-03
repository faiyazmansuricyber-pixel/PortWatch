"""Expected open-port baseline storage and annotation helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_allowlist(path: str | Path = ".portwatch/allowlist.json") -> dict[str, list[int]]:
    """Read expected TCP ports by IP; a missing file means an empty baseline."""
    file_path = Path(path)
    if not file_path.exists():
        return {}
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        allowed = raw.get("allowed", raw)
        return {str(host): sorted({int(port) for port in ports}) for host, ports in allowed.items()}
    except (OSError, json.JSONDecodeError, AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"Cannot read allowlist {file_path}: {exc}") from exc


def update_allowlist(host: str, port: int, allow: bool, path: str | Path = ".portwatch/allowlist.json") -> dict[str, list[int]]:
    """Add or remove one expected port, then persist the complete baseline."""
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    allowed = load_allowlist(path)
    ports = set(allowed.get(host, []))
    if allow:
        ports.add(int(port))
    else:
        ports.discard(int(port))
    if ports:
        allowed[host] = sorted(ports)
    else:
        allowed.pop(host, None)
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(json.dumps({"allowed": allowed}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return allowed


def annotate_expected(hosts: list[dict[str, Any]], allowed: dict[str, list[int]]) -> list[dict[str, Any]]:
    """Mark baseline ports and findings, then score only unexpected exposure."""
    for host in hosts:
        expected = set(allowed.get(host.get("ip", ""), []))
        for result in host.get("ports", []):
            result["expected"] = result.get("protocol", "tcp") == "tcp" and int(result.get("port", 0)) in expected
        for finding in host.get("findings", []):
            finding["expected"] = int(finding.get("port", 0)) in expected
        unexpected = [item for item in host.get("findings", []) if not item.get("expected")]
        if host.get("findings"):
            score_by_severity = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1, "Info": 0}
            host["risk_score"] = min(100, sum(score_by_severity.get(item.get("severity", "Info"), 0) for item in unexpected))
            order = ("Critical", "High", "Medium", "Low", "Info")
            present = {item.get("severity") for item in unexpected}
            host["risk_level"] = next((severity for severity in order if severity in present), "Info")
    return hosts


def suppress_expected_changes(changes: dict[str, Any], allowed: dict[str, list[int]]) -> dict[str, Any]:
    """Remove open/close/service changes on explicitly expected host ports."""
    kept = [item for item in changes.get("changes", []) if item.get("port") is None or item.get("protocol", "tcp") != "tcp" or int(item["port"]) not in allowed.get(item.get("ip", ""), [])]
    return {**changes, "changes": kept, "has_changes": bool(kept), "suppressed_count": len(changes.get("changes", [])) - len(kept)}