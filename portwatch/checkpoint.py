"""Streaming JSONL checkpoint helpers for resumable scans."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def checkpoint_key(targets: list[dict[str, str]], ports: list[int], udp: bool, method: str = "connect", os_detect: bool = False, syn_banners: bool = True) -> dict[str, Any]:
    """Return the exact work definition required to resume a scan safely."""
    key = {"targets": sorted(item["ip"] for item in targets), "ports": sorted(set(ports)), "udp": bool(udp), "method": method, "os_detect": bool(os_detect)}
    if method == "syn":
        key["syn_banners"] = bool(syn_banners)
    return key


def load_checkpoint(path: str | Path, key: dict[str, Any]) -> dict[tuple[str, str, int], dict[str, Any]]:
    """Load completed observations and reject checkpoints for a different scan."""
    checkpoint = Path(path)
    if not checkpoint.exists():
        raise ValueError(f"No scan checkpoint exists at {checkpoint}.")
    completed: dict[tuple[str, str, int], dict[str, Any]] = {}
    try:
        with checkpoint.open("r", encoding="utf-8") as source:
            metadata = json.loads(next(source))
            if metadata.get("_meta") != key:
                raise ValueError("Checkpoint targets, ports, or UDP mode do not match this scan.")
            for line in source:
                if not line.strip():
                    continue
                try:
                    result = json.loads(line)
                    completed[(result["ip"], result.get("protocol", "tcp"), int(result["port"]))] = result
                except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                    continue
    except (OSError, StopIteration, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"Cannot read scan checkpoint {checkpoint}: {exc}") from exc
    return completed