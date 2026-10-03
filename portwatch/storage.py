"""Timestamped JSON scan persistence and history lookup."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from . import __version__


def save_scan(data: dict[str, Any], directory: str | Path = "scans") -> Path:
    """Write a scan document to a unique UTC timestamped JSON file."""
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    path = folder / f"scan-{stamp}.json"
    document = {**data, "id": path.stem, "saved_at": dt.datetime.now(dt.timezone.utc).isoformat(), "tool_version": __version__}
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def load_scan(path_or_id: str | Path, directory: str | Path = "scans") -> dict[str, Any]:
    """Load a scan from a path or scan ID located in the configured directory."""
    candidate = Path(path_or_id)
    if not candidate.exists():
        candidate = Path(directory) / (str(path_or_id) if str(path_or_id).endswith(".json") else f"{path_or_id}.json")
    try:
        data = json.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot load scan '{path_or_id}': {exc}") from exc
    if not isinstance(data, dict) or "hosts" not in data:
        raise ValueError(f"Scan '{path_or_id}' does not contain valid PortWatch data.")
    return data


def list_scans(directory: str | Path = "scans") -> list[dict[str, Any]]:
    """Load saved scans in chronological order, ignoring malformed files."""
    folder = Path(directory)
    if not folder.exists():
        return []
    scans = []
    for path in sorted(folder.glob("scan-*.json")):
        try:
            scans.append(load_scan(path, directory))
        except ValueError:
            continue
    return scans