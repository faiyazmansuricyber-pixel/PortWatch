"""External service-signature loading and bounded response matching."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_SIGNATURES = Path(__file__).with_name("signatures.json")


def load_signatures(path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load a user signature file or the bundled signature catalog."""
    selected = Path(path) if path else (Path.cwd() / "signatures.json")
    if not selected.exists():
        selected = DEFAULT_SIGNATURES
    try:
        data = json.loads(selected.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot load service signatures from {selected}: {exc}") from exc
    signatures = data.get("signatures") if isinstance(data, dict) else data
    if not isinstance(signatures, list):
        raise ValueError(f"Signature file {selected} must contain a 'signatures' list.")
    for index, signature in enumerate(signatures):
        if not isinstance(signature, dict) or not all(key in signature for key in ("regex", "service")):
            raise ValueError(f"Signature {index + 1} must include regex and service fields.")
        try:
            re.compile(signature["regex"], re.I)
        except re.error as exc:
            raise ValueError(f"Signature {index + 1} has invalid regex: {exc}") from exc
        probe = signature.get("probe", "")
        if not isinstance(probe, str) or len(probe) > 512:
            raise ValueError(f"Signature {index + 1} probe must be a string of at most 512 characters.")
    return signatures


def match_signature(banner: str, port: int, signatures: list[dict[str, Any]] | None = None, path: str | Path | None = None) -> dict[str, Any] | None:
    """Return the first matching service signature for a bounded banner string."""
    for signature in signatures if signatures is not None else load_signatures(path):
        if signature.get("port") is not None and int(signature["port"]) != port:
            continue
        match = re.search(signature["regex"], banner[:4096], re.I)
        if match:
            version_group = signature.get("version_group")
            try:
                version = match.group(int(version_group) if str(version_group).isdigit() else str(version_group)) if version_group is not None else None
            except (IndexError, ValueError, TypeError):
                version = None
            return {"service": signature["service"], "version": version, "signature": signature.get("name", signature["service"])}
    return None


def signature_probe(port: int, signatures: list[dict[str, Any]] | None = None) -> bytes:
    """Return the first configured passive/safe probe for a port."""
    for signature in signatures if signatures is not None else load_signatures():
        if signature.get("port") is not None and int(signature["port"]) != port:
            continue
        probe = signature.get("probe", "")
        if probe:
            if probe.startswith("hex:"):
                try:
                    return bytes.fromhex(probe[4:])
                except ValueError as exc:
                    raise ValueError(f"Signature '{signature.get('name', signature['service'])}' has invalid hex probe bytes.") from exc
            return probe.encode("latin-1", errors="replace")
    return b""