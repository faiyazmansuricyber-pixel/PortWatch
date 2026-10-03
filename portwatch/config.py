"""PortWatch TOML configuration and named scan profiles."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DEFAULT_CONFIG = '''# PortWatch configuration. Values passed on the command line take precedence.
[profiles.home]
ports = "22,53,80,123,443,445,3389,8080,8443,9200"
threads = 100
timeout = 0.35
discovery = true
udp = false

[notifications]
# Set only the providers you use. Do not commit real tokens or webhook URLs.
webhook = ""
discord = ""
slack = ""
telegram_bot_token = ""
telegram_chat_id = ""
'''


def load_config(path: str | Path = "portwatch.toml") -> dict[str, Any]:
    """Load a TOML config, supporting Python 3.10 with a small standard parser."""
    config_path = Path(path)
    if not config_path.exists():
        return {"profiles": {}, "notifications": {}}
    text = config_path.read_text(encoding="utf-8")
    try:
        import tomllib

        data = tomllib.loads(text)
    except ModuleNotFoundError:
        data = _parse_basic_toml(text)
    except ValueError as exc:
        raise ValueError(f"Invalid TOML configuration in {config_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Invalid configuration in {config_path}.")
    return data


def apply_profile(options: dict[str, Any], config: dict[str, Any], profile: str) -> dict[str, Any]:
    """Overlay a named profile onto scan options; explicit options win."""
    profiles = config.get("profiles", {})
    selected = profiles.get(profile)
    if not isinstance(selected, dict):
        raise ValueError(f"Profile '{profile}' not found in portwatch.toml.")
    merged = dict(selected)
    merged.update({key: value for key, value in options.items() if value is not None})
    return merged


def write_default_config(path: str | Path = "portwatch.toml", overwrite: bool = False) -> Path:
    """Write a commented starter configuration without replacing user data."""
    config_path = Path(path)
    if config_path.exists() and not overwrite:
        raise FileExistsError(f"{config_path} already exists; move it or choose a different path.")
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(DEFAULT_CONFIG, encoding="utf-8")
    return config_path


def _parse_basic_toml(text: str) -> dict[str, Any]:
    """Parse the simple table/key/value subset used by PortWatch on Python 3.10."""
    result: dict[str, Any] = {}
    current = result
    for line_number, source in enumerate(text.splitlines(), 1):
        line = source.split("#", 1)[0].strip()
        if not line:
            continue
        table = re.fullmatch(r"\[([A-Za-z0-9_.-]+)\]", line)
        if table:
            current = result
            for part in table.group(1).split("."):
                current = current.setdefault(part, {})
            continue
        key_value = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(.+)", line)
        if not key_value:
            raise ValueError(f"unsupported TOML syntax on line {line_number}")
        key, value = key_value.groups()
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            lowered = value.lower()
            if lowered in {"true", "false"}:
                parsed = lowered == "true"
            else:
                try:
                    parsed = float(value) if "." in value else int(value)
                except ValueError as exc:
                    raise ValueError(f"invalid value on line {line_number}") from exc
        current[key] = parsed
    return result