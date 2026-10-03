"""Provider payload construction and JSON notification delivery."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def notification_payload(provider: str, changes: dict[str, Any], settings: dict[str, str] | None = None) -> tuple[str, dict[str, Any], dict[str, str]]:
    """Build provider endpoint, JSON body, and HTTP headers for a change event."""
    settings = settings or {}
    compact = "\n".join(f"{item.get('severity')}: {item.get('message')}" for item in changes.get("changes", [])) or "No unexpected changes"
    if provider == "discord":
        return settings.get("discord", ""), {"content": f"PortWatch alert\n{compact}"[:1900]}, {"Content-Type": "application/json"}
    if provider == "slack":
        return settings.get("slack", ""), {"text": f"*PortWatch alert*\n{compact}"}, {"Content-Type": "application/json"}
    if provider == "telegram":
        token, chat_id = settings.get("telegram_bot_token", ""), settings.get("telegram_chat_id", "")
        endpoint = f"https://api.telegram.org/bot{token}/sendMessage"
        return endpoint, {"chat_id": chat_id, "text": f"PortWatch alert\n{compact}"[:4000]}, {"Content-Type": "application/json"}
    if provider == "webhook":
        return settings.get("webhook", ""), changes, {"Content-Type": "application/json"}
    raise ValueError(f"Unknown notification provider '{provider}'.")


def send_notification(provider: str, changes: dict[str, Any], settings: dict[str, str] | None = None, timeout: float = 5.0) -> bool:
    """Send one JSON notification; return false for configuration or transport errors."""
    endpoint, payload, headers = notification_payload(provider, changes, settings)
    if not endpoint:
        return False
    if provider == "telegram":
        payload = {**payload, "chat_id": payload.get("chat_id")}
    request = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def send_configured_notifications(changes: dict[str, Any], settings: dict[str, str]) -> dict[str, bool]:
    """Send alerts to each non-empty configured provider and report outcomes."""
    providers = [name for name in ("discord", "slack", "webhook") if settings.get(name)]
    if settings.get("telegram_bot_token") and settings.get("telegram_chat_id"):
        providers.append("telegram")
    return {name: send_notification(name, changes, settings) for name in providers}