"""Compare scan snapshots and rate detected changes."""

from __future__ import annotations

from typing import Any

from .risk import severity_for_port


def compare_scans(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare two scan snapshots by IP and report host, port, and banner changes."""
    old_hosts = {host["ip"]: host for host in before.get("hosts", [])}
    new_hosts = {host["ip"]: host for host in after.get("hosts", [])}
    changes: list[dict[str, Any]] = []
    for ip in sorted(new_hosts.keys() - old_hosts.keys()):
        changes.append(_change("new_host", ip, None, "Info", f"New host discovered: {ip}"))
    for ip in sorted(old_hosts.keys() & new_hosts.keys()):
        old_mac = (old_hosts[ip].get("device") or {}).get("mac")
        new_mac = (new_hosts[ip].get("device") or {}).get("mac")
        if new_mac and not old_mac:
            changes.append(_change("new_device", ip, None, "Info", f"New device identified at {ip} ({new_mac})"))
        old_ports = {(item.get("protocol", "tcp"), int(item["port"])): item for item in old_hosts[ip].get("ports", [])}
        new_ports = {(item.get("protocol", "tcp"), int(item["port"])): item for item in new_hosts[ip].get("ports", [])}
        for protocol, port in sorted(new_ports.keys() - old_ports.keys()):
            item = new_ports[(protocol, port)]
            if item.get("state") == "open":
                changes.append(_change("opened_port", ip, port, severity_for_port(port), f"{protocol.upper()} port {port} opened on {ip}", item, protocol))
        for protocol, port in sorted(old_ports.keys() & new_ports.keys()):
            old, new = old_ports[(protocol, port)], new_ports[(protocol, port)]
            if old.get("state") != "open" and new.get("state") == "open":
                changes.append(_change("opened_port", ip, port, severity_for_port(port), f"{protocol.upper()} port {port} opened on {ip}", new, protocol))
            elif old.get("state") == "open" and new.get("state") != "open":
                changes.append(_change("closed_port", ip, port, "Info", f"{protocol.upper()} port {port} is no longer open on {ip}", protocol=protocol))
            elif old.get("state") == new.get("state") == "open":
                for key in ("banner", "version", "service"):
                    if old.get(key) != new.get(key):
                        changes.append(_change("changed_service", ip, port, "Low", f"{key.title()} changed on {ip}:{port}/{protocol}", {"field": key, "before": old.get(key), "after": new.get(key)}, protocol))
                        break
    return {
        "before": before.get("id", "before"),
        "after": after.get("id", "after"),
        "target": after.get("targets", []),
        "changes": changes,
        "has_changes": bool(changes),
    }


def _change(kind: str, ip: str, port: int | None, severity: str, message: str, details: Any = None, protocol: str | None = None) -> dict[str, Any]:
    """Build one diff record."""
    return {"type": kind, "ip": ip, "port": port, "protocol": protocol, "severity": severity, "message": message, "details": details}