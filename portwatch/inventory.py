"""Offline network-device inventory from local ARP cache and bundled OUIs."""

from __future__ import annotations

import json
import ipaddress
import re
import subprocess
import sys
import socket
from pathlib import Path
from typing import Any

OUI_FILE = Path(__file__).with_name("oui.json")


def read_arp_table() -> dict[str, str]:
    """Read IPv4-to-MAC mappings from the OS ARP cache without network probes."""
    return read_neighbor_table(socket.AF_INET)


def read_neighbor_table(family: int = socket.AF_UNSPEC) -> dict[str, str]:
    """Read the local IPv4 ARP or IPv6 NDP/neighbor cache without probing."""
    if family == socket.AF_UNSPEC:
        neighbors = read_neighbor_table(socket.AF_INET)
        neighbors.update(read_neighbor_table(socket.AF_INET6))
        return neighbors
    entries: dict[str, str] = {}
    if sys.platform.startswith("linux"):
        command = ["ip", "-6", "neigh"] if family == socket.AF_INET6 else ["ip", "neigh"]
        try:
            output = subprocess.run(command, capture_output=True, text=True, timeout=3, check=False).stdout
            entries = parse_neighbor_table(output)
            if entries:
                return entries
        except (OSError, subprocess.TimeoutExpired):
            pass
    proc_arp = Path("/proc/net/arp")
    if family != socket.AF_INET6 and sys.platform.startswith("linux") and proc_arp.exists():
        try:
            for line in proc_arp.read_text(encoding="utf-8", errors="replace").splitlines()[1:]:
                columns = line.split()
                if len(columns) >= 4 and _valid_mac(columns[3]):
                    entries[columns[0]] = columns[3].upper()
            return entries
        except OSError:
            pass
    command = ["netsh", "interface", "ipv6", "show", "neighbors"] if family == socket.AF_INET6 else ["arp", "-a"]
    try:
        output = subprocess.run(command, capture_output=True, text=True, timeout=3, check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return entries
    return parse_neighbor_table(output)


def parse_neighbor_table(output: str) -> dict[str, str]:
    """Parse Windows ``arp -a`` or Linux ``ip neigh`` output into IP/MAC pairs."""
    entries: dict[str, str] = {}
    for line in output.splitlines():
        columns = line.split()
        if not columns:
            continue
        try:
            ip = str(ipaddress.ip_address(columns[0].strip("()")))
        except ValueError:
            continue
        if any(state in {"INCOMPLETE", "FAILED", "NOARP"} for state in (column.upper() for column in columns)):
            continue
        mac_match = re.search(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b", line)
        if mac_match:
            entries[ip] = mac_match.group().replace("-", ":").upper()
    return entries


def collect_devices(hosts: list[dict[str, Any]], names_path: str | Path = ".portwatch/device-names.json", oui_path: str | Path = OUI_FILE) -> list[dict[str, Any]]:
    """Enrich scanned hosts with cached MAC addresses, vendors, and custom names."""
    arp = read_arp_table()
    try:
        oui = json.loads(Path(oui_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        oui = {}
    try:
        names = json.loads(Path(names_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        names = {}
    devices = []
    for host in hosts:
        ip = host.get("ip", "")
        mac = arp.get(ip) or host.get("mac_address")
        prefix = mac.replace(":", "").upper()[:6] if mac else ""
        devices.append({"ip": ip, "mac": mac, "vendor": oui.get(prefix), "name": names.get(ip), "status": host.get("status", "scanned")})
    return devices


def name_device(ip: str, name: str, path: str | Path = ".portwatch/device-names.json") -> dict[str, str]:
    """Set a human-friendly label for an inventory address."""
    if not name.strip():
        raise ValueError("Device name cannot be empty.")
    file_path = Path(path)
    try:
        names = json.loads(file_path.read_text(encoding="utf-8")) if file_path.exists() else {}
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid device names JSON in {file_path}.") from exc
    names[ip] = name.strip()
    file_path.parent.mkdir(parents=True, exist_ok=True)
    file_path.write_text(json.dumps(names, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return names


def _valid_mac(value: str) -> bool:
    """Return whether a MAC address has six hexadecimal octets."""
    return bool(re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value))