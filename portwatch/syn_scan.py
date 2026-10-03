"""Optional, detection-only SYN probing with explicit raw-socket prerequisites."""

from __future__ import annotations

import ctypes
import ctypes.util
import importlib
import os
import platform
import random
import socket
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable


@dataclass(frozen=True)
class RawCapability:
    """Scapy/capture privilege readiness and a user-readable failure reason."""

    available: bool
    reason: str | None = None
    scapy: Any = None


def import_scapy() -> Any:
    """Import Scapy lazily so the core package remains standard-library-only."""
    return importlib.import_module("scapy.all")


def has_admin_privileges() -> bool:
    """Return whether this process has administrator/root privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def has_capture_backend(scapy: Any) -> bool:
    """Check for Npcap on Windows or libpcap on POSIX before raw probing."""
    if os.name == "nt":
        if ctypes.util.find_library("wpcap"):
            return True
        windir = os.environ.get("WINDIR", r"C:\Windows")
        return any(os.path.exists(os.path.join(windir, path)) for path in (
            r"System32\Npcap\wpcap.dll", r"System32\wpcap.dll", r"SysWOW64\Npcap\wpcap.dll",
        ))
    return bool(ctypes.util.find_library("pcap"))


def check_raw_capability() -> RawCapability:
    """Check optional Scapy, admin/root access, and packet-capture backend."""
    try:
        scapy = import_scapy()
    except (ImportError, OSError) as exc:
        return RawCapability(False, "Scapy is not installed. Fix: install PortWatch's raw extra with `python -m pip install 'portwatch[raw]'`.")
    problems = []
    if not has_admin_privileges():
        fix = "Open PowerShell as Administrator" if os.name == "nt" else "run PortWatch with sudo or grant CAP_NET_RAW"
        problems.append(f"SYN scanning needs administrator/root raw-socket privileges. Fix: {fix}, then retry.")
    if not has_capture_backend(scapy):
        if os.name == "nt":
            fix = "install Npcap from https://npcap.com and enable WinPcap API-compatible mode"
        elif sys.platform == "darwin":
            fix = "install libpcap with `brew install libpcap`"
        else:
            fix = "install libpcap (for example, `sudo apt install libpcap0.8 libpcap-dev`)"
        problems.append(f"SYN scanning needs Npcap/libpcap. Fix: {fix}, then retry.")
    if problems:
        return RawCapability(False, " ".join(problems), scapy)
    return RawCapability(True, None, scapy)


def scan_syn(
    host: str,
    port: int,
    timeout: float,
    retries: int = 0,
    delay: float = 0.0,
    jitter: float = 0.0,
    rate_wait: Callable[[], None] | None = None,
    scapy_module: Any = None,
) -> dict[str, Any]:
    """Send a real-source SYN, classify the reply, and RST any SYN-ACK response."""
    scapy = scapy_module or import_scapy()
    is_ipv6 = ":" in host
    network_layer = scapy.IPv6 if is_ipv6 else scapy.IP
    evidence = None
    last_result: dict[str, Any] = {"state": "filtered", "reason": "no response"}
    for attempt in range(retries + 1):
        if rate_wait:
            rate_wait()
        if delay or jitter:
            time.sleep(max(0.0, delay + random.uniform(-jitter, jitter)))
        request = network_layer(dst=host) / scapy.TCP(dport=port, flags="S")
        try:
            response = scapy.sr1(request, timeout=timeout, verbose=0)
        except OSError as exc:
            last_result = {"state": "filtered", "reason": f"raw probe failed: {exc}"}
            continue
        if response is None:
            last_result = {"state": "filtered", "reason": "no response"}
            continue
        tcp = _layer(response, scapy.TCP)
        if tcp is not None:
            flags = _flags(tcp.flags)
            if flags & 0x12 == 0x12:
                reset_attempted = True
                reset_sent = False
                reset_error = None
                try:
                    reset = network_layer(dst=host) / scapy.TCP(
                        sport=int(tcp.dport), dport=int(tcp.sport), flags="R", seq=int(tcp.ack),
                    )
                    # Source is intentionally omitted: Scapy routes from the real interface address.
                    scapy.send(reset, verbose=0)
                    reset_sent = True
                except Exception as exc:
                    reset_error = str(exc)
                evidence = _tcp_fingerprint(response, tcp, scapy, is_ipv6)
                result = {"state": "open", "method": "SYN", "os_evidence": evidence, "rst_attempted": reset_attempted, "rst_sent": reset_sent, "attempts": attempt + 1}
                if reset_error:
                    result["rst_error"] = reset_error
                return result
            if flags & 0x04:
                return {"state": "closed", "method": "SYN", "attempts": attempt + 1}
        if _is_icmp_unreachable(response, scapy):
            return {"state": "filtered", "method": "SYN", "reason": "ICMP unreachable", "attempts": attempt + 1}
        last_result = {"state": "filtered", "reason": "unrecognized response"}
    return {**last_result, "method": "SYN", "attempts": retries + 1}


def probe_icmp_ttl(host: str, timeout: float, scapy_module: Any = None) -> int | None:
    """Send one ICMP echo for an initial TTL/hop-limit observation."""
    scapy = scapy_module or import_scapy()
    is_ipv6 = ":" in host
    network_layer = scapy.IPv6 if is_ipv6 else scapy.IP
    echo_layer = getattr(scapy, "ICMPv6EchoRequest", None) if is_ipv6 else scapy.ICMP
    if echo_layer is None:
        return None
    try:
        response = scapy.sr1(network_layer(dst=host) / echo_layer(), timeout=timeout, verbose=0)
        if response is None:
            return None
        return int(getattr(_layer(response, network_layer), "hlim" if is_ipv6 else "ttl", 0)) or None
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _layer(packet: Any, layer_type: Any) -> Any:
    """Safely retrieve a Scapy layer from real or test-double packets."""
    try:
        if packet.haslayer(layer_type):
            return packet[layer_type]
    except (AttributeError, KeyError, TypeError):
        pass
    return None


def _flags(value: Any) -> int:
    """Normalize Scapy's flags object to its integer bit representation."""
    try:
        return int(value)
    except (TypeError, ValueError):
        text = str(value)
        return (0x02 if "S" in text else 0) | (0x10 if "A" in text else 0) | (0x04 if "R" in text else 0)


def _is_icmp_unreachable(packet: Any, scapy: Any) -> bool:
    """Recognize IPv4/IPv6 ICMP destination-unreachable responses."""
    icmp = getattr(scapy, "ICMP", None)
    if icmp is not None:
        layer = _layer(packet, icmp)
        if layer is not None and int(getattr(layer, "type", -1)) == 3:
            return True
    for name in ("ICMPv6DestUnreach",):
        layer_type = getattr(scapy, name, None)
        if layer_type is not None and _layer(packet, layer_type) is not None:
            return True
    return False


def _tcp_fingerprint(packet: Any, tcp: Any, scapy: Any, is_ipv6: bool) -> dict[str, Any]:
    """Extract only observable SYN-ACK TCP/IP signature fields."""
    ip_layer = _layer(packet, scapy.IPv6 if is_ipv6 else scapy.IP)
    options = list(getattr(tcp, "options", []) or [])
    mss = next((int(value) for name, value in options if str(name).upper() == "MSS" and isinstance(value, int)), None)
    option_names = {"WScale": "WS", "Window scale": "WS", "SAckOK": "SACK"}
    return {
        "ttl": int(getattr(ip_layer, "hlim" if is_ipv6 else "ttl", 0)) or None,
        "window": int(getattr(tcp, "window", 0)) or None,
        "options": [option_names.get(str(name), str(name)) for name, _value in options],
        "mss": mss,
        "df": bool(int(getattr(ip_layer, "flags", 0)) & 0x2) if not is_ipv6 else None,
    }