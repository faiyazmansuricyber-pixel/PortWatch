"""Fast TCP-based host discovery."""

from __future__ import annotations

import socket
import ipaddress
import json
import subprocess
import sys
from typing import Callable

from .net import create_connection

DISCOVERY_PORTS = (22, 80, 443, 445, 3389)


def host_is_up(host: str, timeout: float, limiter: Callable[[], None] | None = None) -> bool:
    """Probe common TCP ports; a refused connection still proves host reachability."""
    for port in DISCOVERY_PORTS:
        if limiter:
            limiter()
        try:
            with create_connection(host, port, timeout):
                return True
        except ConnectionRefusedError:
            return True
        except (TimeoutError, socket.timeout):
            continue
        except OSError:
            continue
    return False


def local_private_subnet() -> str:
    """Detect a local private IPv4 interface and its prefix, falling back to /24."""
    routed_address = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            routed_address = probe.getsockname()[0]
    except OSError:
        pass
    if sys.platform == "win32":
        command = f"$x=Get-NetIPAddress -AddressFamily IPv4 | Where-Object {{$_.IPAddress -eq '{routed_address}'}} | Select-Object IPAddress,PrefixLength; $x | ConvertTo-Json -Compress"
        try:
            result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, text=True, timeout=5, check=False)
            values = json.loads(result.stdout or "[]")
            if isinstance(values, dict):
                values = [values]
            for item in values:
                address = ipaddress.ip_address(item.get("IPAddress", "0.0.0.0"))
                if address.version == 4 and address.is_private and not address.is_loopback:
                    return str(ipaddress.ip_network(f"{address}/{int(item['PrefixLength'])}", strict=False))
        except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, json.JSONDecodeError):
            pass
    try:
        address = ipaddress.ip_address(routed_address)
        if address.version == 4 and address.is_private and not address.is_loopback:
            return str(ipaddress.ip_network(f"{address}/24", strict=False))
    except ValueError:
        pass
    raise OSError("Could not detect a private IPv4 interface. Connect to your home network, then retry 'portwatch home'.")