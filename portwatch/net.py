"""Address-family-aware standard-library TCP socket helpers."""

from __future__ import annotations

import ipaddress
import socket


def create_connection(host: str, port: int, timeout: float) -> socket.socket:
    """Connect to a numeric address using its matching socket family."""
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return socket.create_connection((host, port), timeout=timeout)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sockaddr = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
        sock.connect(sockaddr)
        return sock
    except OSError:
        sock.close()
        raise


def address_family(host: str) -> int:
    """Return a numeric host's socket family, or AF_UNSPEC for a hostname."""
    try:
        return socket.AF_INET6 if ipaddress.ip_address(host.split("%", 1)[0]).version == 6 else socket.AF_INET
    except ValueError:
        return socket.AF_UNSPEC