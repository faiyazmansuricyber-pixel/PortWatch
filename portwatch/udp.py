"""Conservative, single-request UDP checks with explicit ambiguous-state reporting."""

from __future__ import annotations

import socket
import ipaddress
import errno
import time
import struct
from typing import Any, Callable

UDP_PORTS = {53, 67, 69, 123, 137, 161, 1900, 5353, 623}
UDP_NAMES = {53: "DNS", 67: "DHCP", 69: "TFTP", 123: "NTP", 137: "NetBIOS Name Service", 161: "SNMP", 1900: "SSDP", 5353: "mDNS", 623: "IPMI RMCP"}


def scan_udp(host: str, port: int, timeout: float = 1.0, retries: int = 1, delay: float = 0.0, rate_wait: Callable[[], None] | None = None) -> dict[str, Any]:
    """Send a bounded protocol query and classify replies, ICMP refusal, or silence."""
    if port not in UDP_PORTS:
        raise ValueError(f"UDP port {port} is unsupported; supported ports are {', '.join(map(str, sorted(UDP_PORTS)))}.")
    if retries < 0 or retries > 5:
        raise ValueError("UDP retries must be between 0 and 5.")
    payload = _probe(port)
    response = b""
    state = "open|filtered"
    family = socket.AF_INET6 if ipaddress.ip_address(host.split("%", 1)[0]).version == 6 else socket.AF_INET
    address = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
    attempts = 0
    for attempt in range(retries + 1):
        if rate_wait:
            rate_wait()
        attempts += 1
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.connect(address)
                if port == 67:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.send(payload)
                response = sock.recv(2048)
                state = "open"
                break
        except (socket.timeout, TimeoutError):
            state = "open|filtered"
        except OSError as exc:
            if _is_port_unreachable(exc):
                state = "closed"
                break
            state = "open|filtered"
        if attempt < retries and delay:
            time.sleep(delay)
    return {"port": port, "protocol": "udp", "state": state, "service": UDP_NAMES[port], "banner": response[:512].hex() if response else "", "attempts": attempts, "limitation": "UDP silence cannot distinguish open from filtered; ICMP filtering may hide closed ports."}


def _is_port_unreachable(exc: OSError) -> bool:
    """Recognize common connected-UDP ICMP destination/port unreachable errors."""
    return isinstance(exc, ConnectionRefusedError) or getattr(exc, "winerror", None) in {10054, 10061} or getattr(exc, "errno", None) == errno.ECONNREFUSED


def _probe(port: int) -> bytes:
    """Construct a single safe query without authentication or file retrieval."""
    if port == 53:
        return bytes.fromhex("123401000001000000000000") + b"\x07example\x03com\x00\x00\x01\x00\x01"
    if port == 123:
        return b"\x1b" + bytes(47)
    if port == 161:
        # Minimal SNMPv1 GetRequest with an empty community and sysDescr OID.
        return bytes.fromhex("301b0201000400a0140201000201000201003009300706052b060102010500")
    if port == 5353:
        name = b"\x05_local\x04_http\x04_tcp\x05local\x00"
        return b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + name + b"\x00\x0c\x00\x01"
    if port == 1900:
        return b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
    if port == 137:
        # NBNS node-status query for the wildcard name; it requests metadata only.
        encoded_name = b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        return b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20" + encoded_name + b"\x00\x00\x21\x00\x01"
    if port == 623:
        return bytes.fromhex("0600ff06000011060000000000000000")
    if port == 67:
        # BOOTP DHCPINFORM (message type 8), which requests configuration but no lease.
        bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, 0x50575432, 0, 0, b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 16, b"\0" * 64, b"\0" * 128)
        return bootp + b"\x63\x82\x53\x63\x35\x01\x08\xff"
    return b""  # An empty datagram avoids requesting a potentially sensitive TFTP file.