"""Safe protocol greeting and banner collection for open TCP ports."""

from __future__ import annotations

import socket
from typing import Any, Callable

from .tls import inspect_tls
from .signatures import load_signatures, match_signature, signature_probe
from .net import create_connection

TLS_PORTS = {443, 465, 636, 853, 989, 990, 992, 993, 995, 2376, 4443, 5061, 5986, 6443, 8443}
SERVICE_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 69: "TFTP",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 123: "NTP", 135: "MS RPC",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 445: "SMB",
    443: "HTTPS", 514: "Syslog", 515: "LPD", 548: "AFP", 631: "IPP",
    873: "rsync", 993: "IMAPS", 995: "POP3S", 1433: "Microsoft SQL Server",
    1521: "Oracle", 2049: "NFS", 2375: "Docker API", 2376: "Docker API TLS",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana",
    5900: "VNC", 5984: "CouchDB", 5985: "WinRM", 5986: "WinRM TLS",
    6379: "Redis", 8000: "HTTP", 8080: "HTTP", 8443: "HTTPS", 8888: "HTTP",
    9000: "HTTP", 9090: "HTTP", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB",
}


def detect_service(host: str, port: int, timeout: float, limiter: Callable[[], None] | None = None) -> dict[str, Any]:
    """Collect one bounded banner and identify likely service/version information."""
    signatures = load_signatures()
    service = SERVICE_PORTS.get(port, "Unknown")
    tls_info = None
    banner = ""
    response_bytes = b""
    if port in TLS_PORTS:
        try:
            if limiter:
                limiter()
            tls_info = inspect_tls(host, port, timeout)
            service = SERVICE_PORTS.get(port, "TLS service")
            banner = f"{tls_info.get('version') or 'TLS'} {tls_info.get('cipher') or ''}".strip()
        except (OSError, ssl_error()):
            tls_info = None
    try:
        if limiter:
            limiter()
        with create_connection(host, port, timeout) as connection:
            connection.settimeout(min(timeout, 0.45))
            initial = _receive(connection, 2048)
            probe = signature_probe(port, signatures) or _probe(port)
            if probe:
                try:
                    connection.sendall(probe)
                    initial += _receive(connection, 4096)
                except OSError:
                    pass
            if initial:
                response_bytes = initial
                banner = _clean(initial)[:1024] or banner
    except OSError:
        pass
    banner = banner.strip()
    inferred = _service_from_banner(banner)
    if inferred:
        service = inferred
    signature_input = _clean(response_bytes) if response_bytes else banner
    signature = match_signature(signature_input, port, signatures)
    version = _version(signature_input)
    if signature:
        service = signature["service"]
        version = signature.get("version") or version
    if response_bytes.startswith(b"HTTP/"):
        banner = format_http_banner(response_bytes)
    return {
        "service": service,
        "banner": banner,
        "version": version,
        "tls": tls_info,
    }


def format_http_banner(response: bytes) -> str:
    """Summarize an HTTP response status and useful identifying headers."""
    import re

    lines = response.decode("iso-8859-1", errors="replace").splitlines()
    status = re.match(r"HTTP/\S+\s+(\d{3})", lines[0]) if lines else None
    if not status:
        return _clean(response)[:1024]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator and name.casefold() in {"server", "location"}:
            headers[name.casefold()] = " ".join(value.split())
    parts = [f"HTTP {status.group(1)}"]
    if headers.get("server"):
        parts.append(f"Server: {headers['server']}")
    if headers.get("location"):
        parts.append(f"Location: {headers['location']}")
    return " | ".join(parts)


def ssl_error() -> type[BaseException]:
    """Return SSL error type without exposing ssl details on non-TLS code paths."""
    import ssl

    return ssl.SSLError


def _receive(connection: socket.socket, limit: int) -> bytes:
    """Read at most limit bytes while treating a quiet service as an empty banner."""
    try:
        return connection.recv(limit)
    except (TimeoutError, socket.timeout, OSError):
        return b""


def _probe(port: int) -> bytes:
    """Build conservative, single-request protocol probes without authentication."""
    if port in {80, 8000, 8008, 8080, 8081, 8088, 8090, 8181, 8888, 9000, 9090}:
        return b"HEAD / HTTP/1.0\r\nHost: portwatch\r\nConnection: close\r\n\r\n"
    if port in {443, 8443}:
        return b""
    if port == 25 or port == 587:
        return b"EHLO portwatch.local\r\n"
    if port == 21:
        return b"SYST\r\n"
    if port == 22 or port == 23:
        return b""
    return b""


def _clean(data: bytes) -> str:
    """Decode a bounded service response for safe terminal and JSON display."""
    return " ".join(data.decode("utf-8", errors="replace").replace("\x00", " ").split())


def _service_from_banner(banner: str) -> str | None:
    """Prefer recognizable protocol names found in a service greeting."""
    lowered = banner.lower()
    for marker, name in (("ssh-", "SSH"), ("220 ", "FTP/SMTP"), ("smtp", "SMTP"),
                         ("http/", "HTTP"), ("apache", "HTTP"), ("nginx", "HTTP"),
                         ("mysql", "MySQL"), ("postgresql", "PostgreSQL"), ("redis", "Redis")):
        if marker in lowered:
            return name
    return None


def _version(banner: str) -> str | None:
    """Extract a likely version token from the collected response text."""
    import re

    match = re.search(r"(?:OpenSSH|Apache|nginx|vsFTPd|ProFTPD|PostgreSQL|MySQL|Redis)[ /-]?([\w.+-]*\d[\w.+-]*)", banner, re.I)
    return match.group(1) if match else None