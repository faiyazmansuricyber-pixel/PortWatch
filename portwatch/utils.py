"""Input parsing, target expansion, authorization, and terminal helpers."""

from __future__ import annotations

import ipaddress
import socket
import sys
from pathlib import Path
from typing import Iterable

# Common TCP ports in frequency order. TOP_100 is deliberately a curated list rather
# than a claim of an externally measured ranking.
TOP_100 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 100, 106, 110,
    111, 113, 119, 135, 139, 143, 144, 179, 199, 200, 443, 444, 445, 465,
    513, 514, 515, 520, 554, 587, 593, 623, 636, 646, 873, 993, 995, 1025,
    1026, 1027, 1028, 1029, 1110, 1433, 1434, 1521, 1720, 1723, 1755, 1900,
    2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3690, 4444, 4848,
    5000, 5432, 5631, 5900, 5901, 5985, 5986, 6000, 6379, 7001, 8000, 8008,
    8080, 8081, 8443, 8888, 9000, 9001, 9042, 9090, 9200, 9300, 10000,
    11211, 27017, 50000, 50070, 61616,
]
# The preset covers the conventional low ports plus frequent high-numbered services.
TOP_1000 = sorted(set(range(1, 1001)) | set(TOP_100) | {
    1024, 1080, 1099, 1194, 1337, 1414, 1433, 1521, 1604, 1723, 1883,
    2000, 2049, 2181, 2375, 2376, 2483, 2484, 2567, 2601, 3000, 3128,
    3268, 3269, 3306, 3389, 3690, 4443, 5000, 5001, 5007, 5060, 5061,
    5222, 5269, 5357, 5432, 5555, 5601, 5672, 5800, 5900, 5984, 5985,
    5986, 6001, 6379, 6443, 6667, 7000, 7001, 7070, 7443, 7777, 8000,
    8008, 8080, 8081, 8088, 8090, 8181, 8443, 8888, 9000, 9001, 9042,
    9090, 9200, 9300, 9418, 9999, 10000, 11211, 27017, 28017, 50000,
    50070, 61616,
})


class InputError(ValueError):
    """Raised when a target or port specification is invalid."""


def parse_ports(specification: str) -> list[int]:
    """Parse comma-separated ports, ranges, and built-in top-port presets."""
    value = specification.strip().lower()
    if value == "top100":
        return sorted(set(TOP_100))
    if value == "top1000":
        return sorted(set(TOP_1000))
    if value == "all":
        return list(range(1, 65536))
    ports: set[int] = set()
    if not value:
        raise InputError("Port list cannot be empty.")
    for item in value.split(","):
        item = item.strip()
        try:
            if "-" in item:
                start_text, end_text = item.split("-", maxsplit=1)
                start, end = int(start_text), int(end_text)
                if start > end:
                    raise InputError(f"Port range '{item}' is reversed.")
                selected = range(start, end + 1)
            else:
                selected = (int(item),)
        except ValueError as exc:
            if isinstance(exc, InputError):
                raise
            raise InputError(f"Invalid port item '{item}'. Use numbers, ranges, or top100/top1000/all.") from exc
        for port in selected:
            if not 1 <= port <= 65535:
                raise InputError(f"Port {port} is outside the valid range 1-65535.")
            ports.add(port)
    return sorted(ports)


def read_target_specs(targets: Iterable[str], targets_file: str | None = None) -> list[str]:
    """Combine positional target values with non-empty lines from a target file."""
    specs = [target.strip() for target in targets if target.strip()]
    if targets_file:
        try:
            lines = Path(targets_file).read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise InputError(f"Cannot read targets file '{targets_file}': {exc}") from exc
        specs.extend(line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#"))
    if not specs:
        raise InputError("Provide at least one target or use --targets-file.")
    return specs


def expand_target(specification: str, family: int = socket.AF_UNSPEC) -> list[str]:
    """Expand an IP, hostname, CIDR, or inclusive address range safely."""
    value = specification.strip()
    if not value:
        raise InputError("Target cannot be empty.")
    try:
        address = ipaddress.ip_address(value)
        if family == socket.AF_INET and address.version != 4 or family == socket.AF_INET6 and address.version != 6:
            raise InputError(f"Target '{value}' does not match the requested address family.")
        return [str(address)]
    except InputError:
        raise
    except ValueError:
        pass
    try:
        network = ipaddress.ip_network(value, strict=False)
        if family == socket.AF_INET and network.version != 4 or family == socket.AF_INET6 and network.version != 6:
            raise InputError(f"Target network '{value}' does not match the requested address family.")
        host_count = network.num_addresses
        if isinstance(network, ipaddress.IPv4Network) and network.prefixlen <= 30:
            host_count -= 2
        if host_count > 65536:
            raise InputError(f"Target network '{value}' expands to more than 65,536 addresses.")
        hosts = list(network.hosts())
        return [str(address) for address in hosts]
    except InputError:
        raise
    except ValueError:
        pass
    if ":" in value and "-" in value:
        start_text, end_text = value.rsplit("-", maxsplit=1)
        try:
            start = ipaddress.IPv6Address(start_text)
            end = ipaddress.IPv6Address(end_text)
            if family == socket.AF_INET:
                raise InputError("IPv6 range does not match the requested IPv4 family.")
            if int(end) < int(start):
                raise InputError(f"IPv6 range '{value}' is reversed.")
            if int(end) - int(start) >= 65536:
                raise InputError(f"IPv6 range '{value}' contains more than 65,536 addresses.")
            return [str(ipaddress.IPv6Address(number)) for number in range(int(start), int(end) + 1)]
        except InputError:
            raise
        except ValueError as exc:
            raise InputError(f"Invalid IPv6 range '{value}'. Use START-END with IPv6 literals.") from exc
    if "-" in value and value.count(".") >= 3:
        start_text, end_text = value.rsplit("-", maxsplit=1)
        try:
            start = ipaddress.IPv4Address(start_text)
            if "." in end_text:
                end = ipaddress.IPv4Address(end_text)
            else:
                octets = str(start).split(".")
                octets[-1] = str(int(end_text))
                end = ipaddress.IPv4Address(".".join(octets))
            start_num, end_num = int(start), int(end)
            if end_num < start_num:
                raise InputError(f"IP range '{value}' is reversed.")
            if end_num - start_num >= 65536:
                raise InputError(f"IP range '{value}' contains more than 65,536 addresses.")
            return [str(ipaddress.IPv4Address(number)) for number in range(start_num, end_num + 1)]
        except (ValueError, IndexError) as exc:
            if isinstance(exc, InputError):
                raise
            raise InputError(f"Invalid IP range '{value}'.") from exc
    if any(character.isspace() for character in value) or len(value) > 253:
        raise InputError(f"Invalid target '{value}'.")
    try:
        addresses = sorted({entry[4][0] for entry in socket.getaddrinfo(value, None, family=family, type=socket.SOCK_STREAM)})
    except socket.gaierror as exc:
        raise InputError(f"Cannot resolve target '{value}': {exc}") from exc
    if not addresses:
        raise InputError(f"Target '{value}' did not resolve to an IP address.")
    if len(addresses) > 65536:
        raise InputError(f"Hostname '{value}' resolved to more than 65,536 addresses.")
    return addresses


def resolve_targets(specifications: Iterable[str], family: int = socket.AF_UNSPEC) -> list[dict[str, str]]:
    """Resolve and deduplicate targets while retaining the supplied target label."""
    result: list[dict[str, str]] = []
    seen: set[str] = set()
    for specification in specifications:
        for address in expand_target(specification, family=family):
            if address not in seen:
                result.append({"target": specification, "ip": address})
                seen.add(address)
    return result


def require_authorization(targets: Iterable[dict[str, str]], permission: bool) -> None:
    """Reject public addresses unless the operator explicitly confirms permission."""
    public = [item["ip"] for item in targets if not _is_private_scope(item["ip"])]
    if public and not permission:
        sample = ", ".join(public[:5])
        suffix = " ..." if len(public) > 5 else ""
        raise InputError(
            f"Public target(s) require explicit authorization: {sample}{suffix}. "
            "Only scan systems you own or are authorized to assess; add --i-have-permission to confirm."
        )


def _is_private_scope(value: str) -> bool:
    """Treat only private, loopback, and link-local IP space as implicit local scope."""
    address = ipaddress.ip_address(value)
    return address.is_private or address.is_loopback or address.is_link_local


def colorize(text: str, color: str, enabled: bool = True) -> str:
    """Wrap terminal text in ANSI color codes when color output is enabled."""
    codes = {"red": "31", "green": "32", "yellow": "33", "cyan": "36", "bold": "1"}
    if not enabled or color not in codes:
        return text
    return f"\033[{codes[color]}m{text}\033[0m"


def color_enabled(no_color: bool) -> bool:
    """Return whether the current terminal supports opted-in colored output."""
    return not no_color and sys.stdout.isatty() and "NO_COLOR" not in __import__("os").environ