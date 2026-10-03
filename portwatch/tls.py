"""TLS handshake and certificate inspection using Python's standard library."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
from .net import create_connection
import tempfile
import warnings
from pathlib import Path
from typing import Any


def inspect_tls(host: str, port: int, timeout: float) -> dict[str, Any]:
    """Connect with TLS and return negotiated parameters and decoded certificate data."""
    context = _client_context()
    with context.wrap_socket(_connect(host, port, timeout), server_hostname=host if not _is_ip(host) else None) as connection:
        cipher = connection.cipher()[0] if connection.cipher() else None
        result: dict[str, Any] = {
            "version": connection.version(),
            "cipher": cipher,
            "subject": None,
            "issuer": None,
            "expires": None,
            "expired": False,
            "self_signed": False,
            "public_key_algorithm": None,
            "public_key_bits": None,
            "legacy_versions": [],
            "weak_ciphers": [],
        }
        certificate = connection.getpeercert(binary_form=True)
        if certificate:
            decoded = _decode_certificate(certificate)
            if decoded:
                subject = decoded.get("subject", ())
                issuer = decoded.get("issuer", ())
                result["subject"] = _name(subject)
                result["issuer"] = _name(issuer)
                result["self_signed"] = bool(subject and issuer and subject == issuer)
                result["expires"] = decoded.get("notAfter")
                if result["expires"]:
                    expiry = dt.datetime.strptime(result["expires"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                    result["expired"] = expiry < dt.datetime.now(dt.timezone.utc)
            result["public_key_algorithm"], result["public_key_bits"] = _public_key_info(certificate)
    result["legacy_versions"] = _probe_legacy_versions(host, port, timeout)
    result["weak_ciphers"] = _probe_weak_ciphers(host, port, timeout)
    return result


def _client_context(
    minimum: ssl.TLSVersion | None = None,
    maximum: ssl.TLSVersion | None = None,
    ciphers: str | None = None,
) -> ssl.SSLContext:
    """Create a certificate-unverified client context for detection handshakes."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = minimum or ssl.TLSVersion.MINIMUM_SUPPORTED
            if maximum is not None:
                context.maximum_version = maximum
        if ciphers:
            context.set_ciphers(ciphers)
        elif minimum is not None:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (AttributeError, ssl.SSLError, ValueError):
        raise
    return context


def _probe_legacy_versions(host: str, port: int, timeout: float) -> list[str]:
    versions = []
    for version, label in ((ssl.TLSVersion.TLSv1, "TLSv1.0"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")):
        try:
            context = _client_context(version, version)
            with context.wrap_socket(_connect(host, port, timeout), server_hostname=host if not _is_ip(host) else None) as connection:
                if connection.version() in {"TLSv1", "TLSv1.0", "TLSv1.1"}:
                    versions.append(label)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return versions


def _probe_weak_ciphers(host: str, port: int, timeout: float) -> list[str]:
    found = []
    suites = (("RC4", "RC4"), ("3DES", "3DES"), ("NULL", "NULL"))
    for expression, marker in suites:
        try:
            context = _client_context(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2, f"{expression}:@SECLEVEL=0")
            with context.wrap_socket(_connect(host, port, timeout), server_hostname=host if not _is_ip(host) else None) as connection:
                cipher = connection.cipher()[0] if connection.cipher() else ""
                if marker in cipher.upper():
                    found.append(cipher)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return found


def _public_key_info(certificate: bytes) -> tuple[str | None, int | None]:
    """Read the certificate SubjectPublicKeyInfo algorithm and RSA modulus size."""
    try:
        tag, outer, _ = _der_element(certificate, 0)
        if tag != 0x30:
            return None, None
        outer_fields = _der_children(outer)
        tbs_tag, tbs, _ = outer_fields[0]
        if tbs_tag != 0x30:
            return None, None
        fields = _der_children(tbs)
        spki_index = 6 if fields and fields[0][0] == 0xA0 else 5
        spki_tag, spki, _ = fields[spki_index]
        if spki_tag != 0x30:
            return None, None
        algorithm_fields = _der_children(spki)
        algorithm_tag, algorithm_value, _ = algorithm_fields[0]
        bit_tag, bit_string, _ = algorithm_fields[1]
        if algorithm_tag != 0x30 or bit_tag != 0x03:
            return None, None
        oid_tag, oid, _ = _der_element(algorithm_value, 0)
        if oid_tag != 0x06:
            return None, None
        if oid not in {bytes.fromhex("2a864886f70d010101"), bytes.fromhex("2a864886f70d01010a")}:
            return None, None
        key_tag, key, _ = _der_element(bit_string[1:], 0)
        if key_tag != 0x30:
            return "RSA", None
        modulus_tag, modulus, _ = _der_element(key, 0)
        if modulus_tag != 0x02:
            return "RSA", None
        return "RSA", int.from_bytes(modulus.lstrip(b"\x00"), "big").bit_length()
    except (IndexError, TypeError, ValueError):
        return None, None


def _der_element(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one bounded DER element and return its tag, content, and end offset."""
    if offset + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    length = data[offset + 1]
    cursor = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or cursor + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[cursor:cursor + count], "big")
        cursor += count
    end = cursor + length
    if end > len(data):
        raise ValueError("truncated DER content")
    return tag, data[cursor:end], end


def _der_children(data: bytes) -> list[tuple[int, bytes, int]]:
    children = []
    cursor = 0
    while cursor < len(data):
        child = _der_element(data, cursor)
        children.append(child)
        cursor = child[2]
    return children


def _connect(host: str, port: int, timeout: float) -> socket.socket:
    """Create the raw socket used by the SSL wrapper."""
    return create_connection(host, port, timeout)


def _decode_certificate(certificate: bytes) -> dict[str, Any] | None:
    """Decode DER certificate fields through the CPython SSL certificate decoder."""
    try:
        from ssl import _ssl

        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", suffix=".pem", delete=False) as handle:
            path = Path(handle.name)
            handle.write(ssl.DER_cert_to_PEM_cert(certificate))
        try:
            return _ssl._test_decode_cert(str(path))
        finally:
            path.unlink(missing_ok=True)
    except (AttributeError, OSError, ValueError, ssl.SSLError):
        return None


def _name(parts: tuple[Any, ...]) -> str | None:
    """Flatten an SSL certificate name to a readable comma-separated string."""
    values = [f"{key}={value}" for group in parts for key, value in group]
    return ", ".join(values) if values else None


def _is_ip(host: str) -> bool:
    """Return whether the TLS host string is an IP literal."""
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False