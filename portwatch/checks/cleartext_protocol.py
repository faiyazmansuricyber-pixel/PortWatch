"""Unify cleartext credential and legacy-protocol observations."""

from __future__ import annotations

from typing import Any

from portwatch.checks import Finding, make_finding

_CLEAR_TCP = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP"}


def _snmp_version(response_hex: str) -> int | None:
    try:
        packet = bytes.fromhex(response_hex)
        if len(packet) >= 5 and packet[0] == 0x30 and packet[2:4] == b"\x02\x01":
            return packet[4]
    except ValueError:
        pass
    return None


def run(host_result: dict[str, Any]) -> list[Finding]:
    findings = []
    for result in host_result.get("ports", []):
        if result.get("state") != "open":
            continue
        protocol = result.get("protocol", "tcp")
        port = int(result["port"])
        service = _CLEAR_TCP.get(port) if protocol == "tcp" else None
        if protocol == "udp" and port == 161 and _snmp_version(str(result.get("banner") or "")) in {0, 1}:
            service = "SNMPv1/v2c"
        if protocol == "tcp" and port in {139, 445}:
            dialect = str(result.get("smb_version") or result.get("smb_dialect") or "").casefold()
            if result.get("smbv1_enabled") is True or dialect in {"smbv1", "smb 1", "smb 1.0", "nt lm 0.12", "0x00000000"}:
                service = "SMBv1"
        if not service:
            continue
        findings.append(make_finding(
            "High",
            f"Cleartext credentials may be exposed via {service} on {protocol}/{port}.",
            "Disable the cleartext service or replace it with a modern encrypted alternative.",
            f"{service} can transmit credentials without modern transport encryption.",
            "Credentials sent over an unencrypted protocol may be read by an observer on the network path.",
            "Disable the service where possible; otherwise isolate it and use an encrypted replacement.",
            port,
            "cleartext-credentials",
            evidence={"protocol": protocol, "service": service},
        ))
    return findings