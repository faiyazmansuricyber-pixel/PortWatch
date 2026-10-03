"""Nmap XML import/export for scan snapshot interoperability."""

from __future__ import annotations

import datetime as dt
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from . import __version__


def export_nmap_xml(scan: dict[str, Any]) -> str:
    """Serialize PortWatch host/port observations as a compact Nmap XML document."""
    method = scan.get("metadata", {}).get("method", "TCP connect")
    root = ET.Element("nmaprun", {"scanner": "portwatch", "args": f"PortWatch {__version__} method={method}", "start": str(int(dt.datetime.now().timestamp())), "version": __version__, "xmloutputversion": "1.05"})
    for host in scan.get("hosts", []):
        host_node = ET.SubElement(root, "host")
        status = host.get("status", "scanned")
        ET.SubElement(host_node, "status", {"state": "up" if status != "unreachable" else "down", "reason": "user-set"})
        ET.SubElement(host_node, "address", {"addr": host.get("ip", ""), "addrtype": "ipv6" if ":" in host.get("ip", "") else "ipv4"})
        fingerprint = host.get("os_fingerprint") or {}
        if fingerprint.get("guesses"):
            os_node = ET.SubElement(host_node, "os", {"method": str(fingerprint.get("method", "heuristic"))})
            for guess in fingerprint["guesses"][:3]:
                name = str(guess.get("name", "Unknown OS"))
                accuracy = str(max(0, min(95, int(guess.get("confidence", 0)))))
                match = ET.SubElement(os_node, "osmatch", {"name": name, "accuracy": accuracy, "method": str(fingerprint.get("method", "heuristic"))})
                ET.SubElement(match, "osclass", {"type": "general purpose", "vendor": str(guess.get("family", "unknown")), "osfamily": str(guess.get("family", "unknown")), "accuracy": accuracy})
        ports_node = ET.SubElement(host_node, "ports")
        for result in host.get("ports", []):
            protocol = result.get("protocol", "tcp")
            port_node = ET.SubElement(ports_node, "port", {"protocol": protocol, "portid": str(result.get("port", ""))})
            state = result.get("state", "unknown")
            state = "open|filtered" if state == "open|filtered" else state
            ET.SubElement(port_node, "state", {"state": state})
            service = result.get("service")
            if service:
                attrs = {"name": str(service).lower().replace(" ", "-")}
                if result.get("version"):
                    attrs["version"] = str(result["version"])
                ET.SubElement(port_node, "service", attrs)
        ET.SubElement(host_node, "hostnames")
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True)


def write_nmap_xml(scan: dict[str, Any], output: str | Path) -> Path:
    """Write a Nmap-compatible XML snapshot to a file."""
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(export_nmap_xml(scan), encoding="utf-8")
    return path


def import_nmap_xml(source: str | Path) -> dict[str, Any]:
    """Import a Nmap XML file into the PortWatch snapshot shape."""
    path = Path(source)
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ValueError(f"Cannot import Nmap XML {path}: {exc}") from exc
    hosts = []
    for host_node in root.findall("host"):
        address_node = host_node.find("address")
        if address_node is None or not address_node.get("addr"):
            continue
        state_node = host_node.find("status")
        host = {"ip": address_node.get("addr"), "target": address_node.get("addr"), "status": "unreachable" if state_node is not None and state_node.get("state") == "down" else "scanned", "ports": [], "findings": [], "risk_score": 0, "risk_level": "Info"}
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            service_node = port_node.find("service")
            host["ports"].append({
                "port": int(port_node.get("portid", "0")),
                "protocol": port_node.get("protocol", "tcp"),
                "state": state_node.get("state", "unknown") if state_node is not None else "unknown",
                "service": service_node.get("name") if service_node is not None else None,
                "version": service_node.get("version") if service_node is not None else None,
                "banner": "", "tls": None,
            })
        hosts.append(host)
    return {"id": f"nmap:{path.name}", "targets": [item["ip"] for item in hosts], "hosts": hosts, "source": "nmap-xml"}