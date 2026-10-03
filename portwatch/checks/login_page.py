"""Identify HTML login forms without submitting credentials."""

from __future__ import annotations

from typing import Any

from portwatch.checks import Finding, make_finding


def run(host_result: dict[str, Any]) -> list[Finding]:
    findings = []
    for port_result in host_result.get("ports", []):
        page = port_result.get("login_page") or {}
        form = page.get("login_form")
        if port_result.get("state") != "open" or not form:
            continue
        title = page.get("title") or "untitled page"
        brand_model = page.get("brand_model") or "not identified"
        port = int(port_result["port"])
        findings.append(make_finding(
            "Medium",
            "Admin login page exposed, verify this is intended to be reachable and that the firmware is current.",
            "Restrict management access to a trusted network and keep the device firmware current.",
            "An HTML form contains both a password field and a username/text field.",
            "An exposed management login page increases the reachable administrative surface.",
            "Limit access to the management interface and follow the device vendor's supported update guidance.",
            port,
            "admin_login_page",
            evidence={"title": title, "brand_model": brand_model, "visible_text": page.get("visible_text", "")},
        ))
    return findings