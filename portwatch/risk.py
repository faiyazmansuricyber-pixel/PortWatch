"""Exposure risk rules and per-host score calculation."""

from __future__ import annotations

from typing import Any

SEVERITY_POINTS = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1, "Info": 0}
RULES: dict[int, tuple[str, str, str]] = {
    21: ("High", "FTP may expose credentials and data without encryption.", "Replace FTP with SFTP or FTPS and restrict access."),
    23: ("High", "Telnet transmits credentials and sessions in cleartext.", "Disable Telnet and use SSH."),
    69: ("High", "TFTP is reachable without a connection-oriented authentication layer.", "Disable TFTP when unnecessary and restrict any required service to a trusted segment."),
    139: ("Medium", "NetBIOS session service is reachable.", "Disable NetBIOS where unnecessary and filter this port."),
    445: ("Medium", "SMB is exposed; verify SMBv1 is off.", "Restrict SMB to trusted devices and confirm legacy SMBv1 is disabled."),
    1433: ("High", "Microsoft SQL Server is exposed to the scanned network.", "Restrict database access to application hosts and require encrypted authentication."),
    1521: ("High", "Oracle database listener is exposed.", "Restrict the listener to trusted application networks."),
    2049: ("High", "NFS service is exposed (commonly UDP or TCP).", "Restrict exports and firewall NFS to trusted clients."),
    2375: ("Critical", "Unauthenticated Docker API is commonly exposed on this port.", "Disable the plain-text API or bind it to a protected Unix socket."),
    3306: ("High", "MySQL database is exposed.", "Restrict database access to trusted application hosts."),
    3389: ("High", "Remote Desktop is reachable and is a frequent attack surface.", "Require VPN or gateway access, MFA, and network-level authentication."),
    5432: ("High", "PostgreSQL database is exposed.", "Restrict database access and enforce strong authentication and TLS."),
    5900: ("High", "VNC remote control is reachable and may lack strong transport security.", "Disable VNC or restrict it behind VPN and strong authentication."),
    6379: ("Critical", "Redis is exposed; an unauthenticated configuration can enable data access or host compromise.", "Bind Redis to trusted interfaces and enable ACL authentication."),
    9200: ("High", "Elasticsearch HTTP API is exposed.", "Enable authentication and restrict access with firewall rules."),
    27017: ("Critical", "MongoDB is exposed to the scanned network.", "Enable authentication and bind MongoDB only to trusted interfaces."),
    161: ("Medium", "SNMP may expose device configuration and management details.", "Disable SNMPv1/v2c where possible; otherwise use SNMPv3 and restrict management access."),
}
WEB_ADMIN_PORTS = {80, 443, 8000, 8080, 8081, 8443, 8888, 9000, 9090}
SERVICE_EXPLANATIONS: dict[int, tuple[str, str, str]] = {
    21: ("FTP transfers files, often without transport encryption.", "Login credentials and file contents may be read or modified in transit.", "Replace FTP with SFTP or FTPS and limit access to trusted clients."),
    23: ("Telnet provides a remote text terminal over an unencrypted connection.", "Credentials and commands can be observed by anyone able to monitor the network path.", "Disable Telnet and use SSH with key-based authentication."),
    69: ("TFTP is a simple file transfer service with no built-in user authentication.", "An exposed listener can reveal or accept files depending on its server configuration.", "Disable TFTP unless required; isolate it and restrict allowed files and clients."),
    139: ("NetBIOS session service supports legacy Windows file and printer sharing.", "It increases the reachable legacy network surface and can reveal host or share details.", "Disable NetBIOS where it is not needed and filter this port at network boundaries."),
    445: ("SMB is the Windows file-sharing and remote administration protocol.", "A reachable SMB service increases file-sharing exposure; this port alone does not prove SMBv1 is enabled.", "Allow SMB only from trusted local systems and verify SMBv1 is disabled."),
    1433: ("Microsoft SQL Server accepts database connections on this listener.", "Network exposure can make sensitive database services reachable beyond their intended application tier.", "Restrict connections to approved application hosts and require strong authentication."),
    1521: ("Oracle TNS listener routes client connections to Oracle database services.", "Unneeded reachability can expose database metadata and an administrative service surface.", "Bind and firewall the listener to approved application networks."),
    2049: ("NFS shares files between Unix-like systems.", "Weak export restrictions can expose files to unintended network clients.", "Limit exports by host and restrict NFS traffic to trusted interfaces."),
    2375: ("The Docker API controls a container engine over plain HTTP.", "An unauthenticated reachable API can grant control over containers and potentially the host.", "Disable the unauthenticated TCP API; use a protected Unix socket or authenticated TLS endpoint."),
    3306: ("MySQL accepts remote database connections.", "Direct access increases the chance of data exposure if network controls or credentials are weak.", "Permit connections only from required application hosts and enforce strong credentials."),
    3389: ("Remote Desktop Protocol provides interactive Windows access.", "A reachable login surface is a common path for unauthorized access attempts.", "Place RDP behind a VPN or gateway and require MFA and network-level authentication."),
    5432: ("PostgreSQL accepts client connections to a database cluster.", "Unnecessary reachability can expose application and user data to other network segments.", "Restrict client networks and require strong authentication with TLS where appropriate."),
    5900: ("VNC provides remote graphical control of a desktop.", "Some VNC deployments have weak authentication or limited transport protection.", "Disable it when unused or restrict it behind a VPN with strong authentication."),
    6379: ("Redis is an in-memory data store and message service.", "An exposed instance may reveal or permit changes to application data and runtime state.", "Bind Redis to trusted interfaces, configure ACLs, and firewall client access."),
    9200: ("Elasticsearch exposes an HTTP API for search and cluster operations.", "An accessible API can disclose indexed data or allow unwanted cluster changes.", "Enable authentication and restrict access to approved application networks."),
    27017: ("MongoDB accepts client connections to a document database.", "An exposed database can disclose or alter application records if access controls are insufficient.", "Enable authentication and bind/firewall MongoDB to trusted application hosts."),
    161: ("SNMP is a network-management protocol used to query device information.", "Management responses can disclose configuration and infrastructure details.", "Prefer SNMPv3, disable unused agents, and limit access to management systems."),
}
SUPPLEMENTAL_EXPLANATIONS: dict[str, tuple[str, str, str]] = {
    "admin_panel": ("This looks like a web-based management interface.", "Management pages have elevated impact if reachable by untrusted users.", "Require strong authentication and restrict the interface to a trusted management network."),
    "old_tls": ("The endpoint negotiated an obsolete TLS or SSL protocol version.", "Legacy protocols lack protections expected by current clients and may have known weaknesses.", "Disable SSL and TLS 1.0/1.1; allow TLS 1.2 or newer."),
    "expired_certificate": ("The TLS certificate is past its validity date.", "Clients cannot reliably validate the service identity and users may learn to bypass warnings.", "Renew and deploy a current certificate with the correct hostname."),
    "http_security_headers": ("The HTTP response is missing browser-facing security directives.", "Without these defenses, browsers have fewer protections against framing, MIME confusion, and script injection.", "Configure the listed response headers for the application; apply HSTS only on HTTPS."),
    "http_version_leakage": ("The response includes server or framework implementation details.", "Precise product versions can help prioritize attacks against outdated software.", "Remove version numbers from Server and X-Powered-By response headers."),
    "http_https_redirect": ("The HTTP endpoint did not redirect the request to an HTTPS URL.", "Visitors may continue using an unencrypted connection and expose session data in transit.", "Redirect HTTP requests to HTTPS and enable HSTS on the HTTPS endpoint."),
}


def assess_host(host: dict[str, Any]) -> dict[str, Any]:
    """Attach risk findings and a bounded 0-100 score to a host scan record."""
    findings: list[dict[str, Any]] = []
    for result in host.get("ports", []):
        if result.get("state") != "open":
            continue
        port = int(result["port"])
        rule = RULES.get(port)
        if rule:
            severity, reason, recommendation = rule
            legacy_smb = port == 445 and _smbv1_detected(result)
            what, why, how = SERVICE_EXPLANATIONS[port]
            if port in {21, 23} or legacy_smb:
                service = "SMBv1" if legacy_smb else _service_name(port)
                reason = f"Cleartext credentials may be exposed via {service} on tcp/{port}."
                recommendation = "Disable the cleartext service or replace it with a modern encrypted alternative."
                if legacy_smb:
                    what = "SMBv1 is an obsolete dialect of the Windows file-sharing protocol."
                    why = "Legacy SMB may expose credentials and file-sharing traffic to network observers."
                    how = "Disable SMBv1 and restrict SMB to trusted local networks."
                findings.append(_finding("High", reason, recommendation, port, "cleartext-credentials", what, why, how))
            else:
                findings.append(_finding(severity, reason, recommendation, port, "service_exposure", what, why, how))
        if port in WEB_ADMIN_PORTS and _looks_like_admin(result):
            what, why, how = SUPPLEMENTAL_EXPLANATIONS["admin_panel"]
            findings.append(_finding(
                "Medium", "An administrative web interface may be exposed.",
                "Require authentication and restrict the management interface to trusted networks.",
                port, "admin_panel", what, why, how,
            ))
        tls = result.get("tls") or {}
        version = str(tls.get("version") or "")
        if version in {"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2"}:
            what, why, how = SUPPLEMENTAL_EXPLANATIONS["old_tls"]
            findings.append(_finding("High", f"The negotiated protocol is {version}.", "Disable legacy TLS/SSL and allow TLS 1.2 or newer.", port, "old_tls", what, why, how))
        if tls.get("expired"):
            what, why, how = SUPPLEMENTAL_EXPLANATIONS["expired_certificate"]
            findings.append(_finding("High", "Certificate validity has ended.", "Renew and deploy a valid certificate.", port, "expired_certificate", what, why, how))
        http = result.get("http_checks") or {}
        missing_headers = sorted(set(header.lower() for header in http.get("missing_security_headers", [])))
        if missing_headers:
            what, why, how = SUPPLEMENTAL_EXPLANATIONS["http_security_headers"]
            header_list = ", ".join(missing_headers)
            findings.append(_finding("Low", f"Missing HTTP headers: {header_list}.", f"Browser protections are reduced when these headers are absent: {header_list}.", port, "http_security_header", what, why, f"Configure {header_list}; apply HSTS only on HTTPS."))
        if http.get("server_version_leakage"):
            what, why, how = SUPPLEMENTAL_EXPLANATIONS["http_version_leakage"]
            findings.append(_finding("Info", "HTTP implementation details are visible in response headers.", "Disable or minimize Server and X-Powered-By version headers.", port, "http_version_leakage", what, why, how))
        if port == 80 and http.get("status") and not http.get("redirects_to_https"):
            what, why, how = SUPPLEMENTAL_EXPLANATIONS["http_https_redirect"]
            findings.append(_finding("Low", "The plain-HTTP endpoint did not return an HTTPS redirect.", "Redirect web traffic to HTTPS and enable HSTS on the HTTPS endpoint.", port, "http_https_redirect", what, why, how))
    findings = _deduplicate_findings(findings)
    score = min(100, sum(SEVERITY_POINTS[item["severity"]] for item in findings))
    host["findings"] = findings
    host["risk_score"] = score
    host["risk_level"] = risk_level(findings)
    return host


def risk_level(findings: list[dict[str, Any]]) -> str:
    """Return the most severe finding level, or Info when no rules match."""
    order = ("Critical", "High", "Medium", "Low", "Info")
    present = {item["severity"] for item in findings}
    return next((severity for severity in order if severity in present), "Info")


def severity_for_port(port: int) -> str:
    """Return the configured severity for a newly exposed service port."""
    return RULES.get(port, ("Info", "", ""))[0]


def _smbv1_detected(result: dict[str, Any]) -> bool:
    """Require a structured negotiated SMBv1 signal before raising SMB risk."""
    if result.get("smbv1_enabled") is True:
        return True
    version = str(result.get("smb_version") or result.get("smb_dialect") or "").casefold()
    return version in {"smbv1", "smb 1", "smb 1.0", "nt lm 0.12", "0x00000000"}


def _deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep one finding per host-port-rule and merge any repeated header names."""
    unique: dict[tuple[int, str], dict[str, Any]] = {}
    for finding in findings:
        key = (int(finding["port"]), str(finding["rule"]))
        if key not in unique:
            unique[key] = finding
            continue
        existing = unique[key]
        if finding["rule"] == "http_security_header":
            headers = set()
            for text in (existing["reason"], finding["reason"]):
                headers.update(text.removeprefix("Missing HTTP headers: ").rstrip(".").split(", "))
            header_list = ", ".join(sorted(headers))
            existing["reason"] = f"Missing HTTP headers: {header_list}."
            existing["recommendation"] = existing["how_to_fix"] = f"Configure {header_list}; apply HSTS only on HTTPS."
    return list(unique.values())


def explain_rules(query: str | int | None = None) -> list[dict[str, Any]]:
    """Return plain-English purpose, impact, and fix guidance for risk rules."""
    entries = []
    for port, (severity, reason, recommendation) in RULES.items():
        service = _service_name(port)
        query_text = str(query).casefold() if query is not None else ""
        if query is not None and query_text != str(port) and query_text not in service.casefold():
            continue
        what, why, how = SERVICE_EXPLANATIONS[port]
        entries.append({"port": port, "service": service, "severity": severity, "what_it_is": what, "why_it_matters": why, "how_to_fix": how})
    supplemental = [
        {"port": None, "service": "Old TLS", "severity": "High", "what_it_is": "An obsolete TLS or SSL protocol version.", "why_it_matters": "Older protocol versions have known weaknesses and reduced protection.", "how_to_fix": "Disable SSL and TLS 1.0/1.1; permit TLS 1.2 or newer."},
        {"port": None, "service": "Expired certificate", "severity": "High", "what_it_is": "A TLS certificate past its validity date.", "why_it_matters": "Clients may reject the service identity or users may learn to ignore certificate warnings.", "how_to_fix": "Renew and deploy a valid certificate."},
        {"port": None, "service": "Administrative web panel", "severity": "Medium", "what_it_is": "A web-based management or administration interface.", "why_it_matters": "A reachable management surface increases the impact of weak access controls.", "how_to_fix": "Require strong authentication and restrict access to trusted management networks."},
        {"port": None, "service": "HTTP security headers", "severity": "Low", "what_it_is": "Browser security response headers that reduce common web risks.", "why_it_matters": "Missing headers can weaken protections against framing, content sniffing, or script injection.", "how_to_fix": "Review and configure Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, and HSTS on HTTPS."},
        {"port": None, "service": "HTTP version disclosure", "severity": "Info", "what_it_is": "Server/framework version details in HTTP response headers.", "why_it_matters": "Detailed banners can help attackers identify software and versions.", "how_to_fix": "Remove or minimize Server and X-Powered-By version headers."},
        {"port": 80, "service": "HTTP to HTTPS redirect", "severity": "Low", "what_it_is": "A redirect from clear-text HTTP to HTTPS.", "why_it_matters": "Without a redirect, browser requests can remain unencrypted.", "how_to_fix": "Redirect HTTP requests to HTTPS and configure HSTS on HTTPS."},
    ]
    if query is None:
        entries.extend(supplemental)
    else:
        query_text = str(query).casefold()
        entries.extend(item for item in supplemental if query_text == str(item.get("port")).casefold() or query_text in item["service"].casefold())
        if query_text in {"http", "https", "80", "443", "8000", "8008", "8080", "8081", "8088", "8090", "8181", "8443", "8888", "9000", "9001", "9090"}:
            entries.extend(item for item in supplemental if item["service"] in {"HTTP security headers", "HTTP version disclosure"} and item not in entries)
    if query is not None and not entries:
        return [{"port": None, "service": str(query), "severity": "Info", "what_it_is": "A network port or service identifier.", "why_it_matters": "PortWatch has no dedicated risk rule for this value.", "how_to_fix": "Review the service owner and restrict access to the systems that need it."}]
    return entries


def _service_name(port: int) -> str:
    """Provide concise display names for every risk rule."""
    return {21: "FTP", 23: "Telnet", 69: "TFTP", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 2375: "Docker API", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB", 161: "SNMP"}.get(port, f"Service on port {port}")


def _looks_like_admin(result: dict[str, Any]) -> bool:
    """Identify common admin-panel markers without attempting authentication."""
    text = f"{result.get('banner', '')} {result.get('service', '')}".lower()
    return any(marker in text for marker in ("admin", "dashboard", "management", "phpmyadmin", "kibana", "grafana", "tomcat"))


def _finding(severity: str, reason: str, recommendation: str, port: int, rule: str, what: str, why: str, how: str) -> dict[str, Any]:
    """Build a finding with separate concise summary and explanatory fields."""
    return {"severity": severity, "reason": reason, "recommendation": recommendation, "what_it_is": what, "why_it_matters": why, "how_to_fix": how, "port": port, "rule": rule}