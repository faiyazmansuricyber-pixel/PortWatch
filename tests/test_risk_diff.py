"""Risk rule and snapshot comparison tests."""

from portwatch.diff import compare_scans
from portwatch.risk import assess_host, explain_rules, severity_for_port


def test_risk_rules_score_dangerous_exposures() -> None:
    host = {"ip": "127.0.0.1", "ports": [
        {"port": 2375, "state": "open", "banner": "", "service": "Docker API"},
        {"port": 8080, "state": "open", "banner": "HTTP/1.1 200 OK admin dashboard", "service": "HTTP"},
    ]}
    assessed = assess_host(host)
    assert assessed["risk_level"] == "Critical"
    assert assessed["risk_score"] > 0
    assert any(item["rule"] == "admin_panel" for item in assessed["findings"])
    assert severity_for_port(445) == "Medium"


def test_smb_is_medium_unless_a_structured_smbv1_signal_exists() -> None:
    regular = assess_host({"ip": "10.0.0.1", "ports": [{"port": 445, "state": "open", "banner": "SMBv1 appears in untrusted text", "service": "SMB"}]})
    assert regular["findings"][0]["severity"] == "Medium"
    assert regular["risk_score"] == 4
    legacy = assess_host({"ip": "10.0.0.2", "ports": [{"port": 445, "state": "open", "smbv1_enabled": True, "service": "SMB"}]})
    assert legacy["findings"][0]["severity"] == "High"
    assert legacy["risk_score"] == 7


def test_http_headers_are_grouped_and_duplicate_findings_removed() -> None:
    host = {"ip": "10.0.0.1", "ports": [
        {"port": 80, "state": "open", "http_checks": {"missing_security_headers": ["x-frame-options", "content-security-policy"], "server_version_leakage": True}},
        {"port": 80, "state": "open", "http_checks": {"missing_security_headers": ["x-frame-options"], "server_version_leakage": True}},
    ]}
    assessed = assess_host(host)
    header_findings = [item for item in assessed["findings"] if item["rule"] == "http_security_header"]
    assert len(header_findings) == 1
    assert "content-security-policy, x-frame-options" in header_findings[0]["reason"]
    assert sum(item["rule"] == "http_version_leakage" for item in assessed["findings"]) == 1
    assert assessed["risk_score"] == 1


def test_explanation_fields_are_distinct_and_specific() -> None:
    host = assess_host({"ip": "10.0.0.1", "ports": [{"port": 23, "state": "open"}]})
    finding = host["findings"][0]
    fields = [finding["what_it_is"], finding["why_it_matters"], finding["how_to_fix"]]
    assert len(set(fields)) == 3
    assert "remote text terminal" in finding["what_it_is"]
    assert finding["reason"] not in fields


def test_diff_compares_ipv6_hosts_and_ports() -> None:
    before = {"hosts": [{"ip": "::1", "ports": [{"port": 8080, "protocol": "tcp", "state": "closed"}]}]}
    after = {"hosts": [{"ip": "::1", "ports": [{"port": 8080, "protocol": "tcp", "state": "open", "service": "HTTP", "banner": "", "version": None}]}]}
    change = compare_scans(before, after)["changes"][0]
    assert change["ip"] == "::1"
    assert change["type"] == "opened_port"


def test_diff_reports_open_close_banner_and_new_host_changes() -> None:
    before = {"id": "old", "hosts": [{"ip": "10.0.0.1", "ports": [
        {"port": 22, "state": "open", "banner": "SSH old", "version": "old", "service": "SSH"},
        {"port": 80, "state": "open", "banner": "HTTP", "version": None, "service": "HTTP"},
        {"port": 443, "state": "closed", "banner": "", "version": None, "service": None},
    ]}]}
    after = {"id": "new", "hosts": [
        {"ip": "10.0.0.1", "ports": [
            {"port": 22, "state": "open", "banner": "SSH new", "version": "new", "service": "SSH"},
            {"port": 80, "state": "closed", "banner": "", "version": None, "service": None},
            {"port": 443, "state": "open", "banner": "TLS", "version": None, "service": "HTTPS"},
        ]},
        {"ip": "10.0.0.2", "ports": []},
    ]}
    diff = compare_scans(before, after)
    kinds = [item["type"] for item in diff["changes"]]
    assert "new_host" in kinds
    assert "opened_port" in kinds
    assert "closed_port" in kinds
    assert "changed_service" in kinds


def test_diff_keeps_same_numeric_tcp_and_udp_ports_distinct() -> None:
    before = {"hosts": [{"ip": "10.0.0.1", "ports": [{"port": 53, "protocol": "tcp", "state": "open", "banner": "dns", "service": "DNS"}]}]}
    after = {"hosts": [{"ip": "10.0.0.1", "ports": [
        {"port": 53, "protocol": "tcp", "state": "open", "banner": "dns", "service": "DNS"},
        {"port": 53, "protocol": "udp", "state": "open|filtered", "banner": "", "service": "DNS"},
    ]}]}
    assert compare_scans(before, after)["changes"] == []


def test_explanations_cover_each_service_and_secondary_rule() -> None:
    explanations = explain_rules()
    services = {item["service"] for item in explanations}
    assert {"Telnet", "TFTP", "SMB", "Docker API", "Expired certificate", "HTTP security headers"} <= services
    assert all(item["what_it_is"] and item["why_it_matters"] and item["how_to_fix"] for item in explanations)
    assert explain_rules("445")[0]["service"] == "SMB"
    assert any(item["service"] == "HTTP security headers" for item in explain_rules("HTTP"))
    assert any(item["service"] == "Old TLS" for item in explain_rules("TLS"))
    assert all(len({item["what_it_is"], item["why_it_matters"], item["how_to_fix"]}) == 3 for item in explanations)