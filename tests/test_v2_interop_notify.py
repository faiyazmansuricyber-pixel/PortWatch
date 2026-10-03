"""Tests for Nmap XML interoperability and notification payload contracts."""

import json
from io import BytesIO

from portwatch.dashboard import render_dashboard
from portwatch.nmap_interop import export_nmap_xml, import_nmap_xml
from portwatch.notifications import notification_payload, send_notification
from portwatch.report import write_html


def test_nmap_xml_export_import_roundtrip(tmp_path) -> None:
    scan = {"hosts": [{"ip": "192.168.1.5", "ports": [{"port": 443, "protocol": "tcp", "state": "open", "service": "HTTPS", "version": "TLSv1.3"}]}]}
    xml_path = tmp_path / "scan.xml"
    xml_path.write_text(export_nmap_xml(scan), encoding="utf-8")
    imported = import_nmap_xml(xml_path)
    result = imported["hosts"][0]["ports"][0]
    assert result["port"] == 443
    assert result["state"] == "open"
    assert result["service"] == "https"
    assert result["version"] == "TLSv1.3"


def test_notification_payload_shapes_for_each_provider() -> None:
    changes = {"changes": [{"severity": "High", "message": "Port 445 opened"}]}
    settings = {"discord": "https://discord.invalid", "slack": "https://slack.invalid", "webhook": "https://hook.invalid", "telegram_bot_token": "abc", "telegram_chat_id": "42"}
    assert "content" in notification_payload("discord", changes, settings)[1]
    assert "text" in notification_payload("slack", changes, settings)[1]
    assert notification_payload("webhook", changes, settings)[1] == changes
    endpoint, payload, _ = notification_payload("telegram", changes, settings)
    assert endpoint.endswith("/sendMessage") and payload["chat_id"] == "42"


def test_notification_network_payload_is_mockable(monkeypatch) -> None:
    captured = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

    def fake_open(request, timeout):
        captured["body"] = json.loads(request.data)
        captured["url"] = request.full_url
        return Response()

    monkeypatch.setattr("urllib.request.urlopen", fake_open)
    changes = {"changes": [{"severity": "Info", "message": "Device found"}]}
    assert send_notification("webhook", changes, {"webhook": "https://test.invalid"}) is True
    assert captured["body"] == changes


def test_dashboard_is_self_contained_and_escapes_device_names() -> None:
    page = render_dashboard({"history": [], "devices": [{"ip": "127.0.0.1", "name": "<script>"}], "trends": {}, "recent_changes": []})
    assert "color-scheme:dark" in page
    assert "&lt;script&gt;" in page
    assert '"name": "\\u003cscript\\u003e"' in page


def test_ipv6_address_renders_in_html_report_and_dashboard(tmp_path) -> None:
    scan = {"id": "ipv6-scan", "hosts": [{"ip": "2001:db8::1", "status": "scanned", "ports": [], "findings": [], "risk_level": "Info", "risk_score": 0}]}
    report = write_html(scan, tmp_path / "ipv6.html").read_text(encoding="utf-8")
    dashboard = render_dashboard({"history": [], "trends": {"2001:db8::1": [{"scan": "ipv6-scan", "open_ports": 0, "risk_score": 0}]}, "devices": [{"ip": "2001:db8::1"}], "recent_changes": []})
    assert "2001:db8::1" in report
    assert "2001:db8::1" in dashboard


def test_os_method_and_confidence_appear_in_reports_dashboard_and_nmap_xml(tmp_path) -> None:
    scan = {"metadata": {"method": "SYN"}, "hosts": [{
        "ip": "192.168.1.1", "status": "scanned", "scan_method": "SYN", "ports": [],
        "findings": [], "risk_level": "Info", "risk_score": 0,
        "os_fingerprint": {"method": "SYN/IP fingerprint (heuristic)", "status": "likely", "confidence": 82, "guesses": [{"name": "Router OS", "family": "Home router", "confidence": 82}]},
    }]}
    report = write_html(scan, tmp_path / "os.html").read_text(encoding="utf-8")
    dashboard = render_dashboard({"history": [], "trends": {}, "devices": [{"ip": "192.168.1.1", "scan_method": "SYN", "os_fingerprint": scan["hosts"][0]["os_fingerprint"]}], "recent_changes": []})
    root = __import__("xml.etree.ElementTree", fromlist=["ElementTree"]).fromstring(export_nmap_xml(scan))
    osmatch = root.find("./host/os/osmatch")
    assert "SYN" in report and "Router OS" in report and "82%" in report
    assert "SYN" in dashboard and "Router OS" in dashboard and "82%" in dashboard
    assert osmatch is not None and osmatch.get("accuracy") == "82" and osmatch.get("method")
    assert "method=SYN" in root.get("args", "")