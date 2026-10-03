"""Tests for the PortWatch 2.3 checks and evidence pipeline."""

import json

import pytest

from portwatch.checks import apply_checks, load_checks, run_checks
from portwatch.checks.cleartext_protocol import run as cleartext_check
from portwatch.checks.login_page import run as login_check
from portwatch.checks.weak_tls import run as weak_tls_check
from portwatch.http_checks import inspect_login_page, parse_login_page
from portwatch.default_creds import load_default_credentials, run_default_credential_tests
from portwatch import cli
from portwatch.cve_hints import POSSIBLE_MATCH_WORDING, load_cve_hints, match_cve_hints
from portwatch.risk import assess_host
from portwatch.report import render_json, write_html
from portwatch.scanner import scan_targets
from portwatch import tls as tls_module
from portwatch.tls import _public_key_info


def test_check_loader_discovers_bundled_and_user_checks(tmp_path) -> None:
    custom = tmp_path / "custom_check.py"
    custom.write_text(
        "def run(host_result):\n"
        "    return []\n",
        encoding="utf-8",
    )
    loaded = load_checks(tmp_path)
    names = {name for name, _check in loaded}
    assert {"login_page", "weak_tls", "cleartext_protocol", "custom_check"} <= names
    assert all(callable(check) for _name, check in loaded)


def test_check_loader_validates_finding_schema(tmp_path) -> None:
    (tmp_path / "bad_check.py").write_text("def run(host_result):\n    return [{}]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required fields"):
        run_checks({"ports": []}, tmp_path)


def test_login_page_parser_extracts_form_title_and_brand_model() -> None:
    body = """<html><head><title>Router Portal</title></head><body>
    <p>Model: AX-100</p><form method="post" action="http://192.0.2.1/session">
    <input type="text" name="login"><input type="password" name="secret">
    </form></body></html>"""
    result = parse_login_page(body, "http://192.0.2.1:80/")
    assert result["title"] == "Router Portal"
    assert result["brand_model"] == "AX-100"
    assert "Model: AX-100" in result["visible_text"]
    assert result["login_form"]["username_field"] == "login"
    assert result["login_form"]["password_field"] == "secret"
    assert result["login_form"]["action"] == "http://192.0.2.1/session"
    assert result["login_form"]["same_origin"] is True
    assert parse_login_page("<form><input type=password name=p></form>", "http://host/") is None


def test_login_page_inspection_follows_bounded_same_origin_redirects(monkeypatch) -> None:
    class FakeResponse:
        def __init__(self, status, headers, body):
            self.status = status
            self.headers = headers
            self.body = body

        def getheader(self, name, default=""):
            return self.headers.get(name, default)

        def read(self, limit):
            return self.body[:limit]

    responses = [
        FakeResponse(302, {"Location": "/admin/login.asp"}, b""),
        FakeResponse(200, {"Content-Type": "text/html"}, b"<title>Admin</title><form method=post><input type=text name=user><input type=password name=pass></form>"),
    ]
    requests = []
    rate_waits = []

    class FakeConnection:
        def __init__(self, host, port, timeout):
            pass

        def request(self, method, path, headers):
            requests.append((method, path, headers["Host"]))

        def getresponse(self):
            return responses.pop(0)

        def close(self):
            pass

    monkeypatch.setattr("portwatch.http_checks.WEB_PORTS", {8080})
    monkeypatch.setattr("portwatch.http_checks.http.client.HTTPConnection", FakeConnection)
    result = inspect_login_page("192.0.2.30", 8080, limiter=lambda: rate_waits.append(True))
    assert result["title"] == "Admin"
    assert result["login_form"]["same_origin"] is True
    assert requests == [("GET", "/", "192.0.2.30:8080"), ("GET", "/admin/login.asp", "192.0.2.30:8080")]
    assert len(rate_waits) == 2


def test_login_page_check_flags_only_open_login_forms() -> None:
    host = {"ports": [
        {"port": 80, "state": "open", "login_page": {"title": "Router", "brand_model": "AX-100", "login_form": {"method": "POST"}}},
        {"port": 8080, "state": "closed", "login_page": {"login_form": {}}},
    ]}
    findings = login_check(host)
    assert len(findings) == 1
    assert findings[0]["rule"] == "admin_login_page"
    assert findings[0]["reason"] == "Admin login page exposed, verify this is intended to be reachable and that the firmware is current."
    assert findings[0]["evidence"]["title"] == "Router"
    assert findings[0]["evidence"]["brand_model"] == "AX-100"


def test_weak_tls_check_emits_separate_cvss_style_findings() -> None:
    host = {"ports": [{
        "port": 443, "state": "open", "tls": {
            "expired": True, "self_signed": True, "public_key_algorithm": "RSA",
            "public_key_bits": 1024, "legacy_versions": ["TLSv1.1"], "weak_ciphers": ["3DES"],
        },
    }]}
    findings = weak_tls_check(host)
    assert {item["rule"] for item in findings} == {
        "tls_expired_certificate", "tls_self_signed", "tls_short_rsa_key",
        "tls_legacy_protocol", "tls_weak_cipher",
    }
    assert next(item for item in findings if item["rule"] == "tls_legacy_protocol")["severity"] == "Medium"
    assert all(0.0 <= item["cvss"] <= 10.0 for item in findings)


def test_cleartext_check_unifies_supported_protocols() -> None:
    snmpv2_response = bytes.fromhex("301102010104067075626c6963a00402020000").hex()
    host = {"ports": [
        {"port": 21, "protocol": "tcp", "state": "open"},
        {"port": 110, "protocol": "tcp", "state": "open"},
        {"port": 161, "protocol": "udp", "state": "open", "banner": snmpv2_response},
        {"port": 445, "protocol": "tcp", "state": "open", "smb_version": "SMBv1"},
        {"port": 995, "protocol": "tcp", "state": "open"},
    ]}
    findings = cleartext_check(host)
    assert len(findings) == 4
    assert {item["rule"] for item in findings} == {"cleartext-credentials"}
    assert {item["severity"] for item in findings} == {"High"}


def test_ftp_and_telnet_use_one_cleartext_rule_after_plugin_merge() -> None:
    host = assess_host({"ip": "192.0.2.7", "ports": [{"port": 21, "state": "open", "service": "FTP"}]})
    apply_checks(host)
    findings = [item for item in host["findings"] if item["port"] == 21]
    assert len(findings) == 1
    assert findings[0]["rule"] == "cleartext-credentials"
    assert findings[0]["severity"] == "High"
    assert findings[0]["reason"] == "Cleartext credentials may be exposed via FTP on tcp/21."
    smb = assess_host({"ip": "192.0.2.8", "ports": [{"port": 445, "state": "open", "service": "SMB", "smbv1_enabled": True}]})
    apply_checks(smb)
    smb_findings = [item for item in smb["findings"] if item["port"] == 445]
    assert len(smb_findings) == 1
    assert smb_findings[0]["rule"] == "cleartext-credentials"


def test_tls_der_parser_extracts_rsa_key_size() -> None:
    def der(tag, content):
        length = len(content)
        encoded_length = bytes([length]) if length < 128 else bytes([0x81, length])
        return bytes([tag]) + encoded_length + content

    rsa_oid = der(0x06, bytes.fromhex("2a864886f70d010101"))
    algorithm = der(0x30, rsa_oid + der(0x05, b""))
    modulus = b"\x00\x80" + bytes(127)
    rsa_key = der(0x30, der(0x02, modulus) + der(0x02, b"\x01\x00\x01"))
    spki = der(0x30, algorithm + der(0x03, b"\x00" + rsa_key))
    tbs = der(0x30, der(0xA0, der(0x02, b"\x02")) + der(0x02, b"\x01") + der(0x30, b"") + der(0x30, b"") + der(0x30, b"") + der(0x30, b"") + spki)
    certificate = der(0x30, tbs + der(0x30, rsa_oid) + der(0x03, b"\x00"))
    assert _public_key_info(certificate) == ("RSA", 1024)


def test_tls_inspection_parses_certificate_and_mocked_compatibility_results(monkeypatch) -> None:
    subject = ((('commonName', 'router.local'),),)

    class FakeConnection:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def version(self):
            return "TLSv1.2"

        def cipher(self):
            return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

        def getpeercert(self, binary_form=False):
            return b"mock-certificate"

    class FakeContext:
        def wrap_socket(self, _socket, server_hostname=None):
            return FakeConnection()

    monkeypatch.setattr(tls_module, "_client_context", lambda: FakeContext())
    monkeypatch.setattr(tls_module, "_connect", lambda host, port, timeout: object())
    monkeypatch.setattr(tls_module, "_decode_certificate", lambda _certificate: {
        "subject": subject, "issuer": subject, "notAfter": "Jan 01 00:00:00 2000 GMT",
    })
    monkeypatch.setattr(tls_module, "_public_key_info", lambda _certificate: ("RSA", 1024))
    monkeypatch.setattr(tls_module, "_probe_legacy_versions", lambda host, port, timeout: ["TLSv1.1"])
    monkeypatch.setattr(tls_module, "_probe_weak_ciphers", lambda host, port, timeout: ["3DES"])
    result = tls_module.inspect_tls("router.local", 443, 0.1)
    assert result["expired"] is True
    assert result["self_signed"] is True
    assert result["public_key_algorithm"] == "RSA" and result["public_key_bits"] == 1024
    assert result["legacy_versions"] == ["TLSv1.1"]
    assert result["weak_ciphers"] == ["3DES"]
    findings = weak_tls_check({"ports": [{"port": 443, "state": "open", "tls": result}]})
    assert len(findings) == 5


def test_cve_hint_catalog_matches_literal_strings_and_ignores_nonmatches() -> None:
    catalog = load_cve_hints()
    assert len(catalog) >= 25
    matches = match_cve_hints({"state": "open", "service": "HTTP", "banner": "Apache/2.4.49"})
    assert matches[0]["cve_id"] == "CVE-2021-41773"
    assert matches[0]["message"] == POSSIBLE_MATCH_WORDING
    assert matches[0]["url"] == "https://www.cve.org/CVERecord?id=CVE-2021-41773"
    assert match_cve_hints({"state": "open", "service": "HTTP", "banner": "Apache/2.4.58"}) == []
    assert match_cve_hints({"state": "closed", "service": "HTTP", "banner": "Apache/2.4.49"}) == []


def test_cve_hints_appear_in_scan_text_html_and_json(tmp_path, capsys) -> None:
    hints = match_cve_hints({"state": "open", "service": "FTP", "banner": "vsFTPd 2.3.4"})
    scan = {"hosts": [{"ip": "192.0.2.10", "status": "scanned", "ports": [{
        "port": 21, "state": "open", "service": "FTP", "cve_hints": hints,
    }], "findings": [], "risk_level": "Info", "risk_score": 0}], "metadata": {}}
    json_result = json.loads(render_json(scan))
    assert json_result["hosts"][0]["ports"][0]["cve_hints"][0]["cve_id"] == "CVE-2011-2523"
    html_result = write_html(scan, tmp_path / "report.html").read_text(encoding="utf-8")
    assert "possible match based on version string, not confirmed" in html_result
    assert "https://www.cve.org/CVERecord?id=CVE-2011-2523" in html_result
    cli._print_scan(scan, color=False, verbose=False)
    assert "possible match based on version string, not confirmed" in capsys.readouterr().out


def test_scan_targets_runs_bundled_checks_on_host_result(monkeypatch) -> None:
    monkeypatch.setattr("portwatch.scanner._scan_port", lambda host, port, *args: {
        "port": port, "state": "open", "service": "HTTP",
        "login_page": {"title": "Admin", "brand_model": "Model R", "login_form": {"method": "POST"}},
    })
    hosts, interrupted = scan_targets(
        [{"target": "192.0.2.1", "ip": "192.0.2.1"}], [80],
        discovery=False, threads=1,
    )
    assert not interrupted
    assert any(item["rule"] == "admin_login_page" for item in hosts[0]["findings"])
    assert hosts[0]["risk_score"] >= 4


def test_apply_checks_runs_user_check_and_updates_risk(tmp_path) -> None:
    custom = tmp_path / "lab_check.py"
    custom.write_text(
        "def run(host_result):\n"
        "    return [{'severity': 'Low', 'reason': 'lab finding', 'recommendation': 'review',\n"
        "            'what_it_is': 'test', 'why_it_matters': 'test', 'how_to_fix': 'test',\n"
        "            'port': None, 'rule': 'lab_check'}]\n",
        encoding="utf-8",
    )
    host = apply_checks({"ports": [], "findings": [], "risk_score": 0, "risk_level": "Info"}, tmp_path)
    assert host["findings"][0]["rule"] == "lab_check"
    assert host["risk_level"] == "Low"
    assert host["risk_score"] == 1


def test_default_credential_catalog_is_small_and_curated() -> None:
    credentials = load_default_credentials()
    assert 15 <= len(credentials) <= 20
    assert {("admin", "admin"), ("admin", "password"), ("admin", "")} <= {
        (item["username"], item["password"]) for item in credentials
    }


def test_default_credential_flow_is_permission_gated(tmp_path) -> None:
    with pytest.raises(PermissionError, match="--i-have-permission"):
        run_default_credential_tests([], tmp_path / "attempts.jsonl", permission_confirmed=False)
    assert not (tmp_path / "attempts.jsonl").exists()


def test_default_credential_flow_is_mocked_capped_rate_limited_and_redacted(tmp_path) -> None:
    credentials = load_default_credentials()
    host = {"ip": "192.0.2.5", "ports": [{
        "port": 8080, "state": "open", "login_page": {"scheme": "http", "login_form": {
            "method": "POST", "same_origin": True, "action": "http://192.0.2.5:8080/login",
            "username_field": "user", "password_field": "pass",
        }},
    }]}
    now = [0.0]
    slept = []
    observed_times = []
    calls = []

    def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    def attempt(target, port, form, username, password, timeout):
        calls.append((target, port, username, password))
        observed_times.append(now[0])
        return False

    log_path = tmp_path / "attempts.jsonl"
    run_default_credential_tests(
        [host], log_path, permission_confirmed=True,
        attempt_fn=attempt, clock=lambda: now[0], sleep=sleep,
    )
    entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == len(entries) == 5
    assert len(slept) == 4 and all(seconds >= 1.0 for seconds in slept)
    assert all(second - first >= 1.0 for first, second in zip(observed_times, observed_times[1:]))
    assert all(entry["username_masked"] == entry["password_masked"] == "********" and entry["timestamp"] and "username" not in entry and "password" not in entry for entry in entries)
    assert host["default_credential_test"] == {"result": "failure", "attempts": 5}


def test_default_credential_flow_stops_on_success(tmp_path) -> None:
    host = {"ip": "192.0.2.6", "ports": [{
        "port": 80, "state": "open", "login_page": {"login_form": {
            "method": "POST", "same_origin": True,
        }},
    }]}
    calls = []
    run_default_credential_tests(
        [host], tmp_path / "attempts.jsonl", permission_confirmed=True,
        attempt_fn=lambda *args: calls.append(args) is None,
        clock=lambda: 10.0, sleep=lambda _seconds: None,
    )
    assert len(calls) == 1
    assert host["default_credential_test"] == {"result": "success", "attempts": 1}


def test_cli_requires_permission_and_documents_credential_safety() -> None:
    with pytest.raises(cli.InputError, match="--i-have-permission"):
        cli._run_scan_command(type("Args", (), {"try_default_creds": True, "i_have_permission": False})(), False)
    scan_help = " ".join(cli._subparser_map(cli.build_parser()).choices["scan"].format_help().split())
    assert "--try-default-creds" in scan_help
    assert "--i-have-permission" in scan_help
    assert "at most 5" in scan_help and "at least 1 second" in scan_help and "usernames/passwords masked" in scan_help