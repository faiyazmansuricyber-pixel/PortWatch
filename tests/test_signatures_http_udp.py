"""Tests for external service signatures, HTTP checks, and UDP probe results."""

import json
import socket
import threading

from portwatch.http_checks import inspect_http
from portwatch.signatures import load_signatures, match_signature, signature_probe
from portwatch.scanner import scan_targets
from portwatch.udp import UDP_PORTS, _probe, scan_udp


def test_bundled_signatures_and_user_signature(tmp_path) -> None:
    bundled = load_signatures()
    assert len(bundled) >= 40
    package_catalog = load_signatures(__import__("portwatch.signatures", fromlist=["DEFAULT_SIGNATURES"]).DEFAULT_SIGNATURES)
    assert len(package_catalog) >= 40
    assert match_signature("SSH-2.0-OpenSSH_9.7", 22, bundled)["version"] == "OpenSSH_9.7"
    custom = tmp_path / "signatures.json"
    custom.write_text(json.dumps({"signatures": [{"name": "Lab", "port": 4567, "probe": "PING\r\n", "regex": "PONG/([0-9.]+)", "service": "Lab service", "version_group": 1}]}), encoding="utf-8")
    entries = load_signatures(custom)
    assert match_signature("PONG/2.3", 4567, entries)["version"] == "2.3"
    assert signature_probe(4567, entries) == b"PING\r\n"
    assert signature_probe(4567, [{"port": 4567, "probe": "hex:00ff", "service": "Binary"}]) == b"\x00\xff"


def test_http_head_reports_missing_headers_and_version_leakage(monkeypatch) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]
    monkeypatch.setattr("portwatch.http_checks.WEB_PORTS", {port})

    def serve() -> None:
        connection, _ = listener.accept()
        with connection:
            connection.recv(2048)
            connection.sendall(b"HTTP/1.1 200 OK\r\nServer: Demo/1.0\r\nX-Powered-By: Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = inspect_http("127.0.0.1", port, 1.0)
    thread.join(timeout=1)
    assert result["status"] == 200
    assert "content-security-policy" in result["missing_security_headers"]
    assert "strict-transport-security" not in result["missing_security_headers"]
    assert result["server_version_leakage"] is True


def test_udp_probe_silence_is_not_called_closed(monkeypatch) -> None:
    class QuietSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def settimeout(self, timeout):
            pass

        def connect(self, address):
            pass

        def send(self, payload):
            self.payload = payload

        def recv(self, size):
            raise socket.timeout()

    monkeypatch.setattr("socket.socket", lambda *args: QuietSocket())
    result = scan_udp("127.0.0.1", 123, 0.01)
    assert result["state"] == "open|filtered"
    assert result["protocol"] == "udp"
    assert result["attempts"] == 2


def test_udp_probe_catalog_has_nine_detection_only_protocols() -> None:
    assert UDP_PORTS == {53, 67, 69, 123, 137, 161, 1900, 5353, 623}
    assert _probe(69) == b""
    assert b"\x35\x01\x08" in _probe(67)
    assert b"M-SEARCH" in _probe(1900)
    assert len(_probe(623)) == 16


def test_udp_icmp_port_unreachable_is_closed(monkeypatch) -> None:
    class ClosedSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def settimeout(self, timeout):
            pass

        def connect(self, address):
            pass

        def send(self, payload):
            pass

        def recv(self, size):
            raise ConnectionRefusedError("ICMP port unreachable")

    monkeypatch.setattr("socket.socket", lambda *args: ClosedSocket())
    result = scan_udp("127.0.0.1", 53, timeout=0.01, retries=3)
    assert result["state"] == "closed"
    assert result["attempts"] == 1


def test_udp_scan_checks_supported_ports_without_tcp_discovery(monkeypatch) -> None:
    checked = []

    def fake_udp(host, port, timeout, *args):
        checked.append(port)
        return {"port": port, "protocol": "udp", "state": "open|filtered", "service": "test", "banner": ""}

    monkeypatch.setattr("portwatch.scanner.scan_udp", fake_udp)
    hosts, interrupted = scan_targets([{"target": "192.168.1.5", "ip": "192.168.1.5"}], [], udp=True)
    assert not interrupted
    assert sorted(checked) == [53, 67, 69, 123, 137, 161, 623, 1900, 5353]
    assert len(hosts[0]["ports"]) == len(checked)