"""A real localhost TCP listener verifies connect scanning end-to-end."""

import socket
import threading
import pytest

from portwatch.scanner import scan_targets


def test_scans_local_test_server() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stopped = threading.Event()

    def serve() -> None:
        while not stopped.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if stopped.is_set():
                    break
                raise
            with connection:
                connection.sendall(b"SSH-2.0-PortWatchTest\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        hosts, interrupted = scan_targets([{"target": "127.0.0.1", "ip": "127.0.0.1"}], [port], timeout=0.5, threads=2, discovery=False)
    finally:
        stopped.set()
        listener.close()
        thread.join(timeout=1)
    assert not interrupted
    assert hosts[0]["ports"][0]["state"] == "open"
    assert "PortWatchTest" in hosts[0]["ports"][0]["banner"]


def test_scans_ipv6_loopback_listener() -> None:
    listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        listener.bind(("::1", 0))
    except OSError as exc:
        listener.close()
        pytest.skip(f"IPv6 loopback is unavailable: {exc}")
    listener.listen()
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stopped = threading.Event()

    def serve() -> None:
        while not stopped.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                try:
                    connection.sendall(b"SSH-2.0-PortWatchIPv6Test\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        hosts, interrupted = scan_targets([{"target": "::1", "ip": "::1"}], [port], timeout=0.5, threads=2, discovery=False)
    finally:
        stopped.set()
        listener.close()
        thread.join(timeout=1)
    assert not interrupted
    assert hosts[0]["ports"][0]["state"] == "open"
    assert "PortWatchIPv6Test" in hosts[0]["ports"][0]["banner"]


def test_async_scanner_dispatches_syn_and_attaches_os_guess(monkeypatch) -> None:
    def fake_syn(host, port, timeout, retries, delay, jitter, rate_wait):
        return {"port": port, "state": "open", "method": "SYN", "os_evidence": {"ttl": 64, "window": 29200, "options": ["MSS", "SACK", "Timestamp", "NOP", "WS"], "mss": 1460, "df": True}}

    monkeypatch.setattr("portwatch.scanner.scan_syn", fake_syn)
    monkeypatch.setattr("portwatch.scanner.probe_icmp_ttl", lambda host, timeout: 64)
    entries = [{"name": "Test Linux", "family": "Linux", "ttl": 64, "window": 29200, "options": ["MSS", "SACK", "Timestamp", "NOP", "WS"], "mss": 1460, "df": True}]
    monkeypatch.setattr("portwatch.scanner.load_fingerprints", lambda path=None: entries)
    hosts, interrupted = scan_targets(
        [{"target": "192.168.1.1", "ip": "192.168.1.1"}], [443], discovery=False,
        threads=2, syn=True, syn_banners=False, os_detect=True,
    )
    assert not interrupted
    assert hosts[0]["scan_method"] == "SYN"
    assert hosts[0]["ports"][0]["state"] == "open"
    assert hosts[0]["os_fingerprint"]["status"] == "likely"
    assert hosts[0]["os_fingerprint"]["guesses"][0]["name"] == "Test Linux"


def test_syn_scanner_enriches_only_open_ports_by_default(monkeypatch) -> None:
    def fake_syn(host, port, timeout, retries, delay, jitter, rate_wait):
        return {"port": port, "state": "open" if port == 443 else "closed", "method": "SYN"}

    observed = []
    monkeypatch.setattr("portwatch.scanner.scan_syn", fake_syn)
    monkeypatch.setattr("portwatch.scanner.detect_service", lambda host, port, timeout, limiter: observed.append(("service", port)) or {"service": "HTTPS", "banner": "TLS details", "tls": {"subject": "test"}, "version": "1.2"})
    monkeypatch.setattr("portwatch.scanner.inspect_http", lambda host, port, timeout: observed.append(("http", port)) or {"status": 200})
    monkeypatch.setattr("portwatch.scanner.inspect_login_page", lambda *args: {})
    hosts, interrupted = scan_targets(
        [{"target": "192.168.1.1", "ip": "192.168.1.1"}], [443, 444],
        discovery=False, threads=2, syn=True,
    )
    assert not interrupted
    results = {item["port"]: item for item in hosts[0]["ports"]}
    assert results[443]["banner"] == "TLS details"
    assert results[443]["tls"] == {"subject": "test"}
    assert results[443]["http_checks"] == {"status": 200}
    assert results[444]["service"] == "Unknown"
    assert observed == [("service", 443), ("http", 443)]


def test_syn_banners_can_be_disabled(monkeypatch) -> None:
    monkeypatch.setattr("portwatch.scanner.scan_syn", lambda *args: {"state": "open", "method": "SYN"})
    monkeypatch.setattr("portwatch.scanner.detect_service", lambda *args: (_ for _ in ()).throw(AssertionError("unexpected TCP detail probe")))
    hosts, interrupted = scan_targets(
        [{"target": "192.168.1.1", "ip": "192.168.1.1"}], [443],
        discovery=False, threads=1, syn=True, syn_banners=False,
    )
    assert not interrupted
    assert hosts[0]["ports"][0]["state"] == "open"
    assert hosts[0]["ports"][0]["banner"] == ""