"""Scapy-independent tests for raw-scan state classification and setup checks."""

from types import SimpleNamespace
import argparse

from portwatch import syn_scan
from portwatch import cli


class FakeLayer:
    def __init__(self, **fields):
        self.__dict__.update(fields)
        self.fields = fields

    def __truediv__(self, other):
        return (self, other)


class FakeTCP:
    def __init__(self, **fields):
        self.__dict__.update(fields)


class FakeIP(FakeLayer):
    pass


class FakeIPv6(FakeLayer):
    pass


class FakeICMP:
    def __init__(self, type=3):
        self.type = type


class FakeICMPv6DestUnreach:
    pass


class FakeResponse:
    def __init__(self, *, tcp=None, ip=None, icmp=None):
        self.layers = {layer: value for layer, value in ((FakeTCP, tcp), (FakeIP, ip), (FakeIPv6, ip), (FakeICMP, icmp), (FakeICMPv6DestUnreach, icmp)) if value is not None}

    def haslayer(self, layer):
        return layer in self.layers

    def __getitem__(self, layer):
        return self.layers[layer]


def fake_scapy(response):
    sent = []
    module = SimpleNamespace(
        IP=FakeIP, IPv6=FakeIPv6, TCP=FakeTCP, ICMP=FakeICMP,
        ICMPv6DestUnreach=FakeICMPv6DestUnreach,
        sr1=lambda packet, **kwargs: response,
        send=lambda packet, **kwargs: sent.append(packet),
    )
    return module, sent


def test_synack_is_open_extracts_evidence_and_attempts_rst() -> None:
    response = FakeResponse(
        tcp=FakeTCP(flags=0x12, sport=443, dport=51000, ack=91, seq=90, window=64240, options=[("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 1))]),
        ip=FakeIP(ttl=63, flags=2, src="192.168.1.1"),
    )
    scapy, sent = fake_scapy(response)
    result = syn_scan.scan_syn("192.168.1.1", 443, 0.4, scapy_module=scapy)
    assert result["state"] == "open"
    assert result["method"] == "SYN"
    assert result["os_evidence"]["ttl"] == 63
    assert result["os_evidence"]["window"] == 64240
    assert result["os_evidence"]["mss"] == 1460
    assert result["rst_attempted"] is True
    assert len(sent) == 1
    reset_ip, reset_tcp = sent[0]
    assert "src" not in reset_ip.fields
    assert reset_tcp.flags == "R"
    assert reset_tcp.seq == 91


def test_rst_is_closed_and_no_reply_or_icmp_is_filtered() -> None:
    rst_scapy, rst_sent = fake_scapy(FakeResponse(tcp=FakeTCP(flags=0x14, sport=80, dport=50000, ack=0, seq=0), ip=FakeIP(ttl=64, flags=0, src="192.168.1.2")))
    assert syn_scan.scan_syn("192.168.1.2", 80, 0.3, scapy_module=rst_scapy)["state"] == "closed"
    assert not rst_sent
    quiet, _ = fake_scapy(None)
    assert syn_scan.scan_syn("192.168.1.2", 80, 0.01, scapy_module=quiet)["state"] == "filtered"
    icmp, _ = fake_scapy(FakeResponse(icmp=FakeICMP(type=3)))
    assert syn_scan.scan_syn("192.168.1.2", 80, 0.1, scapy_module=icmp)["reason"] == "ICMP unreachable"
    echo, _ = fake_scapy(FakeResponse(icmp=FakeICMP(type=0)))
    assert syn_scan.scan_syn("192.168.1.2", 80, 0.1, scapy_module=echo)["state"] == "filtered"


def test_synack_reset_send_failure_is_reported_not_hidden() -> None:
    response = FakeResponse(tcp=FakeTCP(flags=0x12, sport=80, dport=50000, ack=8, seq=7, window=1000, options=[]), ip=FakeIP(ttl=64, flags=0, src="192.168.1.1"))
    scapy, _ = fake_scapy(response)
    scapy.send = lambda packet, **kwargs: (_ for _ in ()).throw(OSError("send denied"))
    result = syn_scan.scan_syn("192.168.1.1", 80, 0.1, scapy_module=scapy)
    assert result["state"] == "open"
    assert result["rst_attempted"] is True
    assert result["rst_sent"] is False
    assert result["rst_error"] == "send denied"


def test_raw_capability_gives_dependency_privilege_and_capture_fixes(monkeypatch) -> None:
    monkeypatch.setattr(syn_scan, "import_scapy", lambda: (_ for _ in ()).throw(ImportError("missing")))
    assert "pip install 'portwatch[raw]'" in syn_scan.check_raw_capability().reason
    monkeypatch.setattr(syn_scan, "import_scapy", lambda: object())
    monkeypatch.setattr(syn_scan, "has_admin_privileges", lambda: False)
    assert "administrator/root" in syn_scan.check_raw_capability().reason
    monkeypatch.setattr(syn_scan, "has_admin_privileges", lambda: True)
    monkeypatch.setattr(syn_scan, "has_capture_backend", lambda module: False)
    assert "Npcap/libpcap" in syn_scan.check_raw_capability().reason
    monkeypatch.setattr(syn_scan, "has_admin_privileges", lambda: False)
    reason = syn_scan.check_raw_capability().reason
    assert "administrator/root" in reason and "Npcap/libpcap" in reason
    monkeypatch.setattr(syn_scan, "has_capture_backend", lambda module: True)
    monkeypatch.setattr(syn_scan, "has_admin_privileges", lambda: True)
    assert syn_scan.check_raw_capability().available


def test_cli_falls_back_to_connect_scan_with_friendly_reason(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(cli, "check_raw_capability", lambda: syn_scan.RawCapability(False, "administrator privileges are required; open PowerShell as Administrator"))
    observed = {}

    def fake_scan(targets, ports, **kwargs):
        observed.update(kwargs)
        return [{"ip": "192.168.1.1", "status": "scanned", "ports": [], "findings": [], "risk_score": 0, "risk_level": "Info"}], False

    monkeypatch.setattr(cli, "scan_targets", fake_scan)
    args = argparse.Namespace(
        command="scan", targets=["192.168.1.1"], targets_file=None, family=0,
        ports="80", threads=1, timeout=0.1, rate_limit=None, timing=None,
        no_discovery=True, udp=False, profile=None, config=str(tmp_path / "missing.toml"),
        allowlist_file=str(tmp_path / "allow.json"), i_have_permission=False,
        report=None, output=None, output_file=None, scans_dir=str(tmp_path / "scans"),
        no_color=True, show_down=False, verbose=False, syn=True, os_detect=True,
        fingerprints_file=str(tmp_path / "fingerprints.json"), resume=False,
    )
    assert cli._run_scan_command(args, False) == 0
    assert observed["syn"] is False
    assert observed["os_detect"] is False
    output = capsys.readouterr()
    assert "Administrator" in output.err
    assert "Falling back to TCP connect scan" in output.err