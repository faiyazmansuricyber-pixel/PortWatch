"""Tests for local ARP-table parsing and merged reachability discovery."""

from portwatch.inventory import parse_neighbor_table
from portwatch.scanner import scan_targets


def test_parse_windows_arp_and_linux_ip_neigh_formats() -> None:
    windows = """Interface: 192.168.1.5 --- 0x8
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
"""
    linux = "192.168.1.9 dev eth0 lladdr 11:22:33:44:55:66 STALE\n192.168.1.8 dev eth0 INCOMPLETE"
    assert parse_neighbor_table(windows) == {"192.168.1.1": "AA:BB:CC:DD:EE:FF"}
    assert parse_neighbor_table(linux) == {"192.168.1.9": "11:22:33:44:55:66"}
    assert parse_neighbor_table("fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff router REACHABLE") == {"fe80::1": "AA:BB:CC:DD:EE:FF"}


def test_arp_reachability_keeps_host_up_without_open_tcp_ports(monkeypatch) -> None:
    monkeypatch.setattr("portwatch.scanner.read_arp_table", lambda: {"192.168.1.9": "AA:BB:CC:DD:EE:FF"})
    monkeypatch.setattr("portwatch.scanner.host_is_up", lambda *args, **kwargs: False)
    hosts, interrupted = scan_targets([
        {"target": "192.168.1.9", "ip": "192.168.1.9"},
        {"target": "192.168.1.10", "ip": "192.168.1.10"},
    ], [], threads=2, discovery=True)
    assert not interrupted
    arp_host = next(host for host in hosts if host["ip"] == "192.168.1.9")
    down_host = next(host for host in hosts if host["ip"] == "192.168.1.10")
    assert arp_host["status"] == "up"
    assert arp_host["discovery_method"] == "arp"
    assert arp_host["mac_address"] == "AA:BB:CC:DD:EE:FF"
    assert arp_host["ports"] == []
    assert down_host["status"] == "unreachable"


def test_ndp_reachability_keeps_ipv6_neighbor_up(monkeypatch) -> None:
    monkeypatch.setattr("portwatch.scanner.read_neighbor_table", lambda family: {"fe80::9": "AA:BB:CC:DD:EE:FF"})
    monkeypatch.setattr("portwatch.scanner.host_is_up", lambda *args, **kwargs: False)
    hosts, interrupted = scan_targets([{"target": "fe80::9", "ip": "fe80::9"}], [], threads=1, discovery=True)
    assert not interrupted
    assert hosts[0]["status"] == "up"
    assert hosts[0]["discovery_method"] == "arp"
    assert hosts[0]["mac_address"] == "AA:BB:CC:DD:EE:FF"