"""Target and port parsing tests."""

import pytest
import socket

from portwatch.utils import InputError, expand_target, parse_ports, require_authorization, resolve_targets


def test_parse_ports_supports_lists_ranges_and_presets() -> None:
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("80-82,81") == [80, 81, 82]
    assert len(parse_ports("top100")) >= 90
    assert len(parse_ports("top1000")) >= len(parse_ports("top100"))
    assert len(parse_ports("all")) == 65535


@pytest.mark.parametrize("value", ["0", "65536", "90-80", "bad", ""])
def test_parse_ports_rejects_invalid_values(value: str) -> None:
    with pytest.raises(InputError):
        parse_ports(value)


def test_expand_target_supports_ip_cidr_and_range() -> None:
    assert expand_target("127.0.0.1") == ["127.0.0.1"]
    assert expand_target("192.168.10.1-3") == ["192.168.10.1", "192.168.10.2", "192.168.10.3"]
    assert expand_target("192.168.10.0/30") == ["192.168.10.1", "192.168.10.2"]


def test_expand_target_supports_ipv6_literal_cidr_and_range() -> None:
    assert expand_target("::1") == ["::1"]
    assert expand_target("2001:db8::1-2001:db8::3") == ["2001:db8::1", "2001:db8::2", "2001:db8::3"]
    assert expand_target("2001:db8::/126") == ["2001:db8::1", "2001:db8::2", "2001:db8::3"]


def test_ipv6_cidr_and_ranges_are_size_guarded() -> None:
    with pytest.raises(InputError, match="65,536"):
        expand_target("2001:db8::/64")
    with pytest.raises(InputError, match="65,536"):
        expand_target("2001:db8::1-2001:db8::1:1")


def test_target_family_filters_literals_and_hostname_answers(monkeypatch) -> None:
    with pytest.raises(InputError, match="address family"):
        expand_target("::1", family=socket.AF_INET)
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, family, type: [(family, None, type, "", ("2001:db8::5", 0, 0, 0))])
    assert resolve_targets(["ipv6-only.test"], family=socket.AF_INET6)[0]["ip"] == "2001:db8::5"


def test_resolve_targets_deduplicates_addresses() -> None:
    targets = resolve_targets(["127.0.0.1", "127.0.0.1"])
    assert [target["ip"] for target in targets] == ["127.0.0.1"]


def test_hyphenated_hostname_is_not_parsed_as_an_ip_range(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("socket.getaddrinfo", lambda *args, **kwargs: [(None, None, None, None, ("127.0.0.1", 0))])
    assert expand_target("lab-host.example") == ["127.0.0.1"]


def test_public_target_requires_explicit_authorization() -> None:
    targets = [{"target": "example.com", "ip": "8.8.8.8"}]
    with pytest.raises(InputError, match="--i-have-permission"):
        require_authorization(targets, False)
    require_authorization(targets, True)