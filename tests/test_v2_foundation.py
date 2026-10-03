"""Tests for PortWatch v2 configuration, baseline, and inventory foundation."""

import json

import pytest

from portwatch.allowlist import annotate_expected, load_allowlist, suppress_expected_changes, update_allowlist
from portwatch.config import apply_profile, load_config, write_default_config
from portwatch.inventory import collect_devices, name_device


def test_allowlist_roundtrip_and_expected_risk_suppression(tmp_path) -> None:
    path = tmp_path / "allow.json"
    update_allowlist("192.168.1.5", 445, True, path)
    assert load_allowlist(path) == {"192.168.1.5": [445]}
    host = {"ip": "192.168.1.5", "ports": [{"port": 445, "state": "open"}], "findings": [{"port": 445, "severity": "High"}], "risk_score": 7, "risk_level": "High"}
    annotate_expected([host], load_allowlist(path))
    assert host["ports"][0]["expected"] is True
    assert host["findings"][0]["expected"] is True
    assert host["risk_score"] == 0
    changes = {"changes": [{"ip": "192.168.1.5", "port": 445}], "has_changes": True}
    assert suppress_expected_changes(changes, load_allowlist(path))["has_changes"] is False
    udp_change = {"changes": [{"ip": "192.168.1.5", "port": 445, "protocol": "udp"}], "has_changes": True}
    assert suppress_expected_changes(udp_change, load_allowlist(path))["has_changes"] is True
    update_allowlist("192.168.1.5", 445, False, path)
    assert load_allowlist(path) == {}


def test_profiles_load_and_command_options_override(tmp_path) -> None:
    path = write_default_config(tmp_path / "portwatch.toml")
    config = load_config(path)
    assert config["profiles"]["home"]["threads"] == 100
    merged = apply_profile({"threads": 5}, config, "home")
    assert merged["threads"] == 5
    assert merged["ports"].startswith("22,")
    with pytest.raises(ValueError, match="not found"):
        apply_profile({}, config, "missing")


def test_named_device_and_offline_vendor_lookup(tmp_path, monkeypatch) -> None:
    names_path = tmp_path / "names.json"
    oui_path = tmp_path / "oui.json"
    oui_path.write_text(json.dumps({"AABBCC": "Example Vendor"}), encoding="utf-8")
    name_device("192.168.1.5", "Living room TV", names_path)
    monkeypatch.setattr("portwatch.inventory.read_arp_table", lambda: {"192.168.1.5": "AA:BB:CC:00:11:22"})
    devices = collect_devices([{"ip": "192.168.1.5"}], names_path, oui_path)
    assert devices[0]["name"] == "Living room TV"
    assert devices[0]["vendor"] == "Example Vendor"