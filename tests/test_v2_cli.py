"""CLI integration tests for v2 profiles, baselines, and help examples."""

import argparse

from portwatch import cli
from portwatch.allowlist import update_allowlist
from portwatch.config import write_default_config
from portwatch.risk import assess_host
from portwatch.storage import list_scans


def _scan_args(tmp_path, config_path, allowlist_path):
    return argparse.Namespace(
        command="scan", targets=["192.168.1.5"], targets_file=None,
        ports=None, threads=None, timeout=None, rate_limit=None,
        no_discovery=None, udp=None, profile="home", config=str(config_path),
        allowlist_file=str(allowlist_path), i_have_permission=False,
        report=None, output=None, output_file=None, scans_dir=str(tmp_path / "scans"),
    )


def test_profile_options_apply_and_allowlisted_risk_does_not_fail(tmp_path, monkeypatch, capsys) -> None:
    config_path = write_default_config(tmp_path / "portwatch.toml")
    config_path.write_text('[profiles.home]\nports = "445"\nthreads = 3\ntimeout = 0.2\ndiscovery = false\nudp = false\n[notifications]\n', encoding="utf-8")
    allowlist_path = tmp_path / "allow.json"
    captured = {}

    def fake_scan(targets, ports, **kwargs):
        captured.update({"ports": ports, **kwargs})
        host = assess_host({"ip": "192.168.1.5", "target": "192.168.1.5", "ports": [{"port": 445, "state": "open", "service": "SMB", "banner": "", "version": None, "tls": None}]})
        return [host], False

    monkeypatch.setattr(cli, "scan_targets", fake_scan)
    result = cli._run_scan_command(_scan_args(tmp_path, config_path, allowlist_path), False)
    assert result == 0
    assert captured["ports"] == [445]
    assert captured["threads"] == 3
    assert captured["timeout"] == 0.2
    assert "Medium: SMB is exposed" in capsys.readouterr().out

    update_allowlist("192.168.1.5", 445, True, allowlist_path)
    result = cli._run_scan_command(_scan_args(tmp_path, config_path, allowlist_path), False)
    assert result == 0
    assert "[expected]" in capsys.readouterr().out
    latest_host = list_scans(tmp_path / "scans")[-1]["hosts"][0]
    assert latest_host["risk_score"] == 0
    assert latest_host["ports"][0]["expected"] is True


def test_custom_help_has_examples_for_commands(capsys) -> None:
    parser = cli.build_parser()
    subparsers = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    for command in subparsers.choices:
        assert cli.main(["help", command]) == 0
        assert "EXAMPLES" in capsys.readouterr().out
    assert cli.main(["help", "home"]) == 0
    assert "portwatch home" in capsys.readouterr().out
    assert cli.main(["--examples"]) == 0
    assert "portwatch allow" in capsys.readouterr().out


def test_diff_detects_new_arp_identity_as_new_device() -> None:
    from portwatch.diff import compare_scans

    before = {"hosts": [{"ip": "192.168.1.5", "ports": [], "device": {"mac": None}}]}
    after = {"hosts": [{"ip": "192.168.1.5", "ports": [], "device": {"mac": "AA:BB:CC:00:11:22"}}]}
    assert compare_scans(before, after)["changes"][0]["type"] == "new_device"


def test_compact_scan_output_hides_down_sorts_risk_and_summarizes(capsys) -> None:
    scan = {"id": "sample", "duration_seconds": 0.4, "hosts": [
        {"ip": "192.0.2.3", "status": "scanned", "risk_score": 2, "risk_level": "Low", "ports": [{"port": 80, "state": "open", "service": "HTTP"}], "findings": []},
        {"ip": "192.0.2.2", "status": "up", "risk_score": 7, "risk_level": "High", "ports": [], "findings": []},
        {"ip": "192.0.2.1", "status": "unreachable", "risk_score": 0, "risk_level": "Info", "ports": [], "findings": []},
    ]}
    cli._print_scan(scan, False)
    output = capsys.readouterr().out
    assert "2 hosts up, 1 unreachable" in output
    assert "192.0.2.1" not in output
    assert "up (no open ports)" in output
    assert output.index("192.0.2.2") < output.index("192.0.2.3")
    cli._print_scan(scan, False, show_down=True, verbose=True)
    output = capsys.readouterr().out
    assert "192.0.2.1" in output
    assert "80/tcp open HTTP" in output