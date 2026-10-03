"""Resume/checkpoint behavior of the bounded asyncio scanner."""

import json

import pytest

from portwatch.checkpoint import checkpoint_key
from portwatch.scanner import scan_targets


def test_resume_skips_checkpointed_port_and_scans_remaining_work(tmp_path, monkeypatch) -> None:
    targets = [{"target": "127.0.0.1", "ip": "127.0.0.1"}]
    ports = [10001, 10002]
    path = tmp_path / "resume.jsonl"
    first = {"ip": "127.0.0.1", "port": 10001, "state": "closed", "service": None, "banner": "", "version": None, "tls": None}
    path.write_text(json.dumps({"_meta": checkpoint_key(targets, ports, False)}) + "\n" + json.dumps(first) + "\n", encoding="utf-8")
    called = []

    def fake_scan(host, port, timeout, limiter, *args):
        called.append(port)
        return {"port": port, "state": "closed", "service": None, "banner": "", "version": None, "tls": None}

    monkeypatch.setattr("portwatch.scanner._scan_port", fake_scan)
    hosts, interrupted = scan_targets(targets, ports, discovery=False, resume=True, checkpoint_path=path, threads=2)
    assert not interrupted
    assert called == [10002]
    assert [item["port"] for item in hosts[0]["ports"]] == ports
    assert not path.exists()


def test_resume_rejects_checkpoint_for_different_ports(tmp_path) -> None:
    targets = [{"target": "127.0.0.1", "ip": "127.0.0.1"}]
    path = tmp_path / "resume.jsonl"
    path.write_text(json.dumps({"_meta": checkpoint_key(targets, [80], False)}) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="do not match"):
        scan_targets(targets, [443], discovery=False, resume=True, checkpoint_path=path, threads=1)


def test_checkpoint_key_distinguishes_connect_syn_and_os_modes() -> None:
    targets = [{"target": "127.0.0.1", "ip": "127.0.0.1"}]
    connect = checkpoint_key(targets, [80], False)
    syn = checkpoint_key(targets, [80], False, method="syn")
    syn_os = checkpoint_key(targets, [80], False, method="syn", os_detect=True)
    assert len({json.dumps(key, sort_keys=True) for key in (connect, syn, syn_os)}) == 3