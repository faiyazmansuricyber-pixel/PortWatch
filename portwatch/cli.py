"""Command-line interface for scanning, monitoring, diffing, and reporting."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .allowlist import annotate_expected, load_allowlist, suppress_expected_changes, update_allowlist
from . import __version__
from .config import apply_profile, load_config, write_default_config
from .default_creds import run_default_credential_tests
from .dashboard import serve_dashboard
from .diff import compare_scans
from .discovery import local_private_subnet
from .inventory import collect_devices, name_device
from .nmap_interop import export_nmap_xml, import_nmap_xml
from .notifications import send_configured_notifications
from .report import render_csv, render_json, write_html
from .risk import explain_rules
from .scanner import scan_targets
from .syn_scan import check_raw_capability
from .storage import list_scans, load_scan, save_scan
from .timing import get_timing_template
from .utils import InputError, color_enabled, colorize, parse_ports, read_target_specs, require_authorization, resolve_targets


def build_parser() -> argparse.ArgumentParser:
    """Construct the PortWatch command-line parser."""
    parser = argparse.ArgumentParser(prog="portwatch", description="Authorized TCP port scanning and change monitoring.", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--version", action="version", version=f"PortWatch {__version__}")
    parser.add_argument("--examples", action="store_true", help="Print common PortWatch recipes")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Scan targets and save a snapshot")
    scan.add_argument("targets", nargs="*", help="IP, hostname, CIDR, or IP range")
    scan.add_argument("--targets-file", help="Read targets from a text file")
    scan_family = scan.add_mutually_exclusive_group()
    scan_family.add_argument("-4", dest="family", action="store_const", const=socket.AF_INET, help="Resolve and scan IPv4 addresses only")
    scan_family.add_argument("-6", dest="family", action="store_const", const=socket.AF_INET6, help="Resolve and scan IPv6 addresses only")
    scan.set_defaults(family=socket.AF_UNSPEC)
    scan.add_argument("--ports", help="Ports: 80, 1-1024, 22,80,443, top100, top1000, or all; effective default top100 unless profile overrides")
    scan.add_argument("--threads", type=_positive_int)
    scan.add_argument("--timeout", type=_positive_float)
    scan.add_argument("--rate-limit", type=_positive_float, help="Maximum aggregate connection starts per second")
    scan.add_argument("--timing", type=_timing_level, help="Pacing template 0 (cautious) through 5 (fastest); not an evasion mode")
    scan.add_argument("--resume", action="store_true", help="Continue completed work from the scan checkpoint")
    scan.add_argument("--checkpoint-file", help="Checkpoint JSONL path (default: scans/portwatch-checkpoint.jsonl)")
    scan.add_argument("--syn", action="store_true", help="Use optional Scapy SYN probes; otherwise use TCP connect")
    scan.add_argument("--syn-banners", action=argparse.BooleanOptionalAction, default=True, help="Collect service, TLS, and HTTP details for SYN-confirmed open ports")
    scan.add_argument("--os", dest="os_detect", action="store_true", help="Add heuristic OS guesses from SYN and ICMP replies (implies --syn)")
    scan.add_argument("--fingerprints-file", default="fingerprints.json", help="Editable JSON OS fingerprint catalog")
    scan.add_argument("--no-discovery", action="store_true", default=None, help="Scan all targets without host discovery")
    scan.add_argument("--udp", action="store_true", default=None, help="Probe DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IPMI, SSDP, and mDNS")
    scan.add_argument("--profile", help="Use a named profile from portwatch.toml")
    scan.add_argument("--config", default="portwatch.toml")
    scan.add_argument("--allowlist-file", default=".portwatch/allowlist.json")
    scan.add_argument("--i-have-permission", action="store_true", help="Confirm authorization for public targets")
    scan.add_argument("--checks-dir", help="Directory of additional Python checks exposing run(host_result)")
    scan.add_argument("--try-default-creds", action="store_true", help="OPT-IN only: requires --i-have-permission; tests at most 5 curated defaults per host, at least 1 second apart, and logs attempts with usernames/passwords masked")
    scan.add_argument("--report", nargs="?", const="portwatch-report.html", metavar="HTML_PATH", help="Write a self-contained HTML report")
    scan.add_argument("--output", choices=("json", "csv", "nmap-xml"), help="Print JSON, CSV, or Nmap XML")
    scan.add_argument("--output-file", help="Write selected machine-readable output to this file")
    scan.add_argument("--scans-dir", default="scans", help="Directory for scan history (default: scans)")
    scan.add_argument("--no-color", action="store_true")
    scan.add_argument("--show-down", action="store_true", help="Include unreachable hosts in human-readable output")
    scan.add_argument("--verbose", action="store_true", help="Show banners, port states, and full finding explanations")
    scan.epilog = "EXAMPLES\n  " + "\n  ".join(_command_examples("scan"))

    diff = subparsers.add_parser("diff", help="Compare two saved scans")
    diff.add_argument("target", nargs="?", help="Select the latest two scans containing this target")
    diff.add_argument("--before", help="Earlier scan ID or JSON path")
    diff.add_argument("--after", help="Later scan ID or JSON path")
    diff.add_argument("--scans-dir", default="scans")
    diff.add_argument("--allowlist-file", default=".portwatch/allowlist.json")
    diff.add_argument("--no-color", action="store_true")

    watch = subparsers.add_parser("watch", help="Repeatedly scan and alert on changes")
    watch.add_argument("targets", nargs="*", help="IP, hostname, CIDR, or IP range")
    watch.add_argument("--targets-file")
    watch_family = watch.add_mutually_exclusive_group()
    watch_family.add_argument("-4", dest="family", action="store_const", const=socket.AF_INET, help="Resolve and scan IPv4 addresses only")
    watch_family.add_argument("-6", dest="family", action="store_const", const=socket.AF_INET6, help="Resolve and scan IPv6 addresses only")
    watch.set_defaults(family=socket.AF_UNSPEC)
    watch.add_argument("--ports")
    watch.add_argument("--threads", type=_positive_int)
    watch.add_argument("--timeout", type=_positive_float)
    watch.add_argument("--rate-limit", type=_positive_float)
    watch.add_argument("--timing", type=_timing_level, help="Pacing template 0 (cautious) through 5 (fastest)")
    watch.add_argument("--no-discovery", action="store_true", default=None)
    watch.add_argument("--udp", action="store_true", default=None)
    watch.add_argument("--profile")
    watch.add_argument("--config", default="portwatch.toml")
    watch.add_argument("--allowlist-file", default=".portwatch/allowlist.json")
    watch.add_argument("--i-have-permission", action="store_true")
    watch.add_argument("--interval", type=_positive_float, default=300.0)
    watch.add_argument("--webhook", help="Optional URL receiving JSON change alerts")
    watch.add_argument("--scans-dir", default="scans")
    watch.add_argument("--no-color", action="store_true")
    watch.add_argument("--show-down", action="store_true")
    watch.add_argument("--verbose", action="store_true")
    watch.add_argument("--resume", action="store_true")
    watch.add_argument("--checkpoint-file")
    watch.add_argument("--syn", action="store_true")
    watch.add_argument("--syn-banners", action=argparse.BooleanOptionalAction, default=True)
    watch.add_argument("--checks-dir")
    watch.add_argument("--os", dest="os_detect", action="store_true")
    watch.add_argument("--fingerprints-file", default="fingerprints.json")

    report = subparsers.add_parser("report", help="Generate HTML for a saved scan")
    report.add_argument("scan_id", nargs="?", help="Scan ID/path; defaults to the latest scan")
    report.add_argument("--output", default="portwatch-report.html", help="HTML report path")
    report.add_argument("--scans-dir", default="scans")
    report.add_argument("--no-color", action="store_true")

    history = subparsers.add_parser("history", help="List saved scan snapshots")
    history.add_argument("--scans-dir", default="scans")
    history.add_argument("--no-color", action="store_true")

    home = subparsers.add_parser("home", help="Discover and scan your local private subnet")
    home.add_argument("--ports")
    home.add_argument("--threads", type=_positive_int)
    home.add_argument("--timeout", type=_positive_float)
    home.add_argument("--timing", type=_timing_level, help="Pacing template 0 (cautious) through 5 (fastest)")
    home.add_argument("--resume", action="store_true")
    home.add_argument("--checkpoint-file")
    home.add_argument("--syn", action="store_true")
    home.add_argument("--syn-banners", action=argparse.BooleanOptionalAction, default=True)
    home.add_argument("--checks-dir")
    home.add_argument("--os", dest="os_detect", action="store_true")
    home.add_argument("--fingerprints-file", default="fingerprints.json")
    home.add_argument("--udp", action="store_true", default=None)
    home.add_argument("--profile", default="home")
    home.add_argument("--config", default="portwatch.toml")
    home.add_argument("--allowlist-file", default=".portwatch/allowlist.json")
    home.add_argument("--scans-dir", default="scans")
    home.add_argument("--report", nargs="?", const="portwatch-home-report.html")
    home.add_argument("--no-color", action="store_true")
    home.add_argument("--show-down", action="store_true", help="Include unreachable hosts in output")
    home.add_argument("--verbose", action="store_true", help="Show banners, port states, and full finding explanations")

    wizard = subparsers.add_parser("wizard", help="Build a scan through interactive prompts")
    wizard.add_argument("--scans-dir", default="scans")
    wizard.add_argument("--config", default="portwatch.toml")

    init = subparsers.add_parser("init", help="Create a documented portwatch.toml")
    init.add_argument("--config", default="portwatch.toml")
    init.add_argument("--force", action="store_true")

    for command_name, help_text in (("allow", "Mark a host TCP port as expected"), ("disallow", "Remove a host TCP port from the baseline")):
        command = subparsers.add_parser(command_name, help=help_text)
        command.add_argument("target")
        command.add_argument("port", type=_positive_int)
        command.add_argument("--file", default=".portwatch/allowlist.json")
    allowed = subparsers.add_parser("allowlist", help="Show expected host ports")
    allowed.add_argument("--file", default=".portwatch/allowlist.json")

    device_name = subparsers.add_parser("name", help="Set a friendly inventory name for a device")
    device_name.add_argument("target")
    device_name.add_argument("name")
    device_name.add_argument("--file", default=".portwatch/device-names.json")
    inventory = subparsers.add_parser("inventory", help="Show devices from the latest scan and ARP cache")
    inventory.add_argument("--scans-dir", default="scans")
    inventory.add_argument("--names-file", default=".portwatch/device-names.json")

    explain = subparsers.add_parser("explain", help="Explain a risk rule in plain English")
    explain.add_argument("query", nargs="?")
    serve = subparsers.add_parser("serve", help="Run the local-only dark dashboard")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--scans-dir", default="scans")
    man = subparsers.add_parser("man", help="Show or export the command reference")
    man.add_argument("manual_command", nargs="?", help="Command whose reference should be displayed")
    man.add_argument("--export", action="store_true", help="Generate MANUAL.md and one page per command")
    _ensure_help_text(parser, subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the requested command and return a meaningful process status."""
    parser = build_parser()
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments == ["--examples"] or arguments == ["--examples", "--no-color"]:
        _print_examples()
        return 0
    if arguments and arguments[0] == "help":
        command_name = arguments[1] if len(arguments) > 1 else None
        return _print_command_help(parser, command_name)
    args = parser.parse_args(argv)
    enabled = color_enabled(getattr(args, "no_color", False))
    try:
        _show_first_run_notice()
        if args.command in {"scan", "watch"}:
            return _run_scan_command(args, enabled)
        if args.command == "home":
            return _run_home(args, enabled)
        if args.command == "diff":
            return _run_diff(args, enabled)
        if args.command == "report":
            return _run_report(args, enabled)
        if args.command == "history":
            return _run_history(args)
        if args.command == "wizard":
            return _run_wizard(args, enabled)
        if args.command == "init":
            path = write_default_config(args.config, overwrite=args.force)
            print(f"Created documented configuration: {path}")
            return 0
        if args.command in {"allow", "disallow"}:
            return _run_allowlist_change(args)
        if args.command == "allowlist":
            return _run_allowlist_show(args.file)
        if args.command == "name":
            names = name_device(args.target, args.name, args.file)
            print(f"Named {args.target}: {names[args.target]}")
            return 0
        if args.command == "inventory":
            return _run_inventory(args)
        if args.command == "explain":
            return _run_explain(args.query)
        if args.command == "serve":
            serve_dashboard(port=args.port, scans_dir=args.scans_dir)
            return 0
        if args.command == "man":
            if args.manual_command:
                return _print_manual(parser, args.manual_command)
            if args.export:
                for path in _export_manual(parser):
                    print(f"Wrote {path}")
                return 0
            return _print_manual(parser, None)
        parser.error("Unknown command")
    except (InputError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    return 0


def _run_scan_command(args: argparse.Namespace, color: bool) -> int:
    """Execute one scan or the repeated watch loop."""
    if getattr(args, "try_default_creds", False) and not getattr(args, "i_have_permission", False):
        raise InputError("--try-default-creds requires --i-have-permission for every target.")
    config = load_config(getattr(args, "config", "portwatch.toml"))
    profile: dict[str, Any] = {}
    profile_name = getattr(args, "profile", None)
    if profile_name:
        if getattr(args, "home_mode", False):
            profile = config.get("profiles", {}).get(profile_name, {
                "ports": "22,53,80,123,443,445,3389,8080,8443,9200",
                "threads": 100, "timeout": 0.35, "discovery": True, "udp": False,
            })
        else:
            profile = apply_profile({}, config, profile_name)
    args.ports = getattr(args, "ports", None) or profile.get("ports", "top100")
    cli_threads = getattr(args, "threads", None)
    cli_timeout = getattr(args, "timeout", None)
    template = get_timing_template(args.timing) if getattr(args, "timing", None) is not None else None
    args.threads = cli_threads or (template.threads if template else profile.get("threads", 200))
    args.timeout = cli_timeout or (template.timeout if template else profile.get("timeout", 1.0))
    args.retries = template.retries if template else 0
    args.delay = template.delay if template else 0.0
    args.jitter = template.jitter if template else 0.0
    explicit_discovery = getattr(args, "no_discovery", None)
    args.no_discovery = explicit_discovery if explicit_discovery is not None else not profile.get("discovery", True)
    explicit_udp = getattr(args, "udp", None)
    args.udp = explicit_udp if explicit_udp is not None else bool(profile.get("udp", False))
    args.allowlist_file = getattr(args, "allowlist_file", ".portwatch/allowlist.json")
    args.scans_dir = getattr(args, "scans_dir", "scans")
    args.checkpoint_file = getattr(args, "checkpoint_file", None) or str(Path(args.scans_dir) / "portwatch-checkpoint.jsonl")
    args.resume = bool(getattr(args, "resume", False))
    specs = read_target_specs(args.targets, args.targets_file)
    targets = resolve_targets(specs, family=getattr(args, "family", socket.AF_UNSPEC))
    require_authorization(targets, args.i_have_permission)
    args.syn_requested = bool(getattr(args, "syn", False) or getattr(args, "os_detect", False))
    args.syn_active = False
    args.os_active = False
    args.raw_fallback_reason = None
    if args.syn_requested:
        capability = check_raw_capability()
        if capability.available:
            args.syn_active = True
            args.os_active = bool(getattr(args, "os_detect", False))
        else:
            args.raw_fallback_reason = capability.reason
            print(f"Notice: {capability.reason}\nFalling back to TCP connect scan; OS fingerprinting is unavailable.", file=sys.stderr)
    ports = parse_ports(args.ports)
    if len(targets) * len(ports) > 1_000_000:
        raise InputError("The selected targets and ports exceed 1,000,000 TCP checks; split the scan into smaller batches.")
    if args.command == "watch":
        return _watch(args, specs, targets, ports, color, config.get("notifications", {}))
    if args.udp and not args.no_discovery:
        print("UDP checks enabled: scanning all selected hosts because TCP-only discovery can miss UDP-only devices.")
    scan, exit_code = _scan_once(args, specs, targets, ports, color)
    if args.output == "json":
        rendered = render_json(scan)
    elif args.output == "csv":
        rendered = render_csv(scan)
    elif args.output == "nmap-xml":
        rendered = export_nmap_xml(scan)
    else:
        rendered = ""
        _print_scan(scan, color, show_down=getattr(args, "show_down", False), verbose=getattr(args, "verbose", False))
    if args.output:
        if getattr(args, "output_file", None):
            output_path = Path(args.output_file)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered, encoding="utf-8")
            print(f"{args.output} output written to {args.output_file}")
        else:
            print(rendered, end="" if args.output in {"csv", "nmap-xml"} else "\n")
    if args.report:
        path = write_html(scan, args.report, scan.get("changes_since_previous"))
        print(f"HTML report: {path}")
    return exit_code


def _scan_once(args: argparse.Namespace, specs: list[str], targets: list[dict[str, str]], ports: list[int], color: bool) -> tuple[dict[str, Any], int]:
    """Run a scan, persist its results, and compare it to a matching prior scan."""
    started = time.monotonic()
    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    previous = _latest_matching_scan(args.scans_dir, specs)
    def progress(done: int, total: int) -> None:
        if total and sys.stderr.isatty():
            print(f"\rScanning TCP ports: {done}/{total}", end="", file=sys.stderr, flush=True)
    hosts, interrupted = scan_targets(
        targets, ports, timeout=args.timeout, threads=args.threads,
        rate_limit=args.rate_limit, discovery=not args.no_discovery, progress=progress, udp=bool(args.udp),
        retries=getattr(args, "retries", 0), delay=getattr(args, "delay", 0.0), jitter=getattr(args, "jitter", 0.0),
        resume=getattr(args, "resume", False), checkpoint_path=getattr(args, "checkpoint_file", None),
        syn=getattr(args, "syn_active", False), os_detect=getattr(args, "os_active", False),
        syn_banners=getattr(args, "syn_banners", True),
        fingerprints_path=getattr(args, "fingerprints_file", None),
        checks_dir=getattr(args, "checks_dir", None),
    )
    credentials_log = None
    if getattr(args, "try_default_creds", False):
        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        credentials_log = run_default_credential_tests(
            hosts,
            Path(args.scans_dir) / f"default-creds-{timestamp}.jsonl",
            permission_confirmed=bool(getattr(args, "i_have_permission", False)),
            timeout=args.timeout,
        )
    if sys.stderr.isatty():
        print(file=sys.stderr)
    duration = time.monotonic() - started
    scan = {
        "started_at": started_at, "duration_seconds": duration,
        "targets": specs, "ports": ports, "hosts": hosts,
        "metadata": {"threads": args.threads, "timeout": args.timeout, "timing": getattr(args, "timing", None), "retries": getattr(args, "retries", 0), "delay": getattr(args, "delay", 0.0), "jitter": getattr(args, "jitter", 0.0), "discovery": not args.no_discovery and not bool(args.udp), "rate_limit": args.rate_limit, "udp": bool(args.udp), "method": "SYN" if getattr(args, "syn_active", False) else "TCP connect", "syn_banners": bool(getattr(args, "syn_banners", True)) if getattr(args, "syn_active", False) else False, "os_requested": bool(getattr(args, "os_detect", False)), "os_available": bool(getattr(args, "os_active", False)), "raw_fallback_reason": getattr(args, "raw_fallback_reason", None), "interrupted": interrupted},
    }
    if credentials_log:
        scan["metadata"]["default_creds_log"] = str(credentials_log)
    allowlist_file = getattr(args, "allowlist_file", ".portwatch/allowlist.json")
    allowed = load_allowlist(allowlist_file)
    if getattr(args, "os_detect", False) and not getattr(args, "os_active", False):
        for host in hosts:
            host.setdefault("os_fingerprint", {"method": "unavailable", "status": "unknown", "confidence": 0, "guesses": []})
    annotate_expected(hosts, allowed)
    devices = collect_devices(hosts)
    device_by_ip = {device["ip"]: device for device in devices}
    for host in hosts:
        host["device"] = device_by_ip.get(host["ip"], {})
    scan["devices"] = devices
    path = save_scan(scan, args.scans_dir)
    scan["id"] = path.stem
    scan["saved_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    scan["tool_version"] = __version__
    if previous:
        changes = suppress_expected_changes(compare_scans(previous, scan), allowed)
        scan["changes_since_previous"] = changes
    high = any(item.get("severity") in {"Critical", "High"} and not item.get("expected") for host in hosts for item in host.get("findings", []))
    return scan, 130 if interrupted else 2 if high else 0


def _watch(args: argparse.Namespace, specs: list[str], targets: list[dict[str, str]], ports: list[int], color: bool, notification_settings: dict[str, str]) -> int:
    """Repeat scans and deliver local and optional webhook change alerts."""
    print(f"Watching {len(targets)} address(es) every {args.interval:g}s. Press Ctrl+C to stop.")
    try:
        while True:
            scan, _ = _scan_once(args, specs, targets, ports, color)
            changes = scan.get("changes_since_previous")
            _print_scan(scan, color, show_down=getattr(args, "show_down", False), verbose=getattr(args, "verbose", False))
            if changes and changes["has_changes"]:
                _print_changes(changes, color)
                settings = dict(notification_settings)
                if args.webhook:
                    settings["webhook"] = args.webhook
                outcomes = send_configured_notifications(changes, settings)
                for provider, success in outcomes.items():
                    print(f"{provider} notification {'sent' if success else 'failed'}.")
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nWatch stopped.")
        return 0


def _run_diff(args: argparse.Namespace, color: bool) -> int:
    """Select scan snapshots, calculate the delta, and display it."""
    if args.before or args.after:
        if not args.before or not args.after:
            raise InputError("Provide both --before and --after to compare explicit scans.")
        before, after = _load_scan_or_nmap(args.before, args.scans_dir), _load_scan_or_nmap(args.after, args.scans_dir)
    else:
        scans = list_scans(args.scans_dir)
        if args.target:
            wanted = args.target.casefold()
            scans = [scan for scan in scans if any(str(target).casefold() == wanted for target in scan.get("targets", [])) or any(host.get("ip") == args.target for host in scan.get("hosts", []))]
        else:
            scans = _latest_two_same_target(scans)
        if len(scans) < 2:
            raise InputError("At least two matching scans are required; use --before and --after to select them.")
        before, after = scans[-2:]
    allowed = load_allowlist(args.allowlist_file)
    changes = suppress_expected_changes(compare_scans(before, after), allowed)
    _print_changes(changes, color)
    return 0


def _run_report(args: argparse.Namespace, color: bool) -> int:
    """Generate a standalone HTML report from one saved snapshot."""
    scans = list_scans(args.scans_dir)
    if args.scan_id:
        scan = load_scan(args.scan_id, args.scans_dir)
    elif scans:
        scan = scans[-1]
    else:
        raise InputError("No saved scans found. Run 'portwatch scan' first.")
    same_target_scans = [item for item in scans if set(item.get("targets", [])) == set(scan.get("targets", []))]
    changes = compare_scans(same_target_scans[-2], scan) if len(same_target_scans) >= 2 and same_target_scans[-1].get("id") == scan.get("id") else None
    path = write_html(scan, args.output, changes)
    print(f"HTML report written to {path}")
    return 0


def _run_history(args: argparse.Namespace) -> int:
    """Print a concise chronological scan-history table."""
    scans = list_scans(args.scans_dir)
    if not scans:
        print("No saved scans.")
        return 0
    for scan in scans:
        host_count = len(scan.get("hosts", []))
        opened = sum(port.get("state") == "open" for host in scan.get("hosts", []) for port in host.get("ports", []))
        print(f"{scan.get('id', '?')}  {scan.get('saved_at', scan.get('started_at', ''))}  hosts={host_count} open_ports={opened} targets={','.join(scan.get('targets', []))}")
    return 0


def _latest_matching_scan(directory: str, specs: list[str]) -> dict[str, Any] | None:
    """Return the newest saved snapshot with identical supplied target selectors."""
    wanted = {item.strip().casefold() for item in specs}
    return next((scan for scan in reversed(list_scans(directory)) if {str(item).casefold() for item in scan.get("targets", [])} == wanted), None)


def _latest_two_same_target(scans: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the latest two snapshots sharing the latest snapshot's selectors."""
    if not scans:
        return []
    latest_targets = set(scans[-1].get("targets", []))
    matching = [scan for scan in scans if set(scan.get("targets", [])) == latest_targets]
    return matching[-2:]


def _print_scan(scan: dict[str, Any], color: bool, show_down: bool = False, verbose: bool = False) -> None:
    """Print compact risk-sorted host summaries or expanded output on request."""
    hosts = scan.get("hosts", [])
    down_hosts = [host for host in hosts if host.get("status") == "unreachable"]
    up_hosts = [host for host in hosts if host.get("status") != "unreachable"]
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    up_hosts.sort(key=lambda host: (-int(host.get("risk_score", 0)), severity_order.get(host.get("risk_level", "Info"), 5), host.get("ip", "")))
    print(f"PortWatch {scan.get('tool_version', __version__)} | {scan.get('id', 'partial')} | {scan.get('duration_seconds', 0):.2f}s")
    metadata = scan.get("metadata", {})
    print(f"Scan method: {metadata.get('method', 'TCP connect')}")
    print(f"{len(up_hosts)} hosts up, {len(down_hosts)} unreachable")
    for host in up_hosts:
        opened = [item for item in host.get("ports", []) if item.get("state") == "open"]
        closed = sum(item.get("state") == "closed" for item in host.get("ports", []))
        filtered = sum(item.get("state") == "filtered" for item in host.get("ports", []))
        risk = colorize(f"{host.get('risk_level', 'Info')} {host.get('risk_score', 0)}", _severity_color(host.get("risk_level")), color)
        if not opened:
            print(f"{host.get('ip'):<39} {risk}  up (no open ports)")
        else:
            service_list = ", ".join(f"{item['port']}/{item.get('protocol', 'tcp')}:{item.get('service') or 'unknown'}{' [expected]' if item.get('expected') else ''}" for item in opened)
            print(f"{host.get('ip'):<39} {risk}  {len(opened)} open: {service_list}")
        if verbose:
            device = host.get("device") or {}
            if device.get("mac") or device.get("vendor"):
                print(f"  Device: {device.get('name') or 'unnamed'} | MAC {device.get('mac') or 'unknown'} | {device.get('vendor') or 'vendor unknown'}")
            if host.get("discovery_method"):
                print(f"  Discovery: {host['discovery_method']}")
            for item in host.get("ports", []):
                protocol = item.get("protocol", "tcp")
                expected = " [expected]" if item.get("expected") else ""
                banner = f" | {item.get('banner')}" if item.get("banner") else ""
                print(f"  {item['port']}/{protocol} {item.get('state')} {item.get('service') or ''}{expected}{banner}")
            print(f"  Totals: {len(opened)} open, {closed} closed, {filtered} filtered")
        for item in opened:
            for hint in item.get("cve_hints", []):
                print(f"  CVE hint {hint['cve_id']}: {hint['message']} ({hint['url']})")
        fingerprint = host.get("os_fingerprint")
        if fingerprint:
            guesses = fingerprint.get("guesses", [])
            if fingerprint.get("status") == "likely" and guesses:
                print(f"  OS: Likely {guesses[0]['name']} ({fingerprint.get('confidence', 0)}% heuristic confidence; not certain)")
            else:
                best = guesses[0] if guesses else None
                suffix = f"; best weak guess {best['name']} ({best['confidence']}%)" if best else ""
                print(f"  OS: unknown (low confidence){suffix}")
            if verbose and guesses:
                for guess in guesses[1:3]:
                    print(f"    Alternative: {guess['name']} ({guess['confidence']}%)")
            if fingerprint.get("method"):
                print(f"    Fingerprint method: {fingerprint['method']}")
        for finding in host.get("findings", []):
            expected = " [expected]" if finding.get("expected") else ""
            print(f"  {colorize(finding['severity'], _severity_color(finding['severity']), color)}{expected}: {finding['reason']}")
            if verbose:
                for label, key in (("What it is", "what_it_is"), ("Why it matters", "why_it_matters"), ("How to fix", "how_to_fix")):
                    if finding.get(key):
                        print(f"    {label}: {finding[key]}")
        credential_test = host.get("default_credential_test")
        if credential_test:
            print(f"  Default credential check: {str(credential_test['result']).upper()}")
    if show_down:
        for host in sorted(down_hosts, key=lambda item: item.get("ip", "")):
            print(f"{host.get('ip'):<39} {colorize('unreachable', 'yellow', color)}")
    print(f"Saved scan: {scan.get('id', 'partial')}")


def _print_changes(changes: dict[str, Any], color: bool) -> None:
    """Print scan-to-scan changes with severity labels."""
    print(f"Changes: {changes.get('before')} -> {changes.get('after')}")
    if not changes.get("changes"):
        print("  No changes detected.")
        if changes.get("suppressed_count"):
            print(f"  {changes['suppressed_count']} expected change(s) suppressed by allowlist.")
        return
    for item in changes["changes"]:
        print(f"  {colorize(item['severity'], _severity_color(item['severity']), color)}: {item['message']}")


def _run_home(args: argparse.Namespace, color: bool) -> int:
    """Discover and scan the current private subnet with a home profile."""
    try:
        subnet = local_private_subnet()
    except OSError as exc:
        raise InputError(str(exc)) from exc
    print(f"Found local private network {subnet}. Starting a conservative PortWatch scan.")
    scan_args = argparse.Namespace(
        command="scan", targets=[subnet], targets_file=None, ports=args.ports,
        threads=args.threads, timeout=args.timeout, rate_limit=None,
        no_discovery=None, udp=args.udp, profile=args.profile, config=args.config,
        allowlist_file=args.allowlist_file, i_have_permission=False,
        report=args.report, output=None, output_file=None, scans_dir=args.scans_dir,
        home_mode=True, show_down=args.show_down, verbose=args.verbose,
        timing=args.timing, resume=args.resume, checkpoint_file=args.checkpoint_file,
        syn=args.syn, os_detect=args.os_detect, fingerprints_file=args.fingerprints_file,
        checks_dir=getattr(args, "checks_dir", None),
    )
    result = _run_scan_command(scan_args, color)
    print("Home scan complete. Review unexpected ports, then use 'portwatch allow IP PORT' to baseline approved services.")
    return result


def _run_wizard(args: argparse.Namespace, color: bool) -> int:
    """Prompt step-by-step for target and port selection, then run a scan."""
    print("PortWatch scan wizard. Only scan systems you own or are authorized to assess.")
    target = input("Target IP, hostname, CIDR, or range [127.0.0.1]: ").strip() or "127.0.0.1"
    port_spec = input("Ports [top100]: ").strip() or "top100"
    discovery_answer = input("Use quick host discovery first? [Y/n]: ").strip().lower()
    targets = resolve_targets([target])
    permission = False
    try:
        require_authorization(targets, False)
    except InputError:
        permission = input("Do you have explicit permission to scan these public targets? [y/N]: ").strip().lower() in {"y", "yes"}
        if not permission:
            raise InputError("Scan cancelled: explicit authorization was not confirmed.")
    scan_args = argparse.Namespace(
        command="scan", targets=[target], targets_file=None, ports=port_spec,
        threads=None, timeout=None, rate_limit=None,
        no_discovery=discovery_answer in {"n", "no"}, udp=False,
        profile=None, config=args.config, allowlist_file=".portwatch/allowlist.json",
        i_have_permission=permission, report=None, output=None, output_file=None,
        scans_dir=args.scans_dir,
    )
    return _run_scan_command(scan_args, color)


def _run_allowlist_change(args: argparse.Namespace) -> int:
    """Resolve a target and add/remove its selected expected TCP port."""
    addresses = resolve_targets([args.target])
    allow = args.command == "allow"
    for address in addresses:
        update_allowlist(address["ip"], args.port, allow, args.file)
        print(f"{'Expected' if allow else 'No longer expected'}: {address['ip']} TCP/{args.port}")
    return 0


def _run_allowlist_show(path: str) -> int:
    """Print all IP/port pairs recorded in the baseline file."""
    allowed = load_allowlist(path)
    if not allowed:
        print("Allowlist is empty.")
        return 0
    for host, ports in sorted(allowed.items()):
        print(f"{host}: " + ", ".join(f"TCP/{port}" for port in ports))
    return 0


def _run_inventory(args: argparse.Namespace) -> int:
    """Display the latest snapshot's devices enriched from the ARP cache."""
    scans = list_scans(args.scans_dir)
    if not scans:
        raise InputError("No scan inventory exists yet. Run 'portwatch home' or 'portwatch scan' first.")
    devices = collect_devices(scans[-1].get("hosts", []), args.names_file)
    for device in devices:
        print(f"{device.get('name') or 'Unnamed':24} {device['ip']:16} {device.get('mac') or 'MAC unavailable':20} {device.get('vendor') or 'Vendor unknown'}")
    return 0


def _run_explain(query: str | None) -> int:
    """Print plain-language meaning, impact, and mitigation for risk rules."""
    for item in explain_rules(query):
        port_text = f"Port {item['port']} · " if item.get("port") else ""
        print(f"{port_text}{item['service']} ({item['severity']})")
        print(f"  What it is: {item['what_it_is']}")
        print(f"  Why it matters: {item['why_it_matters']}")
        print(f"  How to fix: {item['how_to_fix']}")
    return 0


def _load_scan_or_nmap(path_or_id: str, scans_dir: str) -> dict[str, Any]:
    """Load a PortWatch JSON snapshot or import an Nmap XML file."""
    candidate = Path(path_or_id)
    if candidate.suffix.casefold() == ".xml":
        return import_nmap_xml(candidate)
    return load_scan(path_or_id, scans_dir)


def _print_examples() -> None:
    """Show common operator workflows and safe defaults."""
    print("PortWatch recipes (authorized systems only):")
    print("  portwatch home                                  Scan the detected private subnet")
    print("  portwatch scan 192.168.1.10 --ports top100      Scan one home device")
    print("  portwatch allow 192.168.1.10 22                Baseline an expected SSH service")
    print("  portwatch diff 192.168.1.10                    Review unexpected changes")
    print("  portwatch watch 192.168.1.10 --interval 300    Watch for changes")
    print("  portwatch serve                                 Open local dashboard at 127.0.0.1")


def _print_command_help(parser: argparse.ArgumentParser, command_name: str | None) -> int:
    """Print argparse command help followed by a concrete EXAMPLES section."""
    subparsers = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    if command_name not in subparsers.choices:
        if command_name:
            print(f"Unknown command '{command_name}'. Available commands: {', '.join(subparsers.choices)}", file=sys.stderr)
            return 1
        print("Usage: portwatch help <command>")
        print("Commands: " + ", ".join(subparsers.choices))
        return 0
    selected = subparsers.choices[command_name]
    print(selected.format_help(), end="")
    examples = {
        "scan": [
            "portwatch scan 192.168.1.10 --ports top100",
            "portwatch scan -6 ::1 --ports 22,80 --timing 2",
            "portwatch scan 192.168.1.1 --ports 22,80,443 --syn",
            "portwatch scan 192.168.1.1 --ports 22,80,443 --syn --os",
            "portwatch scan 127.0.0.1 --ports all --resume",
            "portwatch scan 192.168.1.10 --ports top100 --rate-limit 20 --verbose",
        ],
        "home": ["portwatch home", "portwatch home --ports 22,80,443,445 --udp"],
        "wizard": ["portwatch wizard"], "diff": ["portwatch diff 192.168.1.10", "portwatch diff --before prior.xml --after latest.json"],
        "watch": ["portwatch watch 192.168.1.10 --interval 300"], "report": ["portwatch report --output report.html"],
        "history": ["portwatch history"], "allow": ["portwatch allow 192.168.1.10 22"],
        "disallow": ["portwatch disallow 192.168.1.10 22"], "allowlist": ["portwatch allowlist"],
        "name": ['portwatch name 192.168.1.5 "Living room TV"'], "inventory": ["portwatch inventory"],
        "explain": ["portwatch explain 445", "portwatch explain Telnet"], "init": ["portwatch init"],
        "serve": ["portwatch serve --port 8765"],
    }
    print("EXAMPLES")
    for example in examples.get(command_name, [f"portwatch {command_name}"]):
        print(f"  {example}")
    return 0


def _ensure_help_text(parser: argparse.ArgumentParser, subparsers: argparse._SubParsersAction) -> None:
    """Fill every argparse option and command with readable help for reference generation."""
    option_help = {
        "threads": "Maximum concurrent I/O workers; effective default 200 (home profile: 100).",
        "timeout": "Maximum seconds to wait for each connect or protocol response; effective default 1.0 (home profile: 0.35).",
        "config": "Path to the TOML configuration file.",
        "allowlist_file": "Path to the expected host/port baseline JSON file.",
        "scans_dir": "Directory containing timestamped scan snapshots.",
        "no_color": "Disable ANSI terminal colors.",
        "interval": "Seconds to wait between completed watch scans.",
        "targets_file": "Read targets from a UTF-8 text file, one per line.",
        "ports": "TCP ports as numbers, ranges, lists, or top100/top1000/all; effective default is top100 unless a profile overrides it.",
        "rate_limit": "Maximum aggregate connection or datagram attempts per second.",
        "no_discovery": "Scan every selected address without host reachability filtering.",
        "udp": "Add bounded detection-only probes for the supported UDP services.",
        "show_down": "Include unreachable targets in human-readable output.",
        "verbose": "Show individual port states, banners, and expanded findings.",
        "profile": "Named scan profile from the TOML configuration file.",
        "file": "Path to the local JSON file to read or update.",
        "output_file": "Write the selected machine-readable format to this path.",
        "scan_id": "Saved snapshot ID or JSON file path.",
        "before": "Earlier JSON snapshot or Nmap XML file.",
        "after": "Later JSON snapshot or Nmap XML file.",
        "target": "IP address, hostname, or target selector.",
        "port": "TCP port number between 1 and 65535.",
        "name": "Human-readable device label.",
        "query": "Risk port number or service name to explain.",
        "force": "Replace an existing configuration file.",
        "report": "Optional output path for a standalone HTML report.",
        "output": "Machine-readable output format.",
        "timing": "Load template from 0 (cautious) through 5 (fastest).",
        "resume": "Continue from matching completed records in the checkpoint file.",
        "checkpoint_file": "JSONL checkpoint path used to persist completed checks.",
        "family": "Restrict resolution and scanning to IPv4 or IPv6.",
        "i_have_permission": "Confirm authorization before scanning public targets.",
        "webhook": "Generic JSON alert webhook URL.",
        "port": "TCP port number or local dashboard port, depending on command.",
        "syn": "Use Scapy SYN probes; automatically falls back to TCP connect if raw prerequisites are missing.",
        "syn_banners": "Collect service, TLS, and HTTP details for SYN-confirmed open ports.",
        "os_detect": "Add heuristic OS guesses from SYN-ACK and ICMP replies; implies --syn.",
        "fingerprints_file": "Editable JSON OS fingerprint catalog path.",
    }
    descriptions = {
        "scan": "Scan selected targets and save a timestamped snapshot.",
        "diff": "Compare two saved snapshots or import Nmap XML.",
        "watch": "Rescan targets on an interval and notify unexpected changes.",
        "report": "Generate a standalone HTML report from a saved scan.",
        "history": "List saved scan snapshots.",
        "home": "Detect and scan the local private subnet with safe defaults.",
        "wizard": "Interactively choose a target and scanner settings.",
        "init": "Write a documented starter configuration file.",
        "allow": "Add an expected TCP port to the local baseline.",
        "disallow": "Remove an expected TCP port from the local baseline.",
        "allowlist": "Show expected IP and port pairs.",
        "name": "Assign a friendly local label to a device.",
        "inventory": "Show devices from the latest scan and local neighbor cache.",
        "explain": "Explain a risk rule in plain language.",
        "serve": "Serve the read-only dashboard on IPv4 loopback only.",
        "man": "Display or export the full command and option reference.",
    }
    for name, command_parser in subparsers.choices.items():
        command_parser.formatter_class = argparse.ArgumentDefaultsHelpFormatter
        command_parser.description = descriptions.get(name, command_parser.description or f"Run the {name} command.")
        for action in command_parser._actions:
            if action.option_strings and not action.help:
                label = action.dest.replace("_", " ")
                action.help = option_help.get(action.dest, f"Configure the {label} value for this command.")
    for action in parser._actions:
        if action.option_strings and not action.help:
            action.help = option_help.get(action.dest, f"Configure the {action.dest.replace('_', ' ')} value.")


def _subparser_map(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    """Return the command registry from the root argparse parser."""
    return next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))


def _manual_default(action: argparse.Action) -> str:
    """Format one argparse default for command-manual output."""
    return "not applicable" if action.default is argparse.SUPPRESS else repr(action.default)


def _command_examples(command: str) -> list[str]:
    """Return practical examples for every built-in command."""
    examples = {
        "scan": [
            "portwatch scan 192.168.1.10 --ports top100",
            "portwatch scan -6 ::1 --ports 22,80 --timing 2",
            "portwatch scan 192.168.1.1 --ports 22,80,443 --syn",
            "portwatch scan 192.168.1.1 --ports 22,80,443 --syn --os",
            "portwatch scan 127.0.0.1 --ports all --resume",
            "portwatch scan 192.168.1.10 --ports top100 --rate-limit 20 --verbose",
        ],
        "diff": ["portwatch diff 192.168.1.10", "portwatch diff --before old.json --after new.json"],
        "watch": ["portwatch watch 192.168.1.10 --interval 300"],
        "report": ["portwatch report --output report.html"], "history": ["portwatch history"],
        "home": ["portwatch home", "portwatch home --show-down --verbose"], "wizard": ["portwatch wizard"],
        "init": ["portwatch init"], "allow": ["portwatch allow 192.168.1.10 22"],
        "disallow": ["portwatch disallow 192.168.1.10 22"], "allowlist": ["portwatch allowlist"],
        "name": ['portwatch name 192.168.1.5 "Living room TV"'], "inventory": ["portwatch inventory"],
        "explain": ["portwatch explain 445"], "serve": ["portwatch serve --port 8765"],
        "man": ["portwatch man scan", "portwatch man --export"],
    }
    return examples.get(command, [f"portwatch {command} --help"])


def _format_command_manual(name: str, parser: argparse.ArgumentParser, root: argparse.ArgumentParser) -> str:
    """Render one man-page-style command document from parser definitions."""
    synopsis = re.sub(r"\x1b\[[0-9;]*m", "", parser.format_usage()).strip().removeprefix("usage: ")
    options = [action for action in parser._actions if action.option_strings]
    option_text = "\n".join(f"- `{', '.join(action.option_strings)}`: {action.help} (default: {_manual_default(action)})" for action in options)
    positional = [action for action in parser._actions if not action.option_strings and action.dest not in {"help", "==SUPPRESS=="}]
    arguments = "\n".join(f"- `{action.dest}`: {action.help or 'Command argument.'}" for action in positional)
    examples = "\n".join(f"```text\n{example}\n```" for example in _command_examples(name))
    related = {
        "scan": "home, wizard, diff, watch, report", "home": "scan, allow, inventory, serve",
        "wizard": "scan, home", "watch": "scan, diff, allow", "diff": "scan, history, report",
        "allow": "allowlist, disallow, diff, watch", "disallow": "allowlist, allow",
        "allowlist": "allow, disallow", "name": "inventory", "inventory": "home, name, serve",
        "report": "scan, history, diff", "history": "scan, diff, report", "serve": "home, inventory, history",
        "explain": "scan", "init": "scan --profile", "man": "help",
    }.get(name, "scan, help")
    return f"""# portwatch {name}

## Synopsis

```text
{synopsis}
```

## Description

{parser.description or parser.format_help().splitlines()[0]}

## Options

{option_text or 'No command-specific options.'}

## Arguments

{arguments or 'No positional arguments.'}

## Examples

{examples}

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

{related}
"""


def _print_manual(parser: argparse.ArgumentParser, command: str | None) -> int:
    """Print the full generated reference or one command reference."""
    commands = _subparser_map(parser).choices
    if command is not None:
        selected = commands.get(command)
        if selected is None:
            print(f"Unknown command '{command}'. Available commands: {', '.join(commands)}", file=sys.stderr)
            return 1
        print(_format_command_manual(command, selected, parser))
        return 0
    print(_build_manual(parser))
    return 0


def _build_manual(parser: argparse.ArgumentParser) -> str:
    """Build MANUAL.md content, including every command and its current options."""
    commands = _subparser_map(parser).choices
    sections = ["# PORTWATCH(1)\n\n## NAME\n\nportwatch - authorized network scanner and change monitor\n\n## SYNOPSIS\n\n`portwatch COMMAND [OPTIONS]`\n\n## DESCRIPTION\n\nPortWatch performs detection-only TCP and selected UDP checks, explains exposure, stores snapshots, and compares changes. It has no exploitation, brute forcing, decoys, packet fragmentation, spoofing, or IDS-bypass modes.\n\n## COMMANDS\n"]
    for name, command_parser in commands.items():
        sections.append(f"### {name}\n\n{command_parser.description}\n\n{_format_command_manual(name, command_parser, parser)}")
    global_options = [action for action in parser._actions if action.option_strings and not isinstance(action, argparse._SubParsersAction)]
    sections.append("## Global Options\n\n" + "\n".join(f"- `{', '.join(action.option_strings)}`: {action.help} (default: {_manual_default(action)})" for action in global_options))
    sections.append("## Files\n\n- `scans/`: saved snapshots and resumable checkpoint.\n- `portwatch.toml`: profiles and notification configuration.\n- `MANUAL.md`: generated full command reference.\n- `docs/commands/`: generated command-specific references.")
    sections.append("## Raw SYN and OS Fingerprinting\n\nInstall the optional backend with `python -m pip install -e .[raw]`. Raw probing requires administrator/root privileges and Npcap (Windows) or libpcap (POSIX); missing prerequisites produce actionable guidance and switch to TCP connect. SYN packets leave source selection to the operating system, and every SYN-ACK causes a reset attempt. OS matches are ranked heuristics using TTL, TCP window/options/MSS/DF, and ICMP TTL; confidence is approximate, capped below certainty, and weak evidence is reported as unknown. Add patterns to `fingerprints.json` to tune the local catalog.")
    sections.append("## Security Notes\n\nScan only systems you own or are authorized to assess. Timing options control load and reliability only; they do not provide stealth or evasion.")
    return "\n\n".join(sections) + "\n"


def _export_manual(parser: argparse.ArgumentParser, root: str | Path = ".") -> list[Path]:
    """Generate MANUAL.md and one command reference for every argparse command."""
    base = Path(root)
    docs = base / "docs" / "commands"
    docs.mkdir(parents=True, exist_ok=True)
    manual_path = base / "MANUAL.md"
    manual_path.write_text(_build_manual(parser), encoding="utf-8")
    paths = [manual_path]
    for name, command_parser in _subparser_map(parser).choices.items():
        path = docs / f"{name}.md"
        path.write_text(_format_command_manual(name, command_parser, parser), encoding="utf-8")
        paths.append(path)
    return paths


def _send_webhook(url: str, changes: dict[str, Any]) -> None:
    """Post a JSON change event to the configured webhook endpoint."""
    request = urllib.request.Request(url, data=json.dumps(changes).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            print(f"Webhook delivered (HTTP {response.status}).")
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"Webhook delivery failed: {exc}", file=sys.stderr)


def _show_first_run_notice() -> None:
    """Display the authorized-use notice once per user profile."""
    marker = Path.home() / ".portwatch" / "authorized-use-notice-shown"
    if marker.exists():
        return
    print("PortWatch is for authorized security testing only. Scan only systems you own or have explicit permission to assess.", file=sys.stderr)
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("shown\n", encoding="utf-8")
    except OSError:
        pass


def _severity_color(severity: str | None) -> str:
    """Map risk labels to terminal colors."""
    return {"Critical": "red", "High": "red", "Medium": "yellow", "Low": "cyan", "Info": "green"}.get(severity or "Info", "green")


def _positive_int(value: str) -> int:
    """Argparse validator for positive integers."""
    try:
        parsed = int(value)
        if parsed > 0:
            return parsed
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("value must be a positive integer")


def _positive_float(value: str) -> float:
    """Argparse validator for positive finite floating-point values."""
    try:
        parsed = float(value)
        if parsed > 0 and parsed < float("inf"):
            return parsed
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("value must be a positive finite number")


def _timing_level(value: str) -> int:
    """Argparse validator for timing templates 0 through 5."""
    try:
        parsed = int(value)
        if 0 <= parsed <= 5:
            return parsed
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("timing must be an integer from 0 to 5")