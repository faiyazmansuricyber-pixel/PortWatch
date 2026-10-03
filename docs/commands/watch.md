# portwatch watch

## Synopsis

```text
portwatch watch [-h] [--targets-file TARGETS_FILE] [-4 | -6] [--ports PORTS] [--threads THREADS]
                       [--timeout TIMEOUT] [--rate-limit RATE_LIMIT] [--timing TIMING] [--no-discovery] [--udp]
                       [--profile PROFILE] [--config CONFIG] [--allowlist-file ALLOWLIST_FILE]
                       [--i-have-permission] [--interval INTERVAL] [--webhook WEBHOOK] [--scans-dir SCANS_DIR]
                       [--no-color] [--show-down] [--verbose] [--resume] [--checkpoint-file CHECKPOINT_FILE]
                       [--syn] [--syn-banners | --no-syn-banners] [--checks-dir CHECKS_DIR] [--os]
                       [--fingerprints-file FINGERPRINTS_FILE]
                       [targets ...]
```

## Description

Rescan targets on an interval and notify unexpected changes.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--targets-file`: Read targets from a UTF-8 text file, one per line. (default: None)
- `-4`: Resolve and scan IPv4 addresses only (default: <AddressFamily.AF_UNSPEC: 0>)
- `-6`: Resolve and scan IPv6 addresses only (default: <AddressFamily.AF_UNSPEC: 0>)
- `--ports`: TCP ports as numbers, ranges, lists, or top100/top1000/all; effective default is top100 unless a profile overrides it. (default: None)
- `--threads`: Maximum concurrent I/O workers; effective default 200 (home profile: 100). (default: None)
- `--timeout`: Maximum seconds to wait for each connect or protocol response; effective default 1.0 (home profile: 0.35). (default: None)
- `--rate-limit`: Maximum aggregate connection or datagram attempts per second. (default: None)
- `--timing`: Pacing template 0 (cautious) through 5 (fastest) (default: None)
- `--no-discovery`: Scan every selected address without host reachability filtering. (default: None)
- `--udp`: Add bounded detection-only probes for the supported UDP services. (default: None)
- `--profile`: Named scan profile from the TOML configuration file. (default: None)
- `--config`: Path to the TOML configuration file. (default: 'portwatch.toml')
- `--allowlist-file`: Path to the expected host/port baseline JSON file. (default: '.portwatch/allowlist.json')
- `--i-have-permission`: Confirm authorization before scanning public targets. (default: False)
- `--interval`: Seconds to wait between completed watch scans. (default: 300.0)
- `--webhook`: Optional URL receiving JSON change alerts (default: None)
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--no-color`: Disable ANSI terminal colors. (default: False)
- `--show-down`: Include unreachable targets in human-readable output. (default: False)
- `--verbose`: Show individual port states, banners, and expanded findings. (default: False)
- `--resume`: Continue from matching completed records in the checkpoint file. (default: False)
- `--checkpoint-file`: JSONL checkpoint path used to persist completed checks. (default: None)
- `--syn`: Use Scapy SYN probes; automatically falls back to TCP connect if raw prerequisites are missing. (default: False)
- `--syn-banners, --no-syn-banners`: Collect service, TLS, and HTTP details for SYN-confirmed open ports. (default: True)
- `--checks-dir`: Configure the checks dir value for this command. (default: None)
- `--os`: Add heuristic OS guesses from SYN-ACK and ICMP replies; implies --syn. (default: False)
- `--fingerprints-file`: Editable JSON OS fingerprint catalog path. (default: 'fingerprints.json')

## Arguments

- `targets`: IP, hostname, CIDR, or IP range

## Examples

```text
portwatch watch 192.168.1.10 --interval 300
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan, diff, allow
