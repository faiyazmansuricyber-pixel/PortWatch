# portwatch home

## Synopsis

```text
portwatch home [-h] [--ports PORTS] [--threads THREADS] [--timeout TIMEOUT] [--timing TIMING] [--resume]
                      [--checkpoint-file CHECKPOINT_FILE] [--syn] [--syn-banners | --no-syn-banners]
                      [--checks-dir CHECKS_DIR] [--os] [--fingerprints-file FINGERPRINTS_FILE] [--udp]
                      [--profile PROFILE] [--config CONFIG] [--allowlist-file ALLOWLIST_FILE]
                      [--scans-dir SCANS_DIR] [--report [REPORT]] [--no-color] [--show-down] [--verbose]
```

## Description

Detect and scan the local private subnet with safe defaults.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--ports`: TCP ports as numbers, ranges, lists, or top100/top1000/all; effective default is top100 unless a profile overrides it. (default: None)
- `--threads`: Maximum concurrent I/O workers; effective default 200 (home profile: 100). (default: None)
- `--timeout`: Maximum seconds to wait for each connect or protocol response; effective default 1.0 (home profile: 0.35). (default: None)
- `--timing`: Pacing template 0 (cautious) through 5 (fastest) (default: None)
- `--resume`: Continue from matching completed records in the checkpoint file. (default: False)
- `--checkpoint-file`: JSONL checkpoint path used to persist completed checks. (default: None)
- `--syn`: Use Scapy SYN probes; automatically falls back to TCP connect if raw prerequisites are missing. (default: False)
- `--syn-banners, --no-syn-banners`: Collect service, TLS, and HTTP details for SYN-confirmed open ports. (default: True)
- `--checks-dir`: Configure the checks dir value for this command. (default: None)
- `--os`: Add heuristic OS guesses from SYN-ACK and ICMP replies; implies --syn. (default: False)
- `--fingerprints-file`: Editable JSON OS fingerprint catalog path. (default: 'fingerprints.json')
- `--udp`: Add bounded detection-only probes for the supported UDP services. (default: None)
- `--profile`: Named scan profile from the TOML configuration file. (default: 'home')
- `--config`: Path to the TOML configuration file. (default: 'portwatch.toml')
- `--allowlist-file`: Path to the expected host/port baseline JSON file. (default: '.portwatch/allowlist.json')
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--report`: Optional output path for a standalone HTML report. (default: None)
- `--no-color`: Disable ANSI terminal colors. (default: False)
- `--show-down`: Include unreachable hosts in output (default: False)
- `--verbose`: Show banners, port states, and full finding explanations (default: False)

## Arguments

No positional arguments.

## Examples

```text
portwatch home
```
```text
portwatch home --show-down --verbose
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan, allow, inventory, serve
