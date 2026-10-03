# portwatch scan

## Synopsis

```text
portwatch scan [-h] [--targets-file TARGETS_FILE] [-4 | -6] [--ports PORTS] [--threads THREADS]
                      [--timeout TIMEOUT] [--rate-limit RATE_LIMIT] [--timing TIMING] [--resume]
                      [--checkpoint-file CHECKPOINT_FILE] [--syn] [--syn-banners | --no-syn-banners] [--os]
                      [--fingerprints-file FINGERPRINTS_FILE] [--no-discovery] [--udp] [--profile PROFILE]
                      [--config CONFIG] [--allowlist-file ALLOWLIST_FILE] [--i-have-permission]
                      [--checks-dir CHECKS_DIR] [--try-default-creds] [--report [HTML_PATH]]
                      [--output {json,csv,nmap-xml}] [--output-file OUTPUT_FILE] [--scans-dir SCANS_DIR]
                      [--no-color] [--show-down] [--verbose]
                      [targets ...]
```

## Description

Scan selected targets and save a timestamped snapshot.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--targets-file`: Read targets from a text file (default: None)
- `-4`: Resolve and scan IPv4 addresses only (default: <AddressFamily.AF_UNSPEC: 0>)
- `-6`: Resolve and scan IPv6 addresses only (default: <AddressFamily.AF_UNSPEC: 0>)
- `--ports`: Ports: 80, 1-1024, 22,80,443, top100, top1000, or all; effective default top100 unless profile overrides (default: None)
- `--threads`: Maximum concurrent I/O workers; effective default 200 (home profile: 100). (default: None)
- `--timeout`: Maximum seconds to wait for each connect or protocol response; effective default 1.0 (home profile: 0.35). (default: None)
- `--rate-limit`: Maximum aggregate connection starts per second (default: None)
- `--timing`: Pacing template 0 (cautious) through 5 (fastest); not an evasion mode (default: None)
- `--resume`: Continue completed work from the scan checkpoint (default: False)
- `--checkpoint-file`: Checkpoint JSONL path (default: scans/portwatch-checkpoint.jsonl) (default: None)
- `--syn`: Use optional Scapy SYN probes; otherwise use TCP connect (default: False)
- `--syn-banners, --no-syn-banners`: Collect service, TLS, and HTTP details for SYN-confirmed open ports (default: True)
- `--os`: Add heuristic OS guesses from SYN and ICMP replies (implies --syn) (default: False)
- `--fingerprints-file`: Editable JSON OS fingerprint catalog (default: 'fingerprints.json')
- `--no-discovery`: Scan all targets without host discovery (default: None)
- `--udp`: Probe DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IPMI, SSDP, and mDNS (default: None)
- `--profile`: Use a named profile from portwatch.toml (default: None)
- `--config`: Path to the TOML configuration file. (default: 'portwatch.toml')
- `--allowlist-file`: Path to the expected host/port baseline JSON file. (default: '.portwatch/allowlist.json')
- `--i-have-permission`: Confirm authorization for public targets (default: False)
- `--checks-dir`: Directory of additional Python checks exposing run(host_result) (default: None)
- `--try-default-creds`: OPT-IN only: requires --i-have-permission; tests at most 5 curated defaults per host, at least 1 second apart, and logs attempts with usernames/passwords masked (default: False)
- `--report`: Write a self-contained HTML report (default: None)
- `--output`: Print JSON, CSV, or Nmap XML (default: None)
- `--output-file`: Write selected machine-readable output to this file (default: None)
- `--scans-dir`: Directory for scan history (default: scans) (default: 'scans')
- `--no-color`: Disable ANSI terminal colors. (default: False)
- `--show-down`: Include unreachable hosts in human-readable output (default: False)
- `--verbose`: Show banners, port states, and full finding explanations (default: False)

## Arguments

- `targets`: IP, hostname, CIDR, or IP range

## Examples

```text
portwatch scan 192.168.1.10 --ports top100
```
```text
portwatch scan -6 ::1 --ports 22,80 --timing 2
```
```text
portwatch scan 192.168.1.1 --ports 22,80,443 --syn
```
```text
portwatch scan 192.168.1.1 --ports 22,80,443 --syn --os
```
```text
portwatch scan 127.0.0.1 --ports all --resume
```
```text
portwatch scan 192.168.1.10 --ports top100 --rate-limit 20 --verbose
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

home, wizard, diff, watch, report
