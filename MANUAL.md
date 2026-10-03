# PORTWATCH(1)

## NAME

portwatch - authorized network scanner and change monitor

## SYNOPSIS

`portwatch COMMAND [OPTIONS]`

## DESCRIPTION

PortWatch performs detection-only TCP and selected UDP checks, explains exposure, stores snapshots, and compares changes. It has no exploitation, brute forcing, decoys, packet fragmentation, spoofing, or IDS-bypass modes.

## COMMANDS


### scan

Scan selected targets and save a timestamped snapshot.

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


### diff

Compare two saved snapshots or import Nmap XML.

# portwatch diff

## Synopsis

```text
portwatch diff [-h] [--before BEFORE] [--after AFTER] [--scans-dir SCANS_DIR]
                      [--allowlist-file ALLOWLIST_FILE] [--no-color]
                      [target]
```

## Description

Compare two saved snapshots or import Nmap XML.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--before`: Earlier scan ID or JSON path (default: None)
- `--after`: Later scan ID or JSON path (default: None)
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--allowlist-file`: Path to the expected host/port baseline JSON file. (default: '.portwatch/allowlist.json')
- `--no-color`: Disable ANSI terminal colors. (default: False)

## Arguments

- `target`: Select the latest two scans containing this target

## Examples

```text
portwatch diff 192.168.1.10
```
```text
portwatch diff --before old.json --after new.json
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan, history, report


### watch

Rescan targets on an interval and notify unexpected changes.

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


### report

Generate a standalone HTML report from a saved scan.

# portwatch report

## Synopsis

```text
portwatch report [-h] [--output OUTPUT] [--scans-dir SCANS_DIR] [--no-color] [scan_id]
```

## Description

Generate a standalone HTML report from a saved scan.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--output`: HTML report path (default: 'portwatch-report.html')
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--no-color`: Disable ANSI terminal colors. (default: False)

## Arguments

- `scan_id`: Scan ID/path; defaults to the latest scan

## Examples

```text
portwatch report --output report.html
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan, history, diff


### history

List saved scan snapshots.

# portwatch history

## Synopsis

```text
portwatch history [-h] [--scans-dir SCANS_DIR] [--no-color]
```

## Description

List saved scan snapshots.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--no-color`: Disable ANSI terminal colors. (default: False)

## Arguments

No positional arguments.

## Examples

```text
portwatch history
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan, diff, report


### home

Detect and scan the local private subnet with safe defaults.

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


### wizard

Interactively choose a target and scanner settings.

# portwatch wizard

## Synopsis

```text
portwatch wizard [-h] [--scans-dir SCANS_DIR] [--config CONFIG]
```

## Description

Interactively choose a target and scanner settings.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--config`: Path to the TOML configuration file. (default: 'portwatch.toml')

## Arguments

No positional arguments.

## Examples

```text
portwatch wizard
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan, home


### init

Write a documented starter configuration file.

# portwatch init

## Synopsis

```text
portwatch init [-h] [--config CONFIG] [--force]
```

## Description

Write a documented starter configuration file.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--config`: Path to the TOML configuration file. (default: 'portwatch.toml')
- `--force`: Replace an existing configuration file. (default: False)

## Arguments

No positional arguments.

## Examples

```text
portwatch init
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan --profile


### allow

Add an expected TCP port to the local baseline.

# portwatch allow

## Synopsis

```text
portwatch allow [-h] [--file FILE] target port
```

## Description

Add an expected TCP port to the local baseline.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--file`: Path to the local JSON file to read or update. (default: '.portwatch/allowlist.json')

## Arguments

- `target`: Command argument.
- `port`: Command argument.

## Examples

```text
portwatch allow 192.168.1.10 22
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

allowlist, disallow, diff, watch


### disallow

Remove an expected TCP port from the local baseline.

# portwatch disallow

## Synopsis

```text
portwatch disallow [-h] [--file FILE] target port
```

## Description

Remove an expected TCP port from the local baseline.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--file`: Path to the local JSON file to read or update. (default: '.portwatch/allowlist.json')

## Arguments

- `target`: Command argument.
- `port`: Command argument.

## Examples

```text
portwatch disallow 192.168.1.10 22
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

allowlist, allow


### allowlist

Show expected IP and port pairs.

# portwatch allowlist

## Synopsis

```text
portwatch allowlist [-h] [--file FILE]
```

## Description

Show expected IP and port pairs.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--file`: Path to the local JSON file to read or update. (default: '.portwatch/allowlist.json')

## Arguments

No positional arguments.

## Examples

```text
portwatch allowlist
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

allow, disallow


### name

Assign a friendly local label to a device.

# portwatch name

## Synopsis

```text
portwatch name [-h] [--file FILE] target name
```

## Description

Assign a friendly local label to a device.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--file`: Path to the local JSON file to read or update. (default: '.portwatch/device-names.json')

## Arguments

- `target`: Command argument.
- `name`: Command argument.

## Examples

```text
portwatch name 192.168.1.5 "Living room TV"
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

inventory


### inventory

Show devices from the latest scan and local neighbor cache.

# portwatch inventory

## Synopsis

```text
portwatch inventory [-h] [--scans-dir SCANS_DIR] [--names-file NAMES_FILE]
```

## Description

Show devices from the latest scan and local neighbor cache.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')
- `--names-file`: Configure the names file value for this command. (default: '.portwatch/device-names.json')

## Arguments

No positional arguments.

## Examples

```text
portwatch inventory
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

home, name, serve


### explain

Explain a risk rule in plain language.

# portwatch explain

## Synopsis

```text
portwatch explain [-h] [query]
```

## Description

Explain a risk rule in plain language.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)

## Arguments

- `query`: Command argument.

## Examples

```text
portwatch explain 445
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan


### serve

Serve the read-only dashboard on IPv4 loopback only.

# portwatch serve

## Synopsis

```text
portwatch serve [-h] [--port PORT] [--scans-dir SCANS_DIR]
```

## Description

Serve the read-only dashboard on IPv4 loopback only.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--port`: TCP port number or local dashboard port, depending on command. (default: 8765)
- `--scans-dir`: Directory containing timestamped scan snapshots. (default: 'scans')

## Arguments

No positional arguments.

## Examples

```text
portwatch serve --port 8765
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

home, inventory, history


### man

Display or export the full command and option reference.

# portwatch man

## Synopsis

```text
portwatch man [-h] [--export] [manual_command]
```

## Description

Display or export the full command and option reference.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--export`: Generate MANUAL.md and one page per command (default: False)

## Arguments

- `manual_command`: Command whose reference should be displayed

## Examples

```text
portwatch man scan
```
```text
portwatch man --export
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

help


## Global Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--version`: show program's version number and exit (default: not applicable)
- `--examples`: Print common PortWatch recipes (default: False)

## Files

- `scans/`: saved snapshots and resumable checkpoint.
- `portwatch.toml`: profiles and notification configuration.
- `MANUAL.md`: generated full command reference.
- `docs/commands/`: generated command-specific references.

## Raw SYN and OS Fingerprinting

Install the optional backend with `python -m pip install -e .[raw]`. Raw probing requires administrator/root privileges and Npcap (Windows) or libpcap (POSIX); missing prerequisites produce actionable guidance and switch to TCP connect. SYN packets leave source selection to the operating system, and every SYN-ACK causes a reset attempt. OS matches are ranked heuristics using TTL, TCP window/options/MSS/DF, and ICMP TTL; confidence is approximate, capped below certainty, and weak evidence is reported as unknown. Add patterns to `fingerprints.json` to tune the local catalog.

## Security Notes

Scan only systems you own or are authorized to assess. Timing options control load and reliability only; they do not provide stealth or evasion.
