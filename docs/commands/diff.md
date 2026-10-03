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
