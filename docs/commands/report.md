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
