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
