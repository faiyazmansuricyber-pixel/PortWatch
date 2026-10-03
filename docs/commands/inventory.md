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
