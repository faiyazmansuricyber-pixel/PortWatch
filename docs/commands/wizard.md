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
