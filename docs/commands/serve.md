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
