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
