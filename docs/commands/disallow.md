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
