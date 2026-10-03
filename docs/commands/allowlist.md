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
