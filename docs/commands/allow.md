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
