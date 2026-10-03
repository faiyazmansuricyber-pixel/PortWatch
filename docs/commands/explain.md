# portwatch explain

## Synopsis

```text
portwatch explain [-h] [query]
```

## Description

Explain a risk rule in plain language.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)

## Arguments

- `query`: Command argument.

## Examples

```text
portwatch explain 445
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan
