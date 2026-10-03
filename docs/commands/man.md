# portwatch man

## Synopsis

```text
portwatch man [-h] [--export] [manual_command]
```

## Description

Display or export the full command and option reference.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--export`: Generate MANUAL.md and one page per command (default: False)

## Arguments

- `manual_command`: Command whose reference should be displayed

## Examples

```text
portwatch man scan
```
```text
portwatch man --export
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

help
