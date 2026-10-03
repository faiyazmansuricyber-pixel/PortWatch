# portwatch init

## Synopsis

```text
portwatch init [-h] [--config CONFIG] [--force]
```

## Description

Write a documented starter configuration file.

## Options

- `-h, --help`: show this help message and exit (default: not applicable)
- `--config`: Path to the TOML configuration file. (default: 'portwatch.toml')
- `--force`: Replace an existing configuration file. (default: False)

## Arguments

No positional arguments.

## Examples

```text
portwatch init
```

## Exit Codes

- `0`: Command completed; scans contain no unexpected Critical or High findings.
- `1`: Invalid input, unreadable data, or operational failure.
- `2`: Scan found an unexpected Critical or High finding.
- `130`: Scan interrupted; checkpoint data may be resumed with `--resume`.

## Related Commands

scan --profile
