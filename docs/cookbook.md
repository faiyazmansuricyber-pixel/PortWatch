# PortWatch Cookbook

## Keep an approved service out of alerts

```powershell
portwatch allow 192.168.1.20 22
portwatch scan 192.168.1.20 --ports top100
portwatch diff 192.168.1.20
```

Expected services remain marked in scan output and do not trigger change alerts. Baseline only services you have reviewed and approved.

## Import and compare Nmap output

```powershell
nmap -oX baseline.xml 192.168.1.20
portwatch diff --before baseline.xml --after scans/scan-latest.json
portwatch scan 192.168.1.20 --ports top100 --output nmap-xml --output-file portwatch.xml
```

PortWatch imports host addresses, port state, service name, and version from Nmap XML. It does not import scripts, OS guesses, or Nmap-specific evidence.

## Extend service signatures

Add objects to the `signatures` array in the workspace `signatures.json` file. Each object may include `name`, `port`, a short `probe` string (or `hex:` followed by hex-encoded bytes), a Python-compatible regular expression, `service`, and numeric or named `version_group`. Probes are limited to 512 characters. Keep probes observational and safe; signatures do not execute scripts or authenticate.

## Set notifications

In `portwatch.toml`, set `discord`, `slack`, or `webhook` to the provider's incoming webhook URL. Telegram needs `telegram_bot_token` and `telegram_chat_id`. Do not commit secrets. Test endpoints in a private channel before enabling continuous watch.

## Use limited UDP checks

`portwatch scan 192.168.1.20 --ports 53,80 --udp` scans selected TCP ports and separately probes UDP DNS (53), DHCPINFORM (67), TFTP (69), NTP (123), NetBIOS name service (137), SNMP (161), IPMI RMCP (623), SSDP (1900), and mDNS (5353). UDP silence is `open|filtered`; only an ICMP port-unreachable response is called closed. TFTP sends an empty datagram and DHCP uses INFORM rather than requesting a lease.

## Select IPv6 and a pacing template

```powershell
portwatch scan -6 ::1 --ports 22,80 --timing 2
portwatch scan -4 192.168.1.10 --ports top100 --timing 1 --rate-limit 10
portwatch scan 2001:db8::/120 --ports 443
```

Timing levels range from `0` (most cautious) to `5` (fastest). They adjust concurrency, timeout, retries, and small load-smoothing delays only. They do not provide stealth or detection bypass.

## Resume interrupted work

```powershell
portwatch scan 127.0.0.1 --ports 1-65535
portwatch scan 127.0.0.1 --ports 1-65535 --resume
```

Completed checks are appended to `scans/portwatch-checkpoint.jsonl`; `--resume` requires the same target addresses, ports, and UDP mode. A successful completion removes the checkpoint. Pass `--checkpoint-file PATH` to select another checkpoint.

## Export the command manual

`portwatch man` prints the full generated reference. `portwatch man scan` prints one command page. `portwatch man --export` writes `MANUAL.md` and a Markdown page for every command under `docs/commands/`.

## Name devices

`portwatch name 192.168.1.20 "Living room TV"` adds a local label. `portwatch inventory` shows latest scanned hosts enriched by the current OS ARP cache and bundled offline OUI prefixes.