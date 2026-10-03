# Changelog

## 2.3.0 - 2026-10-03

- Added a checks plugin API with a documented Finding schema, automatic bundled check discovery, and trusted user checks via `--checks-dir`.
- Added bounded HTML login-form detection with page title and visible text evidence, weak TLS/certificate checks, and a unified cleartext-credentials rule.
- Added an explicit `--try-default-creds` opt-in: `--i-have-permission` is mandatory for every target, with a 16-entry curated catalog, five-attempt host cap, one attempt per second, timestamped logs with usernames/passwords masked, and mocked-only tests.
- Added CVE version-string hints from a bundled local catalog with 34 entries, official CVE links, and explicit possible-match/not-confirmed wording in scan, HTML, and JSON output.
- Added TLS RSA key-size, issuer/subject self-signing indicator, legacy TLS version, and weak cipher-suite observations with CVSS-style findings.
- Default scans remain detection-only and do not attempt credentials; no exploitation or credential brute forcing was added.

## 2.2.0 - 2026-10-03

- Added optional Scapy SYN probes with SYN-ACK/open, RST/closed, and no-reply/ICMP-unreachable filtered states; SYN-ACK responses trigger an RST cleanup attempt.
- Added raw capability checks for Scapy, administrator/root privileges, and Npcap/libpcap, with actionable messages and automatic TCP connect fallback.
- Added an editable 34-entry OS/device signature catalog and heuristic top-three confidence guesses from TTL, window, TCP options/MSS/DF, and ICMP TTL.
- Added scan method and OS confidence to terminal, HTML, local dashboard, and Nmap XML output.
- Kept Scapy in the optional `raw` package extra; core scanner dependencies remain unchanged.
- No source spoofing, MAC spoofing, fragmentation, decoys, IDS bypass, exploitation, or brute force were added.

## 2.1.0 - 2026-09-28

- Added IPv6 literals, ranges, bounded CIDRs, `-4`/`-6` family selection, family-aware sockets, and Windows/Linux NDP cache parsing.
- Expanded opt-in UDP checks to DNS, DHCPINFORM, TFTP, NTP, NetBIOS, SNMP, IPMI, SSDP, and mDNS with retries and explicit ambiguous-state reporting.
- Added six load/pacing templates, RTT-adaptive timeouts, timeout retries, and aggregate TCP/UDP rate limiting.
- Replaced port-job scheduling with a bounded asyncio queue and fixed worker pool while keeping the synchronous scanner API; added streamed JSONL checkpoints and resume validation.
- Added `man`, `man COMMAND`, and `man --export`, generated from argparse with one command reference per subcommand.
- Explicitly excluded evasion techniques; timing controls are for load and reliability only.

## 2.0.0 - 2026-09-28

- Added local-subnet `home`, interactive `wizard`, named TOML profiles, and `init`.
- Added per-IP expected-port allowlists and suppression from risk exit codes and diffs.
- Added ARP/OUI inventory, named devices, and newly identified device alerts.
- Added plain-English explanations, external service signatures, optional UDP probes, and HTTP header checks.
- Added a loopback-only dashboard and Discord, Slack, Telegram, and generic webhook notifications.
- Added Nmap XML import/export, command examples, manual, quickstart, cookbook, and FAQ.
- Retained the synchronous threaded scanner interface for v1 caller and integration-test compatibility.
- Compact scan/home/watch output hides unreachable hosts by default, supports `--show-down` and `--verbose`, and sorts responsive hosts by risk.
- Added merged ARP/neighbor-cache discovery and per-port grouped HTTP findings; reachable SMB is Medium unless SMBv1 is explicitly detected.

## 1.0.0

- Initial TCP scanning, risk findings, JSON persistence, diff/watch, and standalone HTML reporting.