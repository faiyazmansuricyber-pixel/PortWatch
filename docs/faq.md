# PortWatch FAQ

## Why is PortWatch not as fast or comprehensive as Nmap?

PortWatch uses a bounded asyncio queue with a fixed I/O worker pool and a deliberately small set of probes. Nmap has extensive optimization, a larger protocol fingerprint database, broad UDP handling, OS detection, and mature network-scale workflows. Use Nmap when those capabilities are required; PortWatch adds easy baselines, explanations, and monitoring.

## Why does UDP say `open|filtered`?

UDP has no connection handshake. If a target sends no reply, a basic scanner cannot know whether the service is open or a firewall dropped the datagram. PortWatch checks DNS, DHCPINFORM, TFTP, NTP, NetBIOS, SNMP, IPMI, SSDP, and mDNS, but does not claim definitive state from silence.

## How does IPv6 selection work?

Use `-6` to restrict hostname resolution to AAAA/IPv6 addresses, `-4` for IPv4, or provide an address/CIDR directly. IPv6 CIDRs and explicit ranges are capped at 65,536 addresses. Local NDP observations come from `ip -6 neigh` on Linux or `netsh interface ipv6 show neighbors` on Windows.

## What does `--resume` restore?

PortWatch writes each finished check to a JSONL checkpoint while the bounded queue is running. Resume validates the exact resolved target set, ports, and UDP setting, restores completed port records, and schedules only unfinished checks. Change those inputs and the checkpoint is rejected.

## Are timing levels an evasion mode?

No. Levels 0-5 control concurrency, timeout, retries, and small pacing delays to manage load and reliability. PortWatch has no decoys, spoofing, fragmentation, IDS bypass, or stealth options.

## Why did `--syn` fall back to TCP connect?

Raw SYN probing needs the optional Scapy extra, administrator/root raw-socket privileges, and Npcap/libpcap. PortWatch checks these before starting; the notice names the missing prerequisite and a suggested fix. The scan still runs with ordinary TCP connect probes.

## Are OS fingerprint guesses definitive?

No. TTL, TCP window/options/MSS/DF, and ICMP TTL overlap across operating systems and are affected by routing and middleboxes. PortWatch reports up to three ranked guesses and confidence percentages, caps scores below certainty, and labels low-confidence results unknown. Edit `fingerprints.json` to add local patterns, but validate them in your own environment.

## Why is my device missing from inventory?

MAC information is read from the local operating system's ARP/neighbor cache (`arp -a` on Windows and `ip neigh` on Linux). A current cache entry normally requires the device to be on the same layer-2 network. PortWatch does not send ARP sweeps. A cached device is merged with TCP discovery and can show as up even when it has no open selected TCP ports. Vendor data is a small partial offline OUI table.

## Why do I only see a short summary?

Scan and home output hide unreachable targets and sort responsive hosts by risk. Add `--show-down` to list unreachable addresses or `--verbose` to show port states, banners, device details, and complete finding explanations.

## Why is SMB on port 445 Medium?

A reachable SMB listener does not prove SMBv1 is enabled. PortWatch reports the exposure as Medium and raises it to High only when explicit structured SMBv1 evidence is present; PortWatch does not negotiate SMB dialects.

## What does allowlisting suppress?

An allowlist entry is an IP address plus TCP port. It labels the service as expected and excludes findings on that port from the Critical/High exit-code calculation and excludes matching port changes from diff/watch notifications. It does not hide unrelated hosts, device discoveries, or ports.

## Is the dashboard remotely accessible?

No. The HTTP server binds only to `127.0.0.1`. The dashboard is read-only and unauthenticated, so keep it local.

## Why keep threads instead of asyncio?

The public `scan_targets` API remains synchronous for compatibility, but internally an asyncio queue feeds a fixed-size I/O worker pool. Completed results are streamed to a JSONL checkpoint. PortWatch is not designed as a high-speed scanner.

## Where are configuration and scan files?

`portwatch.toml` is the workspace config, `.portwatch/allowlist.json` and `.portwatch/device-names.json` hold local operator data, `scans/` stores snapshots, and `signatures.json` may override/extend the bundled service signatures.