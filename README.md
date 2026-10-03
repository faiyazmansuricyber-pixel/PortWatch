# PortWatch 2.3.0

## 1. PROJECT OVERVIEW

PortWatch is for ongoing visibility and plain-English risk explanation on networks you are authorized to monitor. It records scan snapshots, compares changes, and reports observed services and exposure findings. It is not a replacement for Nmap's scanning depth, stealth, or protocol coverage; Nmap is better for raw scan speed and scale, its OS fingerprint database size, protocol coverage, NSE scripting, and evasion/stealth.

## 2. FULL FEATURE LIST

### Scanning

- Concurrent TCP connect scans with selectable ports, worker count, timeout, and aggregate rate limit: `scan`; `--ports`, `--threads`, `--timeout`, `--rate-limit`.
- Target selectors accept IPv4/IPv6, hostnames, bounded CIDRs/ranges, and a target file: `scan`; `-4`, `-6`, `--targets-file`.
- Pacing templates, retries, and delays: `scan`, `watch`, `home`; `--timing`.
- Bounded service greetings, signature-based service/version hints, HTTP header checks, and TLS certificate/connection inspection run automatically for eligible open ports.
- Optional Scapy SYN state checks with TCP-connect fallback when raw prerequisites are missing: `scan`, `watch`, `home`; `--syn`.
- SYN-open ports receive TCP-connect service, TLS, and HTTP detail collection by default; `--syn-banners` enables it and `--no-syn-banners` disables it.
- Heuristic OS/device guesses from SYN-ACK and ICMP observations: `--os` (implies `--syn`), `--fingerprints-file`.
- Nine bounded UDP protocol probes: `--udp`.
- JSONL checkpoints and resume of completed checks: `--resume`, `--checkpoint-file`.

### Discovery

- TCP reachability checks and local ARP/neighbor-cache observations identify responsive hosts: enabled by default for `scan`, `watch`, and `home`; `--no-discovery` scans selected addresses without reachability filtering.
- Local MAC/vendor lookup uses the OS neighbor cache and bundled partial OUI data; `inventory` displays inventory and `name` sets a device label.

### Risk/findings

- Port exposure scoring, expected-port annotations, and English explanations: findings are added during scans; use `allow`, `disallow`, `allowlist`, and `explain` to manage or inspect them.
- Bundled checks detect HTML login forms, weak TLS evidence, and cleartext-credential services. Trusted additional check files load through `--checks-dir`.
- The login detector looks for a password field plus a username/text field and records page title and visible text. It follows bounded same-origin redirects on supported web ports.
- TLS findings cover certificate expiry, an issuer/subject self-signing indicator, short RSA public keys, legacy TLS versions, and observed RC4/3DES/NULL suites.
- CVE hints match literal substrings in observed service/version text and link to the CVE record. They are informational only and are worded as “possible match based on version string, not confirmed.”
- Default-credential testing is separate and off by default: `scan --try-default-creds` requires `--i-have-permission`, uses only the bundled catalog, caps at five attempts per host and one attempt per second, and writes a timestamped log with usernames/passwords masked.

### Reporting

- Timestamped JSON snapshots are saved under `scans/`; `history` lists them.
- Terminal, JSON, CSV, and Nmap XML output: `scan --output {json,csv,nmap-xml}`; `--output-file` writes the selected output to a path.
- Standalone HTML reports: `scan --report` or `report`.
- Nmap XML can be imported by `diff --before` / `--after` and exported with `scan --output nmap-xml`.

### Monitoring

- Repeated scans and change notifications: `watch --interval`; optional generic webhook, Discord, Slack, and Telegram settings are read from `portwatch.toml`.
- A read-only dashboard is served on IPv4 loopback: `serve`.

### CLI/UX

- Local-subnet scan, interactive setup, and starter configuration: `home`, `wizard`, `init`.
- Named TOML profiles and command-specific help, examples, and generated command references: `--profile`, `--config`, `--examples`, `help`, and `man`.
- Expected-port baselines and device labels: `allow`, `disallow`, `allowlist`, `name`, `inventory`.
- Expanded port states, banners, and finding explanations: `--verbose`; unreachable targets: `--show-down`; disable ANSI color: `--no-color`.

### Safety

- Public targets require `--i-have-permission`. Default scans do not attempt credentials.
- Credential tests are opt-in, require `--i-have-permission` even for private targets, use no wordlist, and are limited to the bundled defaults and stated per-host cap.
- PortWatch does not implement exploitation, credential brute forcing, or evasion/stealth features. User checks are Python code executed locally; use trusted files only.

## 3. QUICKSTART

Replace the repository and directory placeholders with the repository URL and clone directory you use:

```text
git clone <repository-url>
cd <repository-directory>
python -m venv .venv
```

Activate the environment, then install and run PortWatch:

```powershell
# PowerShell
.venv\Scripts\Activate.ps1
```

```sh
# Linux or macOS
source .venv/bin/activate
```

```sh
python -m pip install -e .
portwatch home
```

For tests, install `pytest` with `python -m pip install -r requirements.txt`, then run `python -m pytest`.

Only `--syn` and `--os` require the optional Scapy extra, raw-socket administrator/root privileges, and a packet-capture library: install with `python -m pip install -e ".[raw]"`; Windows requires Npcap, and Linux/macOS require libpcap. Ordinary TCP-connect scans do not require these.

The bundled `portwatch.toml` is optional; a missing configuration file is accepted. Run `portwatch init` to create a starter configuration. Add `--i-have-permission` for public targets. Credential testing additionally requires this flag for every target and is not part of `portwatch home`.

## 4. COMMAND REFERENCE

See the [full manual](MANUAL.md) and the generated pages under [`docs/commands/`](docs/commands/scan.md). They document each subcommand and its flags.

## 5. PORTWATCH VS NMAP

| Area | PortWatch | Nmap |
| --- | --- | --- |
| Ease of use | Guided `home` and `wizard` flows, named profiles, allowlists, and command-specific explanations. | Broader operator toolset; less centered on PortWatch's guided baseline workflow. |
| Change tracking and baselining | Built-in timestamped snapshots, `diff`, `watch`, and expected TCP-port allowlists. | Can export scan results, but ongoing baselines and change monitoring generally need an additional workflow. |
| Plain-English findings | Built-in severity, risk scores, and what/why/how explanations. | Provides scan and script results; it is not organized around PortWatch's same built-in risk explanation format. |
| Report quality | Self-contained HTML reports plus JSON and CSV. | Mature XML and text output; standalone HTML reporting is generally supplied by other tooling. |
| Raw scan speed and scale | A bounded asyncio queue and worker pool; not designed for internet-scale speed. | Better optimized for raw scan speed and large-scale scanning. |
| OS fingerprint depth | Editable heuristic signatures based on observed TCP/IP and ICMP fields. | Larger, mature OS fingerprint database and deeper identification. |
| Protocol coverage | TCP plus nine conservative UDP probes. | Broader protocol coverage. |
| Scripting | No equivalent built-in network script engine; `--checks-dir` runs local Python checks over results. | NSE provides a larger network scripting ecosystem. |
| Evasion/stealth | No evasion or stealth modes. | Offers more scan and evasion controls; these do not replace authorization. |

**Single-environment benchmark:** 65,535 TCP ports on `127.0.0.1` took 59.72 seconds in this workspace on Windows with Python 3.14.7, 200 workers, a 0.35-second timeout, and discovery disabled; 16 ports were reported open. This is one measurement on one environment, not a general performance claim or a controlled comparison with Nmap.

## 6. KNOWN LIMITATIONS

- UDP coverage is nine probes. No response is `open|filtered`, not proof of an open service.
- Discovery depends on common TCP probes and local neighbor-cache visibility; use `--no-discovery` to avoid skipping a selected target.
- OS guesses are heuristics from TTL, TCP window/options/MSS/DF, and ICMP TTL; confidence is approximate and guesses are not definitive.
- TLS self-signed detection is an issuer/subject match indicator, not cryptographic signature verification. TLS and cipher probes also depend on the local Python/OpenSSL capabilities.
- Login detection inspects bounded HTML from supported web ports and follows at most three same-origin redirects; JavaScript-rendered forms or forms outside that surface may be missed.
- Credential testing was tested with mocked transports only; it was not run against the live scan target. It can trigger account lockouts and its success/failure detection is heuristic.
- CVE hints are literal-substring matches from a local catalog. They can miss versions or produce false matches; they do not establish that a target is vulnerable. The one live scan of `192.168.1.1` produced no CVE hint.
- The scanner does not negotiate SMB dialects. An open port 445 alone does not identify SMBv1; the cleartext finding requires explicit structured SMBv1 evidence.
- A live scan of `192.168.1.1` verified login-form findings on ports 80 and 443 and TLS 1.0/1.1 support once. This is one scan, not repeated field validation.

## 7. SAFETY

Only scan systems and networks you own or have explicit permission to assess. Public targets require `--i-have-permission`; that flag is an operator confirmation, not a technical authorization check.

Default scans do not submit credentials. `--try-default-creds` is opt-in, requires `--i-have-permission` for every target including private ones, makes at most five attempts per host at no more than one attempt per second, and writes a timestamped audit log with usernames and passwords masked. It can still trigger account lockouts. No exploitation, credential brute forcing, or evasion/stealth is implemented.

## 8. SCREENSHOTS

- [SCREENSHOT: compact home output]
- [SCREENSHOT: dashboard]
- [SCREENSHOT: allowlist diff before/after]
- [SCREENSHOT: TLS/login-page finding]

## 9. LICENSE AND ROADMAP

PortWatch is licensed under the [MIT License](LICENSE).

Roadmap items not implemented:
- Make SYN-state and service-detail collection one inseparable mode; today SYN banner/TLS/HTTP enrichment is default-on but can be disabled with `--no-syn-banners`.
- Expand the local CVE catalog beyond its current 34 literal-substring entries and add version-range-aware matching.
- Expand the OS/device fingerprint catalog beyond its current heuristic signatures.
- Add broader protocol detection and support for JavaScript-rendered login forms.