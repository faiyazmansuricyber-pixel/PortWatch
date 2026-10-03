# PortWatch Quickstart

## Install

Install Python 3.10 or newer, then from the repository directory run `python -m pip install -e .`. To run tests, install the development dependency with `python -m pip install -r requirements.txt`.

## Initialize configuration

Run `portwatch init` to create `portwatch.toml`. The included `home` profile selects common home-network ports with a short timeout and host discovery. `portwatch scan 192.168.1.10 --profile home` uses the profile; explicit command-line values override it.

## Run a first scan

Run `portwatch home` to detect a private IPv4 subnet and scan common ports, or run `portwatch wizard` for an interactive target/ports flow. By default, output hides unreachable targets, sorts live hosts by risk, and shows a one-line summary. Add `--show-down` to list unresponsive addresses and `--verbose` for port states, banners, device details, and full what/why/fix guidance. ARP-cache entries are merged with TCP discovery so a device with no responding TCP ports can still appear as up with its MAC/vendor when available. A Critical or High finding results in status code 2 unless all affected host-port pairs are allowlisted.

Use `portwatch scan -6 ::1 --ports 22,80` to select IPv6, or `-4` for IPv4-only name resolution. Use `--timing 0` for a very cautious timeout/retry/pacing profile through `--timing 5` for the fastest profile. `--resume` restores finished checks from the JSONL checkpoint after an interruption; the target set, selected ports, and UDP mode must match.

For a raw SYN scan or OS estimate, install the optional dependency with `python -m pip install -e ".[raw]"`, then run in an elevated terminal with Npcap (Windows) or libpcap (POSIX): `portwatch scan 192.168.1.1 --ports 22,80,443 --syn --os`. If a prerequisite is absent, PortWatch prints the specific remedy and falls back to TCP connect. OS results are ranked heuristics, not identification certainty.

PortWatch 2.3 runs bundled login-form, weak-TLS, and cleartext-protocol checks and accepts trusted Python checks through `--checks-dir`. CVE hints are informational local version-string matches only. Default credential testing is off unless `--try-default-creds` is explicitly set; it also requires `--i-have-permission` for every target, tries at most five bundled defaults per host at one attempt per second, and writes a timestamped audit log with usernames and passwords masked. It is not part of the normal passive scan or watch loop.

## Baseline expected services

Use `portwatch allow 192.168.1.10 22` for an approved SSH service. `portwatch allowlist` displays the current baseline. An expected port stays visible in scan output, but it does not raise the risk exit code or appear as a diff/watch alert. Remove it with `portwatch disallow IP PORT`.

## Review and monitor

`portwatch diff 192.168.1.10` compares its latest two snapshots. `portwatch report` writes a standalone HTML report. `portwatch watch 192.168.1.10 --interval 300` monitors every five minutes. Run `portwatch serve` to open the local-only dashboard at `http://127.0.0.1:8765/`.

Only scan systems you own or have explicit authorization to assess. A public target additionally requires `--i-have-permission`.