"""Concurrent TCP connect scanner with optional discovery and partial results."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import random
import socket
import threading
import time
from typing import Any, Callable
from pathlib import Path

from .banner import SERVICE_PORTS, detect_service
from .checkpoint import checkpoint_key, load_checkpoint
from .discovery import host_is_up
from .http_checks import inspect_http, inspect_login_page
from .inventory import read_arp_table, read_neighbor_table
from .net import create_connection, address_family
from .risk import assess_host
from .udp import UDP_PORTS, scan_udp
from .syn_scan import probe_icmp_ttl, scan_syn
from .os_fingerprint import load_fingerprints, match_fingerprint
from .checks import apply_checks, load_checks
from .cve_hints import match_cve_hints


class RateLimiter:
    """Serialize connection starts to honor a maximum aggregate rate."""

    def __init__(self, rate: float | None) -> None:
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.lock = threading.Lock()
        self.next_start = 0.0

    def wait(self) -> None:
        """Wait until the next connection start is allowed."""
        if not self.interval:
            return
        with self.lock:
            delay = self.next_start - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            self.next_start = max(self.next_start, time.monotonic()) + self.interval


class AdaptiveTimeout:
    """Track successful RTTs and adapt a bounded per-attempt timeout."""

    def __init__(self, initial: float) -> None:
        self.initial = initial
        self.rtt = initial
        self.lock = threading.Lock()

    def current(self) -> float:
        """Return a timeout clamped between 50 ms and the configured ceiling."""
        with self.lock:
            return max(0.05, min(self.initial, self.rtt * 2.5))

    def observe(self, elapsed: float) -> None:
        """Update an exponential moving average after a successful connection."""
        with self.lock:
            self.rtt = 0.8 * self.rtt + 0.2 * max(0.001, elapsed)


def scan_targets(
    targets: list[dict[str, str]], ports: list[int], timeout: float = 1.0,
    threads: int = 200, rate_limit: float | None = None, discovery: bool = True,
    progress: Callable[[int, int], None] | None = None,
    udp: bool = False,
    retries: int = 0,
    delay: float = 0.0,
    jitter: float = 0.0,
    resume: bool = False,
    checkpoint_path: str | Path | None = None,
    syn: bool = False,
    os_detect: bool = False,
    fingerprints_path: str | Path | None = None,
    syn_banners: bool = True,
    checks_dir: str | Path | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Scan target IPs concurrently; return host data and whether interrupted."""
    limiter = RateLimiter(rate_limit)
    adaptive_timeout = AdaptiveTimeout(timeout)
    results: list[dict[str, Any]] = []
    interrupted = False
    discovered: list[dict[str, str]] = []
    if discovery and not udp:
        target_families = {address_family(item["ip"]) for item in targets}
        if target_families == {socket.AF_INET}:
            arp_table = read_arp_table()
        elif target_families == {socket.AF_INET6}:
            arp_table = read_neighbor_table(socket.AF_INET6)
        else:
            arp_table = read_neighbor_table(socket.AF_UNSPEC)
        target_ips = {item["ip"] for item in targets}
        arp_reachable = target_ips.intersection(arp_table)
        tcp_reachable: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, max(1, len(targets)))) as pool:
            futures = {pool.submit(host_is_up, item["ip"], timeout, limiter.wait): item for item in targets}
            try:
                for future in concurrent.futures.as_completed(futures):
                    item = futures[future]
                    try:
                        reachable = future.result()
                    except OSError:
                        reachable = False
                    if reachable:
                        tcp_reachable.add(item["ip"])
            except KeyboardInterrupt:
                for future in futures:
                    future.cancel()
                return results, True
        for item in targets:
            ip = item["ip"]
            if ip in tcp_reachable or ip in arp_reachable:
                source = "tcp+arp" if ip in tcp_reachable and ip in arp_reachable else "tcp" if ip in tcp_reachable else "arp"
                discovered.append({**item, "_discovery_method": source, "_arp_mac": arp_table.get(ip, "")})
            else:
                results.append(assess_host({**item, "status": "unreachable", "ports": [], "findings": [], "risk_score": 0, "risk_level": "Info"}))
    else:
        discovered = targets

    by_ip: dict[str, dict[str, Any]] = {
        item["ip"]: {
            **{key: value for key, value in item.items() if not key.startswith("_")},
            "status": "up" if discovery else "scanned",
            "scan_method": "SYN" if syn else "TCP connect",
            "discovery_method": item.get("_discovery_method"),
            "mac_address": item.get("_arp_mac") or None,
            "ports": [], "findings": [], "risk_score": 0, "risk_level": "Info",
        }
        for item in discovered
    }
    loaded_checks = load_checks(checks_dir)
    interrupted = False
    try:
        asyncio.run(_run_async_jobs(
            discovered, targets, ports, by_ip, timeout, threads, limiter, retries, delay,
            jitter, adaptive_timeout, progress, udp, resume, checkpoint_path,
            syn, syn_banners, os_detect, fingerprints_path, checks_dir,
        ))
    except KeyboardInterrupt:
        interrupted = True
    for host in by_ip.values():
        host["ports"].sort(key=lambda item: item["port"])
        for port_result in host["ports"]:
            hints = match_cve_hints(port_result)
            if hints:
                port_result["cve_hints"] = hints
            else:
                port_result.pop("cve_hints", None)
        results.append(apply_checks(assess_host(host), loaded_checks=loaded_checks))
    results.sort(key=lambda item: item["ip"])
    return results, interrupted


async def _run_async_jobs(
    discovered: list[dict[str, str]], targets: list[dict[str, str]], ports: list[int], by_ip: dict[str, dict[str, Any]],
    timeout: float, threads: int, limiter: RateLimiter, retries: int, delay: float,
    jitter: float, adaptive_timeout: AdaptiveTimeout, progress: Callable[[int, int], None] | None,
    udp: bool, resume: bool, checkpoint_path: str | Path | None,
    syn: bool, syn_banners: bool, os_detect: bool, fingerprints_path: str | Path | None,
    checks_dir: str | Path | None,
) -> None:
    """Schedule jobs through a bounded asyncio queue and stream checkpoint records."""
    loop = asyncio.get_running_loop()
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(max_workers=threads, thread_name_prefix="portwatch-io"))
    total = len(discovered) * (len(ports) + (len(UDP_PORTS) if udp else 0))
    def iter_jobs():
        for item in discovered:
            for port in ports:
                yield item["ip"], "tcp", port
            if udp:
                for port in sorted(UDP_PORTS):
                    yield item["ip"], "udp", port
    key = checkpoint_key(targets, ports, udp, "syn" if syn else "connect", os_detect, syn_banners)
    completed: dict[tuple[str, str, int], dict[str, Any]] = {}
    path = Path(checkpoint_path) if checkpoint_path else None
    if resume:
        if path is None:
            raise ValueError("A checkpoint path is required with --resume.")
        completed = load_checkpoint(path, key)
        for (ip, _protocol, _port), record in completed.items():
            if ip in by_ip:
                by_ip[ip]["ports"].append(_result_from_checkpoint(record))
    remaining = (job for job in iter_jobs() if job not in completed)
    done_count = len(completed)
    queue: asyncio.Queue[tuple[str, str, int] | None] = asyncio.Queue(maxsize=max(threads * 2, 1))
    checkpoint = None
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not resume:
            path.write_text(json.dumps({"_meta": key}) + "\n", encoding="utf-8")
        checkpoint = path.open("a", encoding="utf-8")

    async def producer() -> None:
        for job in remaining:
            await queue.put(job)
        for _ in range(threads):
            await queue.put(None)

    async def worker() -> None:
        nonlocal done_count
        while True:
            job = await queue.get()
            try:
                if job is None:
                    return
                ip, protocol, port = job
                if protocol == "udp":
                    result = await asyncio.to_thread(scan_udp, ip, port, timeout, retries, delay, limiter.wait)
                elif syn:
                    result = await asyncio.to_thread(scan_syn, ip, port, timeout, retries, delay, jitter, limiter.wait)
                    if result.get("state") == "open" and syn_banners:
                        detail = await asyncio.to_thread(_syn_service_details, ip, port, timeout, limiter)
                        result.update(detail)
                    result.setdefault("service", SERVICE_PORTS.get(port, "Unknown"))
                    result.setdefault("banner", "")
                    result.setdefault("version", None)
                    result.setdefault("tls", None)
                else:
                    result = await asyncio.to_thread(_scan_port, ip, port, timeout, limiter, retries, delay, jitter, adaptive_timeout)
                result.setdefault("port", port)
                if protocol == "tcp":
                    result.setdefault("protocol", "tcp")
                record = {"ip": ip, **result}
                by_ip[ip]["ports"].append(result)
                if checkpoint:
                    checkpoint.write(json.dumps(record, separators=(",", ":")) + "\n")
                    checkpoint.flush()
                done_count += 1
                if progress:
                    progress(done_count, total)
            finally:
                queue.task_done()

    tasks = [asyncio.create_task(worker()) for _ in range(threads)]
    producer_task = asyncio.create_task(producer())
    try:
        await producer_task
        await queue.join()
        await asyncio.gather(*tasks)
        if syn and os_detect:
            fingerprints = load_fingerprints(fingerprints_path)
            for item in discovered:
                host = by_ip[item["ip"]]
                tcp_evidence = next((port.get("os_evidence") for port in host["ports"] if port.get("os_evidence")), {})
                limiter.wait()
                icmp_ttl = await asyncio.to_thread(probe_icmp_ttl, item["ip"], timeout)
                evidence = {**tcp_evidence, "icmp_ttl": icmp_ttl}
                host["os_fingerprint"] = match_fingerprint(evidence, fingerprints)
        elif os_detect:
            for host in by_ip.values():
                host["os_fingerprint"] = {"method": "unavailable", "status": "unknown", "confidence": 0, "guesses": []}
    finally:
        if not producer_task.done():
            producer_task.cancel()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(producer_task, *tasks, return_exceptions=True)
        if checkpoint:
            checkpoint.close()
    if path is not None:
        path.unlink(missing_ok=True)


def _result_from_checkpoint(record: dict[str, Any]) -> dict[str, Any]:
    """Remove checkpoint-only address field to restore normal per-port shape."""
    return {key: value for key, value in record.items() if key != "ip"}


def _syn_service_details(host: str, port: int, timeout: float, limiter: RateLimiter) -> dict[str, Any]:
    """Collect the same bounded service details used by TCP-connect scans."""
    detail = detect_service(host, port, timeout, limiter.wait)
    limiter.wait()
    http_details = inspect_http(host, port, timeout)
    if http_details:
        detail["http_checks"] = http_details
    login_page = inspect_login_page(host, port, timeout, limiter.wait)
    if login_page:
        detail["login_page"] = login_page
    return detail


def _scan_port(host: str, port: int, timeout: float, limiter: RateLimiter, retries: int = 0, delay: float = 0.0, jitter: float = 0.0, adaptive_timeout: AdaptiveTimeout | None = None) -> dict[str, Any]:
    """Classify a single TCP connection and gather service details when open."""
    for attempt in range(retries + 1):
        limiter.wait()
        if delay or jitter:
            time.sleep(max(0.0, delay + random.uniform(-jitter, jitter)))
        attempt_timeout = adaptive_timeout.current() if adaptive_timeout else timeout
        started = time.monotonic()
        try:
            with create_connection(host, port, attempt_timeout):
                pass
            if adaptive_timeout:
                adaptive_timeout.observe(time.monotonic() - started)
            detail = detect_service(host, port, attempt_timeout, limiter.wait)
            limiter.wait()
            http_details = inspect_http(host, port, attempt_timeout)
            if http_details:
                detail["http_checks"] = http_details
            login_page = inspect_login_page(host, port, attempt_timeout, limiter.wait)
            if login_page:
                detail["login_page"] = login_page
            return {"port": port, "state": "open", **detail, "attempts": attempt + 1, "rtt_seconds": time.monotonic() - started}
        except ConnectionRefusedError:
            return {"port": port, "state": "closed", "service": None, "banner": "", "version": None, "tls": None, "attempts": attempt + 1}
        except (TimeoutError, socket.timeout):
            if attempt < retries:
                continue
            return {"port": port, "state": "filtered", "service": None, "banner": "", "version": None, "tls": None, "attempts": attempt + 1}
        except OSError:
            if attempt < retries:
                continue
            return {"port": port, "state": "filtered", "service": None, "banner": "", "version": None, "tls": None, "attempts": attempt + 1}
    return {"port": port, "state": "filtered", "service": None, "banner": "", "version": None, "tls": None, "attempts": retries + 1}