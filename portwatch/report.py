"""Self-contained HTML, JSON, and CSV report renderers."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any


def write_html(scan: dict[str, Any], output: str | Path, changes: dict[str, Any] | None = None) -> Path:
    """Write a self-contained responsive HTML report with findings and changes."""
    hosts = scan.get("hosts", [])
    findings = [finding | {"ip": host.get("ip")} for host in hosts for finding in host.get("findings", [])]
    open_count = sum(port.get("state") == "open" for host in hosts for port in host.get("ports", []))
    high_count = sum(finding.get("severity") in {"Critical", "High"} for finding in findings)
    metadata = scan.get("metadata", {})
    method = html.escape(str(metadata.get("method", "TCP connect")))
    fallback_note = f"<p class='empty'>Raw scan fallback: {html.escape(str(metadata['raw_fallback_reason']))}</p>" if metadata.get("raw_fallback_reason") else ""
    host_rows = []
    for host in hosts:
        open_ports = [item for item in host.get("ports", []) if item.get("state") == "open"]
        ports = ", ".join(f"{item['port']}/{html.escape(item.get('service') or 'unknown')}" for item in open_ports) or "None observed"
        os_result = host.get("os_fingerprint") or {}
        guesses = os_result.get("guesses", [])
        os_summary = f"{html.escape(guesses[0]['name'])} ({os_result.get('confidence', 0)}% heuristic)" if os_result.get("status") == "likely" and guesses else "unknown"
        method = html.escape(host.get("scan_method", scan.get("metadata", {}).get("method", "TCP connect")))
        host_rows.append(f"<tr><td>{html.escape(host.get('ip', ''))}</td><td>{html.escape(host.get('status', ''))}</td><td>{ports}</td><td>{method}</td><td>{os_summary}</td><td><span class='badge {html.escape(host.get('risk_level', 'Info').lower())}'>{html.escape(host.get('risk_level', 'Info'))}</span></td><td>{host.get('risk_score', 0)}</td></tr>")
    finding_rows = [
        f"<article class='finding {html.escape(item['severity'].lower())}'><div><span class='badge {html.escape(item['severity'].lower())}'>{html.escape(item['severity'])}</span> <strong>{html.escape(str(item.get('ip')))}:{item['port']}</strong></div><p><b>What it is:</b> {html.escape(item.get('what_it_is', item.get('service', 'Observed service')))}</p><p><b>Why it matters:</b> {html.escape(item.get('why_it_matters', item['reason']))}</p><small><b>How to fix:</b> {html.escape(item.get('how_to_fix', item['recommendation']))}</small></article>"
        for item in findings
    ] or ["<p class='empty'>No configured risk rules matched the observed services.</p>"]
    cve_hint_rows = []
    for host in hosts:
        for port in host.get("ports", []):
            for hint in port.get("cve_hints", []):
                link = html.escape(str(hint.get("url", "")), quote=True)
                cve_id = html.escape(str(hint.get("cve_id", "")))
                cve_hint_rows.append(
                    f"<li><strong>{html.escape(str(host.get('ip', '')))}:{port.get('port')}</strong> "
                    f"<a href='{link}' target='_blank' rel='noopener noreferrer'>{cve_id}</a>: "
                    f"{html.escape(str(hint.get('message', 'possible match based on version string, not confirmed')))}. "
                    f"{html.escape(str(hint.get('summary', '')))}</li>"
                )
    cve_hint_markup = "<ul>" + "".join(cve_hint_rows) + "</ul>" if cve_hint_rows else "<p class='empty'>No local CVE version-string hints matched.</p>"
    change_rows = [f"<li><span class='badge {html.escape(item['severity'].lower())}'>{html.escape(item['severity'])}</span> {html.escape(item['message'])}</li>" for item in (changes or {}).get("changes", [])]
    change_markup = "<ul>" + "".join(change_rows) + "</ul>" if change_rows else "<p class='empty'>No scan changes recorded.</p>"
    content = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>PortWatch report</title>
<style>
:root{{color-scheme:light dark;--bg:#f1f4f2;--panel:#fff;--ink:#17231f;--muted:#62716b;--line:#d7dfda;--accent:#087f68;--critical:#b42318;--high:#c2410c;--medium:#a16207;--low:#2563a6;--info:#64748b}}
@media(prefers-color-scheme:dark){{:root{{--bg:#111916;--panel:#19231f;--ink:#e8f0ec;--muted:#a5b5ad;--line:#34423b;--accent:#57c6a4}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}}header{{padding:2rem max(1.25rem,calc((100vw - 1120px)/2));background:var(--panel);border-bottom:1px solid var(--line)}}header p,.muted{{color:var(--muted)}}main{{max-width:1120px;margin:2rem auto;padding:0 1.25rem}}h1{{margin:0;font-size:2rem}}h2{{font-size:1.15rem;margin:2rem 0 .75rem}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:1rem}}.metric{{background:var(--panel);border:1px solid var(--line);padding:1rem;border-radius:6px}}.metric strong{{display:block;font-size:1.6rem}}table{{width:100%;border-collapse:collapse;background:var(--panel)}}th,td{{padding:.7rem;text-align:left;border-bottom:1px solid var(--line);overflow-wrap:anywhere}}th{{color:var(--muted);font-weight:600}}.badge{{display:inline-block;padding:.12rem .45rem;border-radius:3px;font-size:.78rem;font-weight:700;background:#e8edf0;color:#334155}}.critical{{color:var(--critical)}}.badge.critical{{background:#fee4e2;color:var(--critical)}}.badge.high{{background:#ffedd5;color:var(--high)}}.badge.medium{{background:#fef3c7;color:var(--medium)}}.badge.low{{background:#dbeafe;color:var(--low)}}.badge.info{{background:#e2e8f0;color:var(--info)}}.finding{{background:var(--panel);border-left:4px solid var(--info);padding:.8rem 1rem;margin:.55rem 0;border-radius:2px}}.finding p{{margin:.35rem 0}}.finding.critical{{border-color:var(--critical)}}.finding.high{{border-color:var(--high)}}.finding.medium{{border-color:var(--medium)}}.finding.low{{border-color:var(--low)}}small,.empty{{color:var(--muted)}}li{{margin:.5rem 0}}footer{{margin-top:2.5rem;color:var(--muted);font-size:.85rem}}@media(max-width:600px){{table{{font-size:.85rem}}th,td{{padding:.5rem .35rem}}}}
</style></head><body><header><h1>PortWatch</h1><p>Network exposure report · {html.escape(str(scan.get('saved_at') or scan.get('started_at') or ''))}</p></header><main>
<section class="cards"><div class="metric">Hosts<strong>{len(hosts)}</strong></div><div class="metric">Open TCP ports<strong>{open_count}</strong></div><div class="metric">High / critical findings<strong>{high_count}</strong></div><div class="metric">Scan method<strong>{method}</strong></div><div class="metric">Duration<strong>{scan.get('duration_seconds', 0):.2f}s</strong></div></section>{fallback_note}
<h2>Hosts</h2><div style="overflow-x:auto"><table><thead><tr><th>Address</th><th>Status</th><th>Open services</th><th>Method</th><th>OS guess</th><th>Highest risk</th><th>Score</th></tr></thead><tbody>{''.join(host_rows) or '<tr><td colspan="7">No hosts in scan.</td></tr>'}</tbody></table></div>
<h2>Findings and recommendations</h2>{''.join(finding_rows)}<h2>Possible CVE matches</h2>{cve_hint_markup}<h2>Changes since last scan</h2>{change_markup}<footer>PortWatch {html.escape(str(scan.get('tool_version', '')))} · Detection-only observations; see documented limitations.</footer></main></body></html>'''
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def render_json(data: dict[str, Any]) -> str:
    """Serialize report data as readable JSON."""
    return json.dumps(data, indent=2, sort_keys=True)


def render_csv(scan: dict[str, Any]) -> str:
    """Flatten port results into a portable CSV table."""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("ip", "target", "port", "state", "service", "version", "banner", "risk_level", "risk_score"))
    for host in scan.get("hosts", []):
        for port in host.get("ports", []):
            writer.writerow((host.get("ip"), host.get("target"), port.get("port"), port.get("state"), port.get("service"), port.get("version"), port.get("banner"), host.get("risk_level"), host.get("risk_score")))
    return output.getvalue()