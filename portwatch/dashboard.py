"""Read-only dark dashboard served exclusively on the IPv4 loopback interface."""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from .diff import compare_scans
from .allowlist import load_allowlist, suppress_expected_changes
from .inventory import collect_devices
from .storage import list_scans


def dashboard_state(scans_dir: str = "scans") -> dict[str, Any]:
    """Build scan history, per-host trends, inventory, and recent change data."""
    scans = list_scans(scans_dir)
    allowed = load_allowlist()
    trends: dict[str, list[dict[str, Any]]] = {}
    for scan in scans:
        for host in scan.get("hosts", []):
            trends.setdefault(host["ip"], []).append({"scan": scan.get("id"), "open_ports": sum(port.get("state") == "open" for port in host.get("ports", [])), "risk_score": host.get("risk_score", 0)})
    recent = []
    for previous, current in zip(scans[-6:-1], scans[-5:]):
        change = suppress_expected_changes(compare_scans(previous, current), allowed)
        recent.extend(change["changes"])
    latest_hosts = scans[-1].get("hosts", []) if scans else []
    devices = collect_devices(latest_hosts)
    host_by_ip = {host.get("ip"): host for host in latest_hosts}
    for device in devices:
        host = host_by_ip.get(device["ip"], {})
        device["scan_method"] = host.get("scan_method", "TCP connect")
        device["os_fingerprint"] = host.get("os_fingerprint")
    return {"history": scans[-20:], "trends": trends, "devices": devices, "recent_changes": recent[-50:]}


def render_dashboard(state: dict[str, Any]) -> str:
    """Render the self-contained dashboard page with escaped scan data."""
    safe_state = json.dumps(state, ensure_ascii=True).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    history_rows = "".join(f"<tr><td>{html.escape(str(scan.get('saved_at', scan.get('id', ''))))}</td><td>{len(scan.get('hosts', []))}</td><td>{sum(port.get('state') == 'open' for host in scan.get('hosts', []) for port in host.get('ports', []))}</td><td>{html.escape(str(scan.get('metadata', {}).get('method', 'TCP connect')))}</td></tr>" for scan in state.get("history", []))
    devices = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html.escape(str(item.get("name") or item["ip"])), html.escape(str(item["ip"])),
            html.escape(str(item.get("mac") or "Unavailable")), html.escape(str(item.get("vendor") or "Unknown")),
            html.escape(str(item.get("scan_method") or "TCP connect")),
            html.escape(_device_os_summary(item)),
        ) for item in state.get("devices", [])
    )
    trend_rows = "".join(
        "<tr><td>{}</td><td>{}</td></tr>".format(
            html.escape(ip),
            " · ".join("{}: {} open / risk {}".format(html.escape(str(point.get("scan"))), point.get("open_ports"), point.get("risk_score")) for point in points),
        )
        for ip, points in sorted(state.get("trends", {}).items())
    )
    changes = "".join(f"<li><b>{html.escape(str(item.get('severity')))}</b> {html.escape(str(item.get('message')))}</li>" for item in state.get("recent_changes", [])) or "<li>No recent changes</li>"
    return f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PortWatch dashboard</title><style>
    :root{{color-scheme:dark;--bg:#101614;--panel:#19221f;--line:#35423c;--ink:#e8f0ec;--muted:#9aaba2;--accent:#58c6a2}}*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}}header{{padding:1.4rem max(1rem,calc((100vw - 1100px)/2));border-bottom:1px solid var(--line);background:var(--panel)}}main{{max-width:1100px;margin:1.5rem auto;padding:0 1rem}}h1{{margin:0}}h2{{font-size:1.15rem;margin:1.5rem 0 .5rem}}section{{background:var(--panel);border:1px solid var(--line);padding:1rem;margin:1rem 0;border-radius:5px}}table{{width:100%;border-collapse:collapse}}td,th{{padding:.55rem;text-align:left;border-bottom:1px solid var(--line);overflow-wrap:anywhere}}th{{color:var(--muted)}}.muted{{color:var(--muted)}}canvas{{width:100%;height:170px}}@media(max-width:600px){{td,th{{padding:.35rem;font-size:.85rem}}}}</style>
    <header><h1>PortWatch</h1><div class="muted">Local network exposure dashboard · loopback only</div></header><main><section><h2>Recent scans</h2><div style="overflow-x:auto"><table><thead><tr><th>Saved</th><th>Hosts</th><th>Open ports</th><th>Method</th></tr></thead><tbody>{history_rows or '<tr><td colspan="4">No scans saved</td></tr>'}</tbody></table></div></section>
    <section><h2>Host trends</h2><canvas id="trend" aria-label="Open-port count trends"></canvas><div style="overflow-x:auto"><table><thead><tr><th>Host</th><th>Scan history: open ports / risk score</th></tr></thead><tbody>{trend_rows or '<tr><td colspan="2">No host trends</td></tr>'}</tbody></table></div></section><section><h2>Devices</h2><div style="overflow-x:auto"><table><thead><tr><th>Name</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Scan method</th><th>OS guess</th></tr></thead><tbody>{devices or '<tr><td colspan="6">No device inventory</td></tr>'}</tbody></table></div></section>
    <section><h2>Recent changes</h2><ul>{changes}</ul></section></main><script>const state={safe_state};const canvas=document.querySelector('#trend'),ctx=canvas.getContext('2d');canvas.width=canvas.clientWidth*devicePixelRatio;canvas.height=170*devicePixelRatio;ctx.scale(devicePixelRatio,devicePixelRatio);ctx.strokeStyle='#58c6a2';ctx.lineWidth=2;let row=0;for(const [ip,points] of Object.entries(state.trends)){{ctx.beginPath();points.forEach((point,index)=>{{const x=12+index*Math.max(18,(canvas.clientWidth-24)/Math.max(points.length-1,1));const y=150-Math.min(point.open_ports,25)*5;if(index===0)ctx.moveTo(x,y);else ctx.lineTo(x,y)}});ctx.stroke();row++}}</script></html>'''


def _device_os_summary(device: dict[str, Any]) -> str:
    """Format a cautious OS label with confidence when fingerprint evidence exists."""
    fingerprint = device.get("os_fingerprint") or {}
    guesses = fingerprint.get("guesses", [])
    if not guesses:
        return "unknown"
    best = guesses[0]
    confidence = int(best.get("confidence", 0))
    if fingerprint.get("status") == "likely":
        return f"Likely {best.get('name', 'unknown')} ({confidence}% heuristic)"
    return f"unknown (best weak guess {best.get('name', 'unknown')}, {confidence}%)"


def serve_dashboard(host: str = "127.0.0.1", port: int = 8765, scans_dir: str = "scans") -> None:
    """Serve the dashboard on loopback only; reject non-loopback bind requests."""
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("Dashboard server may only bind to 127.0.0.1.")
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/state":
                body = json.dumps(dashboard_state(scans_dir)).encode("utf-8")
                content_type = "application/json; charset=utf-8"
            elif self.path == "/":
                body = render_dashboard(dashboard_state(scans_dir)).encode("utf-8")
                content_type = "text/html; charset=utf-8"
            else:
                body = b"Not found"
                content_type = "text/plain; charset=utf-8"
                self.send_response(404)
                self.send_header("Content-Type", content_type)
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", port), Handler)
    print(f"PortWatch dashboard: http://127.0.0.1:{server.server_port}/ (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        server.server_close()