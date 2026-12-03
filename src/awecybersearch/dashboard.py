"""Loopback-only read-only dashboard."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .scanner import run_scan

DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AWECYBERSEARCH · Local Security Center</title>
<style>
:root{color-scheme:dark;font-family:Inter,system-ui,sans-serif;background:#0b1020;color:#e8edf7}
body{margin:0;padding:28px;max-width:1100px;margin-inline:auto}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
h1{font-size:clamp(24px,4vw,38px);margin:0}p{color:#9eabc4}
.panel{background:#121a2e;border:1px solid #27334d;border-radius:16px;padding:20px;margin:18px 0}
button{background:#7ce0bd;color:#06251d;border:0;border-radius:10px;padding:12px 18px;font-weight:700;cursor:pointer}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.metric{background:#0d1426;border-radius:12px;padding:14px}.metric strong{font-size:24px;display:block}
.finding{border-top:1px solid #27334d;padding:14px 0}.sev{font-weight:800;text-transform:uppercase;font-size:12px}
small{color:#9eabc4}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#b9c7df}
</style></head><body>
<header><div><h1>AWECYBERSEARCH</h1><p>LOCAL SECURITY CENTER · READ-ONLY FOUNDATION</p></div><button id="scan">Run local scan</button></header>
<section class="panel"><h2>Host status</h2><div id="host">Loading local inventory…</div></section>
<section class="panel"><h2>Security findings</h2><div class="grid" id="summary"></div><div id="findings">Waiting for scan…</div></section>
<footer><small>Runs on this device only. Findings are advisory. No changes are made to your system.</small></footer>
<script>
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function scan(){const b=document.querySelector('#scan');b.disabled=true;b.textContent='Scanning…';
try{const r=await fetch('/api/scan',{cache:'no-store'});if(!r.ok)throw new Error('HTTP '+r.status);const d=await r.json();
document.querySelector('#host').innerHTML='<pre>'+esc(JSON.stringify(d.host,null,2))+'</pre>';
document.querySelector('#summary').innerHTML=Object.entries(d.summary.by_severity).map(([k,v])=>'<div class="metric"><small>'+esc(k)+'</small><strong>'+v+'</strong></div>').join('');
document.querySelector('#findings').innerHTML=d.findings.map(f=>'<article class="finding"><span class="sev">'+esc(f.severity)+'</span><h3>'+esc(f.title)+'</h3><p>'+esc(f.description)+'</p><small>'+esc(f.id)+' · '+esc(f.category)+'</small><p><b>Evidence:</b> '+esc(f.evidence)+'</p><p><b>Suggested action:</b> '+esc(f.remediation)+'</p></article>').join('')||'No findings returned.';
}catch(e){document.querySelector('#findings').textContent='Scan failed: '+e.message;}finally{b.disabled=false;b.textContent='Run local scan';}}
document.querySelector('#scan').addEventListener('click',scan);scan();
</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "AWECYBERSEARCH/0.1"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _host_allowed(self) -> bool:
        host = self.headers.get("Host", "").lower()
        return host in {"localhost", "127.0.0.1", f"localhost:{self.server.server_port}",
                        f"127.0.0.1:{self.server.server_port}"}

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._send(403, b"Forbidden", "text/plain; charset=utf-8")
            return
        path = urlparse(self.path).path
        if path == "/":
            self._send(200, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/api/health":
            self._send(200, b'{"status":"ok","mode":"local-read-only"}', "application/json")
        elif path == "/api/scan":
            report = run_scan()
            self._send(200, json.dumps(report.to_dict()).encode("utf-8"), "application/json")
        else:
            self._send(404, b"Not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        self._send(405, b"Method not allowed", "text/plain; charset=utf-8")


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    if host not in {"127.0.0.1", "localhost"}:
        raise ValueError("AWECYBERSEARCH dashboard may bind to loopback only")
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    return ThreadingHTTPServer(("127.0.0.1", port), _Handler)
