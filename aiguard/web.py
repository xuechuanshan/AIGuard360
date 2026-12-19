"""Local web console: one stdlib http.server, one page, no build step.

GET  /            dashboard
GET  /api/scan    inventory (+ optional AI pass with ?ai=1)
GET  /api/state   firewall state + our rules + recent events
POST /api/block   {"kind":"program|ip","target":"..."}
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import aireview, fw, net, utils

CACHE = {"scan": None, "ai": None}
LOCK = threading.Lock()

PAGE = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>AIGuard360</title><style>
:root{--bg:#0b1220;--card:#131c2e;--line:#1f2b42;--txt:#e6edf7;--dim:#8fa3bf;
--ok:#2ecc71;--warn:#ffb020;--bad:#ff4d4f;--acc:#3b82f6}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(180deg,#0b1220,#0e1524 40%,#0b1220);
color:var(--txt);font:14px/1.5 "Segoe UI",system-ui,"Microsoft YaHei",sans-serif;padding:28px}
header{display:flex;align-items:center;gap:14px;margin-bottom:22px}
.shield{width:46px;height:46px;border-radius:12px;background:linear-gradient(135deg,#3b82f6,#22d3ee);
display:grid;place-items:center;font-size:22px;box-shadow:0 6px 24px rgba(59,130,246,.35)}
h1{font-size:22px;margin:0;letter-spacing:.5px}h1 span{color:var(--dim);font-weight:400;font-size:13px;margin-left:8px}
.chips{display:flex;gap:10px;margin-left:auto}
.chip{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 14px;min-width:104px}
.chip b{display:block;font-size:18px}.chip i{font-style:normal;color:var(--dim);font-size:12px}
.bar{display:flex;gap:10px;align-items:center;margin-bottom:14px}
button{background:var(--acc);color:#fff;border:0;border-radius:9px;padding:9px 16px;font-size:13px;cursor:pointer}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--txt)}
button:disabled{opacity:.45;cursor:default}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th{text-align:left;font-weight:600;font-size:12px;color:var(--dim);padding:11px 12px;border-bottom:1px solid var(--line)}
td{padding:10px 12px;border-bottom:1px solid rgba(31,43,66,.6);vertical-align:top}
tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600}
.allow{background:rgba(46,204,113,.14);color:var(--ok)}.ask{background:rgba(255,176,32,.16);color:var(--warn)}
.block{background:rgba(255,77,79,.16);color:var(--bad)}
.mono{font-family:Consolas,monospace;font-size:12px;color:var(--dim)}
.reason{color:var(--dim);font-size:12px;margin-top:3px}
#msg{margin-left:12px;color:var(--dim);font-size:12px}
</style></head><body>
<header><div class="shield">🛡</div><h1>AIGuard360<span>AI firewall · local only</span></h1>
<div class="chips">
<div class="chip"><b id="c1">-</b><i>connections</i></div>
<div class="chip"><b id="c2">-</b><i>exposed listeners</i></div>
<div class="chip"><b id="c3">-</b><i>high risk</i></div>
<div class="chip"><b id="c4">-</b><i>firewall</i></div></div></header>
<div class="bar"><button onclick="scan(true)">AI 复检</button>
<button class="ghost" onclick="scan(false)">刷新</button>
<span id="msg"></span></div>
<table><thead><tr><th style="width:70px">判定</th><th style="width:52px">分</th>
<th>进程</th><th>连接</th><th>理由</th><th style="width:90px"></th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
const esc=s=>String(s==null?"":s).replace(/[&<>]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;"}[c]));
function pill(v){return `<span class="pill ${v}">${v}</span>`}
async function scan(ai){
  document.getElementById("msg").textContent = ai? "AI 正在读连接…" : "刷新中…";
  const r = await fetch("/api/scan"+(ai?"?ai=1":"")); const d = await r.json();
  document.getElementById("c1").textContent=d.total;
  document.getElementById("c2").textContent=d.exposed;
  document.getElementById("c3").textContent=d.high;
  document.getElementById("c4").textContent=(d.firewall&&d.firewall.state)||"?";
  document.getElementById("rows").innerHTML = d.items.slice(0,40).map(it=>`<tr>
    <td>${pill(it.verdict)}</td><td><b>${it.score}</b></td>
    <td>${esc(it.name)||"?"}<div class="mono">pid ${it.pid}</div></td>
    <td class="mono">${esc(it.local)}<br>${esc(it.remote)} ${esc(it.state)}</td>
    <td><div>${esc(it.reason)}</div><div class="reason">${esc(it.engine||"heuristic")}</div></td>
    <td><button class="ghost" onclick="block(${it.id},'${esc(it.verdict)}')">封禁</button></td></tr>`).join("");
  document.getElementById("msg").textContent = d.engine? ("引擎: "+d.engine+(d.error? " · "+d.error:"")) : "";
  window.__last = d.items;
}
async function block(id,verdict){
  const it = (window.__last||[]).find(x=>x.id===id); if(!it) return;
  const body = it.exe? {kind:"program",target:it.exe,note:"AI verdict "+verdict+" pid "+it.pid}
                     : {kind:"ip",target:it.rhost,note:"AI verdict "+verdict};
  const r = await fetch("/api/block",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const d = await r.json(); document.getElementById("msg").textContent = d.ok? ("已封禁 "+d.name) : ("失败: "+(d.error||""));
  if(d.ok) scan(false);
}
scan(false);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "AIGuard360"

    def log_message(self, fmt, *args):  # keep the console quiet
        return

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data):
        self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            return self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
        if parsed.path == "/api/scan":
            qs = parse_qs(parsed.query)
            use_ai = qs.get("ai", ["0"])[0] == "1"
            try:
                items = net.inventory()
            except RuntimeError as exc:
                return self._json(500, {"error": str(exc)})
            engine, error = "heuristic", ""
            conf = aireview.config()
            if use_ai:
                res = aireview.review(items, conf)
                items = aireview.apply_reviews(items, res)
                engine, error = res["engine"], res.get("error", "")
            else:
                items = aireview.apply_reviews(items, {"reviews": {}})
            payload = {
                "total": len(items),
                "exposed": sum(1 for i in items if i["state"] == "LISTENING" and net.is_exposed(i.get("lhost", ""))),
                "high": sum(1 for i in items if i["verdict"] == "block"),
                "firewall": fw.firewall_state(),
                "engine": engine, "error": error,
                "items": items,
            }
            return self._json(200, payload)
        if parsed.path == "/api/state":
            return self._json(200, {"firewall": fw.firewall_state(), "rules": fw.rules(),
                                    "events": utils.read_events(50)})
        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if urlparse(self.path).path != "/api/block":
            return self._json(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            res = fw.block(body.get("target", ""), body.get("kind", "program"),
                           body.get("direction", "out"), body.get("note", ""))
            return self._json(200, res)
        except (fw.PermissionError_, RuntimeError, FileNotFoundError, KeyError) as exc:
            return self._json(403, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"error": f"{type(exc).__name__}: {exc}"})


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"AIGuard360 控制台: http://{host}:{port}  (Ctrl+C 退出)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    finally:
        httpd.server_close()
