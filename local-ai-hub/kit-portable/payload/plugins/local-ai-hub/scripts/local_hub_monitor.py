#!/usr/bin/env python3
"""Local AI Hub Monitor — Zero-dependency real-time Web Dashboard (127.0.0.1) + Terminal TUI (--tui).

Launch in parallel with Antigravity to observe in real time:
- In-flight calls & elapsed progress (`0-LLM`, `Free Cloud LLM` key slots, `Local Ollama`)
- Chronological feed of API/local calls (`tok/s`, latency, tokens saved, failover trace)
- Multi-key Free-Tier pools & per-slot circuit breakers (`groq#1`, `groq#2`, ...)
- GPU VRAM / System RAM / NVMe `C:\\OllamaModels` vs SSD `E:\\OllamaModels` storage status
- Unified Sobriety Report + 1-click `Stop Ollama (Libérer VRAM)` action.

Usage:
  python local_hub_monitor.py                  # Web UI on http://127.0.0.1:18765
  python local_hub_monitor.py --open           # Web UI + auto-open default browser
  python local_hub_monitor.py --port 18766     # Custom loopback port
  python local_hub_monitor.py --tui            # Live ANSI terminal dashboard
  python local_hub_monitor.py --tui --once     # Single-frame TUI snapshot
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from context_tools import build_sobriety_summary
from free_tier_cascade import FreeTierCascadeRouter, redact_secrets
from hub_runtime import ActivityTracker, ModelsStorageResolver, get_system_memory_gb
from mcp_local_router import (
    ACTIVE_CALLS_PATH,
    ACTIVITY_FEED_PATH,
    CASCADE_HEALTH_PATH,
    METRICS_PATH,
    ConfigManager,
    LocalAIRouterService,
    MetricsStore,
    OllamaClient,
)

ALLOWED_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_SSE_CLIENTS = 8
_ANSI_CTRL_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])|[\x00-\x08\x0b-\x1f\x7f]")


def _sanitize_tui(val: Any) -> str:
    """Strip ANSI escape sequences and control chars from untrusted data before terminal rendering."""
    return _ANSI_CTRL_RE.sub("", str(val if val is not None else ""))


class _LoopbackHTTPServerV6(ThreadingHTTPServer):
    address_family = socket.AF_INET6

DASHBOARD_HTML = r"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Local AI Hub — Moniteur Temps Réel</title>
<style>
  :root {
    --bg: #0b0f17; --card: #121826; --card2: #182032; --border: #243047;
    --text: #e6edf7; --muted: #8fa0bc; --accent: #4f9cff;
    --green: #22c55e; --amber: #f59e0b; --red: #ef4444; --purple: #a855f7; --cyan: #06b6d4;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); font-size: 13px; }
  header { display: flex; align-items: center; justify-content: space-between; padding: 12px 18px; background: var(--card); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 10; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--green); box-shadow: 0 0 8px var(--green); }
  .dot.off { background: var(--red); box-shadow: 0 0 8px var(--red); }
  .actions { display: flex; gap: 8px; align-items: center; }
  button { background: var(--card2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 11px; cursor: pointer; font-size: 12px; font-weight: 600; }
  button:hover { border-color: var(--accent); }
  button.danger { border-color: #7f1d1d; background: #2a1215; color: #fca5a5; }
  button.danger:hover { background: #3f181d; border-color: var(--red); }
  button.active { background: #1d3557; border-color: var(--accent); color: #fff; }
  main { max-width: 1380px; margin: 0 auto; padding: 14px 18px 36px; display: flex; flex-direction: column; gap: 14px; }
  .banner { padding: 10px 14px; border-radius: 8px; border: 1px solid var(--amber); background: #271f0f; color: #fde68a; display: none; }
  .banner.err { border-color: var(--red); background: #2b1215; color: #fecaca; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
  .kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .05em; }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
  .kpi-sub { color: var(--muted); font-size: 11.5px; margin-top: 4px; line-height: 1.35; }
  .grid2 { display: grid; grid-template-columns: 1.15fr 1fr; gap: 14px; }
  @media (max-width: 960px) { .grid2 { grid-template-columns: 1fr; } }
  h2 { margin: 0 0 10px; font-size: 13px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); display: flex; justify-content: space-between; align-items: center; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #1d2638; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 11px; }
  tr:last-child td { border-bottom: none; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }
  .b-free { background: #102a43; color: #7dd3fc; border: 1px solid #1e4e79; }
  .b-local { background: #27173a; color: #d8b4fe; border: 1px solid #581c87; }
  .b-zero { background: #0d2b26; color: #5eead4; border: 1px solid #115e59; }
  .b-ok { background: #0f291a; color: #86efac; }
  .b-open { background: #2c1414; color: #fca5a5; }
  .b-warn { background: #2b200c; color: #fcd34d; }
  .b-run { background: #172554; color: #93c5fd; animation: pulse 1.3s infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .55; } }
  .slots { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 4px; }
  .bar { height: 6px; background: #1e293b; border-radius: 999px; overflow: hidden; margin-top: 6px; }
  .bar > span { display: block; height: 100%; background: linear-gradient(90deg, var(--cyan), var(--accent)); }
  .mono { font-family: Consolas, "Cascadia Code", monospace; font-size: 11.5px; }
  .sob { font-family: Consolas, monospace; font-size: 12px; background: #0e1420; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); color: #cbd5e1; }
  .filters { display: flex; gap: 6px; flex-wrap: wrap; }
  .empty { color: var(--muted); padding: 12px 4px; font-style: italic; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="connDot" class="dot"></span>
    <span>Local AI Hub — Moniteur Live</span>
    <span id="clock" class="mono" style="color:var(--muted);font-weight:400;"></span>
  </div>
  <div class="actions">
    <button onclick="fetchSnap()">Rafraîchir</button>
    <button class="danger" onclick="stopOllama()">Libérer VRAM (Stop Ollama)</button>
  </div>
</header>
<main>
  <div id="storageBanner" class="banner"></div>
  <section class="kpis">
    <div class="card">
      <div class="kpi-label">Tokens Cloud Économisés</div>
      <div id="kpiSaved" class="kpi-val">—</div>
      <div id="kpiSavedSub" class="kpi-sub"></div>
    </div>
    <div class="card">
      <div class="kpi-label">Appels en Cours (Live)</div>
      <div id="kpiActive" class="kpi-val">0</div>
      <div id="kpiActiveSub" class="kpi-sub"></div>
    </div>
    <div class="card">
      <div class="kpi-label">GPU GPU Local &amp; RAM</div>
      <div id="kpiGpu" class="kpi-val">—</div>
      <div class="bar"><span id="vramBar" style="width:0%"></span></div>
      <div id="kpiGpuSub" class="kpi-sub"></div>
    </div>
    <div class="card">
      <div class="kpi-label">Stockage Modèles (NVMe C: / SSD E:)</div>
      <div id="kpiStorage" class="kpi-val">—</div>
      <div id="kpiStorageSub" class="kpi-sub"></div>
    </div>
  </section>

  <section class="card">
    <h2><span>Bilan de Sobriété (0-LLM + Free LLMs + Local Ollama)</span></h2>
    <div id="sobLine" class="sob">Chargement...</div>
  </section>

  <section class="grid2">
    <div class="card">
      <h2><span>Appels en cours (Avancement Live)</span><span id="activeCountTag" class="mono"></span></h2>
      <div id="activeBody"></div>
    </div>
    <div class="card">
      <h2><span>Pools de Clés Free-Tier &amp; Circuit-Breakers</span><span id="keyCountTag" class="mono"></span></h2>
      <div id="providersBody"></div>
    </div>
  </section>

  <section class="card">
    <h2>
      <span>Flux Chronologique des Appels (API Free, Local AI &amp; 0-LLM)</span>
      <div class="filters">
        <button id="f-all" class="active" onclick="setFilter('all')">Tous</button>
        <button id="f-free" onclick="setFilter('free')">Free LLMs</button>
        <button id="f-local" onclick="setFilter('local')">Local Ollama</button>
        <button id="f-zero" onclick="setFilter('zero')">0-LLM</button>
        <button id="f-err" onclick="setFilter('err')">Erreurs</button>
      </div>
    </h2>
    <div id="feedBody"></div>
  </section>
</main>
<script>
const CSRF_TOKEN = "__CSRF_TOKEN__";
let currentFilter = "all";
let lastSnap = null;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function fmtNum(n) { return Number(n || 0).toLocaleString("fr-FR"); }
function fmtTs(ts) {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleTimeString("fr-FR");
}
function backendBadge(b, slot) {
  const s = String(b || "");
  if (s.startsWith("free_cloud")) return `<span class="badge b-free">${esc(slot || s)}</span>`;
  if (s.startsWith("zero_llm")) return `<span class="badge b-zero">${esc(s)}</span>`;
  return `<span class="badge b-local">${esc(s || "local")}</span>`;
}
function setFilter(f) {
  currentFilter = f;
  for (const k of ["all","free","local","zero","err"]) {
    document.getElementById("f-" + k).classList.toggle("active", k === f);
  }
  if (lastSnap) renderFeed(lastSnap);
}
function render(d) {
  lastSnap = d;
  document.getElementById("clock").textContent = "MAJ " + fmtTs(d.ts);
  const sob = d.sobriety_summary || {};
  document.getElementById("sobLine").textContent = sob.summary_line || "—";

  // KPI 1: Tokens saved
  document.getElementById("kpiSaved").textContent = "~" + fmtNum(sob.total_cloud_tokens_saved);
  const zl = sob.zero_llm || {}, fc = sob.free_cloud_llms || {}, lo = sob.local_ollama || {};
  document.getElementById("kpiSavedSub").textContent =
    `0-LLM: ${zl.calls||0} (~${fmtNum(zl.saved_tokens)}) | Free: ${fc.calls||0} (~${fmtNum(fc.saved_tokens)}) | Local: ~${fmtNum(lo.estimated_saved_tokens)}`;

  // KPI 2: Active calls
  const act = d.active_calls || [];
  document.getElementById("kpiActive").textContent = String(act.length);
  document.getElementById("activeCountTag").textContent = act.length ? `${act.length} actif(s)` : "idle";
  document.getElementById("kpiActiveSub").textContent = act.length
    ? act.map(a => `${a.tool}(${a.role||""})`).slice(0, 3).join(", ")
    : "Aucun appel en vol";

  // KPI 3: GPU VRAM & RAM
  const loaded = d.loaded_in_vram || [];
  const vramUsed = loaded.reduce((s, x) => s + Number(x.vram_gb || 0), 0);
  const maxVram = (d.concurrency && d.concurrency.max_vram_gb) || 15.0;
  const pct = Math.min(100, Math.round((vramUsed / maxVram) * 100));
  document.getElementById("kpiGpu").textContent = d.ollama_online
    ? `${vramUsed.toFixed(1)} / ${maxVram.toFixed(0)} Go VRAM`
    : "Ollama ARRÊTÉ (0 W)";
  document.getElementById("vramBar").style.width = pct + "%";
  const mem = d.system_memory || {};
  const loadedNames = loaded.map(x => `${x.name} (${x.vram_gb}G, ${x.gpu_percent}% GPU)`).join(", ") || "0 modèle chargé";
  document.getElementById("kpiGpuSub").textContent =
    `${loadedNames} | RAM libre: ${mem.ram_free_gb ?? "?"}/${mem.ram_total_gb ?? "?"} Go`;

  // KPI 4: Storage C: / E:
  const st = d.storage || {};
  const banner = document.getElementById("storageBanner");
  if (!st.ok) {
    document.getElementById("kpiStorage").textContent = "SSD E: ABSENT";
    banner.className = "banner err";
    banner.textContent = st.alert || "Aucun modèle Ollama détecté.";
    banner.style.display = "block";
  } else if (st.active_tier === "nvme_primary") {
    document.getElementById("kpiStorage").textContent = "NVMe C: (Rapide)";
    banner.style.display = "none";
  } else {
    document.getElementById("kpiStorage").textContent = "SSD E: (Secours)";
    banner.className = "banner";
    banner.textContent = st.alert || "Bascule active sur E:\\OllamaModels.";
    banner.style.display = "block";
  }
  const p = st.primary || {}, fb = st.fallback || {};
  document.getElementById("kpiStorageSub").textContent =
    `C: ${p.usable ? p.manifests + " mod." : "vide"} (${p.free_gb ?? "?"} Go lib.) | E: ${fb.usable ? fb.manifests + " mod." : "absent"} (${fb.free_gb ?? "?"} Go lib.)`;

  // Active calls table
  const ab = document.getElementById("activeBody");
  if (!act.length) {
    ab.innerHTML = `<div class="empty">Aucun appel en cours — lance une tâche Antigravity pour voir l'avancement en direct.</div>`;
  } else {
    const now = d.ts || (Date.now() / 1000);
    ab.innerHTML = `<table><thead><tr><th>Outil</th><th>Rôle / Label</th><th>Backend / Slot</th><th>Modèle</th><th>Durée</th></tr></thead><tbody>` +
      act.map(c => {
        const dur = Math.max(0, now - Number(c.started_at || now)).toFixed(1) + "s";
        return `<tr><td class="mono">${esc(c.tool)}</td><td>${esc(c.role)} ${c.label ? "(" + esc(c.label) + ")" : ""}</td>` +
          `<td>${backendBadge(c.backend, c.slot)}</td><td class="mono">${esc(c.model || "...")}</td>` +
          `<td><span class="badge b-run">${dur}</span></td></tr>`;
      }).join("") + `</tbody></table>`;
  }

  // Providers & multi-key slots
  const cascade = d.free_tier_cascade || {};
  const provs = cascade.providers || {};
  document.getElementById("keyCountTag").textContent =
    `${(cascade.configured_providers||[]).length} providers / ${cascade.total_configured_keys||0} clé(s)`;
  const pb = document.getElementById("providersBody");
  const rows = Object.entries(provs).map(([name, info]) => {
    if (!info.configured) return "";
    const slots = info.slots || {};
    const slotHtml = Object.entries(slots).map(([sname, sinfo]) => {
      const cls = sinfo.state === "open" ? "b-open" : (sinfo.state === "half_open_ready" ? "b-warn" : "b-ok");
      const rem = sinfo.cooldown_remaining_sec > 0 ? ` ${Math.round(sinfo.cooldown_remaining_sec)}s` : "";
      return `<span class="badge ${cls}" title="${esc(sinfo.last_reason||'')}">${esc(sname)}: ${esc(sinfo.state)}${rem}</span>`;
    }).join("");
    return `<tr><td><b>${esc(name)}</b> <span class="mono" style="color:var(--muted)">(${Number(info.active_keys_ready||0)}/${Number(info.key_count||0)})</span><div class="slots">${slotHtml}</div></td>` +
      `<td class="mono">${Number(info.calls||0)} ok / ${Number(info.errors||0)} err</td></tr>`;
  }).filter(Boolean);
  pb.innerHTML = rows.length
    ? `<table><thead><tr><th>Provider &amp; Slots de Clés</th><th>Compteurs</th></tr></thead><tbody>${rows.join("")}</tbody></table>`
    : `<div class="empty">Aucune clé Free-Tier configurée (100 % Ollama local).</div>`;

  renderFeed(d);
}

function renderFeed(d) {
  let evs = d.recent_events || [];
  if (currentFilter === "free") evs = evs.filter(e => String(e.backend||"").startsWith("free_cloud"));
  else if (currentFilter === "local") evs = evs.filter(e => String(e.backend||"").startsWith("local"));
  else if (currentFilter === "zero") evs = evs.filter(e => String(e.backend||"").startsWith("zero_llm"));
  else if (currentFilter === "err") evs = evs.filter(e => e.status !== "ok");

  const fb = document.getElementById("feedBody");
  if (!evs.length) {
    fb.innerHTML = `<div class="empty">Aucun événement enregistré pour ce filtre.</div>`;
    return;
  }
  fb.innerHTML = `<table><thead><tr><th>Heure</th><th>Outil / Rôle</th><th>Backend / Slot</th><th>Modèle</th><th>Statut</th><th>Latence / Débit</th><th>Économisé</th><th>Trace</th></tr></thead><tbody>` +
    evs.map(e => {
      const stCls = e.status === "ok" ? "b-ok" : "b-open";
      const spd = Number(e.tok_per_sec||0) > 0 ? ` (${Number(e.tok_per_sec).toFixed(1)} tok/s)` : "";
      const tr = e.error ? esc(e.error) : esc((e.trace||[]).join(" → "));
      return `<tr><td class="mono">${fmtTs(e.ts)}</td>` +
        `<td><span class="mono">${esc(e.tool)}</span> <span style="color:var(--muted)">${esc(e.role)}${e.label ? " · " + esc(e.label) : ""}</span></td>` +
        `<td>${backendBadge(e.backend, e.slot)}</td>` +
        `<td class="mono">${esc(e.model)}</td>` +
        `<td><span class="badge ${stCls}">${esc(e.status)}</span></td>` +
        `<td class="mono">${Number(e.elapsed_sec||0).toFixed(2)}s${spd}</td>` +
        `<td class="mono">~${fmtNum(e.saved_tokens)} tok</td>` +
        `<td class="mono" style="color:var(--muted)">${tr || "—"}</td></tr>`;
    }).join("") + `</tbody></table>`;
}

async function fetchSnap() {
  try {
    const r = await fetch("/api/snapshot", { cache: "no-store" });
    if (r.ok) {
      document.getElementById("connDot").className = "dot";
      render(await r.json());
    }
  } catch (_) {
    document.getElementById("connDot").className = "dot off";
  }
}

async function stopOllama() {
  try {
    await fetch("/api/ollama/stop", {
      method: "POST",
      headers: { "X-Monitor-Token": CSRF_TOKEN, "X-Requested-With": "XMLHttpRequest" }
    });
    setTimeout(fetchSnap, 400);
  } catch (e) { console.error(e); }
}

function connectSSE() {
  const es = new EventSource("/api/stream");
  es.onmessage = (ev) => {
    document.getElementById("connDot").className = "dot";
    try { render(JSON.parse(ev.data)); } catch (_) {}
  };
  es.onerror = () => {
    document.getElementById("connDot").className = "dot off";
  };
}
fetchSnap();
connectSSE();
</script>
</body>
</html>
"""


def collect_monitor_snapshot(
    *,
    config_mgr: ConfigManager | None = None,
    metrics_path: Path = METRICS_PATH,
    health_path: Path = CASCADE_HEALTH_PATH,
    active_path: Path = ACTIVE_CALLS_PATH,
    feed_path: Path = ACTIVITY_FEED_PATH,
    ollama_client: Any | None = None,
    env_getter: Any | None = None,
) -> dict[str, Any]:
    """Build a complete, zero-side-effect live snapshot (never auto-starts Ollama, never leaks keys)."""
    cfg_mgr = config_mgr or ConfigManager()
    metrics = MetricsStore(metrics_path).load()
    cascade = FreeTierCascadeRouter(cfg_mgr.get, health_path=health_path, env_getter=env_getter)
    cascade_st = cascade.status_report()
    storage_st = ModelsStorageResolver(cfg_mgr.get).resolve()

    client = ollama_client or OllamaClient(cfg_mgr.ollama_url(), timeout_sec=2)
    running_summary: list[dict[str, Any]] = []
    online = False
    try:
        running = client.list_running()
        online = True
        for rm in running:
            size = int(rm.get("size", 0) or 0)
            vram = int(rm.get("size_vram", 0) or 0)
            running_summary.append(
                {
                    "name": rm.get("name"),
                    "size_gb": round(size / (1024**3), 2),
                    "vram_gb": round(vram / (1024**3), 2),
                    "gpu_percent": round((vram / size) * 100, 1) if size > 0 else 0.0,
                }
            )
    except Exception:
        online = False

    cfg = cfg_mgr.get()
    con_cfg = cfg.get("concurrency") if isinstance(cfg.get("concurrency"), dict) else {}
    return {
        "ts": round(time.time(), 3),
        "ollama_online": online,
        "loaded_in_vram": running_summary,
        "system_memory": get_system_memory_gb(),
        "concurrency": {
            "policy": con_cfg.get("policy", "strict_100pct_gpu"),
            "max_vram_gb": float(con_cfg.get("max_vram_gb", 15.0) or 15.0),
            "max_loaded_models": int(con_cfg.get("max_loaded_models", 2) or 2),
            "max_parallel_per_model": int(con_cfg.get("max_parallel_per_model", 2) or 2),
        },
        "storage": storage_st,
        "free_tier_cascade": cascade_st,
        "sobriety_summary": build_sobriety_summary(metrics, cascade_st, online),
        "active_calls": ActivityTracker.read_active(active_path),
        "recent_events": ActivityTracker.read_recent_events(feed_path, limit=50),
    }


def make_monitor_server(
    host: str = "127.0.0.1",
    port: int = 18765,
    *,
    snapshot_fn: Any | None = None,
    stop_fn: Any | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Create a strictly loopback-only HTTP + SSE monitor server with DNS-rebinding & CSRF guards."""
    if host not in ALLOWED_BIND_HOSTS:
        raise ValueError(f"Hôte non loopback refusé par sécurité: {host!r} (autorisés: 127.0.0.1, localhost, ::1)")

    csrf_token = secrets.token_hex(16)
    rendered_html = DASHBOARD_HTML.replace("__CSRF_TOKEN__", csrf_token).encode("utf-8")
    raw_snap_fn = snapshot_fn or collect_monitor_snapshot
    stop_event = threading.Event()
    sse_lock = threading.Lock()
    sse_clients = [0]
    cache_lock = threading.Lock()
    snap_cache: dict[str, Any] = {"ts": 0.0, "data": None}

    def get_snap() -> dict[str, Any]:
        now = time.monotonic()
        with cache_lock:
            if snap_cache["data"] is not None and (now - snap_cache["ts"]) < 0.8:
                return snap_cache["data"]
        fresh = raw_snap_fn()
        with cache_lock:
            snap_cache["ts"] = time.monotonic()
            snap_cache["data"] = fresh
        return fresh

    def _default_stop() -> dict[str, Any]:
        svc = LocalAIRouterService(enable_watchdog=False)
        try:
            return json.loads(svc.tool_local_shutdown({"stop_all_ollama": True}))
        finally:
            svc.lifecycle.close()

    do_stop = stop_fn or _default_stop
    server_cls = _LoopbackHTTPServerV6 if host == "::1" else ThreadingHTTPServer
    allowed_hosts_ref: set[str] = set()
    allowed_origins_ref: set[str] = set()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
            )

        def _check_host(self) -> bool:
            host_hdr = str(self.headers.get("Host") or "").strip().lower()
            if not host_hdr or host_hdr not in allowed_hosts_ref:
                self._send_json({"error": "Forbidden (invalid Host header)"}, status=403)
                return False
            return True

        def _send_json(self, obj: Any, status: int = 200) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if not self._check_host():
                return
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self.send_response(HTTPStatus.OK)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(rendered_html)))
                self.end_headers()
                self.wfile.write(rendered_html)
                return

            if path == "/api/snapshot":
                try:
                    self._send_json(get_snap())
                except Exception as exc:
                    self._send_json({"error": redact_secrets(str(exc))}, status=500)
                return

            if path == "/api/stream":
                with sse_lock:
                    if sse_clients[0] >= MAX_SSE_CLIENTS:
                        self._send_json({"error": "Too many SSE streams"}, status=503)
                        return
                    sse_clients[0] += 1
                try:
                    self.send_response(HTTPStatus.OK)
                    self._send_security_headers()
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    while not stop_event.is_set():
                        data = json.dumps(get_snap(), ensure_ascii=False)
                        self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                        self.wfile.flush()
                        if stop_event.wait(1.2):
                            break
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    return
                finally:
                    with sse_lock:
                        sse_clients[0] = max(0, sse_clients[0] - 1)
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            if not self._check_host():
                return
            path = self.path.split("?", 1)[0]
            if path != "/api/ollama/stop":
                self._send_json({"error": "Not found"}, status=404)
                return
            origin = str(self.headers.get("Origin") or "").strip().lower()
            if origin and origin not in allowed_origins_ref:
                self._send_json({"error": "Forbidden (invalid Origin)"}, status=403)
                return
            sfs = str(self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if sfs and sfs != "same-origin":
                self._send_json({"error": "Forbidden (cross-site request)"}, status=403)
                return
            tok = str(self.headers.get("X-Monitor-Token") or "")
            if not secrets.compare_digest(tok, csrf_token):
                self._send_json({"error": "Forbidden (invalid monitor token)"}, status=403)
                return
            try:
                res = do_stop()
                self._send_json(res, status=200)
            except Exception as exc:
                self._send_json({"error": redact_secrets(str(exc))}, status=500)

    server = server_cls((host, int(port)), _Handler)
    bound_port = int(server.server_address[1])
    allowed_hosts_ref.update(
        {
            f"127.0.0.1:{bound_port}",
            f"localhost:{bound_port}",
            f"[::1]:{bound_port}",
            "127.0.0.1",
            "localhost",
            "[::1]",
        }
    )
    allowed_origins_ref.update(
        {
            f"http://127.0.0.1:{bound_port}",
            f"http://localhost:{bound_port}",
            f"http://[::1]:{bound_port}",
        }
    )

    orig_shutdown = server.shutdown
    orig_close = server.server_close

    def _shutdown_with_sse() -> None:
        stop_event.set()
        orig_shutdown()

    def _close_with_sse() -> None:
        stop_event.set()
        orig_close()

    server.shutdown = _shutdown_with_sse  # type: ignore[method-assign]
    server.server_close = _close_with_sse  # type: ignore[method-assign]
    return server, csrf_token


def render_tui_frame(snap: dict[str, Any]) -> str:
    """Format a compact ANSI terminal frame showing live calls, pools, VRAM, storage, and sobriety."""
    now_s = datetime.datetime.fromtimestamp(float(snap.get("ts", time.time()))).strftime("%H:%M:%S")
    sob = snap.get("sobriety_summary") or {}
    st = snap.get("storage") or {}
    mem = snap.get("system_memory") or {}
    loaded = snap.get("loaded_in_vram") or []
    vram_used = sum(float(x.get("vram_gb", 0.0)) for x in loaded)
    max_vram = float((snap.get("concurrency") or {}).get("max_vram_gb", 15.0))

    lines = [
        f"\x1b[1;36m=== LOCAL AI HUB — MONITEUR LIVE ({now_s}) ===\x1b[0m",
        f"\x1b[1m{_sanitize_tui(sob.get('summary_line', ''))}\x1b[0m",
        (
            f"GPU: {'ONLINE' if snap.get('ollama_online') else 'ARRÊTÉ (0 W)'} "
            f"({vram_used:.1f}/{max_vram:.0f} Go VRAM) | "
            f"RAM libre: {mem.get('ram_free_gb', 0)}/{mem.get('ram_total_gb', 0)} Go | "
            f"Stockage: {_sanitize_tui(st.get('active_tier', '?'))} ({_sanitize_tui(st.get('active_dir') or 'AUCUN')})"
        ),
    ]
    if st.get("alert"):
        lines.append(f"\x1b[1;33m[ALERTE STOCKAGE] {_sanitize_tui(st['alert'])}\x1b[0m")

    act = snap.get("active_calls") or []
    lines.append(f"\n\x1b[1;34m--- APPELS EN COURS ({len(act)}) ---\x1b[0m")
    if not act:
        lines.append("  (aucun appel en cours)")
    else:
        cur_ts = float(snap.get("ts", time.time()))
        for c in act[:8]:
            dur = max(0.0, cur_ts - float(c.get("started_at", cur_ts)))
            lines.append(
                f"  * {_sanitize_tui(c.get('tool'))} [{_sanitize_tui(c.get('role'))}] "
                f"{_sanitize_tui(c.get('slot') or c.get('backend'))} "
                f"{_sanitize_tui(c.get('model'))} ({dur:.1f}s) {_sanitize_tui(c.get('label', ''))}"
            )

    cascade = snap.get("free_tier_cascade") or {}
    provs = cascade.get("providers") or {}
    lines.append(
        f"\n\x1b[1;32m--- POOLS CLÉS FREE-TIER ({cascade.get('total_configured_keys', 0)} clé(s)) ---\x1b[0m"
    )
    any_p = False
    for pname, pinfo in provs.items():
        if not pinfo.get("configured"):
            continue
        any_p = True
        slots_s = ", ".join(
            f"{_sanitize_tui(sn)}:{_sanitize_tui(si.get('state'))}"
            + (f"({si.get('cooldown_remaining_sec', 0):.0f}s)" if si.get("cooldown_remaining_sec", 0) > 0 else "")
            for sn, si in (pinfo.get("slots") or {}).items()
        )
        lines.append(
            f"  {_sanitize_tui(pname):<11} ({pinfo.get('active_keys_ready', 0)}/{pinfo.get('key_count', 0)} prêtes) | "
            f"{pinfo.get('calls', 0)} ok / {pinfo.get('errors', 0)} err | {slots_s}"
        )
    if not any_p:
        lines.append("  (aucune clé gratuite configurée)")

    evs = (snap.get("recent_events") or [])[:10]
    lines.append(f"\n\x1b[1;35m--- DERNIERS APPELS ({len(evs)}) ---\x1b[0m")
    if not evs:
        lines.append("  (aucun appel enregistré encore)")
    else:
        for e in evs:
            ts_str = datetime.datetime.fromtimestamp(float(e.get("ts", 0))).strftime("%H:%M:%S")
            spd = f" {e.get('tok_per_sec')}t/s" if float(e.get("tok_per_sec") or 0) > 0 else ""
            lines.append(
                f"  {ts_str} | {_sanitize_tui(e.get('tool', '')):<20} | {_sanitize_tui(e.get('slot') or e.get('backend', '')):<16} | "
                f"{_sanitize_tui(e.get('status', '')):<5} | {float(e.get('elapsed_sec') or 0):5.2f}s{spd} | ~{e.get('saved_tokens', 0)} tok"
            )
    lines.append("\n[Ctrl+C pour quitter]")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local AI Hub — Moniteur Live (Web + TUI)")
    parser.add_argument("--host", default="127.0.0.1", help="Adresse bind (loopback uniquement)")
    parser.add_argument("--port", type=int, default=18765, help="Port HTTP local (défaut: 18765)")
    parser.add_argument("--open", action="store_true", help="Ouvrir le dashboard dans le navigateur")
    parser.add_argument("--tui", action="store_true", help="Lancer le moniteur terminal live (TUI)")
    parser.add_argument("--once", action="store_true", help="Afficher 1 frame TUI puis quitter")
    parser.add_argument("--interval", type=float, default=1.5, help="Rafraîchissement TUI en secondes")
    args = parser.parse_args(argv)

    if args.tui:
        if os.name == "nt":
            os.system("")  # Enable ANSI colors on Windows console
        try:
            while True:
                frame = render_tui_frame(collect_monitor_snapshot())
                if not args.once:
                    sys.stdout.write("\x1b[2J\x1b[H")
                sys.stdout.write(frame + "\n")
                sys.stdout.flush()
                if args.once:
                    return 0
                time.sleep(max(0.5, float(args.interval)))
        except KeyboardInterrupt:
            return 0

    server, _ = make_monitor_server(args.host, args.port)
    url = f"http://{args.host}:{server.server_address[1]}"
    print(f"[Local AI Hub Monitor] Dashboard actif sur {url} (Ctrl+C pour arrêter)", flush=True)
    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
