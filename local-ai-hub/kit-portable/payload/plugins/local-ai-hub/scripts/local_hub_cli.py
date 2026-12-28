#!/usr/bin/env python3
"""
CLI d'administration et de benchmark pour Local AI Hub (Ollama + Antigravity).
Usage:
  python local_hub_cli.py status
  python local_hub_cli.py sobriety
  python local_hub_cli.py storage
  python local_hub_cli.py mirror [--dry-run]
  python local_hub_cli.py clean-mirror [--force]
  python local_hub_cli.py stop
  python local_hub_cli.py benchmark [--roles fast,code,reason] [--stop-after]
  python local_hub_cli.py metrics
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from mcp_local_router import (
    ConfigManager,
    LocalAIRouterService,
    MetricsStore,
    OllamaClient,
    normalize_model_tag,
)


def cmd_status() -> int:
    service = LocalAIRouterService(enable_watchdog=False)
    print(service.tool_local_status({}))
    env_keys = [
        "OLLAMA_MODELS",
        "OLLAMA_VULKAN",
        "OLLAMA_FLASH_ATTENTION",
        "OLLAMA_KV_CACHE_TYPE",
        "OLLAMA_MAX_LOADED_MODELS",
        "OLLAMA_KEEP_ALIVE",
        "OLLAMA_HOST",
    ]
    print("\n--- Variables d'environnement actives (session courante) ---")
    for k in env_keys:
        print(f"  {k}={os.environ.get(k, '<non définie dans cette session>')}")
    return 0


def cmd_stop() -> int:
    service = LocalAIRouterService(enable_watchdog=False)
    print(service.tool_local_shutdown({"stop_all_ollama": True}))
    return 0


def cmd_metrics() -> int:
    store = MetricsStore()
    print(json.dumps(store.load(), indent=2, ensure_ascii=False))
    return 0


def cmd_sobriety() -> int:
    service = LocalAIRouterService(enable_watchdog=False)
    st = json.loads(service.tool_local_status({}))
    sob = st.get("sobriety_summary") or {}
    print(sob.get("summary_line", ""))
    print(json.dumps(sob, indent=2, ensure_ascii=False))
    return 0


def cmd_storage() -> int:
    service = LocalAIRouterService(enable_watchdog=False)
    res = service.storage.resolve()
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def cmd_mirror(dry_run: bool) -> int:
    service = LocalAIRouterService(enable_watchdog=False)
    try:
        res = service.storage.mirror_to_primary(dry_run=dry_run)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except (FileNotFoundError, OSError, RuntimeError) as exc:
        print(f"[Local AI Hub] Erreur miroir: {exc}", file=sys.stderr)
        return 1


def cmd_clean_mirror(force: bool) -> int:
    service = LocalAIRouterService(enable_watchdog=False)
    try:
        # Always stop Ollama first so file handles on C:\OllamaModels are released cleanly
        service.lifecycle.shutdown(reason="clean_mirror", stop_external=True)
        res = service.storage.clean_primary_mirror(force=force)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    except (FileNotFoundError, OSError, RuntimeError) as exc:
        print(f"[Local AI Hub] Erreur clean-mirror: {exc}", file=sys.stderr)
        return 1


def cmd_benchmark(roles_arg: str | None, stop_after: bool) -> int:
    cfg_mgr = ConfigManager()
    cfg = cfg_mgr.get()
    # Throwaway MetricsStore so benchmarks do not inflate real cloud token savings
    service = LocalAIRouterService(cfg_mgr, metrics=MetricsStore(path=None), enable_watchdog=False)
    client = OllamaClient(cfg_mgr.ollama_url(), timeout_sec=300)

    target_roles = (
        [r.strip() for r in roles_arg.split(",") if r.strip()]
        if roles_arg
        else ["fast", "research_pro", "code", "code_pro", "reason"]
    )
    prompts = {
        "fast": "Résume en 3 puces ultra-courtes pourquoi le cache KV q8_0 aide sur un GPU 16 Go.",
        "research": "Liste 3 avantages d'un serveur MCP local pour réduire les tokens cloud.",
        "research_pro": "Compare en 4 lignes concises un modèle dense 14B et un MoE 30B-A3B sur 16 Go VRAM.",
        "code": "Écris une fonction Python typée `chunk_list(items, size)` propre avec gestion d'erreur.",
        "code_pro": "Écris un petit décorateur Python asynchrone `retry_async(max_attempts=3)` propre et typé.",
        "reason": "Un serveur reçoit 2 requêtes concurrentes modifiant le même fichier JSON. Donne les 2 causes racines de corruption et le fix minimal.",
    }

    print(f"{'Rôle':<14} {'Modèle':<22} {'Tok/s':>8} {'Temps':>8} {'GPU %':>8} {'VRAM Go':>9}", flush=True)
    print("-" * 76, flush=True)
    try:
        for role in target_roles:
            if role not in cfg.get("roles", {}):
                print(f"{role:<14} INCONNU", flush=True)
                continue
            try:
                res = service.run_role(role, prompts.get(role, "Réponds OK en 1 ligne."), route="local")
                running = client.list_running()
                target_norm = normalize_model_tag(res["model"])
                gpu_pct = 0.0
                vram_gb = 0.0
                for rm in running:
                    if normalize_model_tag(str(rm.get("name", ""))) == target_norm:
                        sz = int(rm.get("size", 0) or 0)
                        vr = int(rm.get("size_vram", 0) or 0)
                        gpu_pct = round((vr / sz) * 100, 1) if sz > 0 else 0.0
                        vram_gb = round(vr / (1024**3), 2)
                        break
                print(
                    f"{role:<14} {res['model']:<22} {res['tok_per_sec']:>8.1f} "
                    f"{res['elapsed_sec']:>7.2f}s {gpu_pct:>7.1f}% {vram_gb:>8.2f}",
                    flush=True,
                )
            except Exception as exc:
                print(f"{role:<14} ERREUR: {exc}", flush=True)
    finally:
        if stop_after:
            service.lifecycle.shutdown(reason="benchmark_complete", stop_external=True)
            print("\n[Local AI Hub] Serveur Ollama fermé (VRAM/RAM libérées).", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Local AI Hub CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Afficher l'état d'Ollama, VRAM et rôles")
    sub.add_parser("sobriety", help="Afficher le bilan de sobriété (0-LLM + Free LLMs + Local Ollama)")
    sub.add_parser("storage", help="Afficher l'état du stockage C:\\OllamaModels vs E:\\OllamaModels")
    m = sub.add_parser("mirror", help="Synchroniser E:\\OllamaModels -> C:\\OllamaModels (NVMe)")
    m.add_argument("--dry-run", action="store_true", help="Vérifier l'espace disque sans copier")
    cm = sub.add_parser("clean-mirror", help="Supprimer C:\\OllamaModels pour libérer de la place (bascule auto sur E:\\)")
    cm.add_argument("--force", action="store_true", help="Supprimer même si E:\\OllamaModels est absent")
    sub.add_parser("stop", help="Décharger la VRAM et fermer complètement le serveur Ollama")
    sub.add_parser("metrics", help="Afficher les tokens cloud économisés")
    b = sub.add_parser("benchmark", help="Benchmarker les modèles locaux et le placement GPU")
    b.add_argument("--roles", default=None, help="Liste séparée par virgules (ex: fast,code,reason)")
    b.add_argument("--stop-after", action="store_true", help="Fermer Ollama après le benchmark")
    args = parser.parse_args()

    if args.cmd == "status":
        return cmd_status()
    if args.cmd == "sobriety":
        return cmd_sobriety()
    if args.cmd == "storage":
        return cmd_storage()
    if args.cmd == "mirror":
        return cmd_mirror(args.dry_run)
    if args.cmd == "clean-mirror":
        return cmd_clean_mirror(args.force)
    if args.cmd == "stop":
        return cmd_stop()
    if args.cmd == "metrics":
        return cmd_metrics()
    if args.cmd == "benchmark":
        return cmd_benchmark(args.roles, args.stop_after)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
