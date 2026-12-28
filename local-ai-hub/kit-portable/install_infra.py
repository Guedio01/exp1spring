#!/usr/bin/env python3
"""Portable 0-LLM installer for the Hybrid AI Infrastructure (Local AI Hub v1.4 + /token-diet + /ponytail).

Standard library only (Python 3.11+). Zero external dependencies, zero secrets.
Auto-detects OS, RAM, GPU/VRAM, Ollama executable, and installs a tailored configuration.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = SCRIPT_DIR / "payload"


def detect_ram_gb() -> float:
    if os.name == "nt":
        try:
            class _MemStat(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            st = _MemStat()
            st.dwLength = ctypes.sizeof(_MemStat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
                return round(st.ullTotalPhys / (1024**3), 1)
        except Exception:
            pass
    elif Path("/proc/meminfo").exists():
        try:
            for ln in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if ln.startswith("MemTotal:"):
                    kb = int(ln.split()[1])
                    return round(kb / (1024**2), 1)
        except Exception:
            pass
    return 16.0


def detect_gpu() -> dict[str, Any]:
    """Best-effort GPU vendor, name, and VRAM GiB detection (NVIDIA / AMD / Apple / fallback)."""
    # 1. Try nvidia-smi (most accurate for NVIDIA)
    nvsmi = shutil.which("nvidia-smi")
    if nvsmi:
        try:
            res = subprocess.run(
                [nvsmi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                line = res.stdout.strip().splitlines()[0]
                parts = [p.strip() for p in line.split(",")]
                if len(parts) >= 2:
                    vram_gb = round(float(parts[1]) / 1024.0, 1)
                    return {"vendor": "nvidia", "name": parts[0], "vram_gb": vram_gb, "detected": True}
        except Exception:
            pass

    # 2. Windows registry qwMemorySize / CIM fallback (handles >4GB VRAM on AMD/Intel accurately)
    if os.name == "nt":
        try:
            ps_cmd = (
                "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\ControlSet001\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0*' "
                "-ErrorAction SilentlyContinue | Select-Object DriverDesc,HardwareInformation.qwMemorySize | ConvertTo-Json -Compress"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                raw = json.loads(res.stdout.strip())
                items = raw if isinstance(raw, list) else [raw]
                best = None
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    name = str(it.get("DriverDesc") or "").strip()
                    qmem = it.get("HardwareInformation.qwMemorySize")
                    if not name or not isinstance(qmem, (int, float)) or qmem <= 0:
                        continue
                    vgb = round(float(qmem) / (1024**3), 1)
                    if best is None or vgb > best["vram_gb"]:
                        low = name.lower()
                        vendor = "amd" if ("amd" in low or "radeon" in low) else ("nvidia" if "nvidia" in low else "other")
                        best = {"vendor": vendor, "name": name, "vram_gb": vgb, "detected": True}
                if best is not None:
                    return best
        except Exception:
            pass

    # 3. Linux AMD ROCm
    rocm = shutil.which("rocm-smi")
    if rocm:
        try:
            res = subprocess.run(
                [rocm, "--showmeminfo", "vram", "--csv"],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            if res.returncode == 0 and res.stdout.strip():
                for line in res.stdout.splitlines()[1:]:
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 2:
                        try:
                            vram_gb = round(float(parts[1]) / (1024**3), 1)
                        except ValueError:
                            continue
                        if vram_gb > 0:
                            return {
                                "vendor": "amd",
                                "name": parts[0] or "AMD GPU",
                                "vram_gb": vram_gb,
                                "detected": True,
                            }
        except Exception:
            pass

    # 4. macOS Apple Silicon unified memory
    if sys.platform == "darwin":
        ram = detect_ram_gb()
        return {
            "vendor": "apple",
            "name": f"Apple Silicon Unified ({ram} Go)",
            "vram_gb": round(ram * 0.7, 1),
            "detected": True,
        }

    # CPU-only / unknown: never invent 8 Go of VRAM.
    return {"vendor": "cpu", "name": "CPU seul (aucun GPU detecte)", "vram_gb": 0.0, "detected": False}


def choose_vram_profile(vram_gb: float, gpu_vendor: str, gpu_name: str, ram_gb: float) -> dict[str, Any]:
    """Map real VRAM GiB to a strict 100%-GPU local Ollama profile."""
    if vram_gb >= 22.0:
        tier = "24gb_plus"
        max_vram = round(min(vram_gb - 1.5, 22.5), 1)
        max_loaded, max_par = 2, 2
        roles = {
            "fast": "qwen3:8b",
            "research": "qwen3:8b",
            "research_pro": "qwen3:14b",
            "code": "qwen2.5-coder:14b",
            "code_pro": "qwen3-coder:30b",
            "reason": "deepseek-r1:14b",
            "swarm_worker": "qwen3:8b",
        }
        pulls = ["qwen3:8b", "qwen3:14b", "qwen2.5-coder:14b", "deepseek-r1:14b", "qwen3-coder:30b", "nomic-embed-text"]
    elif vram_gb >= 15.0:
        tier = "16gb"
        max_vram = 15.0
        max_loaded, max_par = 2, 2
        roles = {
            "fast": "qwen3:8b",
            "research": "qwen3:8b",
            "research_pro": "qwen3:14b",
            "code": "qwen2.5-coder:14b",
            "code_pro": "qwen3-coder:30b",
            "reason": "deepseek-r1:14b",
            "swarm_worker": "qwen3:8b",
        }
        pulls = ["qwen3:8b", "qwen3:14b", "qwen2.5-coder:14b", "deepseek-r1:14b", "qwen3-coder:30b", "nomic-embed-text"]
    elif vram_gb >= 11.0:
        tier = "12gb"
        max_vram = 11.0
        max_loaded, max_par = 2, 2
        roles = {
            "fast": "qwen3:8b",
            "research": "qwen3:8b",
            "research_pro": "qwen3:8b",
            "code": "qwen2.5-coder:14b",
            "code_pro": "qwen2.5-coder:14b",
            "reason": "deepseek-r1:8b",
            "swarm_worker": "qwen3:8b",
        }
        pulls = ["qwen3:8b", "qwen2.5-coder:14b", "deepseek-r1:8b", "nomic-embed-text"]
    elif vram_gb >= 7.0:
        tier = "8gb"
        max_vram = 7.2
        max_loaded, max_par = 1, 2
        roles = {
            "fast": "qwen3:8b",
            "research": "qwen3:8b",
            "research_pro": "qwen3:8b",
            "code": "qwen2.5-coder:7b",
            "code_pro": "qwen2.5-coder:7b",
            "reason": "qwen3:8b",
            "swarm_worker": "qwen3:8b",
        }
        pulls = ["qwen3:8b", "qwen2.5-coder:7b", "nomic-embed-text"]
    else:
        tier = "6gb_or_cpu"
        max_vram = max(4.0, round(vram_gb - 0.8, 1)) if vram_gb >= 4.0 else 4.0
        max_loaded, max_par = 1, 1
        roles = {
            "fast": "qwen3:4b",
            "research": "qwen3:4b",
            "research_pro": "qwen3:4b",
            "code": "qwen2.5-coder:7b",
            "code_pro": "qwen2.5-coder:7b",
            "reason": "qwen3:4b",
            "swarm_worker": "qwen3:4b",
        }
        pulls = ["qwen3:4b", "qwen2.5-coder:7b", "nomic-embed-text"]

    return {
        "tier": tier,
        "gpu": f"{gpu_name} ({vram_gb} Go VRAM)",
        "vendor": gpu_vendor,
        "ram_gb": ram_gb,
        "max_vram_gb": max_vram,
        "max_loaded_models": max_loaded,
        "max_parallel_per_model": max_par,
        "roles": roles,
        "recommended_pulls": pulls,
    }


def detect_ollama_executable() -> str:
    found = shutil.which("ollama")
    if found:
        return found
    if os.name == "nt":
        cand = Path.home() / "AppData" / "Local" / "Programs" / "Ollama" / "ollama.exe"
        if cand.exists():
            return str(cand)
        return str(cand)
    return "ollama"


def _looks_like_ast_grep(executable: str) -> bool:
    """Linux `sg` is often setgid/newgrp, not ast-grep. Confirm via --version."""
    try:
        res = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except Exception:
        return False
    blob = f"{res.stdout} {res.stderr}".lower()
    return "ast-grep" in blob


def detect_cli_tools() -> dict[str, bool]:
    ast_grep = False
    for candidate in ("ast-grep", "sg"):
        found = shutil.which(candidate)
        if found and _looks_like_ast_grep(found):
            ast_grep = True
            break
    return {
        "rg": bool(shutil.which("rg")),
        "fd": bool(shutil.which("fd") or shutil.which("fdfind")),
        "ast-grep": ast_grep,
        "rtk": bool(shutil.which("rtk")),
        "ollama": bool(shutil.which("ollama") or (os.name == "nt" and (Path.home() / "AppData/Local/Programs/Ollama/ollama.exe").exists())),
    }


def default_config_root(ide: str) -> Path:
    ide_norm = (ide or "cursor").strip().lower()
    if ide_norm in {"antigravity", "gemini"}:
        return Path.home() / ".gemini" / "config"
    if ide_norm in {"generic", "standalone"}:
        return Path.home() / ".local-ai-hub"
    return Path.home() / ".cursor" / "local-ai-hub"


def detect_configured_free_keys() -> dict[str, int]:
    prefixes = {
        "groq": "GROQ_API_KEY",
        "cerebras": "CEREBRAS_API_KEY",
        "gemini": "GEMINI_API_KEY",
        "nvidia": "NVIDIA_API_KEY",
        "sambanova": "SAMBANOVA_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "mistral": "MISTRAL_API_KEY",
    }
    out: dict[str, int] = {}
    for prov, env in prefixes.items():
        cnt = 0
        if os.environ.get(env, "").strip():
            cnt += 1
        for i in range(2, 11):
            if os.environ.get(f"{env}_{i}", "").strip():
                cnt += 1
        raw_list = os.environ.get(f"{env}S", "").strip()
        if raw_list:
            cnt += len([x for x in re.split(r"[\s,;]+", raw_list) if x.strip()])
        out[prov] = cnt
    return out


def install_kit(
    *,
    config_root: Path,
    primary_models: str,
    fallback_models: str,
    profile: dict[str, Any],
    ollama_exe: str,
    python_exe: str,
    dry_run: bool,
) -> dict[str, Any]:
    if not PAYLOAD_DIR.exists():
        raise FileNotFoundError(f"Dossier payload introuvable: {PAYLOAD_DIR}")

    plugin_src = PAYLOAD_DIR / "plugins" / "local-ai-hub"
    plugin_dst = config_root / "plugins" / "local-ai-hub"
    skills_src = PAYLOAD_DIR / "skills"
    skills_dst = config_root / "skills"

    actions = [
        f"Copy {plugin_src} -> {plugin_dst}",
        f"Copy {skills_src / 'token-diet'} -> {skills_dst / 'token-diet'}",
        f"Copy {skills_src / 'ponytail'} -> {skills_dst / 'ponytail'}",
        f"Configure models.json (tier={profile['tier']}, max_vram_gb={profile['max_vram_gb']}, primary={primary_models}, fallback={fallback_models or 'NONE'})",
        f"Configure mcp_config.json & hooks.json (python={python_exe})",
    ]

    mcp_snippet = {
        "mcpServers": {
            "local-ai-hub-router": {
                "command": python_exe,
                "args": ["-B", str(plugin_dst / "scripts" / "mcp_local_router.py")],
                "env": {
                    "PYTHONUTF8": "1",
                    "OLLAMA_HOST": "http://127.0.0.1:11434",
                    "LOCAL_AI_HUB_CONFIG": str(plugin_dst / "config" / "models.json"),
                },
            }
        }
    }

    if dry_run:
        return {
            "mode": "dry_run",
            "target_config_root": str(config_root),
            "planned_actions": actions,
            "mcp_snippet": mcp_snippet,
        }

    # 1. Copy directories cleanly (never overwriting user's state/ directory if already present)
    def _ignore_state(_d: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ("__pycache__", "state") or n.endswith(".pyc")}

    shutil.copytree(plugin_src, plugin_dst, dirs_exist_ok=True, ignore=_ignore_state)
    shutil.copytree(skills_src / "token-diet", skills_dst / "token-diet", dirs_exist_ok=True, ignore=_ignore_state)
    shutil.copytree(skills_src / "ponytail", skills_dst / "ponytail", dirs_exist_ok=True, ignore=_ignore_state)

    # 2. Customize config/models.json
    models_path = plugin_dst / "config" / "models.json"
    cfg = json.loads(models_path.read_text(encoding="utf-8"))
    cfg["lifecycle"]["ollama_executable"] = ollama_exe
    oenv = cfg["lifecycle"].setdefault("ollama_env", {})
    oenv["OLLAMA_MODELS"] = primary_models
    oenv["OLLAMA_MAX_LOADED_MODELS"] = str(profile["max_loaded_models"])
    oenv["OLLAMA_NUM_PARALLEL"] = str(profile["max_parallel_per_model"])
    if os.name == "nt" and profile["vendor"] == "amd":
        oenv["OLLAMA_VULKAN"] = "1"
    else:
        oenv.pop("OLLAMA_VULKAN", None)

    cfg["storage"]["primary_dir"] = primary_models
    cfg["storage"]["fallback_dir"] = fallback_models or primary_models

    cfg["concurrency"]["max_vram_gb"] = profile["max_vram_gb"]
    cfg["concurrency"]["max_loaded_models"] = profile["max_loaded_models"]
    cfg["concurrency"]["max_parallel_per_model"] = profile["max_parallel_per_model"]
    # Add light model footprints for 4b/7b/8b profiles
    mv = cfg["concurrency"].setdefault("model_vram_gb", {})
    mv.setdefault("qwen3:4b", 3.6)
    mv.setdefault("qwen2.5-coder:7b", 5.6)
    mv.setdefault("deepseek-r1:8b", 6.2)

    cfg["hardware_profile"] = {
        "gpu": profile["gpu"],
        "ram_gb": profile["ram_gb"],
        "models_dir": f"{primary_models}" + (f" -> {fallback_models}" if fallback_models else ""),
        "max_loaded_models": profile["max_loaded_models"],
        "max_vram_gb": profile["max_vram_gb"],
    }
    for rname, mname in profile["roles"].items():
        if rname in cfg.get("roles", {}):
            cfg["roles"][rname]["model"] = mname

    models_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 3. Customize mcp_config.json & hooks.json
    mcp_path = plugin_dst / "mcp_config.json"
    mcp_path.write_text(json.dumps(mcp_snippet, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    cursor_mcp_path = plugin_dst / "mcp.cursor.json"
    cursor_mcp_path.write_text(json.dumps(mcp_snippet, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    hooks_path = plugin_dst / "hooks.json"
    if hooks_path.exists():
        h_txt = hooks_path.read_text(encoding="utf-8")
        h_txt = h_txt.replace("{{PYTHON_EXE}}", python_exe.replace("\\", "\\\\"))
        hooks_path.write_text(h_txt, encoding="utf-8")

    # 4. Customize Windows .cmd and POSIX .sh launchers
    replacements = {
        "{{PYTHON_EXE}}": python_exe,
        "{{OLLAMA_EXE}}": ollama_exe,
        "{{MODELS_PRIMARY}}": primary_models,
        "{{MODELS_FALLBACK}}": fallback_models or primary_models,
        "{{MAX_LOADED}}": str(profile["max_loaded_models"]),
        "{{NUM_PARALLEL}}": str(profile["max_parallel_per_model"]),
        "{{OLLAMA_VULKAN}}": "1" if (os.name == "nt" and profile["vendor"] == "amd") else "0",
    }
    for cmd_name in (
        "launch-monitor.cmd",
        "launch-monitor-tui.cmd",
        "start-ollama.cmd",
        "stop-ollama.cmd",
        "launch-monitor.sh",
        "launch-monitor-tui.sh",
        "start-ollama.sh",
        "stop-ollama.sh",
    ):
        cpath = plugin_dst / "scripts" / cmd_name
        if cpath.exists():
            txt = cpath.read_text(encoding="utf-8")
            for needle, value in replacements.items():
                txt = txt.replace(needle, value)
            cpath.write_text(txt, encoding="utf-8")
            if cmd_name.endswith(".sh"):
                cpath.chmod(cpath.stat().st_mode | 0o111)

    return {
        "mode": "applied",
        "target_config_root": str(config_root),
        "plugin_dir": str(plugin_dst),
        "skills_installed": [str(skills_dst / "token-diet"), str(skills_dst / "ponytail")],
        "models_json": str(models_path),
        "mcp_snippet": mcp_snippet,
        "cursor_mcp_config": str(plugin_dst / "mcp.cursor.json"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Portable 0-LLM installer for Local AI Hub + /token-diet + /ponytail")
    parser.add_argument("--dry-run", action="store_true", help="Inspect hardware and preview installation (default if --apply not set)")
    parser.add_argument("--apply", action="store_true", help="Install files and write tailored configuration")
    parser.add_argument("--target-dir", default="", help="Target config root (default depends on --ide)")
    parser.add_argument("--ide", default="cursor", choices=("cursor", "antigravity", "gemini", "generic", "standalone"), help="IDE/agent cible (defaut: cursor)")
    parser.add_argument("--primary-models", default="", help="Primary Ollama models directory (default: C:\\OllamaModels on Windows or ~/.ollama/models)")
    parser.add_argument("--fallback-models", default="", help="Optional secondary/fallback Ollama models directory")
    parser.add_argument("--vram-gb", type=float, default=0.0, help="Override detected VRAM in GiB")
    parser.add_argument("--gpu-vendor", default="", choices=("", "nvidia", "amd", "apple", "cpu"), help="Override detected GPU vendor")
    args = parser.parse_args(argv)

    dry_run = not args.apply
    config_root = Path(args.target_dir).expanduser().resolve() if args.target_dir else default_config_root(args.ide)
    default_primary = r"C:\OllamaModels" if os.name == "nt" else str(Path.home() / ".ollama" / "models")
    primary_models = args.primary_models.strip() or default_primary
    fallback_models = args.fallback_models.strip()
    if fallback_models.upper() in ("AUCUN", "NONE", "N/A"):
        fallback_models = ""

    ram_gb = detect_ram_gb()
    gpu = detect_gpu()
    if args.vram_gb > 0:
        gpu["vram_gb"] = args.vram_gb
        gpu["detected"] = True
    if args.gpu_vendor:
        gpu["vendor"] = args.gpu_vendor
        if args.gpu_vendor == "cpu" and args.vram_gb <= 0:
            gpu["vram_gb"] = 0.0
            gpu["detected"] = False
            gpu["name"] = "CPU seul (override)"
    profile = choose_vram_profile(gpu["vram_gb"], gpu["vendor"], gpu["name"], ram_gb)
    ollama_exe = detect_ollama_executable()
    python_exe = sys.executable

    install_res = install_kit(
        config_root=config_root,
        primary_models=primary_models,
        fallback_models=fallback_models,
        profile=profile,
        ollama_exe=ollama_exe,
        python_exe=python_exe,
        dry_run=dry_run,
    )

    report = {
        "ok": True,
        "os": f"{platform.system()} {platform.release()}",
        "python": python_exe,
        "ollama_executable": ollama_exe,
        "hardware": {
            "gpu": gpu,
            "ram_gb": ram_gb,
            "selected_profile": profile,
        },
        "ide": args.ide,
        "cli_tools_detected": detect_cli_tools(),
        "free_tier_keys_detected_counts": detect_configured_free_keys(),
        "install": install_res,
        "next_steps": {
            "ollama_pull_commands": [f"ollama pull {m}" for m in profile["recommended_pulls"]],
            "rust_clis_winget": "winget install BurntSushi.ripgrep.MSVC sharkdp.fd ast-grep.ast-grep rtk-ai.rtk",
            "rust_clis_linux": "sudo apt-get install -y ripgrep fd-find  # puis installer ast-grep et rtk si besoin",
            "cursor_mcp_config": str(Path.home() / ".cursor" / "mcp.json"),
            "verify_tests": f'"{python_exe}" -B -m unittest discover -s "{config_root / "plugins" / "local-ai-hub" / "tests"}" -p "test_*.py"',
        },
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
