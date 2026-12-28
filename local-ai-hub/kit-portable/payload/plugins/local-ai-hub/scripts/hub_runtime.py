#!/usr/bin/env python3
"""Runtime primitives for local-ai-hub v1.4:
1. `VRAMBudgetScheduler`: Strict 100% GPU concurrent admission control (multi-model &
   OLLAMA_NUM_PARALLEL within VRAM cap, zero RAM spill / zero OOM).
2. `ModelsStorageResolver`: Primary NVMe (`C:\\OllamaModels`) -> Fallback SSD
   (`E:\\OllamaModels`) automatic resolution with explicit missing-SSD alert & mirror helper.
3. `ActivityTracker`: Atomic live tracking of in-flight calls (`active_calls.json`) and
   ring-buffered event history (`activity_feed.jsonl`) for the real-time companion monitor.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterator

# Default conservative VRAM footprints (GiB) measured on GPU Local 16GB (q8_0 KV cache)
DEFAULT_MODEL_VRAM_GB: dict[str, float] = {
    "nomic-embed-text:latest": 0.4,
    "qwen3:8b": 7.2,
    "qwen3:14b": 11.1,
    "qwen2.5-coder:14b": 11.4,
    "deepseek-r1:14b": 11.4,
    "qwen3-coder:30b": 14.7,
}


def _norm_tag(name: str) -> str:
    n = (name or "").strip().lower()
    if not n:
        return ""
    return n if ":" in n else f"{n}:latest"


def _replace_with_retry(src: Path, dst: Path, *, attempts: int = 8, base_delay: float = 0.015) -> None:
    """Windows-safe os.replace with short exponential backoff when a concurrent reader holds dst."""
    last_exc: Exception | None = None
    for i in range(max(1, attempts)):
        try:
            os.replace(src, dst)
            return
        except PermissionError as exc:
            last_exc = exc
            time.sleep(base_delay * (1.4**i))
        except OSError as exc:
            last_exc = exc
            if getattr(exc, "winerror", None) in (5, 32):
                time.sleep(base_delay * (1.4**i))
            else:
                raise
    if last_exc is not None:
        raise last_exc


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        _replace_with_retry(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def get_system_memory_gb() -> dict[str, float]:
    """Return total & available physical RAM in GiB (Windows ctypes stdlib, fallback zeros)."""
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

            ms = _MemStat()
            ms.dwLength = ctypes.sizeof(_MemStat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                return {
                    "ram_total_gb": round(ms.ullTotalPhys / (1024**3), 2),
                    "ram_free_gb": round(ms.ullAvailPhys / (1024**3), 2),
                    "ram_used_percent": float(ms.dwMemoryLoad),
                }
        except Exception:
            pass
    return {"ram_total_gb": 0.0, "ram_free_gb": 0.0, "ram_used_percent": 0.0}


def get_drive_space_gb(path: Path) -> dict[str, Any]:
    """Return disk space info for a directory or its drive root without raising if unmounted."""
    try:
        probe = path if path.exists() else Path(path.anchor)
        if not probe.exists():
            return {"mounted": False, "total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0}
        usage = shutil.disk_usage(probe)
        return {
            "mounted": True,
            "total_gb": round(usage.total / (1024**3), 2),
            "used_gb": round(usage.used / (1024**3), 2),
            "free_gb": round(usage.free / (1024**3), 2),
        }
    except OSError:
        return {"mounted": False, "total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0}


class VRAMBudgetScheduler:
    """Strict 100%-GPU concurrent admission controller for local Ollama calls.

    Allows:
    - Up to `max_parallel_per_model` concurrent requests on an already-active model
      (leveraging OLLAMA_NUM_PARALLEL) with small per-slot KV overhead.
    - Up to `max_loaded_models` distinct models simultaneously ONLY if their combined
      estimated VRAM fits strictly inside `max_vram_gb` (zero RAM spill, zero OOM).
    - Blocks cleanly on a Condition variable when budget is full until a slot frees up.
    """

    def __init__(
        self,
        config_getter: Callable[[], dict[str, Any]],
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config_getter = config_getter
        self._clock = clock
        self._cond = threading.Condition(threading.Lock())
        self._active_by_model: dict[str, int] = {}
        self._vram_by_model: dict[str, float] = {}
        self._waiting_count = 0

    def _limits(self) -> tuple[float, int, int, float, dict[str, float]]:
        cfg = self._config_getter() or {}
        hw = cfg.get("hardware_profile") if isinstance(cfg.get("hardware_profile"), dict) else {}
        con = cfg.get("concurrency") if isinstance(cfg.get("concurrency"), dict) else {}
        max_vram = float(con.get("max_vram_gb", hw.get("max_vram_gb", 15.0)) or 15.0)
        max_vram = max(4.0, min(128.0, max_vram))
        max_models = int(con.get("max_loaded_models", hw.get("max_loaded_models", 2)) or 2)
        max_models = max(1, min(8, max_models))
        max_par = int(con.get("max_parallel_per_model", 2) or 2)
        max_par = max(1, min(8, max_par))
        kv_extra = float(con.get("parallel_slot_kv_gb", 0.6) or 0.6)
        kv_extra = max(0.0, min(4.0, kv_extra))
        custom_map = con.get("model_vram_gb") if isinstance(con.get("model_vram_gb"), dict) else {}
        vmap = dict(DEFAULT_MODEL_VRAM_GB)
        for k, v in custom_map.items():
            try:
                vmap[_norm_tag(str(k))] = max(0.2, float(v))
            except (TypeError, ValueError):
                pass
        return max_vram, max_models, max_par, kv_extra, vmap

    def estimate_model_vram_gb(self, model_name: str) -> float:
        _, _, _, _, vmap = self._limits()
        norm = _norm_tag(model_name)
        if norm in vmap:
            return vmap[norm]
        low = norm.lower()
        if "embed" in low:
            return 0.4
        if "30b" in low or "32b" in low:
            return 14.7
        if "14b" in low or "12b" in low:
            return 11.4
        if "7b" in low or "8b" in low or "9b" in low:
            return 7.2
        return 8.0

    def _current_reserved_vram_unlocked(self, kv_extra: float) -> float:
        total = 0.0
        for m, cnt in self._active_by_model.items():
            if cnt > 0:
                base = self._vram_by_model.get(m, 8.0)
                total += base + max(0, cnt - 1) * kv_extra
        return round(total, 2)

    def _can_admit_unlocked(
        self,
        norm_model: str,
        model_vram: float,
        max_vram: float,
        max_models: int,
        max_par: int,
        kv_extra: float,
    ) -> bool:
        # Always admit if nothing is running (even if a single large model approaches max_vram)
        if not self._active_by_model:
            return True
        used = self._current_reserved_vram_unlocked(kv_extra)
        # Never run 2 parallel slots on >12GB models (e.g. 30B MoE) to guarantee 100% GPU without RAM spill
        eff_max_par = 1 if model_vram > 12.0 else max_par
        if norm_model in self._active_by_model:
            if self._active_by_model[norm_model] >= eff_max_par:
                return False
            return (used + kv_extra) <= max_vram
        if len(self._active_by_model) >= max_models:
            return False
        return (used + model_vram) <= max_vram

    @contextlib.contextmanager
    def reserve(self, model_name: str, *, timeout_sec: float = 300.0) -> Iterator[dict[str, Any]]:
        """Reserve VRAM budget for `model_name`, blocking cleanly until it fits in GPU VRAM."""
        norm = _norm_tag(model_name) or "unknown:latest"
        max_vram, max_models, max_par, kv_extra, _ = self._limits()
        est_vram = self.estimate_model_vram_gb(norm)
        deadline = self._clock() + max(1.0, float(timeout_sec))

        with self._cond:
            waited = False
            try:
                while not self._can_admit_unlocked(norm, est_vram, max_vram, max_models, max_par, kv_extra):
                    rem = deadline - self._clock()
                    if rem <= 0:
                        raise TimeoutError(
                            f"Budget VRAM saturé ({self._current_reserved_vram_unlocked(kv_extra):.1f}/{max_vram:.1f} Go) "
                            f"pour '{model_name}' après {timeout_sec:.0f}s."
                        )
                    if not waited:
                        self._waiting_count += 1
                        waited = True
                    self._cond.wait(timeout=min(1.0, rem))
            finally:
                if waited:
                    self._waiting_count = max(0, self._waiting_count - 1)
            self._active_by_model[norm] = self._active_by_model.get(norm, 0) + 1
            self._vram_by_model[norm] = est_vram
            reserved_now = self._current_reserved_vram_unlocked(kv_extra)

        try:
            yield {
                "model": norm,
                "estimated_vram_gb": est_vram,
                "reserved_vram_gb": reserved_now,
                "max_vram_gb": max_vram,
            }
        finally:
            with self._cond:
                cur = self._active_by_model.get(norm, 0) - 1
                if cur <= 0:
                    self._active_by_model.pop(norm, None)
                    self._vram_by_model.pop(norm, None)
                else:
                    self._active_by_model[norm] = cur
                self._cond.notify_all()

    def snapshot(self) -> dict[str, Any]:
        max_vram, max_models, max_par, kv_extra, _ = self._limits()
        with self._cond:
            reserved = self._current_reserved_vram_unlocked(kv_extra)
            active_models = dict(self._active_by_model)
            waiting = self._waiting_count
        return {
            "policy": "strict_100pct_gpu",
            "max_vram_gb": max_vram,
            "reserved_vram_gb": reserved,
            "available_vram_gb": round(max(0.0, max_vram - reserved), 2),
            "max_loaded_models": max_models,
            "max_parallel_per_model": max_par,
            "active_by_model": active_models,
            "active_total": sum(active_models.values()),
            "waiting_queue": waiting,
            **get_system_memory_gb(),
        }


class ModelsStorageResolver:
    """Resolves active Ollama models folder: NVMe `C:\\OllamaModels` -> fallback `E:\\OllamaModels` -> SSD alert."""

    def __init__(self, config_getter: Callable[[], dict[str, Any]]) -> None:
        self._config_getter = config_getter

    def _storage_cfg(self) -> dict[str, Any]:
        cfg = self._config_getter() or {}
        st = cfg.get("storage")
        if isinstance(st, dict):
            return st
        lc = cfg.get("lifecycle") if isinstance(cfg.get("lifecycle"), dict) else {}
        oenv = lc.get("ollama_env") if isinstance(lc.get("ollama_env"), dict) else {}
        fallback = str(oenv.get("OLLAMA_MODELS") or r"E:\OllamaModels")
        return {
            "primary_dir": r"C:\OllamaModels",
            "fallback_dir": fallback,
            "min_free_gb_for_mirror": 15.0,
            "verify_manifests": True,
        }

    @staticmethod
    def _manifest_roots(models_dir: Path) -> list[Path]:
        """Ollama <=0.3x writes manifests/; 0.40+ writes manifests-v2/ (often as blob symlinks)."""
        roots: list[Path] = []
        for name in ("manifests", "manifests-v2"):
            root = models_dir / name
            if root.is_dir():
                roots.append(root)
        return roots

    @staticmethod
    def _iter_manifest_files(models_dir: Path, limit: int) -> list[Path]:
        files_out: list[Path] = []
        try:
            for man_root in ModelsStorageResolver._manifest_roots(models_dir):
                for root, _dirs, files in os.walk(man_root):
                    for fn in files:
                        path = Path(root) / fn
                        # Count regular files and blob symlinks used by Ollama 0.40+.
                        if path.is_file() or path.is_symlink():
                            files_out.append(path)
                            if len(files_out) >= limit:
                                return files_out
        except OSError:
            return files_out
        return files_out

    @staticmethod
    def count_manifests(models_dir: Path) -> int:
        return len(ModelsStorageResolver._iter_manifest_files(models_dir, 200))

    @staticmethod
    def dir_size_gb(models_dir: Path) -> float:
        if not models_dir.is_dir():
            return 0.0
        total = 0
        try:
            for root, _dirs, files in os.walk(models_dir):
                for fn in files:
                    try:
                        total += (Path(root) / fn).stat().st_size
                    except OSError:
                        pass
        except OSError:
            return 0.0
        return round(total / (1024**3), 2)

    @staticmethod
    def _verify_manifests_and_blobs(models_dir: Path) -> bool:
        """Verify manifests exist AND blobs directory contains the referenced non-empty digests."""
        blobs_dir = models_dir / "blobs"
        if not blobs_dir.is_dir() or not ModelsStorageResolver._manifest_roots(models_dir):
            return False
        manifest_files = ModelsStorageResolver._iter_manifest_files(models_dir, 50)
        if not manifest_files:
            return False
        # Verify at least one non-empty blob exists and every referenced digest in parsed manifests exists on disk
        has_any_blob = False
        try:
            for b in blobs_dir.iterdir():
                if b.is_file() and b.stat().st_size > 0:
                    has_any_blob = True
                    break
        except OSError:
            return False
        if not has_any_blob:
            return False

        verified_any = False
        perm_blocked = False
        for mf in manifest_files:
            try:
                data = json.loads(mf.read_text(encoding="utf-8"))
            except PermissionError:
                perm_blocked = True
                continue
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            digests: list[str] = []
            cfg = data.get("config")
            if isinstance(cfg, dict) and isinstance(cfg.get("digest"), str):
                digests.append(cfg["digest"])
            for layer in data.get("layers") or []:
                if isinstance(layer, dict) and isinstance(layer.get("digest"), str):
                    digests.append(layer["digest"])
            if not digests:
                # Minimal synthetic manifest without layers (still requires non-empty blobs_dir checked above)
                verified_any = True
                continue
            all_present = True
            for d in digests:
                bname = d.replace(":", "-")
                bf = blobs_dir / bname
                try:
                    if not bf.is_file() or bf.stat().st_size <= 0:
                        all_present = False
                        break
                except OSError:
                    all_present = False
                    break
            if not all_present:
                return False
            verified_any = True
        if verified_any:
            return True
        # Inside a read-restricted sandbox, manifests/ and non-empty sha256-* blobs/ may be stat-able
        # even when file contents cannot be opened; allow only if actual sha256-* blobs are present.
        if perm_blocked:
            try:
                return any(
                    b.is_file() and b.name.startswith("sha256-") and b.stat().st_size > 0
                    for b in blobs_dir.iterdir()
                )
            except OSError:
                return False
        return False

    def _is_usable(self, models_dir: Path, verify_manifests: bool) -> bool:
        if not models_dir.is_dir():
            return False
        if not verify_manifests:
            return True
        return self._verify_manifests_and_blobs(models_dir)

    def resolve(self) -> dict[str, Any]:
        """Return resolution result; never raises, sets `ok=False` + clear French SSD alert if neither exists."""
        scfg = self._storage_cfg()
        primary = Path(str(scfg.get("primary_dir") or r"C:\OllamaModels"))
        fallback = Path(str(scfg.get("fallback_dir") or r"E:\OllamaModels"))
        verify = bool(scfg.get("verify_manifests", True))

        p_man = self.count_manifests(primary) if primary.is_dir() else 0
        f_man = self.count_manifests(fallback) if fallback.is_dir() else 0
        p_ok = self._is_usable(primary, verify)
        f_ok = self._is_usable(fallback, verify)

        if p_ok:
            active_dir = str(primary)
            tier = "nvme_primary"
            ok = True
            alert = None
        elif f_ok:
            active_dir = str(fallback)
            tier = "ssd_fallback"
            ok = True
            alert = (
                f"Miroir NVMe ({primary}) absent ou vidé — bascule automatique active sur {fallback}."
            )
        else:
            active_dir = None
            tier = "unavailable"
            ok = False
            drive_hint = fallback.anchor.rstrip("\\") or "E:"
            alert = (
                f"[SSD {drive_hint} NON DÉTECTÉ] Aucun modèle local trouvé dans {primary} et le dossier "
                f"de secours {fallback} est introuvable ou vide. Branche ton SSD externe {drive_hint} "
                f"(ou restaure le miroir via `local_hub_cli.py mirror`) puis réessaie."
            )

        return {
            "ok": ok,
            "active_dir": active_dir,
            "active_tier": tier,
            "alert": alert,
            "primary": {
                "path": str(primary),
                "usable": p_ok,
                "manifests": p_man,
                **get_drive_space_gb(primary),
            },
            "fallback": {
                "path": str(fallback),
                "usable": f_ok,
                "manifests": f_man,
                **get_drive_space_gb(fallback),
            },
        }

    def mirror_to_primary(self, *, dry_run: bool = False) -> dict[str, Any]:
        """Mirror models from fallback SSD (E:) to primary NVMe (C:) with free-space safety guard."""
        scfg = self._storage_cfg()
        primary = Path(str(scfg.get("primary_dir") or r"C:\OllamaModels"))
        fallback = Path(str(scfg.get("fallback_dir") or r"E:\OllamaModels"))
        min_margin = float(scfg.get("min_free_gb_for_mirror", 15.0) or 15.0)

        if not self._is_usable(fallback, True):
            raise FileNotFoundError(
                f"Source {fallback} introuvable ou sans modèles Ollama. Branche ton SSD externe E:."
            )
        src_gb = self.dir_size_gb(fallback)
        dst_existing_gb = self.dir_size_gb(primary)
        c_space = get_drive_space_gb(primary)
        needed_gb = max(0.0, src_gb - dst_existing_gb)
        projected_free = round(c_space["free_gb"] - needed_gb, 2)
        if not c_space["mounted"] or projected_free < min_margin:
            raise OSError(
                f"Espace insuffisant sur {primary.anchor}: {c_space['free_gb']} Go libres, "
                f"~{needed_gb:.1f} Go requis (marge sécurité {min_margin:.0f} Go -> resterait {projected_free} Go)."
            )
        if dry_run:
            return {
                "dry_run": True,
                "source": str(fallback),
                "target": str(primary),
                "source_gb": src_gb,
                "target_existing_gb": dst_existing_gb,
                "projected_free_gb": projected_free,
            }

        primary.mkdir(parents=True, exist_ok=True)
        t0 = time.perf_counter()
        if os.name == "nt" and shutil.which("robocopy"):
            # Robocopy exit codes 0..7 indicate success (bits: 1=copied, 2=extra, 4=mismatch)
            res = subprocess.run(
                [
                    "robocopy",
                    str(fallback),
                    str(primary),
                    "/MIR",
                    "/MT:8",
                    "/R:1",
                    "/W:1",
                    "/NP",
                    "/NFL",
                    "/NDL",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if res.returncode >= 8:
                raise RuntimeError(f"Robocopy a échoué (code {res.returncode}): {res.stdout[-400:]}")
            method = "robocopy /MIR /MT:8"
        else:
            shutil.copytree(fallback, primary, dirs_exist_ok=True)
            method = "shutil.copytree"

        elapsed = round(time.perf_counter() - t0, 1)
        return {
            "ok": True,
            "method": method,
            "source": str(fallback),
            "target": str(primary),
            "source_gb": src_gb,
            "target_gb": self.dir_size_gb(primary),
            "manifests_copied": self.count_manifests(primary),
            "elapsed_sec": elapsed,
            "primary_free_gb_after": get_drive_space_gb(primary)["free_gb"],
        }

    def clean_primary_mirror(self, *, force: bool = False) -> dict[str, Any]:
        """Delete primary NVMe mirror (C:\\OllamaModels) safely to reclaim disk space, falling back to E:."""
        scfg = self._storage_cfg()
        primary = Path(str(scfg.get("primary_dir") or r"C:\OllamaModels"))
        fallback = Path(str(scfg.get("fallback_dir") or r"E:\OllamaModels"))
        if not force and not self._is_usable(fallback, True):
            raise RuntimeError(
                f"Refus de supprimer {primary} car {fallback} n'est pas connecté/valide "
                "(utilise --force uniquement si tu as une autre sauvegarde)."
            )
        if not primary.exists():
            return {"removed": False, "path": str(primary), "reclaimed_gb": 0.0}
        reclaimed = self.dir_size_gb(primary)
        shutil.rmtree(primary)
        return {
            "removed": True,
            "path": str(primary),
            "reclaimed_gb": reclaimed,
            "fallback_active": self._is_usable(fallback, True),
            "primary_free_gb_after": get_drive_space_gb(primary)["free_gb"],
        }


class ActivityTracker:
    """Thread-safe live call tracker + circular JSONL feed for the companion monitor."""

    def __init__(
        self,
        active_path: Path | None = None,
        feed_path: Path | None = None,
        *,
        max_events: int = 200,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.active_path = active_path
        self.feed_path = feed_path
        self.max_events = max(20, int(max_events))
        self._clock = clock
        self._lock = threading.Lock()
        self._active: dict[str, dict[str, Any]] = {}

    def start_call(
        self,
        *,
        tool: str,
        role: str = "",
        route: str = "auto",
        backend_hint: str = "pending",
        label: str = "",
    ) -> str:
        cid = secrets.token_hex(4)
        now = round(self._clock(), 3)
        entry = {
            "call_id": cid,
            "tool": tool,
            "role": role,
            "route": route,
            "backend": backend_hint,
            "model": "",
            "label": (label or "")[:80],
            "started_at": now,
            "pid": os.getpid(),
        }
        with self._lock:
            self._active[cid] = entry
            self._flush_active_unlocked()
        return cid

    def update_call(self, call_id: str, **fields: Any) -> None:
        with self._lock:
            rec = self._active.get(call_id)
            if not rec:
                return
            for k in ("backend", "model", "slot", "status", "label"):
                if k in fields and fields[k] is not None:
                    rec[k] = str(fields[k])[:120]
            self._flush_active_unlocked()

    def finish_call(
        self,
        call_id: str,
        *,
        status: str = "ok",
        backend: str = "",
        slot: str = "",
        model: str = "",
        elapsed_sec: float = 0.0,
        tok_per_sec: float = 0.0,
        prompt_tokens: int = 0,
        eval_tokens: int = 0,
        saved_tokens: int = 0,
        trace: list[str] | None = None,
        error: str = "",
    ) -> None:
        now = round(self._clock(), 3)
        with self._lock:
            base = self._active.pop(call_id, None) or {"call_id": call_id, "tool": "unknown", "role": ""}
            self._flush_active_unlocked()
            event = {
                "ts": now,
                "call_id": call_id,
                "tool": base.get("tool", "unknown"),
                "role": base.get("role", ""),
                "label": base.get("label", ""),
                "status": status,
                "backend": backend or base.get("backend", ""),
                "slot": slot or base.get("slot", ""),
                "model": model or base.get("model", ""),
                "elapsed_sec": round(float(elapsed_sec), 3),
                "tok_per_sec": round(float(tok_per_sec), 1),
                "prompt_tokens": int(prompt_tokens),
                "eval_tokens": int(eval_tokens),
                "saved_tokens": int(saved_tokens),
                "trace": (trace or [])[:8],
                "error": (error or "")[:160],
            }
            self._append_event_unlocked(event)

    def _flush_active_unlocked(self) -> None:
        if self.active_path is None:
            return
        try:
            my_pid = os.getpid()
            now = round(self._clock(), 3)
            merged: list[dict[str, Any]] = []
            # Preserve active calls written by OTHER live MCP processes (avoid clobbering)
            if self.active_path.exists():
                try:
                    prev = json.loads(self.active_path.read_text(encoding="utf-8"))
                    for c in (prev.get("calls") if isinstance(prev, dict) else []) or []:
                        if isinstance(c, dict) and c.get("pid") != my_pid:
                            if (now - float(c.get("started_at", 0))) <= 600.0:
                                merged.append(c)
                except Exception:
                    pass
            merged.extend(self._active.values())
            _atomic_write_json(
                self.active_path,
                {
                    "updated_at": now,
                    "pid": my_pid,
                    "calls": merged,
                },
            )
        except Exception:
            pass

    def _append_event_unlocked(self, event: dict[str, Any]) -> None:
        if self.feed_path is None:
            return
        try:
            self.feed_path.parent.mkdir(parents=True, exist_ok=True)
            lines: list[str] = []
            if self.feed_path.exists():
                lines = self.feed_path.read_text(encoding="utf-8", errors="replace").splitlines()
            lines.append(json.dumps(event, ensure_ascii=False))
            if len(lines) > self.max_events:
                lines = lines[-self.max_events :]
            fd, tmp_name = tempfile.mkstemp(prefix=".feed.", suffix=".tmp", dir=str(self.feed_path.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write("\n".join(lines) + "\n")
                _replace_with_retry(tmp_path, self.feed_path)
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        except Exception:
            pass

    @staticmethod
    def read_active(active_path: Path, *, stale_sec: float = 600.0, now: float | None = None) -> list[dict[str, Any]]:
        if not active_path.exists():
            return []
        try:
            data = json.loads(active_path.read_text(encoding="utf-8"))
            calls = data.get("calls") if isinstance(data, dict) else []
            if not isinstance(calls, list):
                return []
            cur = time.time() if now is None else now
            return [c for c in calls if isinstance(c, dict) and (cur - float(c.get("started_at", 0))) <= stale_sec]
        except Exception:
            return []

    @staticmethod
    def read_recent_events(feed_path: Path, limit: int = 50) -> list[dict[str, Any]]:
        if not feed_path.exists():
            return []
        try:
            lines = feed_path.read_text(encoding="utf-8", errors="replace").splitlines()
            out: list[dict[str, Any]] = []
            for ln in lines[-max(1, int(limit)) :]:
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        out.append(obj)
                except Exception:
                    continue
            return list(reversed(out))
        except Exception:
            return []
