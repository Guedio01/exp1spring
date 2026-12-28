#!/usr/bin/env python3
"""Antigravity lifecycle hooks for token economy & secret-dump safety (fail-open, <15ms).

Strictly conforms to Antigravity's protojson hook contract (camelCase keys only):
- `pre-invocation`: Debounced context-budget watchdog on `invocationNum == 0` watching
  `transcriptPath` byte size and recommending `/compact` before quadratic input growth.
- `pre-tool-use`: Non-destructive `run_command` gate asking confirmation before dumping
  raw secret files (`.env`, `id_rsa`, `*.pem`) or massive lockfiles straight to stdout.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

# Thresholds on transcript.jsonl size (compact format) to warn before quadratic context bloat
TIER1_BYTES = 450_000
TIER2_BYTES = 850_000
TIER3_BYTES = 1_400_000

_CMD_POS = r"(?:^\s*|[;&|]\s*|cmd(?:\.exe)?\s+/c\s+[\"']?)"
_SHELL_READ_VERBS = r"(?:get-content|gc|cat|type|more|head|tail)"
_BOUNDED_FLAG_RE = re.compile(r"(?i)(?:\s-(?:n|lines|totalcount|first|last)\s+\d+|\s-\d+\b)")

_SECRET_DUMP_RE = re.compile(
    rf"(?i){_CMD_POS}{_SHELL_READ_VERBS}\b[^\r\n|;]*?(?:^|[\s'\"\\/])"
    r"(?:\.env(?!(?:\.(?:example|sample|template|dist)\b))(?:\.[A-Za-z0-9_.-]+)?|"
    r"[^\s'\"\\/]+\.env\b|\.envrc\b|"
    r"id_rsa(?:\.pub)?|id_ed25519(?:\.pub)?|"
    r"[^\s'\"\\/]+\.(?:pem|key|p12|pfx)|mcp_config\.json|credentials[^\s'\"\\/]*\.json)\b"
)
_LOCKFILE_DUMP_RE = re.compile(
    rf"(?i){_CMD_POS}{_SHELL_READ_VERBS}\b[^\r\n|;]*?(?:^|[\s'\"\\/])"
    r"(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|cargo\.lock|poetry\.lock|composer\.lock)\b"
)


def _atomic_write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".hook_state.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def _bucket_for_size(size_bytes: int) -> int:
    if size_bytes >= TIER3_BYTES:
        return 3
    if size_bytes >= TIER2_BYTES:
        return 2
    if size_bytes >= TIER1_BYTES:
        return 1
    return 0


def handle_pre_invocation(payload: dict[str, Any]) -> dict[str, Any]:
    """Warn once per size tier on invocationNum == 0 when transcript grows large."""
    try:
        inv = int(payload.get("invocationNum", 0))
    except (TypeError, ValueError):
        inv = 0
    if inv != 0:
        return {}

    tpath_raw = str(payload.get("transcriptPath") or "").strip()
    if not tpath_raw:
        return {}
    tpath = Path(tpath_raw)
    try:
        size_b = tpath.stat().st_size
    except OSError:
        return {}

    bucket = _bucket_for_size(size_b)
    conv_id = str(payload.get("conversationId") or "default")
    art_dir = str(payload.get("artifactDirectoryPath") or "").strip()
    state_file = (
        Path(art_dir) / "scratch" / ".token_guard_state.json"
        if art_dir
        else tpath.parent / ".token_guard_state.json"
    )

    state: dict[str, Any] = {}
    if state_file.exists():
        try:
            loaded = json.loads(state_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                state = loaded
        except Exception:
            state = {}

    try:
        raw_prev = state.get(conv_id, 0)
        prev_bucket = int(raw_prev) if not isinstance(raw_prev, bool) and raw_prev is not None else 0
    except (TypeError, ValueError):
        prev_bucket = 0
    if bucket == 0:
        if prev_bucket != 0:
            state[conv_id] = 0
            _atomic_write(state_file, state)
        return {}
    if bucket <= prev_bucket:
        return {}

    state[conv_id] = bucket
    _atomic_write(state_file, state)

    kb = round(size_b / 1024)
    level = "ALERTE" if bucket >= 2 else "INFO"
    sys_msg = (
        f"[Context Budget Guard — {level}] Le transcript atteint {kb} Ko : privilégie "
        "`local_code_map` / `local_context_sandbox` (0 token LLM) et `local-ai-hub-router` "
        "(cascade gratuite -> Ollama), évite les lectures complètes de fichiers, et rappelle "
        "à l'utilisateur qu'il peut lancer `/compact` pour réduire le coût d'entrée."
    )
    user_md = (
        f"> **Context Budget Guard ({kb} Ko)** — La session s'allonge ; "
        "tu peux utiliser `/compact` quand tu veux pour diviser la consommation de tokens d'entrée."
    )
    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": sys_msg,
                    "metadata": {"user_markdown": user_md},
                }
            }
        ]
    }


def handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    """Ask confirmation before raw shell dumps of sensitive files or massive lockfiles."""
    tc = payload.get("toolCall")
    if not isinstance(tc, dict):
        return {}
    if str(tc.get("name") or "") != "run_command":
        return {}
    args = tc.get("args")
    if not isinstance(args, dict):
        return {}
    cmd = str(args.get("CommandLine") or args.get("command") or "")
    if not cmd:
        return {}

    if _SECRET_DUMP_RE.search(cmd):
        return {
            "decision": "ask",
            "reason": (
                "[Sécurité & Tokens] Lecture shell brute d'un fichier sensible (.env / clé / credentials) "
                "détectée. Confirme uniquement si nécessaire sans exposer de secret dans le contexte."
            ),
        }
    m_lock = _LOCKFILE_DUMP_RE.search(cmd)
    if m_lock and not _BOUNDED_FLAG_RE.search(m_lock.group(0)):
        return {
            "decision": "ask",
            "reason": (
                "[Économie de tokens] Lecture shell brute d'un lockfile massif détectée. "
                "Préfère `local_context_sandbox` (SQLite FTS5) ou une recherche ciblée."
            ),
        }
    return {}


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    mode = args[0] if args else ""
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        print("{}")
        return 0

    try:
        if mode == "pre-invocation":
            out = handle_pre_invocation(payload)
        elif mode == "pre-tool-use":
            out = handle_pre_tool_use(payload)
        else:
            out = {}
        print(json.dumps(out, ensure_ascii=False))
    except Exception:
        print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
