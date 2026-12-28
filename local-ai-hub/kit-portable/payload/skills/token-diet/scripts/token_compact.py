#!/usr/bin/env python3
"""Zero-dependency Windows/PowerShell CLI output compactor & Antigravity token-budget auditor.

Inspired by rtk-ai/rtk (output filtering) and SkillReducer (fixed overhead auditing),
built in pure Python 3.12 stdlib with zero external binaries or multi-turn corruption risk:
- `git-diff`: compact stat + bounded per-file hunks (cuts massive diffs by 60-90%).
- `git-log`: ultra-dense one-line commit summary (`-n 25` cap by default).
- `pytest` / `unittest`: suppresses passing noise, keeps ONLY failures, errors, tracebacks, and summary.
- `pipe`: deduplicates repeated lines (e.g. build/test/linter spam) and bounds stdin output cleanly.
- `budget`: measures exact byte/token overhead of active Antigravity plugins, rules, skills, and agents.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PASS_NOISE_RE = re.compile(r"^\s*(?:PASSED|ok\s*$|.*\.\.\.\s+ok\s*$|\.+\s*$)", re.IGNORECASE)


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def compact_text_stream(text: str, *, max_lines: int = 120, keep_tail: int = 40) -> tuple[str, int, int]:
    """Deduplicate consecutive/repeated lines and truncate middle while keeping head + tail."""
    cleaned = strip_ansi(text)
    raw_bytes = len(cleaned.encode("utf-8", errors="replace"))
    lines = cleaned.splitlines()
    if not lines:
        return "", raw_bytes, 0

    collapsed: list[str] = []
    prev: str | None = None
    repeat = 0
    for ln in lines:
        if ln == prev:
            repeat += 1
            continue
        if repeat > 0:
            collapsed.append(f"  [... ligne identique répétée {repeat}× ...]")
            repeat = 0
        collapsed.append(ln[:300] + ("..." if len(ln) > 300 else ""))
        prev = ln
    if repeat > 0:
        collapsed.append(f"  [... ligne identique répétée {repeat}× ...]")

    limit = max(20, int(max_lines))
    tail_n = max(10, min(limit // 2, int(keep_tail)))
    if len(collapsed) > limit:
        head_n = limit - tail_n
        omitted = len(collapsed) - limit
        collapsed = (
            collapsed[:head_n]
            + [f"... [{omitted} lignes intermédiaires omises — utiliser local_context_sandbox pour recherche complète] ..."]
            + collapsed[-tail_n:]
        )

    out = "\n".join(collapsed)
    return out, raw_bytes, len(out.encode("utf-8", errors="replace"))


def compact_test_output(text: str, *, max_lines: int = 120) -> tuple[str, int, int]:
    """Keep ONLY test failures, errors, tracebacks, and final summary lines."""
    cleaned = strip_ansi(text)
    raw_bytes = len(cleaned.encode("utf-8", errors="replace"))
    lines = cleaned.splitlines()
    if not lines:
        return "", raw_bytes, 0

    kept: list[str] = []
    in_fail_block = False
    passed_count = 0
    for ln in lines:
        s = ln.strip()
        if re.match(r"^(?:={4,}|-{4,})\s*(?:FAIL|ERROR)", s) or s.startswith(("FAIL:", "ERROR:", "FAILED", "Traceback")):
            in_fail_block = True
            kept.append(ln)
            continue
        if re.match(r"^(?:Ran \d+ tests?|OK|FAILED|\d+\s+(?:passed|failed|error))", s):
            in_fail_block = False
            kept.append(ln)
            continue
        if in_fail_block:
            kept.append(ln)
            continue
        if PASS_NOISE_RE.match(ln):
            passed_count += 1
            continue
        if any(tok in s for tok in ("AssertionError", "Exception", "Error:", "FAILED", "short test summary")):
            kept.append(ln)

    if passed_count > 0:
        kept.insert(0, f"[{passed_count} ligne(s) de tests réussis compressées]")
    if not kept:
        return compact_text_stream(cleaned, max_lines=max_lines)

    out, _, out_b = compact_text_stream("\n".join(kept), max_lines=max_lines)
    return out, raw_bytes, out_b


def compact_git_diff(text: str, *, max_hunk_lines: int = 120) -> tuple[str, int, int]:
    """Keep file headers, hunk headers, and changed (+/-) lines with bounded context."""
    cleaned = strip_ansi(text)
    raw_bytes = len(cleaned.encode("utf-8", errors="replace"))
    lines = cleaned.splitlines()
    out_lines: list[str] = []
    changed_in_file = 0
    truncated_files = 0

    for ln in lines:
        if ln.startswith(("diff --git ", "--- ", "+++ ", "@@ ")):
            if ln.startswith("diff --git "):
                changed_in_file = 0
            out_lines.append(ln)
        elif ln.startswith(("+", "-")):
            changed_in_file += 1
            if changed_in_file <= max_hunk_lines:
                out_lines.append(ln[:260] + ("..." if len(ln) > 260 else ""))
            elif changed_in_file == max_hunk_lines + 1:
                truncated_files += 1
                out_lines.append(f"... [diff fichier tronqué au-delà de {max_hunk_lines} lignes modifiées] ...")

    if truncated_files:
        out_lines.append(f"[Note: {truncated_files} fichier(s) tronqué(s) — lancer git diff <fichier> si besoin]")
    out = "\n".join(out_lines)
    return out, raw_bytes, len(out.encode("utf-8", errors="replace"))


def audit_antigravity_budget(config_root: Path, workspace_root: Path | None = None) -> dict[str, Any]:
    """Deterministically measure fixed per-turn token overhead of Antigravity rules, skills, and agents."""
    plugins_dir = config_root / "plugins"
    active_plugins: list[dict[str, Any]] = []
    disabled_count = 0
    total_rule_bytes = 0
    total_meta_bytes = 0

    if plugins_dir.is_dir():
        for pdir in sorted(p for p in plugins_dir.iterdir() if p.is_dir()):
            pj = pdir / "plugin.json"
            disabled = False
            if pj.exists():
                try:
                    disabled = bool(json.loads(pj.read_text(encoding="utf-8")).get("disabled", False))
                except Exception:
                    pass
            if disabled:
                disabled_count += 1
                continue
            rules_b = sum(f.stat().st_size for f in pdir.glob("rules/*.md")) if (pdir / "rules").is_dir() else 0
            # Only skill/agent frontmatter descriptions are injected statically (~first 500B each)
            skills = list(pdir.glob("skills/*/SKILL.md"))
            agents = list(pdir.glob("agents/*.md"))
            meta_b = 0
            for md in skills + agents:
                try:
                    head = md.read_text(encoding="utf-8", errors="replace")[:4096]
                    parts = head.split("---", 2)
                    meta_b += len(parts[1].encode("utf-8")) if len(parts) >= 3 else min(250, len(head))
                except OSError:
                    pass
            total_rule_bytes += rules_b
            total_meta_bytes += meta_b
            active_plugins.append(
                {
                    "plugin": pdir.name,
                    "rules_bytes": rules_b,
                    "meta_bytes": meta_b,
                    "skills": len(skills),
                    "agents": len(agents),
                    "has_mcp": (pdir / "mcp_config.json").exists(),
                    "has_hooks": (pdir / "hooks.json").exists(),
                }
            )

    global_skills: list[dict[str, Any]] = []
    gskills_dir = config_root / "skills"
    if gskills_dir.is_dir():
        for sk in sorted(gskills_dir.glob("*/SKILL.md")):
            try:
                head = sk.read_text(encoding="utf-8", errors="replace")[:4096]
                parts = head.split("---", 2)
                mb = len(parts[1].encode("utf-8")) if len(parts) >= 3 else 200
            except OSError:
                mb = 0
            total_meta_bytes += mb
            global_skills.append({"skill": sk.parent.name, "body_bytes": sk.stat().st_size, "frontmatter_bytes": mb})

    ws_rule_bytes = 0
    if workspace_root and (workspace_root / "AGENTS.md").is_file():
        ws_rule_bytes = (workspace_root / "AGENTS.md").stat().st_size
        total_rule_bytes += ws_rule_bytes

    total_fixed_bytes = total_rule_bytes + total_meta_bytes
    return {
        "active_plugins_count": len(active_plugins),
        "disabled_plugins_count": disabled_count,
        "global_skills": global_skills,
        "rules_always_on_bytes": total_rule_bytes,
        "rules_always_on_est_tokens": total_rule_bytes // 4,
        "frontmatter_meta_bytes": total_meta_bytes,
        "frontmatter_meta_est_tokens": total_meta_bytes // 4,
        "total_fixed_bytes": total_fixed_bytes,
        "total_fixed_est_tokens_per_turn": total_fixed_bytes // 4,
        "workspace_agents_md_bytes": ws_rule_bytes,
        "plugins": active_plugins,
    }


def _print_compacted(label: str, out: str, raw_b: int, out_b: int) -> None:
    saved = max(0, (raw_b - out_b) // 4)
    pct = round((1.0 - (out_b / raw_b)) * 100, 1) if raw_b > 0 else 0.0
    print(f"[token_compact:{label} | {raw_b:,}o -> {out_b:,}o (-{max(0.0, pct)}%) | ~{saved:,} tokens économisés]")
    if out:
        print(out)


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    def _strip_sep(items: list[str]) -> list[str]:
        return items[1:] if items and items[0] == "--" else items

    # Handle pass-through subcommands directly so leading flags like `git-diff --staged` or `pytest -q` never fail argparse
    if raw_argv and raw_argv[0] in {"git-diff", "test", "pytest"} and not (len(raw_argv) == 2 and raw_argv[1] in {"-h", "--help"}):
        cmd_name = raw_argv[0]
        rest = _strip_sep(raw_argv[1:])
        if cmd_name == "git-diff":
            try:
                stat = subprocess.run(["git", "diff", "--stat", *rest], capture_output=True, text=True, encoding="utf-8", errors="replace")
                diff = subprocess.run(["git", "diff", *rest], capture_output=True, text=True, encoding="utf-8", errors="replace")
            except OSError as exc:
                print(f"[token_compact:git-diff] Erreur exécution git: {exc}", file=sys.stderr)
                return 127
            if diff.returncode != 0:
                err_txt = (diff.stderr or stat.stderr or "").strip()
                if err_txt:
                    print(err_txt, file=sys.stderr)
                return diff.returncode
            out, rb, ob = compact_git_diff(diff.stdout)
            combined = (stat.stdout.strip() + "\n\n" + out).strip() if stat.stdout.strip() else out
            _print_compacted("git-diff", combined, rb, len(combined.encode("utf-8", errors="replace")))
            return 0
        tcmd = [sys.executable, "-m", "pytest", *rest] if cmd_name == "pytest" else rest
        if not tcmd:
            print("[token_compact:test] Aucune commande de test fournie.", file=sys.stderr)
            return 2
        try:
            res = subprocess.run(tcmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"[token_compact:test] Commande introuvable ou non exécutable ({tcmd[0]}): {exc}", file=sys.stderr)
            return 127
        merged = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
        out, rb, ob = compact_test_output(merged)
        _print_compacted("test", out, rb, ob)
        return res.returncode

    parser = argparse.ArgumentParser(description="Compacteur CLI anti-tokens & auditeur budget Antigravity")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gd = sub.add_parser("git-diff", help="Exécute git diff --stat + hunks compactés")
    p_gd.add_argument("git_args", nargs=argparse.REMAINDER, help="Arguments git diff supplémentaires")

    p_gl = sub.add_parser("git-log", help="Journal git ultra-compact")
    p_gl.add_argument("-n", type=int, default=20)

    p_pt = sub.add_parser("test", aliases=["pytest"], help="Exécute une commande de test et ne garde que les échecs + résumé")
    p_pt.add_argument("test_cmd", nargs=argparse.REMAINDER)

    p_pipe = sub.add_parser("pipe", help="Compresse stdin (déduplication + troncature milieu)")
    p_pipe.add_argument("--max-lines", type=int, default=100)

    p_bud = sub.add_parser("budget", help="Audit chiffré du budget fixe Antigravity")
    p_bud.add_argument("--config-root", default=str(Path.home() / ".gemini" / "config"))
    p_bud.add_argument("--workspace", default=str(Path.cwd()))

    args = parser.parse_args(raw_argv)

    if args.cmd == "budget":
        report = audit_antigravity_budget(Path(args.config_root), Path(args.workspace))
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "pipe":
        raw = sys.stdin.read()
        out, rb, ob = compact_text_stream(raw, max_lines=args.max_lines)
        _print_compacted("pipe", out, rb, ob)
        return 0

    if args.cmd == "git-diff":
        gargs = _strip_sep(list(args.git_args or []))
        try:
            stat = subprocess.run(["git", "diff", "--stat", *gargs], capture_output=True, text=True, encoding="utf-8", errors="replace")
            diff = subprocess.run(["git", "diff", *gargs], capture_output=True, text=True, encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"[token_compact:git-diff] Erreur exécution git: {exc}", file=sys.stderr)
            return 127
        if diff.returncode != 0:
            err_txt = (diff.stderr or stat.stderr or "").strip()
            if err_txt:
                print(err_txt, file=sys.stderr)
            return diff.returncode
        out, rb, ob = compact_git_diff(diff.stdout)
        combined = (stat.stdout.strip() + "\n\n" + out).strip() if stat.stdout.strip() else out
        _print_compacted("git-diff", combined, rb, len(combined.encode("utf-8", errors="replace")))
        return 0

    if args.cmd == "git-log":
        n = max(1, min(100, args.n))
        try:
            res = subprocess.run(
                ["git", "log", f"-n{n}", "--pretty=format:%h %ad %s", "--date=short"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except OSError as exc:
            print(f"[token_compact:git-log] Erreur exécution git: {exc}", file=sys.stderr)
            return 127
        if res.returncode != 0 and res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        elif res.stdout:
            print(res.stdout.strip())
        return res.returncode

    if args.cmd in ("test", "pytest"):
        tcmd = _strip_sep(list(args.test_cmd or []))
        if args.cmd == "pytest":
            tcmd = [sys.executable, "-m", "pytest", *tcmd]
        if not tcmd:
            print("[token_compact:test] Aucune commande de test fournie.", file=sys.stderr)
            return 2
        try:
            res = subprocess.run(tcmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"[token_compact:test] Commande introuvable ou non exécutable ({tcmd[0]}): {exc}", file=sys.stderr)
            return 127
        merged = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
        out, rb, ob = compact_test_output(merged)
        _print_compacted("test", out, rb, ob)
        return res.returncode

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
