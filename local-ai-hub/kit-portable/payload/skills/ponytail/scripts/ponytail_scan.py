#!/usr/bin/env python3
"""Deterministic, zero-token helper for the Antigravity Ponytail skill.

Subcommands (Python 3.12 stdlib only):
  - debt       : Scan repo for `shortcut:` / `ponytail:` debt markers (0 LLM tokens).
  - inventory  : Map files, entry points, dependencies, and VRAM-safe local_swarm_batch lots.
  - diff-scope : Extract filtered, safe Git diff for `/ponytail review` (auto-offloads large diffs to disk).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".agents",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        "out",
        ".next",
        ".nuxt",
        "coverage",
        "bin",
        "obj",
        "sandbox_saves",
    }
)

SENSITIVE_DIR_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".kube", "secrets"})

BINARY_EXTS = frozenset(
    {
        ".exe", ".dll", ".so", ".dylib", ".bin", ".obj", ".o", ".a", ".lib",
        ".pdb", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
        ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".mkv", ".avi", ".mov",
        ".zip", ".tar", ".gz", ".7z", ".rar", ".pdf", ".woff", ".woff2",
        ".ttf", ".otf", ".gguf", ".safetensors", ".sqlite", ".sqlite3", ".db",
        ".pyc", ".jar",
    }
)

SENSITIVE_PATTERNS = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    "*.ppk",
    "*.ovpn",
    "*.keytab",
    "*.tfstate",
    "*.tfstate.*",
    "*.tfvars",
    "id_rsa*",
    "id_ed25519*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".gitconfig",
    ".git-credentials",
    "secrets.*",
    "*secret*.json",
    "*secret*.yml",
    "*secret*.yaml",
    "*token*.json",
    "*auth*.json",
    "*credential*.json",
    "*credential*.yml",
    "*credential*.yaml",
    "*credential*.toml",
    "*credential*.ini",
    "*credential*.txt",
    "*credential*.xml",
    "*service-account*.json",
    "mcp_config.json",
    "cookies.txt",
    "cookies.json",
    "cookies.sqlite*",
    "settings.local.json",
    "*.sav",
    "*.save",
)

LOCK_OR_GENERATED_PATTERNS = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "uv.lock",
    "composer.lock",
    "gemfile.lock",
    "*.min.js",
    "*.min.css",
    "*.map",
)

MANIFEST_FILES = frozenset(
    {
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "cargo.toml",
        "go.mod",
        "pom.xml",
        "composer.json",
        "gemfile",
    }
)

ENTRY_NAMES = frozenset(
    {
        "main.py", "app.py", "cli.py", "server.py", "__main__.py",
        "index.js", "index.ts", "main.js", "main.ts", "server.js", "server.ts",
        "main.rs", "lib.rs", "main.go",
    }
)

TEST_DIR_SEGMENTS = frozenset({"test", "tests", "__tests__", "spec", "specs"})
TEST_STEM_RE = re.compile(r"(?:^|[._-])(test|tests|spec|specs)(?:[._-]|$)", re.IGNORECASE)
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@~^{}:-]+$")
LOCAL_SINGLE_FILE_LIMIT = 16_000


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            return bool(is_junc())
        except OSError:
            return False
    return False


def is_sensitive(path: Path) -> bool:
    parts_low = {part.lower() for part in path.parts}
    if parts_low & SENSITIVE_DIR_SEGMENTS:
        return True
    name = path.name.lower()
    return any(fnmatch.fnmatch(name, pat) for pat in SENSITIVE_PATTERNS)


def is_lock_or_generated(path: Path) -> bool:
    name = path.name.lower()
    return any(fnmatch.fnmatch(name, pat) for pat in LOCK_OR_GENERATED_PATTERNS)


def is_test_path(rel_posix: str, path: Path) -> bool:
    parts = [p.lower() for p in Path(rel_posix).parts[:-1]]
    if any(seg in TEST_DIR_SEGMENTS for seg in parts):
        return True
    stem = path.stem.lower()
    return bool(TEST_STEM_RE.search(stem))


def is_binary(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(1024)
    except OSError:
        return True


def iter_safe_files(
    repo: Path,
    max_file_bytes: int = 500_000,
    skip_generated: bool = False,
) -> tuple[list[Path], dict[str, int]]:
    """Walk repository text files safely, excluding secrets, symlinks/junctions, and binaries."""
    root = repo.resolve()
    files: list[Path] = []
    skipped = {
        "sensitive": 0,
        "binary": 0,
        "oversized": 0,
        "generated": 0,
        "ignored_dirs": 0,
    }
    for cur, dirs, names in os.walk(root, followlinks=False):
        cur_p = Path(cur)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = cur_p / d
            if (
                d in IGNORED_DIRS
                or d.lower() in SENSITIVE_DIR_SEGMENTS
                or d.startswith(".")
                or _is_link_or_junction(dp)
            ):
                skipped["ignored_dirs"] += 1
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs

        for name in sorted(names):
            fp = cur_p / name
            if _is_link_or_junction(fp):
                continue
            rel_candidate = fp.relative_to(root)
            if is_sensitive(rel_candidate):
                skipped["sensitive"] += 1
                continue
            if skip_generated and is_lock_or_generated(fp):
                skipped["generated"] += 1
                continue
            try:
                resolved = fp.resolve(strict=True)
                if not resolved.is_relative_to(root) or not resolved.is_file():
                    continue
                if resolved.stat().st_size > max_file_bytes:
                    skipped["oversized"] += 1
                    continue
            except OSError:
                continue
            if is_binary(resolved):
                skipped["binary"] += 1
                continue
            files.append(resolved)
    return files, skipped


def scan_debt(repo: Path, marker: str | None = None) -> dict[str, Any]:
    """Scan comment markers (`shortcut:` / `ponytail:` or custom) and flag missing triggers."""
    root = repo.resolve()
    clean_marker = marker.strip() if isinstance(marker, str) else ""
    if clean_marker:
        pat = re.compile(
            rf"(?:^|\s)(?:#|//|/\*|--)\s*{re.escape(clean_marker)}\s*:\s*(.+)$",
            re.IGNORECASE,
        )
    else:
        pat = re.compile(
            r"(?:^|\s)(?:#|//|/\*|--)\s*(?:shortcut|ponytail)\s*:\s*(.+)$",
            re.IGNORECASE,
        )

    rows: list[dict[str, Any]] = []
    no_trigger_count = 0
    files, skipped = iter_safe_files(root, skip_generated=True)

    for fp in files:
        try:
            lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = fp.relative_to(root).as_posix()
        for lineno, raw_line in enumerate(lines, start=1):
            m = pat.search(raw_line)
            if not m:
                continue
            body = re.sub(r"\s*\*/\s*$", "", m.group(1).strip()).strip()
            parts = [p.strip() for p in re.split(r",\s+", body, maxsplit=1)]
            ceiling = parts[0] if parts else body
            trigger = parts[1] if len(parts) > 1 and parts[1] else ""
            no_trigger = not bool(trigger)
            if no_trigger:
                no_trigger_count += 1
            rows.append(
                {
                    "file": rel,
                    "line": lineno,
                    "ceiling": ceiling,
                    "upgrade": trigger or None,
                    "no_trigger": no_trigger,
                }
            )

    return {
        "ok": True,
        "repo": str(root),
        "marker": clean_marker or "shortcut|ponytail",
        "total_markers": len(rows),
        "no_trigger_count": no_trigger_count,
        "skipped_counts": skipped,
        "entries": rows,
    }


def build_inventory(
    repo: Path, max_files_per_batch: int = 6, max_bytes_per_batch: int = 24_000
) -> dict[str, Any]:
    """Inventory repository structure and build VRAM-safe lots for local_swarm_batch."""
    root = repo.resolve()
    files, skipped = iter_safe_files(root, skip_generated=True)
    by_ext: dict[str, int] = {}
    manifests: list[str] = []
    entry_points: list[str] = []
    test_files: list[str] = []
    oversized_for_worker: list[dict[str, Any]] = []
    source_entries: list[tuple[str, int]] = []

    for fp in files:
        rel = fp.relative_to(root).as_posix()
        ext = fp.suffix.lower() or "(no-ext)"
        by_ext[ext] = by_ext.get(ext, 0) + 1
        low_name = fp.name.lower()
        sz = fp.stat().st_size
        if low_name in MANIFEST_FILES:
            manifests.append(rel)
        if low_name in ENTRY_NAMES:
            entry_points.append(rel)
        if is_test_path(rel, fp):
            test_files.append(rel)
        else:
            if sz > LOCAL_SINGLE_FILE_LIMIT:
                oversized_for_worker.append({"file": rel, "bytes": sz})
            source_entries.append((str(fp), sz))

    batches: list[dict[str, Any]] = []
    cur_paths: list[str] = []
    cur_bytes = 0
    for fpath, fsize in source_entries:
        if cur_paths and (
            len(cur_paths) >= max_files_per_batch
            or (cur_bytes + fsize) > max_bytes_per_batch
        ):
            batches.append(
                {
                    "label": f"lot-{len(batches) + 1}",
                    "file_paths": cur_paths,
                    "total_bytes": cur_bytes,
                }
            )
            cur_paths = []
            cur_bytes = 0
        cur_paths.append(fpath)
        cur_bytes += fsize
    if cur_paths:
        batches.append(
            {
                "label": f"lot-{len(batches) + 1}",
                "file_paths": cur_paths,
                "total_bytes": cur_bytes,
            }
        )

    return {
        "ok": True,
        "repo": str(root),
        "total_text_files": len(files),
        "by_extension": dict(sorted(by_ext.items(), key=lambda kv: (-kv[1], kv[0]))),
        "manifests": manifests,
        "entry_points": entry_points,
        "test_files_count": len(test_files),
        "oversized_files": oversized_for_worker,
        "skipped_counts": skipped,
        "recommended_swarm_batches": batches[:40],
        "truncated_batches": max(0, len(batches) - 40),
    }


def validate_git_ref(ref: str) -> str:
    cleaned = ref.strip()
    if not cleaned:
        raise ValueError("Référence Git vide.")
    if cleaned.startswith("-") or not SAFE_GIT_REF_RE.match(cleaned):
        raise ValueError(
            f"Référence Git refusée par sécurité (caractères ou option interdits): {ref!r}"
        )
    return cleaned


def extract_diff_scope(
    repo: Path,
    ref: str | None = None,
    max_diff_chars: int = 24_000,
    save_diff_path: str | None = None,
) -> dict[str, Any]:
    """Collect filtered, option-injection-safe Git diff for `/ponytail review`."""
    root = repo.resolve()

    def run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(cwd), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )

    try:
        top_res = run_git(root, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"Impossible d'exécuter git: {exc}"}

    if top_res.returncode != 0 or not top_res.stdout.strip():
        return {"ok": False, "error": f"Dépôt Git introuvable dans {root}"}

    git_root = Path(top_res.stdout.strip()).resolve()
    try:
        rel_sub = root.relative_to(git_root)
        scope_prefix = [] if str(rel_sub) == "." else [rel_sub.as_posix()]
    except ValueError:
        scope_prefix = []

    def split_sensitive(rel_paths: list[str]) -> tuple[list[str], list[str]]:
        safe: list[str] = []
        excluded: list[str] = []
        for rp in rel_paths:
            p = Path(rp)
            if is_sensitive(p):
                excluded.append(rp)
            else:
                safe.append(rp)
        return safe, excluded

    untracked_safe: list[str] = []
    excluded_sensitive: list[str] = []

    try:
        if ref is not None:
            safe_ref = validate_git_ref(ref)
            if ".." in safe_ref:
                names_res = run_git(git_root, "diff", "--name-only", "--end-of-options", safe_ref, "--", *scope_prefix)
                if names_res.returncode != 0:
                    return {"ok": False, "repo": str(git_root), "error": names_res.stderr.strip() or f"git diff failed ({names_res.returncode})"}
                raw_changed = [l.strip() for l in names_res.stdout.splitlines() if l.strip()]
                safe_files, excluded_sensitive = split_sensitive(raw_changed)
                if safe_files:
                    diff_res = run_git(git_root, "diff", "--end-of-options", safe_ref, "--", *safe_files)
                else:
                    diff_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                source_label = f"git diff {safe_ref}"
            else:
                names_res = run_git(
                    git_root, "diff-tree", "-m", "--first-parent", "--root", "--no-commit-id", "--name-only", "-r", "--end-of-options", safe_ref, "--", *scope_prefix
                )
                if names_res.returncode != 0:
                    return {"ok": False, "repo": str(git_root), "error": names_res.stderr.strip() or f"git diff-tree failed ({names_res.returncode})"}
                raw_changed = [l.strip() for l in names_res.stdout.splitlines() if l.strip()]
                safe_files, excluded_sensitive = split_sensitive(raw_changed)
                if safe_files:
                    diff_res = run_git(git_root, "show", "-m", "--first-parent", "--format=", "--end-of-options", safe_ref, "--", *safe_files)
                else:
                    diff_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                source_label = f"commit {safe_ref}"
        else:
            has_head = run_git(git_root, "rev-parse", "--verify", "HEAD").returncode == 0
            ut_res = run_git(git_root, "ls-files", "--others", "--exclude-standard", "--", *scope_prefix)
            raw_ut = [l.strip() for l in ut_res.stdout.splitlines() if l.strip()]
            ut_safe_all, ut_excl = split_sensitive(raw_ut)
            excluded_sensitive.extend(ut_excl)
            for rp in ut_safe_all:
                fp = git_root / rp
                if fp.is_file() and not _is_link_or_junction(fp) and not is_binary(fp):
                    untracked_safe.append(rp)

            if not has_head:
                names_res = run_git(git_root, "diff", "--cached", "--name-only", "--", *scope_prefix)
                raw_changed = [l.strip() for l in names_res.stdout.splitlines() if l.strip()]
                safe_files, excl = split_sensitive(raw_changed)
                excluded_sensitive.extend(excl)
                if safe_files:
                    diff_res = run_git(git_root, "diff", "--cached", "--", *safe_files)
                else:
                    diff_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                source_label = "staged (unborn HEAD)"
            else:
                tracked_dirty = run_git(git_root, "diff", "--name-only", "HEAD", "--", *scope_prefix)
                has_tracked_dirty = bool(tracked_dirty.stdout.strip())
                if has_tracked_dirty or untracked_safe:
                    raw_changed = [l.strip() for l in tracked_dirty.stdout.splitlines() if l.strip()]
                    safe_files, excl = split_sensitive(raw_changed)
                    excluded_sensitive.extend(excl)
                    if safe_files:
                        diff_res = run_git(git_root, "diff", "HEAD", "--", *safe_files)
                    else:
                        diff_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                    source_label = "uncommitted (vs HEAD)"
                else:
                    names_res = run_git(
                        git_root, "diff-tree", "-m", "--first-parent", "--root", "--no-commit-id", "--name-only", "-r", "HEAD", "--", *scope_prefix
                    )
                    raw_changed = [l.strip() for l in names_res.stdout.splitlines() if l.strip()]
                    safe_files, excl = split_sensitive(raw_changed)
                    excluded_sensitive.extend(excl)
                    if safe_files:
                        diff_res = run_git(git_root, "show", "-m", "--first-parent", "--format=", "HEAD", "--", *safe_files)
                    else:
                        diff_res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
                    source_label = "last commit (HEAD)"
    except ValueError as exc:
        return {"ok": False, "repo": str(git_root), "error": str(exc)}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "repo": str(git_root), "error": f"Erreur commande git: {exc}"}

    if diff_res.returncode != 0:
        return {
            "ok": False,
            "repo": str(git_root),
            "scope": source_label,
            "error": diff_res.stderr.strip() or f"git exit code {diff_res.returncode}",
        }

    full_diff = diff_res.stdout
    diff_lines = len(full_diff.splitlines())
    total_touched = len(safe_files) + len(untracked_safe)
    recommend_local = diff_lines >= 150 or total_touched >= 4

    diff_file_path: str | None = None
    inline_diff: str | None = None
    truncated = False

    if save_diff_path or recommend_local:
        try:
            if save_diff_path:
                target_diff = Path(save_diff_path).expanduser().resolve()
                target_diff.parent.mkdir(parents=True, exist_ok=True)
            else:
                key = hashlib.sha256(f"{git_root}|{source_label}".encode("utf-8")).hexdigest()[:12]
                out_dir = Path(tempfile.gettempdir()) / "ponytail_diffs"
                out_dir.mkdir(parents=True, exist_ok=True)
                target_diff = out_dir / f"diff_{key}.patch"
            target_diff.write_text(full_diff, encoding="utf-8", newline="\n")
            diff_file_path = str(target_diff)
        except OSError as exc:
            return {"ok": False, "repo": str(git_root), "scope": source_label, "error": f"Écriture diff impossible: {exc}"}
    else:
        truncated = len(full_diff) > max_diff_chars
        inline_diff = (full_diff[:max_diff_chars] + "\n... [TRUNCATED]") if truncated else full_diff

    safe_abs_paths: list[str] = []
    for rp in safe_files:
        fp = git_root / rp
        if not fp.exists() or _is_link_or_junction(fp):
            continue
        try:
            resolved = fp.resolve(strict=True)
            if resolved.is_relative_to(git_root) and resolved.is_file():
                safe_abs_paths.append(str(resolved))
        except OSError:
            continue

    result: dict[str, Any] = {
        "ok": True,
        "repo": str(git_root),
        "scope": source_label,
        "changed_files": safe_files,
        "changed_file_paths": safe_abs_paths,
        "untracked_files": untracked_safe,
        "untracked_file_paths": [str((git_root / p).resolve()) for p in untracked_safe],
        "excluded_sensitive_files": sorted(set(excluded_sensitive)),
        "diff_line_count": diff_lines,
        "recommend_local_worker": recommend_local,
        "truncated": truncated,
    }
    if diff_file_path is not None:
        result["diff_file_path"] = diff_file_path
    else:
        result["diff"] = inline_diff or ""
    return result


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Antigravity Ponytail deterministic scanner.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_debt = sub.add_parser("debt", help="Scan shortcut:/ponytail: debt comments.")
    p_debt.add_argument("--repo", required=True)
    p_debt.add_argument("--marker", default=None)

    p_inv = sub.add_parser("inventory", help="Inventory repo and build local_swarm_batch lots.")
    p_inv.add_argument("--repo", required=True)
    p_inv.add_argument("--max-files-per-batch", type=int, default=6)
    p_inv.add_argument("--max-bytes-per-batch", type=int, default=24_000)

    p_diff = sub.add_parser("diff-scope", help="Extract filtered Git diff for /ponytail review.")
    p_diff.add_argument("--repo", required=True)
    p_diff.add_argument("--ref", default=None)
    p_diff.add_argument("--save-diff", default=None, help="Write filtered diff to a file and omit inline diff.")

    args = parser.parse_args(argv)
    repo = Path(args.repo)
    if not repo.is_dir():
        print(json.dumps({"ok": False, "error": f"Dossier introuvable: {repo}"}, ensure_ascii=False))
        return 1

    if args.cmd == "debt":
        out = scan_debt(repo, marker=args.marker)
    elif args.cmd == "inventory":
        out = build_inventory(
            repo,
            max_files_per_batch=max(1, min(8, args.max_files_per_batch)),
            max_bytes_per_batch=max(4000, min(32_000, args.max_bytes_per_batch)),
        )
    else:
        out = extract_diff_scope(repo, ref=args.ref, save_diff_path=args.save_diff)

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
