#!/usr/bin/env python3
"""Unit and adversarial security tests for ponytail_scan.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import ponytail_scan as ps


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _init_repo(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Test")


class TestPonytailScan(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmpdir.name) / "repo"
        self.repo.mkdir()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_debt_scan_handles_thousands_comma_slashes_urls_and_skips_secrets(self) -> None:
        (self.repo / ".env").write_text("# shortcut: secret, never read\nAPI=123\n", encoding="utf-8")
        (self.repo / "prod.env").write_text("# shortcut: prod secret, never read\n", encoding="utf-8")
        (self.repo / "app.py").write_text(
            "URL = 'https://shortcut:fake/path'\n"
            "def f():\n"
            "    # shortcut: max 1,000 items in memory, switch to sqlite above 5,000\n"
            "    # ponytail: keep cache in /tmp/\n"
            "    return 1\n",
            encoding="utf-8",
        )
        (self.repo / "ui.js").write_text(
            "/* shortcut: polling 5s, move to SSE if >50 clients */\n",
            encoding="utf-8",
        )
        res = ps.scan_debt(self.repo)
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_markers"], 3)
        self.assertEqual(res["no_trigger_count"], 1)
        by_file_line = {(e["file"], e["line"]): e for e in res["entries"]}
        self.assertEqual(by_file_line[("app.py", 3)]["ceiling"], "max 1,000 items in memory")
        self.assertEqual(by_file_line[("app.py", 3)]["upgrade"], "switch to sqlite above 5,000")
        self.assertFalse(by_file_line[("app.py", 3)]["no_trigger"])
        self.assertEqual(by_file_line[("app.py", 4)]["ceiling"], "keep cache in /tmp/")
        self.assertTrue(by_file_line[("app.py", 4)]["no_trigger"])
        self.assertEqual(by_file_line[("ui.js", 1)]["upgrade"], "move to SSE if >50 clients")

    def test_inventory_keeps_attestation_latest_and_excludes_secrets_and_lockfiles(self) -> None:
        (self.repo / "package.json").write_text('{"name":"demo"}\n', encoding="utf-8")
        (self.repo / "package-lock.json").write_text('{"lock":true}\n', encoding="utf-8")
        (self.repo / "main.py").write_text("print('hi')\n" * 50, encoding="utf-8")
        (self.repo / "attestation.py").write_text("def verify(): return True\n", encoding="utf-8")
        (self.repo / "latest.py").write_text("def fetch_latest(): return 1\n", encoding="utf-8")
        (self.repo / "prod.env").write_text("SECRET=1\n", encoding="utf-8")
        (self.repo / "secrets.json").write_text('{"key":"nope"}\n', encoding="utf-8")
        tests_dir = self.repo / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_main.py").write_text("assert True\n", encoding="utf-8")
        (self.repo / "app.spec.ts").write_text("test('x', () => {})\n", encoding="utf-8")

        inv = ps.build_inventory(self.repo, max_files_per_batch=4, max_bytes_per_batch=10_000)
        self.assertTrue(inv["ok"])
        self.assertEqual(inv["test_files_count"], 2)
        all_batched = {Path(p).name for b in inv["recommended_swarm_batches"] for p in b["file_paths"]}
        self.assertIn("attestation.py", all_batched)
        self.assertIn("latest.py", all_batched)
        self.assertNotIn("prod.env", all_batched)
        self.assertNotIn("secrets.json", all_batched)
        self.assertNotIn("package-lock.json", all_batched)
        self.assertGreaterEqual(inv["skipped_counts"]["sensitive"], 2)
        self.assertGreaterEqual(inv["skipped_counts"]["generated"], 1)

    def test_diff_scope_blocks_git_option_injection_and_secret_leaks(self) -> None:
        _init_repo(self.repo)
        (self.repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        _git(self.repo, "add", "a.py")
        _git(self.repo, "commit", "-m", "init")

        # 1. Git option injection attempt must be rejected and NEVER create external files
        pwn_path = Path(self.tmpdir.name) / "pwned.txt"
        res_inj = ps.extract_diff_scope(self.repo, ref=f"--output={pwn_path}")
        self.assertFalse(res_inj["ok"])
        self.assertFalse(pwn_path.exists())

        # 2. Staged .env secret must NEVER appear in diff or changed_files
        (self.repo / ".env").write_text("OPENAI_API_KEY=sk-top-secret-999\n", encoding="utf-8")
        (self.repo / "a.py").write_text("x = 2\n", encoding="utf-8")
        _git(self.repo, "add", ".env")
        res_sec = ps.extract_diff_scope(self.repo)
        self.assertTrue(res_sec["ok"])
        self.assertEqual(res_sec["changed_files"], ["a.py"])
        self.assertIn(".env", res_sec["excluded_sensitive_files"])
        self.assertNotIn("sk-top-secret-999", res_sec.get("diff", ""))

    def test_diff_scope_single_commit_unborn_untracked_subdir_and_non_ascii(self) -> None:
        _init_repo(self.repo)

        # Unborn HEAD with staged file
        (self.repo / "first.py").write_text("a = 1\n", encoding="utf-8")
        _git(self.repo, "add", "first.py")
        res_unborn = ps.extract_diff_scope(self.repo)
        self.assertTrue(res_unborn["ok"])
        self.assertEqual(res_unborn["changed_files"], ["first.py"])
        self.assertIn("+a = 1", res_unborn["diff"])

        # Single commit (clean tree) must populate changed_files via --root
        _git(self.repo, "commit", "-m", "initial")
        res_single = ps.extract_diff_scope(self.repo)
        self.assertTrue(res_single["ok"])
        self.assertEqual(res_single["changed_files"], ["first.py"])

        # Untracked file + non-ASCII path + subdirectory invocation
        sub = self.repo / "pkg"
        sub.mkdir()
        (sub / "café.py").write_text("prix = 42\n", encoding="utf-8")
        res_sub = ps.extract_diff_scope(sub)
        self.assertTrue(res_sub["ok"])
        self.assertIn("pkg/café.py", res_sub["untracked_files"])

    def test_diff_scope_offloads_large_diff_to_disk_without_inline_cloud_bloat(self) -> None:
        _init_repo(self.repo)
        (self.repo / "big.py").write_text("x = 0\n", encoding="utf-8")
        _git(self.repo, "add", "big.py")
        _git(self.repo, "commit", "-m", "init")
        (self.repo / "big.py").write_text("\n".join(f"line_{i} = {i}" for i in range(200)) + "\n", encoding="utf-8")

        out_patch = Path(self.tmpdir.name) / "review.patch"
        res = ps.extract_diff_scope(self.repo, save_diff_path=str(out_patch))
        self.assertTrue(res["ok"])
        self.assertTrue(res["recommend_local_worker"])
        self.assertNotIn("diff", res)
        self.assertEqual(res["diff_file_path"], str(out_patch.resolve()))
        self.assertTrue(out_patch.exists())
        self.assertIn("+line_199 = 199", out_patch.read_text(encoding="utf-8"))

    def test_cli_survives_cp1252_windows_stdout_and_returns_nonzero_on_error(self) -> None:
        (self.repo / "u.py").write_text("# shortcut: ≤ 100 items, switch → sqlite\n", encoding="utf-8")
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "cp1252"
        env.pop("PYTHONUTF8", None)
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "ponytail_scan.py"), "debt", "--repo", str(self.repo)],
            capture_output=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", errors="replace"))
        parsed = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(parsed["total_markers"], 1)
        self.assertIn("≤ 100 items", parsed["entries"][0]["ceiling"])

        # Non-zero exit code when diff-scope fails on non-git dir
        proc_err = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "ponytail_scan.py"), "diff-scope", "--repo", str(self.repo)],
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc_err.returncode, 1)

    def test_merge_commit_and_security_source_files_not_overfiltered(self) -> None:
        _init_repo(self.repo)
        (self.repo / "credentials_validator.py").write_text("def check(x): return bool(x)\n", encoding="utf-8")
        (self.repo / "cookies.ts").write_text("export const parse = (s: string) => s;\n", encoding="utf-8")
        (self.repo / "cookies.txt").write_text("session=secret\n", encoding="utf-8")
        _git(self.repo, "add", "credentials_validator.py", "cookies.ts")
        _git(self.repo, "commit", "-m", "base")

        inv = ps.build_inventory(self.repo)
        batched = {Path(p).name for b in inv["recommended_swarm_batches"] for p in b["file_paths"]}
        self.assertIn("credentials_validator.py", batched)
        self.assertIn("cookies.ts", batched)
        self.assertNotIn("cookies.txt", batched)

        # Merge commit (--no-ff) must surface merged files via -m --first-parent
        _git(self.repo, "checkout", "-b", "feat")
        (self.repo / "feature.py").write_text("def feat(): return 42\n", encoding="utf-8")
        _git(self.repo, "add", "feature.py")
        _git(self.repo, "commit", "-m", "add feat")
        _git(self.repo, "checkout", "-")
        _git(self.repo, "merge", "--no-ff", "feat", "-m", "merge feat")

        res_merge = ps.extract_diff_scope(self.repo)
        self.assertTrue(res_merge["ok"])
        self.assertIn("feature.py", res_merge["changed_files"])
        self.assertGreater(res_merge["diff_line_count"], 0)


if __name__ == "__main__":
    unittest.main()
