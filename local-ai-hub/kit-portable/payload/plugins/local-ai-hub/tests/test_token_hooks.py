#!/usr/bin/env python3
"""Unit tests for Antigravity lifecycle hooks (scripts/token_hooks.py & hooks.json)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))

import token_hooks as th


class TestTokenHooks(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_pre_invocation_debounces_and_matches_protojson_schema(self) -> None:
        transcript = self.tmp / "transcript.jsonl"
        art_dir = self.tmp / "artifacts"
        art_dir.mkdir()

        # Small transcript -> empty {}
        transcript.write_bytes(b"x" * 10_000)
        base = {
            "conversationId": "conv-1",
            "transcriptPath": str(transcript),
            "artifactDirectoryPath": str(art_dir),
            "invocationNum": 0,
        }
        self.assertEqual(th.handle_pre_invocation(base), {})

        # Non-zero invocationNum -> fast no-op even if transcript is huge
        transcript.write_bytes(b"x" * (th.TIER1_BYTES + 1024))
        self.assertEqual(th.handle_pre_invocation({**base, "invocationNum": 2}), {})

        # Tier 1 crossing on invocationNum == 0 -> injects strict protojson systemMessage
        res1 = th.handle_pre_invocation(base)
        self.assertEqual(set(res1.keys()), {"injectSteps"})
        step = res1["injectSteps"][0]
        self.assertEqual(set(step.keys()), {"systemMessage"})
        self.assertIn("/compact", step["systemMessage"]["systemMessage"])
        self.assertIn("user_markdown", step["systemMessage"]["metadata"])

        # Same tier repeat -> debounced to {}
        self.assertEqual(th.handle_pre_invocation(base), {})

        # Tier 2 crossing -> fires again
        transcript.write_bytes(b"x" * (th.TIER2_BYTES + 1024))
        res2 = th.handle_pre_invocation(base)
        self.assertIn("ALERTE", res2["injectSteps"][0]["systemMessage"]["systemMessage"])

        # After /compact shrinks transcript -> resets state
        transcript.write_bytes(b"x" * 20_000)
        self.assertEqual(th.handle_pre_invocation(base), {})
        transcript.write_bytes(b"x" * (th.TIER1_BYTES + 1024))
        self.assertIn("injectSteps", th.handle_pre_invocation(base))

    def test_pre_tool_use_asks_on_secret_or_lockfile_dump_and_allows_normal_cmds(self) -> None:
        for risky in (
            "Get-Content .env",
            "  cat .env",
            'cmd /c "type .env"',
            "cat .env .env.example",
            "cat id_rsa; echo .env.example",
            "Get-Content prod.env",
            "cat C:\\Users\\alice\\.ssh\\id_rsa",
            "cmd /c type server.pem",
            "Get-Content mcp_config.json",
            "cat package-lock.json",
            "cmd /c type package-lock.json",
            "Get-Content Cargo.lock",
        ):
            res = th.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": risky}}})
            self.assertEqual(res.get("decision"), "ask", msg=f"Should ask on: {risky}")
            self.assertTrue(res.get("reason"))

        for safe in (
            "python -m unittest discover -v",
            "git status --short",
            "git diff HEAD package-lock.json",
            "git checkout HEAD -- package-lock.json",
            "git show HEAD -- .env.example",
            "rg --type json foo package-lock.json",
            "fd --type f .env",
            "git commit -m 'more fixes' package-lock.json",
            "cat .env.example",
            "head -n 5 package-lock.json",
            "Get-ChildItem C:\\temp",
            "python scripts/local_hub_cli.py status",
        ):
            res = th.handle_pre_tool_use({"toolCall": {"name": "run_command", "args": {"CommandLine": safe}}})
            self.assertEqual(res, {}, msg=f"Should allow silently: {safe}")

        # Corrupted state file must not crash handle_pre_invocation
        transcript = self.tmp / "t_corrupt.jsonl"
        art = self.tmp / "art_corrupt"
        (art / "scratch").mkdir(parents=True)
        (art / "scratch" / ".token_guard_state.json").write_text('{"c1": "corrupted"}', encoding="utf-8")
        transcript.write_bytes(b"x" * (th.TIER1_BYTES + 100))
        res_c = th.handle_pre_invocation(
            {"conversationId": "c1", "transcriptPath": str(transcript), "artifactDirectoryPath": str(art), "invocationNum": 0}
        )
        self.assertIn("injectSteps", res_c)

    def test_cli_subprocess_fail_open_on_malformed_json_and_valid_hooks_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PLUGIN_ROOT / "scripts" / "token_hooks.py"), "pre-invocation"],
            input="{not valid json",
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout.strip()), {})

        hooks_cfg = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("context-budget-guard", hooks_cfg)
        self.assertIn("token-safe-shell-guard", hooks_cfg)


if __name__ == "__main__":
    unittest.main()
