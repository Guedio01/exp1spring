#!/usr/bin/env python3
"""Unit tests for /token-diet CLI compactor & Antigravity budget auditor."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import token_compact as tc


class TestTokenCompact(unittest.TestCase):
    def test_compact_text_stream_strips_ansi_dedups_and_truncates(self) -> None:
        lines = ["\x1b[32mCompiling...\x1b[0m"] * 50 + [f"line {i}" for i in range(150)]
        out, rb, ob = tc.compact_text_stream("\n".join(lines), max_lines=40, keep_tail=15)
        self.assertNotIn("\x1b[", out)
        self.assertIn("répétée 49×", out)
        self.assertIn("lignes intermédiaires omises", out)
        self.assertLess(ob, rb)

    def test_compact_test_output_keeps_failures_and_drops_passing_noise(self) -> None:
        sample = "\n".join(
            [f"test_case_{i} (TestSuite) ... ok" for i in range(80)]
            + [
                "======================================================================",
                "FAIL: test_broken (TestSuite)",
                "AssertionError: 1 != 2",
                "----------------------------------------------------------------------",
                "Ran 81 tests in 0.4s",
                "FAILED (failures=1)",
            ]
        )
        out, rb, ob = tc.compact_test_output(sample)
        self.assertIn("80 ligne(s) de tests réussis compressées", out)
        self.assertIn("FAIL: test_broken", out)
        self.assertIn("AssertionError: 1 != 2", out)
        self.assertLess(ob, rb // 2)

    def test_compact_git_diff_bounds_massive_hunks(self) -> None:
        huge = "\n".join(
            ["diff --git a/big.py b/big.py", "--- a/big.py", "+++ b/big.py", "@@ -1,1 +1,200 @@"]
            + [f"+line_{i} = {i}" for i in range(200)]
        )
        out, rb, ob = tc.compact_git_diff(huge, max_hunk_lines=30)
        self.assertIn("diff tronqué au-delà de 30", out.replace("diff fichier tronqué", "diff tronqué"))
        self.assertLess(ob, rb // 3)

    def test_audit_antigravity_budget_measures_real_structure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p_on = root / "plugins" / "active-one"
            (p_on / "rules").mkdir(parents=True)
            (p_on / "plugin.json").write_text('{"name":"active-one"}', encoding="utf-8")
            (p_on / "rules" / "AGENTS.md").write_text("a" * 400, encoding="utf-8")

            p_off = root / "plugins" / "dormant-one"
            (p_off / "rules").mkdir(parents=True)
            (p_off / "plugin.json").write_text('{"name":"dormant-one","disabled":true}', encoding="utf-8")
            (p_off / "rules" / "AGENTS.md").write_text("b" * 2000, encoding="utf-8")

            rep = tc.audit_antigravity_budget(root, workspace_root=None)
            self.assertEqual(rep["active_plugins_count"], 1)
            self.assertEqual(rep["disabled_plugins_count"], 1)
            self.assertEqual(rep["rules_always_on_bytes"], 400)

    def test_cli_flags_remainder_missing_binary_and_exit_code(self) -> None:
        # Missing binary returns clean exit 127 without Python traceback
        rc_missing = tc.main(["test", "definitely_missing_binary_xyz_999"])
        self.assertEqual(rc_missing, 127)
        # Flags after subcommand work WITHOUT requiring '--'
        rc_ok = tc.main(["test", sys.executable, "-c", "print('test_a ... ok'); print('Ran 1 test in 0.0s'); print('OK')"])
        self.assertEqual(rc_ok, 0)
        rc_fail = tc.main(["test", sys.executable, "-c", "import sys; print('FAIL: x'); sys.exit(3)"])
        self.assertEqual(rc_fail, 3)
        # Leading flag on git-diff & pytest does not fail argparse (exit != 2)
        rc_gd = tc.main(["git-diff", "--staged"])
        self.assertNotEqual(rc_gd, 2)
        rc_py = tc.main(["pytest", "--version"])
        self.assertNotEqual(rc_py, 2)
        # Dots with trailing spaces treated as passing noise
        self.assertIsNotNone(tc.PASS_NOISE_RE.match("...   "))


if __name__ == "__main__":
    unittest.main()
