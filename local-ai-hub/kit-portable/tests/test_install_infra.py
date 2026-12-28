#!/usr/bin/env python3
"""Installer unit tests: CPU fallback, CLI detection, Cursor target, dry-run."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT_ROOT))

import install_infra as inst  # noqa: E402


class TestInstallInfra(unittest.TestCase):
    def test_cpu_profile_when_no_gpu(self) -> None:
        profile = inst.choose_vram_profile(0.0, "cpu", "CPU seul", 16.0)
        self.assertEqual(profile["tier"], "6gb_or_cpu")
        self.assertEqual(profile["roles"]["fast"], "qwen3:4b")
        self.assertLessEqual(profile["max_vram_gb"], 5.0)

    def test_detect_gpu_does_not_invent_vram(self) -> None:
        with mock.patch.object(inst.shutil, "which", return_value=None), mock.patch.object(
            inst.sys, "platform", "linux"
        ), mock.patch.object(inst.os, "name", "posix"):
            gpu = inst.detect_gpu()
        self.assertFalse(gpu["detected"])
        self.assertEqual(gpu["vendor"], "cpu")
        self.assertEqual(gpu["vram_gb"], 0.0)

    def test_linux_sg_is_not_treated_as_ast_grep(self) -> None:
        def fake_which(name: str) -> str | None:
            return {"sg": "/usr/bin/sg", "rg": "/usr/bin/rg"}.get(name)

        with mock.patch.object(inst.shutil, "which", side_effect=fake_which), mock.patch.object(
            inst, "_looks_like_ast_grep", return_value=False
        ):
            tools = inst.detect_cli_tools()
        self.assertTrue(tools["rg"])
        self.assertFalse(tools["ast-grep"])

    def test_default_config_root_cursor(self) -> None:
        root = inst.default_config_root("cursor")
        self.assertTrue(str(root).endswith("/.cursor/local-ai-hub") or str(root).endswith("\\.cursor\\local-ai-hub"))

    def test_dry_run_does_not_write_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cfg"
            rc = inst.main(
                [
                    "--dry-run",
                    "--ide",
                    "cursor",
                    "--target-dir",
                    str(target),
                    "--gpu-vendor",
                    "cpu",
                    "--primary-models",
                    str(Path(tmp) / "models"),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertFalse(target.exists())

    def test_apply_writes_cursor_mcp_and_calibrated_models(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cfg"
            models = Path(tmp) / "models"
            rc = inst.main(
                [
                    "--apply",
                    "--ide",
                    "cursor",
                    "--target-dir",
                    str(target),
                    "--gpu-vendor",
                    "cpu",
                    "--primary-models",
                    str(models),
                ]
            )
            self.assertEqual(rc, 0)
            plugin = target / "plugins" / "local-ai-hub"
            self.assertTrue((plugin / "scripts" / "mcp_local_router.py").exists())
            self.assertTrue((target / "skills" / "token-diet" / "SKILL.md").exists())
            self.assertTrue((target / "skills" / "ponytail" / "SKILL.md").exists())
            cfg = json.loads((plugin / "config" / "models.json").read_text(encoding="utf-8"))
            self.assertEqual(cfg["roles"]["fast"]["model"], "qwen3:4b")
            self.assertEqual(cfg["storage"]["primary_dir"], str(models))
            mcp = json.loads((plugin / "mcp.cursor.json").read_text(encoding="utf-8"))
            self.assertIn("local-ai-hub-router", mcp["mcpServers"])
            self.assertTrue((plugin / "scripts" / "launch-monitor.sh").exists())


if __name__ == "__main__":
    unittest.main()
