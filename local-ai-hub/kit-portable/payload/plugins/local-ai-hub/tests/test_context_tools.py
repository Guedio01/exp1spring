#!/usr/bin/env python3
"""Unit and security tests for zero-LLM context_tools.py (local_code_map, local_context_sandbox, sobriety)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))

import context_tools as ct
import free_tier_cascade as ftc
import mcp_local_router as router


class TestContextTools(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_extract_code_map_python_ts_md_json_and_query(self) -> None:
        py_src = (
            'import os\n'
            'MAX_ITEMS = 100\n\n'
            'class OrderService(BaseService):\n'
            '    """Handles order lifecycle."""\n'
            '    async def create_order(self, user_id: int) -> dict:\n'
            '        return {"user_id": user_id}\n\n'
            'def helper_tax(amount: float) -> float:\n'
            '    return amount * 0.2\n'
        )
        py_map = ct.extract_code_map(Path("orders.py"), py_src)
        joined = "\n".join(py_map)
        self.assertIn("class OrderService(BaseService) [L4-L7]", joined)
        self.assertIn("async def create_order(self, user_id: int) -> dict [L6-L7]", joined)
        self.assertIn("def helper_tax(amount: float) -> float [L9-L10]", joined)
        self.assertIn("MAX_ITEMS (L2)", joined)

        # Filtered query returns only matching symbol
        filtered = "\n".join(ct.extract_code_map(Path("orders.py"), py_src, query="helper_tax"))
        self.assertIn("helper_tax", filtered)
        self.assertNotIn("OrderService", filtered)

        # Syntax error in .py falls back cleanly to regex
        bad_py = ct.extract_code_map(Path("broken.py"), "def broken_fn(:\n    pass\n")
        self.assertTrue(any("broken_fn" in ln for ln in bad_py))

        # TypeScript, Markdown, JSON
        ts_map = ct.extract_code_map(Path("app.ts"), "export interface User { id: string }\nexport async function loadUser(id: string) {}\n")
        self.assertEqual(len(ts_map), 2)
        md_map = ct.extract_code_map(Path("doc.md"), "# Title\n```md\n# NotAHeading\n```\n## Section Two\n")
        self.assertEqual(len(md_map), 2)
        js_map = ct.extract_code_map(Path("cfg.json"), '{"roles": {"a": 1}, "items": [1, 2, 3]}')
        self.assertTrue(any("roles: object(1 keys" in x for x in js_map))

    def test_context_sandbox_fts5_bm25_special_chars_and_ttl(self) -> None:
        now = [1_700_000_000.0]
        sb = ct.ContextSandboxStore(self.tmp / "sandbox.sqlite", ttl_sec=300, clock=lambda: now[0])

        lines = [f"INFO line {i}: normal heartbeat ok" for i in range(1, 200)]
        lines[140] = "ERROR ConnectionRefusedError: Redis socket timeout on shard_04 port 6379"
        rec = sb.index_text("app-log", "\n".join(lines), kind="log", origin="server.log", chunk_lines=25, overlap=3)
        self.assertEqual(rec["raw_lines"], 199)
        self.assertGreater(rec["chunks"], 4)

        # Normal BM25 query locates exact error chunk & line range
        hits, searched = sb.search("Redis socket timeout shard_04", top_k=3)
        self.assertGreater(searched, 3000)
        self.assertGreaterEqual(len(hits), 1)
        self.assertIn("ConnectionRefusedError", hits[0]["snippet"])
        self.assertLessEqual(hits[0]["start_line"], 141)
        self.assertGreaterEqual(hits[0]["end_line"], 141)

        # Malicious/special FTS5 characters must NEVER crash SQLite
        for tricky in ('C++ "unclosed (foo:bar) -baz*', "AND OR NOT Redis", "Redis AND nonexistent_xyz_999"):
            h2, _ = sb.search(tricky, top_k=2)
            self.assertIsInstance(h2, list)

        # TTL expiration prunes stale entries
        now[0] += 400.0
        self.assertEqual(sb.list_sources(), [])

    def test_mcp_zero_llm_tools_and_sobriety_summary_e2e(self) -> None:
        proj = self.tmp / "repo"
        proj.mkdir()
        (proj / "main.py").write_text(
            "\n".join([f"# filler line {i}" for i in range(120)])
            + "\n\nclass TokenEngine:\n    def optimize(self, text: str) -> str:\n        return text.strip()\n",
            encoding="utf-8",
        )
        (proj / ".env").write_text("SECRET_KEY=super_secret_do_not_read_12345\n", encoding="utf-8")

        cfg_mgr = router.ConfigManager(PLUGIN_ROOT / "tests" / "fixtures" / "models.json")
        metrics = router.MetricsStore(self.tmp / "metrics.json")
        cascade = ftc.FreeTierCascadeRouter(cfg_mgr.get, health_path=self.tmp / "h.json", env_getter=lambda _k: None)
        svc = router.LocalAIRouterService(
            config_mgr=cfg_mgr,
            metrics=metrics,
            enable_watchdog=False,
            cascade_router=cascade,
            sandbox_db_path=self.tmp / "ctx.sqlite",
        )
        try:
            # 1. local_code_map skips .env and compresses main.py
            cmap = svc.tool_local_code_map({"paths": [str(proj)]})
            self.assertIn("TokenEngine", cmap)
            self.assertIn("optimize", cmap)
            self.assertNotIn("super_secret_do_not_read", cmap)

            # 2. local_context_sandbox indexes & searches without touching Ollama
            idx_out = svc.tool_local_context_sandbox({"action": "index_files", "source_id": "repo", "paths": [str(proj)]})
            self.assertIn("index_files", idx_out)
            srch_out = svc.tool_local_context_sandbox({"action": "search", "query": "TokenEngine optimize"})
            self.assertIn("TokenEngine", srch_out)
            self.assertNotIn("super_secret_do_not_read", srch_out)

            # 3. sobriety_summary reflects zero_llm savings cleanly
            st = json.loads(svc.tool_local_status({}))
            sob = st["sobriety_summary"]
            self.assertGreaterEqual(sob["zero_llm"]["calls"], 3)
            self.assertGreater(sob["zero_llm"]["saved_tokens"], 0)
            self.assertIn("0-LLM", sob["summary_line"])
            self.assertIn("Free LLMs", sob["summary_line"])
        finally:
            svc.lifecycle.close()

    def test_large_files_french_accents_homonyms_50_files_and_no_secret_leak(self) -> None:
        # 1. Generic fallback never leaks raw values & *.env blocked
        yaml_map = ct.extract_code_map(Path("cfg.yaml"), "db_password: super_secret_yaml_pass_999\nhost: localhost\n")
        joined_yaml = "\n".join(yaml_map)
        self.assertIn("db_password = <value>", joined_yaml)
        self.assertNotIn("super_secret_yaml_pass_999", joined_yaml)

        # 2. Large >100KB Python file (mcp_local_router.py itself!) parses full AST without 60KB truncation
        cfg_mgr = router.ConfigManager(PLUGIN_ROOT / "tests" / "fixtures" / "models.json")
        metrics = router.MetricsStore(self.tmp / "m2.json")
        cascade = ftc.FreeTierCascadeRouter(cfg_mgr.get, health_path=self.tmp / "h2.json", env_getter=lambda _k: None)
        svc = router.LocalAIRouterService(
            config_mgr=cfg_mgr,
            metrics=metrics,
            enable_watchdog=False,
            cascade_router=cascade,
            sandbox_db_path=self.tmp / "sb2.sqlite",
        )
        try:
            cmap = svc.tool_local_code_map({"paths": [str(PLUGIN_ROOT / "scripts" / "mcp_local_router.py")]})
            self.assertIn("class MCPStdioServer [L", cmap)
            self.assertNotIn("[TRONQUÉ]", cmap)

            # 3. >150KB log + French accents + homonyms (pkg_a/utils.py & pkg_b/utils.py) + 50 files + prod.env
            big_dir = self.tmp / "big_suite"
            (big_dir / "pkg_a").mkdir(parents=True)
            (big_dir / "pkg_b").mkdir(parents=True)
            (big_dir / "pkg_a" / "utils.py").write_text("def alpha_unique_fn(): pass\n", encoding="utf-8")
            (big_dir / "pkg_b" / "utils.py").write_text("def beta_unique_fn(): pass\n", encoding="utf-8")
            (big_dir / "prod.env").write_text("PROD_TOKEN=leaked_prod_env_1234567890\n", encoding="utf-8")
            for i in range(50):
                (big_dir / f"mod_{i:02d}.py").write_text(f"def fn_{i:02d}(): return {i}\n", encoding="utf-8")
            big_log = self.tmp / "huge.log"
            big_log.write_text(
                ("INFO ligne standard sans erreur particulière\n" * 4000)
                + "ERREUR sécurité modèle réseau clé été NEEDLE_AT_END_OF_LOG_99999\n",
                encoding="utf-8",
            )

            # Index 50+ files under one logical source_id (spaces in source_id normalized consistently!)
            svc.tool_local_context_sandbox({"action": "index_files", "source_id": "my suite (prod)", "paths": [str(big_dir), str(big_log)]})
            # Both homonyms & first file fn_00 & end of 160KB log & French accented words must be found!
            for q, expected in (
                ("alpha_unique_fn", "alpha_unique_fn"),
                ("beta_unique_fn", "beta_unique_fn"),
                ("fn_00", "fn_00"),
                ("NEEDLE_AT_END_OF_LOG_99999", "NEEDLE_AT_END_OF_LOG_99999"),
                ("sécurité modèle réseau clé été", "NEEDLE_AT_END_OF_LOG_99999"),
            ):
                out = svc.tool_local_context_sandbox({"action": "search", "source_id": "my suite (prod)", "query": q, "top_k": 3})
                self.assertIn(expected, out, msg=f"Missing {expected!r} for query {q!r}")
                self.assertNotIn("leaked_prod_env_1234567890", out)

            # Search must NOT double-count saved tokens beyond index_files
            m_after_searches = metrics.load()
            self.assertLess(m_after_searches["zero_llm_tokens_saved"], 100_000)

            # Normalized clear removes the source cleanly
            clr = json.loads(svc.tool_local_context_sandbox({"action": "clear", "source_id": "my suite (prod)"}))
            self.assertEqual(clr["cleared_sources"], 1)

            # 4. Centered snippet window finds match at line 40 of a 3200-char chunk with max_snippet_chars=400
            long_chunk = "\n".join([f"INFO padding line {i:02d} " + ("a" * 60) for i in range(1, 40)] + ["FATAL END_OF_CHUNK_MARKER_777"])
            svc.tool_local_context_sandbox({"action": "index_text", "source_id": "centered", "text": long_chunk, "chunk_lines": 40})
            out_c = svc.tool_local_context_sandbox({"action": "search", "source_id": "centered", "query": "END_OF_CHUNK_MARKER_777", "max_snippet_chars": 400})
            self.assertIn("END_OF_CHUNK_MARKER_777", out_c)
        finally:
            svc.lifecycle.close()


if __name__ == "__main__":
    unittest.main()
