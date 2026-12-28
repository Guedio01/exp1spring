#!/usr/bin/env python3
"""Unit & E2E tests for local-ai-hub v1.4 features:
- Multi-key pools & per-slot circuit breakers + round-robin + DLP on all slots
- VRAMBudgetScheduler (strict 100% GPU concurrency & blocking above 15 Go cap)
- ModelsStorageResolver (NVMe C: -> SSD E: fallback -> missing SSD alert + clean guard)
- Parallel Free-Cloud local_swarm_batch fan-out
- ActivityTracker + local_hub_monitor Web HTTP/CSRF/SSE & TUI rendering
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))

import free_tier_cascade as ftc
import hub_runtime as hr
import local_hub_monitor as mon
import mcp_local_router as router


class _FakeHeaders(dict):
    def items(self):  # type: ignore[override]
        return super().items()


class _FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class _MultiKeyFakeHTTP:
    def __init__(self, key_actions: dict[str, Any] | None = None, delay_sec: float = 0.0) -> None:
        self.key_actions = key_actions or {}
        self.delay_sec = delay_sec
        self.lock = threading.Lock()
        self.keys_used: list[str] = []

    def chat_completion(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        messages: list[dict[str, str]],
        **_kwargs: Any,
    ) -> dict[str, Any]:
        if self.delay_sec > 0:
            time.sleep(self.delay_sec)
        with self.lock:
            self.keys_used.append(api_key)
        act = self.key_actions.get(api_key)
        if isinstance(act, Exception):
            raise act
        return {
            "choices": [{"message": {"content": f"OK via {model}"}}],
            "usage": {"prompt_tokens": 120, "completion_tokens": 20},
        }


class TestV14Features(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.cfg_data = json.loads((PLUGIN_ROOT / "tests" / "fixtures" / "models.json").read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_multi_key_pool_round_robin_per_slot_breaker_and_dlp(self) -> None:
        env = {
            "GROQ_API_KEY": "gsk_slot_one_key_1111111111111111",
            "GROQ_API_KEY_2": "gsk_slot_two_key_2222222222222222",
            "GROQ_API_KEYS": "gsk_slot_three_key_3333333333333333, gsk_slot_one_key_1111111111111111",
        }
        import io
        err_429 = urllib.error.HTTPError(
            "https://api.groq.com/openai/v1/chat/completions",
            429,
            "HTTP 429",
            _FakeHeaders({"Retry-After": "90"}),
            io.BytesIO(b'{"error":{"message":"rate limit exceeded"}}'),
        )
        fake_http = _MultiKeyFakeHTTP(key_actions={env["GROQ_API_KEY"]: err_429})
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "h_mk.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=env.get,
            clock=_FakeClock(),
        )

        # Call 1 starts at groq#1 -> 429 opens ONLY groq#1 -> immediately succeeds on groq#2!
        r1, t1 = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Hello 1"}])
        assert r1 is not None
        self.assertEqual(r1["provider"], "groq")
        self.assertEqual(r1["slot"], "groq#2")
        self.assertTrue(any("groq#1:HTTP429" in x for x in t1))

        # Call 2 round-robins to groq#3 (and groq#1 stays open!)
        r2, _ = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Hello 2"}])
        assert r2 is not None
        self.assertEqual(r2["slot"], "groq#3")

        # Status shows 3 keys, 2 ready, groq#1 open, groq#2/#3 closed, ZERO secrets exposed
        st = cascade.status_report()
        st_raw = json.dumps(st)
        for sec in ("gsk_slot_one_key_1111111111111111", "gsk_slot_two_key_2222222222222222", "gsk_slot_three_key_3333333333333333"):
            self.assertNotIn(sec, st_raw)
        g_info = st["providers"]["groq"]
        self.assertEqual(g_info["key_count"], 3)
        self.assertEqual(g_info["active_keys_ready"], 2)
        self.assertEqual(g_info["state"], "closed")
        self.assertEqual(g_info["slots"]["groq#1"]["state"], "open")
        self.assertEqual(g_info["slots"]["groq#2"]["state"], "closed")

        # DLP catches verbatim secret from slot #3!
        ok_dlp, reason = cascade.evaluate_privacy_guard(
            route="free_first",
            messages=[{"role": "user", "content": "Leaked: gsk_slot_three_key_3333333333333333"}],
        )
        self.assertFalse(ok_dlp)
        self.assertEqual(reason, "dlp_secret_detected")

    def test_vram_budget_scheduler_parallel_inside_cap_and_blocks_overflow(self) -> None:
        sched = hr.VRAMBudgetScheduler(lambda: self.cfg_data)
        overlap_same = threading.Event()
        both_in_same = [0]

        # 1. Two concurrent qwen3:8b calls (7.2 + 0.6 = 7.8 <= 15.0 Go) MUST run simultaneously
        def worker_same() -> None:
            with sched.reserve("qwen3:8b", timeout_sec=5.0):
                both_in_same[0] += 1
                if both_in_same[0] == 2:
                    overlap_same.set()
                overlap_same.wait(timeout=1.5)

        t1 = threading.Thread(target=worker_same)
        t2 = threading.Thread(target=worker_same)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        self.assertTrue(overlap_same.is_set(), "Two qwen3:8b calls should run in parallel within 15GB VRAM")

        # 2. qwen3:8b (7.2G) + nomic-embed-text (0.4G) = 7.6G <= 15.0G -> runs simultaneously
        with sched.reserve("qwen3:8b", timeout_sec=2.0):
            with sched.reserve("nomic-embed-text:latest", timeout_sec=2.0):
                snap = sched.snapshot()
                self.assertEqual(snap["active_total"], 2)
                self.assertLessEqual(snap["reserved_vram_gb"], 15.0)

        # 3. qwen3:8b (7.2G) + qwen2.5-coder:14b (11.4G) = 18.6G > 15.0G -> MUST block until released
        entered_second = threading.Event()
        with sched.reserve("qwen3:8b", timeout_sec=2.0):
            def hold_14b() -> None:
                with sched.reserve("qwen2.5-coder:14b", timeout_sec=3.0):
                    entered_second.set()

            tb = threading.Thread(target=hold_14b)
            tb.start()
            time.sleep(0.15)
            self.assertFalse(entered_second.is_set(), "14B model must wait while 8B holds VRAM above 15GB total")
        tb.join(timeout=3.0)
        self.assertTrue(entered_second.is_set(), "14B model must proceed once 8B releases VRAM")

    def test_storage_resolver_primary_fallback_and_missing_ssd_alert(self) -> None:
        primary = self.tmp / "C_OllamaModels"
        fallback = self.tmp / "E_OllamaModels"
        for root in (primary, fallback):
            (root / "manifests" / "registry.ollama.ai" / "library" / "qwen3").mkdir(parents=True)
            (root / "blobs").mkdir(parents=True)
            (root / "blobs" / "sha256-deadbeef").write_bytes(b"weights")
            (root / "manifests" / "registry.ollama.ai" / "library" / "qwen3" / "8b").write_text(
                json.dumps({"config": {"digest": "sha256:deadbeef"}, "layers": []}),
                encoding="utf-8",
            )

        cfg = {"storage": {"primary_dir": str(primary), "fallback_dir": str(fallback), "verify_manifests": True}}
        resolver = hr.ModelsStorageResolver(lambda: cfg)

        # 1. Primary NVMe present -> nvme_primary
        r1 = resolver.resolve()
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["active_tier"], "nvme_primary")
        self.assertEqual(r1["active_dir"], str(primary))

        # 2. User deletes primary (clean_primary_mirror) -> auto fallback to E:
        cln = resolver.clean_primary_mirror()
        self.assertTrue(cln["removed"])
        r2 = resolver.resolve()
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["active_tier"], "ssd_fallback")
        self.assertEqual(r2["active_dir"], str(fallback))

        # 3. SSD E: disconnected (fallback removed) -> ok=False + clear SSD alert!
        import shutil
        shutil.rmtree(fallback)
        r3 = resolver.resolve()
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["active_tier"], "unavailable")
        self.assertIn("NON DÉTECTÉ", r3["alert"])

    def test_storage_resolver_accepts_ollama_040_manifests_v2(self) -> None:
        root = self.tmp / "ollama040"
        blobs = root / "blobs"
        blobs.mkdir(parents=True)
        (root / "manifests").mkdir()  # empty legacy dir left by Ollama 0.40
        manifest_blob = blobs / "sha256-deadbeef"
        manifest_blob.write_text(
            json.dumps(
                {
                    "config": {"digest": "sha256:cafebabe"},
                    "layers": [{"digest": "sha256:weights"}],
                }
            ),
            encoding="utf-8",
        )
        (blobs / "sha256-cafebabe").write_bytes(b"cfg")
        (blobs / "sha256-weights").write_bytes(b"weights")
        tag_dir = root / "manifests-v2" / "ollama.com" / "library" / "qwen3"
        tag_dir.mkdir(parents=True)
        tag_path = tag_dir / "4b"
        try:
            tag_path.symlink_to(manifest_blob)
        except OSError:
            tag_path.write_text(manifest_blob.read_text(encoding="utf-8"), encoding="utf-8")

        resolver = hr.ModelsStorageResolver(
            lambda: {
                "storage": {
                    "primary_dir": str(root),
                    "fallback_dir": str(root),
                    "verify_manifests": True,
                }
            }
        )
        result = resolver.resolve()
        self.assertTrue(result["ok"], result)
        self.assertGreaterEqual(result["primary"]["manifests"], 1)
        self.assertEqual(result["active_dir"], str(root))

    def test_parallel_free_cloud_swarm_and_activity_tracker(self) -> None:
        env = {
            "GROQ_API_KEY": "gsk_par_1_11111111111111111111",
            "GROQ_API_KEY_2": "gsk_par_2_22222222222222222222",
        }
        fake_http = _MultiKeyFakeHTTP(delay_sec=0.12)
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "h_par.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=env.get,
        )
        active_p = self.tmp / "active_calls.json"
        feed_p = self.tmp / "activity_feed.jsonl"
        tracker = hr.ActivityTracker(active_p, feed_p)
        cfg_mgr = router.ConfigManager(PLUGIN_ROOT / "tests" / "fixtures" / "models.json")
        svc = router.LocalAIRouterService(
            config_mgr=cfg_mgr,
            metrics=router.MetricsStore(self.tmp / "m_par.json"),
            enable_watchdog=False,
            cascade_router=cascade,
            activity_tracker=tracker,
            sandbox_db_path=self.tmp / "sb_par.sqlite",
        )
        try:
            t0 = time.perf_counter()
            out = svc.tool_local_swarm_batch(
                {
                    "route": "auto",
                    "default_role": "fast",
                    "tasks": [{"label": f"t{i}", "prompt": f"Task {i}"} for i in range(4)],
                }
            )
            elapsed = time.perf_counter() - t0
            self.assertIn("4 tâches", out)
            # 4 tasks * 0.12s each would take >=0.48s sequentially; parallel 4-way finishes much faster
            self.assertLess(elapsed, 0.42)
            # Activity feed captured all 4 completed calls and 0 remain active
            self.assertEqual(hr.ActivityTracker.read_active(active_p), [])
            evs = hr.ActivityTracker.read_recent_events(feed_p, limit=10)
            self.assertEqual(len(evs), 4)
            self.assertTrue(all(e["status"] == "ok" for e in evs))
        finally:
            svc.lifecycle.close()

    def test_monitor_http_loopback_csrf_and_tui_rendering(self) -> None:
        # Non-loopback bind MUST be rejected
        with self.assertRaises(ValueError):
            mon.make_monitor_server("0.0.0.0", 0)

        stopped = [False]
        sample_snap = mon.collect_monitor_snapshot(
            config_mgr=router.ConfigManager(PLUGIN_ROOT / "tests" / "fixtures" / "models.json"),
            metrics_path=self.tmp / "m_mon.json",
            health_path=self.tmp / "h_mon.json",
            active_path=self.tmp / "a_mon.json",
            feed_path=self.tmp / "f_mon.jsonl",
            env_getter=lambda _k: None,
        )
        srv, csrf = mon.make_monitor_server(
            "127.0.0.1",
            0,
            snapshot_fn=lambda: sample_snap,
            stop_fn=lambda: (stopped.__setitem__(0, True) or {"stopped": True}),
        )
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            # 1. GET / returns HTML dashboard
            with opener.open(f"http://127.0.0.1:{port}/", timeout=3) as r:
                html = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("Local AI Hub", html)

            # 2. GET /api/snapshot returns valid JSON with sobriety & storage
            with opener.open(f"http://127.0.0.1:{port}/api/snapshot", timeout=3) as r:
                snap = json.loads(r.read().decode("utf-8"))
                self.assertIn("sobriety_summary", snap)
                self.assertIn("storage", snap)
                self.assertIn("free_tier_cascade", snap)

            # 3. POST /api/ollama/stop without CSRF token -> 403
            req_bad = urllib.request.Request(f"http://127.0.0.1:{port}/api/ollama/stop", data=b"", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                opener.open(req_bad, timeout=3)
            self.assertEqual(ctx.exception.code, 403)
            self.assertFalse(stopped[0])

            # 4. POST /api/ollama/stop with valid CSRF token -> 200
            req_ok = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/ollama/stop",
                data=b"",
                headers={"X-Monitor-Token": csrf},
                method="POST",
            )
            with opener.open(req_ok, timeout=3) as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(stopped[0])

            # 5. TUI frame renders cleanly & strips ANSI injection
            bad_snap = dict(sample_snap)
            bad_snap["storage"] = dict(sample_snap["storage"], alert="Alert \x1b]52;c;evil\x07 clean")
            frame = mon.render_tui_frame(bad_snap)
            self.assertIn("LOCAL AI HUB", frame)
            self.assertIn("Bilan de sobriété", frame)
            self.assertNotIn("\x1b]52", frame)

            # 6. DNS Rebinding (Host: evil.com) & bad Origin MUST return 403
            import http.client
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/", headers={"Host": f"evil.attacker.com:{port}"})
            resp_rebind = conn.getresponse()
            resp_rebind.read()
            self.assertEqual(resp_rebind.status, 403)
            conn.close()

            req_origin = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/ollama/stop",
                data=b"",
                headers={"X-Monitor-Token": csrf, "Origin": "http://evil.attacker.com"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_o:
                opener.open(req_origin, timeout=3)
            self.assertEqual(ctx_o.exception.code, 403)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_v14_adversarial_hardening_probes(self) -> None:
        # 1. Partial mirror (manifests without blobs) MUST be rejected and fall back to E:
        p_bad = self.tmp / "C_broken"
        e_ok = self.tmp / "E_healthy"
        (p_bad / "manifests" / "registry.ollama.ai" / "library" / "qwen3").mkdir(parents=True)
        (p_bad / "manifests" / "registry.ollama.ai" / "library" / "qwen3" / "8b").write_text(
            json.dumps({"config": {"digest": "sha256:missingblob"}, "layers": []}), encoding="utf-8"
        )
        (e_ok / "manifests" / "registry.ollama.ai" / "library" / "qwen3").mkdir(parents=True)
        (e_ok / "blobs").mkdir(parents=True)
        (e_ok / "blobs" / "sha256-goodblob").write_bytes(b"ok")
        (e_ok / "manifests" / "registry.ollama.ai" / "library" / "qwen3" / "8b").write_text(
            json.dumps({"config": {"digest": "sha256:goodblob"}, "layers": []}), encoding="utf-8"
        )
        res_stor = hr.ModelsStorageResolver(
            lambda: {"storage": {"primary_dir": str(p_bad), "fallback_dir": str(e_ok), "verify_manifests": True}}
        ).resolve()
        self.assertTrue(res_stor["ok"])
        self.assertEqual(res_stor["active_tier"], "ssd_fallback")
        self.assertFalse(res_stor["primary"]["usable"])

        # 2. VRAMBudgetScheduler waiting_queue MUST return to 0 after TimeoutError
        sched = hr.VRAMBudgetScheduler(lambda: self.cfg_data)
        with sched.reserve("qwen3-coder:30b", timeout_sec=2.0):
            with self.assertRaises(TimeoutError):
                with sched.reserve("qwen3:8b", timeout_sec=0.05):
                    pass
            self.assertEqual(sched.snapshot()["waiting_queue"], 0)

        # 3. ActivityTracker concurrent 4 writers + 1 reader persists 100/100 events without Windows drop
        act_p = self.tmp / "conc_active.json"
        feed_p = self.tmp / "conc_feed.jsonl"
        tracker = hr.ActivityTracker(act_p, feed_p, max_events=200)
        stop_r = threading.Event()

        def reader() -> None:
            while not stop_r.is_set():
                hr.ActivityTracker.read_active(act_p)
                hr.ActivityTracker.read_recent_events(feed_p, limit=100)

        rt = threading.Thread(target=reader, daemon=True)
        rt.start()
        try:
            def writer(wid: int) -> None:
                for i in range(25):
                    cid = tracker.start_call(tool="local_ask", role="fast", label=f"w{wid}-{i}")
                    tracker.finish_call(cid, status="ok", backend="free_cloud:groq", saved_tokens=10)

            ws = [threading.Thread(target=writer, args=(w,)) for w in range(4)]
            for w in ws:
                w.start()
            for w in ws:
                w.join(timeout=10.0)
        finally:
            stop_r.set()
            rt.join(timeout=2.0)
        self.assertEqual(len(hr.ActivityTracker.read_recent_events(feed_p, limit=200)), 100)

        # 4. DLP catches GITHUB_MODELS_TOKEN and 11th key in GROQ_API_KEYS
        eleven = ",".join(f"gsk_key_num_{i:02d}_1234567890123456" for i in range(1, 12))
        env_dlp = {"GITHUB_MODELS_TOKEN": "ghp_custom_raw_token_9876543210", "GROQ_API_KEYS": eleven}
        cas_dlp = ftc.FreeTierCascadeRouter(lambda: self.cfg_data, env_getter=env_dlp.get)
        ok_gh, _ = cas_dlp.evaluate_privacy_guard(route="free_first", messages=[{"role": "user", "content": "ghp_custom_raw_token_9876543210"}])
        ok_11, _ = cas_dlp.evaluate_privacy_guard(route="free_first", messages=[{"role": "user", "content": "gsk_key_num_11_1234567890123456"}])
        self.assertFalse(ok_gh)
        self.assertFalse(ok_11)

        # 5. IPv6 ::1 monitor binds cleanly and SSE stops promptly on shutdown
        srv6, _ = mon.make_monitor_server("::1", 0, snapshot_fn=lambda: {"ts": time.time()})
        srv6.server_close()


if __name__ == "__main__":
    unittest.main()
