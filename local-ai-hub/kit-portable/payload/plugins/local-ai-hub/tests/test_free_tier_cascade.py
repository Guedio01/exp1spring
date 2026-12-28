#!/usr/bin/env python3
"""Unit, security, DLP, circuit-breaker, and adversarial tests for free_tier_cascade.py."""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))

import free_tier_cascade as ftc
import mcp_local_router as router


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeHeaders(dict):
    def items(self):  # type: ignore[override]
        return super().items()


class FakeOpenAIClient:
    def __init__(self, behaviors: dict[str, Any]) -> None:
        self.behaviors = behaviors
        self.calls: list[dict[str, Any]] = []

    def chat_completion(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        messages: list[dict[str, str]],
        temperature: float = 0.2,
        omit_temperature: bool = False,
        max_tokens: int | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        self.calls.append(
            {
                "base_url": base_url,
                "model": model,
                "messages": messages,
                "max_tokens": max_tokens,
                "omit_temperature": omit_temperature,
            }
        )
        action = self.behaviors.get(model) or self.behaviors.get(base_url)
        if callable(action):
            return action(base_url=base_url, model=model, messages=messages)
        if isinstance(action, Exception):
            raise action
        if isinstance(action, dict):
            return action
        return {
            "choices": [{"message": {"content": f"CLOUD OK from {model}"}}],
            "usage": {"prompt_tokens": 180, "completion_tokens": 25},
        }


def _http_err(code: int, body: str, headers: dict[str, Any] | None = None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://api.groq.com/openai/v1/chat/completions",
        code,
        f"HTTP {code}",
        FakeHeaders(headers or {}),
        io.BytesIO(body.encode("utf-8")),
    )


class FakeOfflineOllama:
    def __init__(self) -> None:
        self.offline = True
        self.calls: list[str] = []

    def is_alive(self, timeout_sec: float = 2.0) -> bool:
        return not self.offline

    def list_models(self) -> list[dict[str, Any]]:
        if self.offline:
            raise ConnectionError("offline")
        return [{"name": "qwen3:8b", "size": 5 * 1024**3}]

    def list_running(self) -> list[dict[str, Any]]:
        if self.offline:
            raise ConnectionError("offline")
        return []

    def unload_model(self, model: str) -> None:
        pass

    def chat(self, model: str, messages: list[dict[str, str]], **_kwargs: Any) -> dict[str, Any]:
        self.calls.append(model)
        return {
            "message": {"content": f"LOCAL FALLBACK from {model}"},
            "prompt_eval_count": 150,
            "eval_count": 30,
            "eval_duration": 500_000_000,
        }


class FakeProc:
    def __init__(self, on_stop: Any = None) -> None:
        self._rc: int | None = None
        self._on_stop = on_stop

    def poll(self) -> int | None:
        return self._rc

    @property
    def returncode(self) -> int | None:
        return self._rc

    def terminate(self) -> None:
        self._rc = 0
        if self._on_stop:
            self._on_stop()

    def wait(self, timeout: float | None = None) -> int:
        return 0


class TestFreeTierCascade(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)
        self.clock = FakeClock()
        self.cfg_data = json.loads((PLUGIN_ROOT / "tests" / "fixtures" / "models.json").read_text(encoding="utf-8"))
        self.env = {
            "GROQ_API_KEY": "gsk_test_fake_groq_key_1234567890",
            "CEREBRAS_API_KEY": "csk-test-fake-cerebras-key-1234567890",
            "OPENROUTER_API_KEY": "sk-or-v1-testfakeopenrouterkey1234567890",
            "MISTRAL_API_KEY": "mistral_raw_demo_key_9876543210",
        }

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_url_allowlist_blocks_ssrf_ports_params_at_sign_and_crlf(self) -> None:
        self.assertEqual(
            ftc.validate_free_cloud_url("https://api.groq.com/openai/v1/"),
            "https://api.groq.com/openai/v1",
        )
        for bad in (
            "http://api.groq.com/openai/v1",
            "https://evil.example.com/v1",
            "https://169.254.169.254/latest",
            "https://user:pass@api.groq.com/openai/v1",
            "https://@api.groq.com/openai/v1",
            "https://api.groq.com:8443/openai/v1",
            "https://api.groq.com/openai/v1;foo=bar",
            "https://api.groq.com/openai/v1?x=1",
            "https://api.groq.com/openai/v1\r\nX-Evil: 1",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                ftc.validate_free_cloud_url(bad)

    def test_dlp_detects_all_standard_secret_formats_and_active_env_keys(self) -> None:
        jwt_tok = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        gh_pat = "github_pat_" + "A1b2C3d4E5f6G7h8I9j0K1L2"
        samples = [
            "MISTRAL_API_KEY=abcdef1234567890",
            "DB_PASSWORD=super_secure_pass_99",
            '{"api_key": "my_secret_value_123456"}',
            '{"client_secret": "xyz_secret_0987654321"}',
            f"Authorization: Bearer {jwt_tok}",
            f"token={gh_pat}",
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "postgres://admin:S3cretPass!@db.internal:5432/prod",
            "gsk_abc_def_1234567890123456",
            "csk-abc-def-1234567890123456",
            "nvapi-AbCdEf12345678901234567890",
            'DB_PASSWORD="MyP@ss!word#2026"',
            '{"password": "P@ss!w0rd#2026!"}',
            "Authorization: Basic dXNlcjpwYXNzMTIzNDU2",
            f"Verbatim key leak: {self.env['MISTRAL_API_KEY']}",
        ]
        active = list(self.env.values())
        for sample in samples:
            self.assertTrue(
                ftc.contains_potential_secret(sample, active),
                msg=f"DLP failed to detect secret in: {sample}",
            )
        self.assertFalse(ftc.contains_potential_secret("def add(a: int, b: int) -> int: return a + b", active))

    def test_privacy_policy_non_overridable_and_relative_or_embedded_paths_blocked(self) -> None:
        # 1. local_only CANNOT be bypassed by route="free_first"
        cfg_local = copy.deepcopy(self.cfg_data)
        cfg_local["free_tier_cascade"]["routing_policy"] = "local_only"
        c_local = ftc.FreeTierCascadeRouter(lambda: cfg_local, health_path=self.tmp / "h1.json", env_getter=self.env.get)
        ok, reason = c_local.evaluate_privacy_guard(route="free_first", messages=[{"role": "user", "content": "Hi"}])
        self.assertFalse(ok)
        self.assertEqual(reason, "policy_local_only")

        # 2. private_local_else_free blocks private paths (relative, absolute, embedded in context) even on free_first
        c_priv = ftc.FreeTierCascadeRouter(lambda: self.cfg_data, health_path=self.tmp / "h2.json", env_getter=self.env.get)
        for rel_or_abs in (
            "secrets/prod.txt",
            ".gemini/config/models.json",
            "secrets/app.py",
            r"C:\Users\alice\AppData",
        ):
            self.assertTrue(ftc.is_private_path(rel_or_abs), msg=f"Should mark private: {rel_or_abs}")
            ok_p, r_p = c_priv.evaluate_privacy_guard(
                route="free_first",
                messages=[{"role": "user", "content": "Analyze"}],
                source_paths=[rel_or_abs],
            )
            self.assertFalse(ok_p)
            self.assertEqual(r_p, "private_path_local_only")

        # 3. Private paths (absolute or relative) embedded in free-form context (local_ask) blocked
        for embedded in (
            r"Inspect C:\Users\alice\Desktop\Agent\antigravity\secrets\bridge\service.py",
            "Check secrets/app.py for bugs",
            "Inspect `secrets/app.py` for bugs",
            "Read `secrets/prod.txt` and summarize",
            "Read ./secrets/prod.txt and ../secrets/prod.txt",
            "file=secrets/app.py",
            "Inspect `C:\\Users\\alice\\.ssh` permissions",
            "Inspect `.gemini/config/models.json`",
            "Inspect .gemini/config/models.json",
        ):
            ok_ctx, r_ctx = c_priv.evaluate_privacy_guard(
                route="auto",
                messages=[{"role": "user", "content": embedded}],
            )
            self.assertFalse(ok_ctx, msg=f"Should block embedded private path: {embedded}")
            self.assertEqual(r_ctx, "private_path_local_only")

        # Plain prose mentioning the word "secrets" without path semantics remains allowed
        ok_prose, _ = c_priv.evaluate_privacy_guard(
            route="auto",
            messages=[{"role": "user", "content": "How should I manage secrets safely in Python?"}],
        )
        self.assertTrue(ok_prose)

    def test_corrupted_health_json_reasoning_empty_and_http200_error_resilience(self) -> None:
        health_file = self.tmp / "corrupt_health.json"
        health_file.write_text(
            json.dumps(
                {
                    "groq": {"state": "open", "cooldown_until": "corrupted", "backoff_level": None, "calls": "bad"},
                    "cerebras": {"state": "weird", "cooldown_until": float("inf"), "errors": "nan"},
                }
            ),
            encoding="utf-8",
        )
        fake_http = FakeOpenAIClient(
            {
                # Groq returns reasoning-only empty content -> must fail over cleanly!
                "openai/gpt-oss-20b": {
                    "choices": [{"message": {"content": "", "reasoning": "cut off thinking"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 768},
                },
                # Cerebras returns OpenRouter-style HTTP 200 error -> must trip cooldown!
                "qwen-3.8-27b": {"error": {"code": 429, "message": "Rate limit exceeded"}},
                # OpenRouter returns valid response
                "openrouter/free": {
                    "choices": [{"message": {"content": "RESILIENT OK"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 10},
                },
            }
        )
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=health_file,
            http_client_factory=lambda _t: fake_http,
            env_getter=self.env.get,
            clock=self.clock,
        )
        res, trace = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Hello"}])
        assert res is not None
        self.assertEqual(res["provider"], "openrouter")
        self.assertTrue(any("empty_after_reasoning" in t for t in trace))
        self.assertTrue(any("API_ERR(rate_limit_exceeded)" in t for t in trace))
        # Cerebras must now be in open cooldown; status_report must not crash on corrupted file
        st = cascade.status_report()
        self.assertEqual(st["providers"]["cerebras"]["state"], "open")

    def test_retry_after_parsers_urlerror_timeout_and_degraded_models_visibility(self) -> None:
        # Numeric, non-str int, inf, Groq duration, UTC RFC 7231
        self.assertEqual(ftc.parse_retry_after_seconds({"Retry-After": 45}, now_fn=self.clock), 45.0)
        self.assertIsNone(ftc.parse_retry_after_seconds({"Retry-After": "inf"}, now_fn=self.clock))
        self.assertEqual(ftc.parse_retry_after_seconds({"x-ratelimit-reset-requests": "2m15s"}), 135.0)

        # URLError wrapping TimeoutError must NOT penalize provider; 404 model_not_found shows in degraded_models
        fake_http = FakeOpenAIClient(
            {
                "openai/gpt-oss-20b": urllib.error.URLError(TimeoutError("connect timed out")),
                "qwen-3.8-27b": _http_err(404, "model not found"),
            }
        )
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "health_to.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=self.env.get,
            clock=self.clock,
        )
        res, trace = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Test"}])
        assert res is not None
        self.assertEqual(res["provider"], "openrouter")
        st = cascade.status_report()
        self.assertEqual(st["providers"]["groq"]["state"], "closed")
        self.assertEqual(st["providers"]["cerebras"]["state"], "closed")
        self.assertIn("cerebras:qwen-3.8-27b", st["degraded_models"])
        self.assertEqual(st["degraded_models"]["cerebras:qwen-3.8-27b"]["state"], "open")
        self.assertTrue(any("groq:client_timeout" in t for t in trace))

    def test_e2e_mixed_swarm_consolidation_never_leaks_local_or_dlp_output_to_cloud(self) -> None:
        ollama = FakeOfflineOllama()
        spawns = 0

        def spawn_fn() -> FakeProc:
            nonlocal spawns
            spawns += 1
            ollama.offline = False
            return FakeProc(on_stop=lambda: setattr(ollama, "offline", True))

        fake_http = FakeOpenAIClient({})
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "health_sw.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=self.env.get,
            clock=self.clock,
        )
        cfg_mgr = router.ConfigManager(PLUGIN_ROOT / "tests" / "fixtures" / "models.json")
        metrics = router.MetricsStore(self.tmp / "metrics.json")
        lc = router.OllamaLifecycleManager(
            cfg_mgr, lambda: ollama, enable_watchdog=False, spawn_fn=spawn_fn, kill_external_fn=lambda: []
        )
        svc = router.LocalAIRouterService(
            config_mgr=cfg_mgr,
            metrics=metrics,
            client_factory=lambda _u, _t: ollama,
            lifecycle=lc,
            cascade_router=cascade,
        )
        try:
            # 1. Pure public ask -> free cloud only, Ollama NEVER starts
            out_pub = svc.tool_local_ask({"role": "fast", "prompt": "Public question"})
            self.assertIn("free_cloud:groq", out_pub)
            self.assertEqual(spawns, 0)

            # 2. Mixed swarm with 1 local/private task + 1 public task + consolidate=True
            # Consolidation MUST run 100% local (NEVER send local task summary to cloud!)
            fake_http.calls.clear()
            out_sw = svc.tool_local_swarm_batch(
                {
                    "route": "auto",
                    "consolidate": True,
                    "tasks": [
                        {"label": "priv", "route": "local", "prompt": "Internal confidential draft"},
                        {"label": "pub", "prompt": "Public README summary"},
                    ],
                }
            )
            self.assertIn("CONSOLIDÉ", out_sw)
            # Only the public task hit the cloud; neither 'priv' nor consolidation touched fake_http
            self.assertEqual(len(fake_http.calls), 1)
            for c in fake_http.calls:
                joined = "\n".join(m["content"] for m in c["messages"])
                self.assertNotIn("LOCAL FALLBACK", joined)
                self.assertNotIn("confidential", joined)
            # Both 'priv' and consolidation ran on Ollama
            self.assertEqual(len(ollama.calls), 2)
            self.assertEqual(spawns, 1)

            # 3. local_status never leaks any API key and reports separate token metrics
            st_raw = svc.tool_local_status({})
            for sec in self.env.values():
                self.assertNotIn(sec, st_raw)
            st = json.loads(st_raw)
            self.assertGreater(st["metrics"]["free_cloud_prompt_tokens"], 0)
            self.assertGreater(st["metrics"]["local_prompt_tokens"], 0)
        finally:
            lc.close()

    def test_429_retry_after_circuit_breaker_and_half_open_recovery(self) -> None:
        fail_groq = True

        def groq_behavior(**_kw: Any) -> dict[str, Any]:
            if fail_groq:
                raise _http_err(429, '{"error": {"message": "Rate limit reached"}}', {"Retry-After": "45"})
            return {
                "choices": [{"message": {"content": "GROQ RECOVERED"}}],
                "usage": {"prompt_tokens": 90, "completion_tokens": 12},
            }

        fake_http = FakeOpenAIClient({"openai/gpt-oss-20b": groq_behavior})
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "health_cb.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=self.env.get,
            clock=self.clock,
        )

        # Call 1: Groq 429 (Retry-After: 45s) -> opens Groq circuit -> failover to Cerebras
        r1, t1 = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Ping 1"}])
        assert r1 is not None
        self.assertEqual(r1["provider"], "cerebras")
        self.assertTrue(any("groq:HTTP429(rate_limit_exceeded)" in x for x in t1))

        # Call 2 (+10s): Groq still open -> skipped immediately without HTTP call
        self.clock.advance(10.0)
        calls_before = len(fake_http.calls)
        r2, t2 = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Ping 2"}])
        assert r2 is not None
        self.assertEqual(r2["provider"], "cerebras")
        self.assertTrue(any("groq:open(" in x for x in t2))
        self.assertEqual(len(fake_http.calls) - calls_before, 1)

        # Call 3 (+36s -> total 46s > 45s): Half-open probe succeeds -> Groq closes circuit
        fail_groq = False
        self.clock.advance(36.0)
        r3, _ = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Ping 3"}])
        assert r3 is not None
        self.assertEqual(r3["provider"], "groq")
        st = cascade.status_report()
        self.assertEqual(st["providers"]["groq"]["state"], "closed")
        self.assertEqual(st["providers"]["groq"]["backoff_level"], 0)

    def test_payload_size_preflight_skips_tight_provider_and_is_cloud_active(self) -> None:
        fake_http = FakeOpenAIClient({})
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "health_sz.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=self.env.get,
            clock=self.clock,
        )
        # Groq max_prompt_chars is 20000; 35000 chars must skip Groq without making an HTTP call
        big_prompt = "x" * 35000
        res, trace = cascade.try_complete(role="fast", messages=[{"role": "user", "content": big_prompt}])
        assert res is not None
        self.assertEqual(res["provider"], "cerebras")
        self.assertTrue(any("groq:skip_size>20000" in x for x in trace))
        self.assertEqual(len(fake_http.calls), 1)

        # is_cloud_active respects route, enabled flag, local_only policy, and key presence
        self.assertTrue(cascade.is_cloud_active("auto"))
        self.assertFalse(cascade.is_cloud_active("local"))

        cfg_disabled = copy.deepcopy(self.cfg_data)
        cfg_disabled["free_tier_cascade"]["enabled"] = False
        c_dis = ftc.FreeTierCascadeRouter(lambda: cfg_disabled, env_getter=self.env.get)
        self.assertFalse(c_dis.is_cloud_active("auto"))

        cfg_lo = copy.deepcopy(self.cfg_data)
        cfg_lo["free_tier_cascade"]["routing_policy"] = "local_only"
        c_lo = ftc.FreeTierCascadeRouter(lambda: cfg_lo, env_getter=self.env.get)
        self.assertFalse(c_lo.is_cloud_active("free_first"))

        c_nokey = ftc.FreeTierCascadeRouter(lambda: self.cfg_data, env_getter=lambda _k: None)
        self.assertFalse(c_nokey.is_cloud_active("auto"))

    def test_gemini_omit_temperature_nvidia_and_sambanova_allowlist(self) -> None:
        for url in (
            "https://generativelanguage.googleapis.com/v1beta/openai",
            "https://integrate.api.nvidia.com/v1",
            "https://api.sambanova.ai/v1",
        ):
            self.assertEqual(ftc.validate_free_cloud_url(url), url)

        fake_http = FakeOpenAIClient({})
        env_gem = {"GEMINI_API_KEY": "AIzaSyFakeGeminiTestKey12345678901234567"}
        cascade = ftc.FreeTierCascadeRouter(
            lambda: self.cfg_data,
            health_path=self.tmp / "health_gem.json",
            http_client_factory=lambda _t: fake_http,
            env_getter=env_gem.get,
            clock=self.clock,
        )
        res, _ = cascade.try_complete(role="fast", messages=[{"role": "user", "content": "Hello Gemini"}])
        assert res is not None
        self.assertEqual(res["provider"], "gemini")
        self.assertEqual(res["model"], "gemini/gemini-3.5-flash-lite")
        self.assertTrue(fake_http.calls[-1]["omit_temperature"])


if __name__ == "__main__":
    unittest.main()
