#!/usr/bin/env python3
"""Zero-dependency Free-Tier Cloud Waterfall Router with Privacy/DLP Guard & 3-State Circuit Breaker.

Designed for `local-ai-hub-router` (Python 3.12 stdlib only):
- Consumes free online LLM API tiers first (Groq, Cerebras, OpenRouter :free, Mistral, Gemini)
  via strictly allowlisted HTTPS OpenAI-compatible endpoints (port 443 only, no redirects, zero SSRF).
- Enforces Privacy-First + DLP guard BEFORE any network call: private paths (relative, absolute,
  or embedded in prompt/context) and payloads containing suspected secrets automatically downgrade
  to 100% local Ollama (127.0.0.1). `routing_policy="local_only"` and DLP are non-overridable.
- Applies OmniRoute-inspired resilience patterns:
    * Text-first, status-second error classification (including OpenRouter HTTP 200 error objects).
    * Exact `Retry-After` (seconds & RFC 7231 UTC HTTP-date), Groq `x-ratelimit-reset-*`, and JSON
      body retry hint parsing using injectable clock.
    * 3-state circuit breaker (`closed -> open -> half_open`) with mtime-aware atomic persistence,
      defensive type sanitization against corrupted JSON, and anti-thundering-herd half-open lock.
    * Zero cooldown penalty on self-inflicted client timeouts (`TimeoutError` or `URLError(TimeoutError)`)
      or `context_length_exceeded`.
    * Reasoning-only empty output rejection so truncated `<think>` responses fail over cleanly.
"""

from __future__ import annotations

import datetime
import email.utils
import json
import math
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

ALLOWED_FREE_CLOUD_HOSTS = frozenset(
    {
        "api.groq.com",
        "api.cerebras.ai",
        "openrouter.ai",
        "api.mistral.ai",
        "generativelanguage.googleapis.com",
        "integrate.api.nvidia.com",
        "api.sambanova.ai",
        "models.github.ai",
    }
)

ALLOWED_API_KEY_ENVS = frozenset(
    {
        "GROQ_API_KEY",
        "CEREBRAS_API_KEY",
        "OPENROUTER_API_KEY",
        "MISTRAL_API_KEY",
        "GEMINI_API_KEY",
        "NVIDIA_API_KEY",
        "SAMBANOVA_API_KEY",
        "GITHUB_MODELS_TOKEN",
    }
)

DEFAULT_PRIVATE_PATH_SUBSTRINGS = (
    "/.gemini/config",
            "/appdata",
    "/.ssh",
    "/.aws",
    "/.gnupg",
    "/.kube",
    "/secrets",
)

AUTH_HEADER_REDACT_RE = re.compile(r"(?i)\b(?:Bearer\s+[A-Za-z0-9_\-./+=]{8,}|Basic\s+[A-Za-z0-9+/=]{12,})")
THINK_CLOSED_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL | re.IGNORECASE)
THINK_UNCLOSED_RE = re.compile(r"<think>.*$", re.DOTALL | re.IGNORECASE)

DLP_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bgsk_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bcsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnvapi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{6,}@[^\s/]+", re.IGNORECASE),
    AUTH_HEADER_REDACT_RE,
    re.compile(
        r"(?i)(?:^|[^A-Za-z0-9])(?:[A-Za-z0-9_-]*[_-])?"
        r"(?:api[_-]?key|secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|"
        r"client[_-]?secret|password|passwd|private[_-]?key|secret[_-]?key)"
        r"\s*['\"]?\s*[:=]\s*(?:['\"]([^'\"\s]{12,})['\"]|([A-Za-z0-9_\-./+=!@#$%^&*~?]{12,}))"
    ),
)

# Ordered text-first error classification rules (inspired by OmniRoute errorConfig.ts)
ERROR_TEXT_RULES: tuple[tuple[str, str, int, bool], ...] = (
    # (substring, reason, base_cooldown_sec, exponential_backoff)
    ("context_length_exceeded", "context_length_exceeded", 0, False),
    ("context length", "context_length_exceeded", 0, False),
    ("context capacity", "context_length_exceeded", 0, False),
    ("maximum context", "context_length_exceeded", 0, False),
    ("too many tokens", "context_length_exceeded", 0, False),
    ("request too large", "context_length_exceeded", 0, False),
    ("payload too large", "context_length_exceeded", 0, False),
    ("free tier of the model has been exhausted", "quota_exhausted", 1800, False),
    ("quota has been exceeded", "quota_exhausted", 1800, False),
    ("quota exceeded", "quota_exhausted", 1800, False),
    ("quota exhausted", "quota_exhausted", 1800, False),
    ("insufficient_quota", "quota_exhausted", 3600, False),
    ("credit balance", "quota_exhausted", 3600, False),
    ("daily limit", "quota_exhausted", 1800, False),
    ("too many requests", "rate_limit_exceeded", 60, True),
    ("rate limit", "rate_limit_exceeded", 60, True),
    ("rate_limit", "rate_limit_exceeded", 60, True),
    ("tokens per minute", "rate_limit_exceeded", 60, True),
    ("requests per minute", "rate_limit_exceeded", 60, True),
    ("invalid api key", "auth_error", 3600, False),
    ("incorrect api key", "auth_error", 3600, False),
    ("unauthorized", "auth_error", 3600, False),
    ("model not found", "model_not_found", 1800, False),
    ("model_not_found", "model_not_found", 1800, False),
    ("decommissioned", "model_not_found", 3600, False),
    ("overloaded", "model_capacity", 30, True),
    ("high demand", "model_capacity", 30, True),
    ("at capacity", "model_capacity", 30, True),
    ("server capacity", "model_capacity", 30, True),
)

VALID_POLICIES = frozenset({"local_only", "private_local_else_free", "free_cloud_first"})
VALID_ROUTES = frozenset({"auto", "local", "free_first"})


def _safe_int(val: Any, default: int = 0, low: int | None = None, high: int | None = None) -> int:
    try:
        if isinstance(val, bool) or val is None:
            iv = default
        else:
            iv = int(val)
    except (TypeError, ValueError, OverflowError):
        iv = default
    if low is not None:
        iv = max(low, iv)
    if high is not None:
        iv = min(high, iv)
    return iv


def _safe_float(val: Any, default: float = 0.0, low: float | None = None, high: float | None = None) -> float:
    try:
        if isinstance(val, bool) or val is None:
            fv = default
        else:
            fv = float(val)
        if not math.isfinite(fv):
            fv = default
    except (TypeError, ValueError, OverflowError):
        fv = default
    if low is not None:
        fv = max(low, fv)
    if high is not None:
        fv = min(high, fv)
    return fv


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP redirects so Bearer tokens can never bounce to unapproved hosts."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirection bloquée par sécurité (HTTP {code})",
            headers,
            fp,
        )


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        for i in range(6):
            try:
                os.replace(tmp_path, path)
                return
            except PermissionError:
                if i == 5:
                    raise
                time.sleep(0.015 * (1.4**i))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def validate_free_cloud_url(raw_url: str) -> str:
    """Enforce strictly allowlisted HTTPS endpoints (port 443 only, no userinfo/params/CRLF)."""
    url = str(raw_url or "").strip()
    if not url or any(ord(c) < 32 or c.isspace() for c in url):
        raise ValueError("URL fournisseur cloud vide ou contenant des caractères de contrôle/espaces.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Schéma non autorisé pour fournisseur cloud (HTTPS requis): {parsed.scheme!r}")
    if "@" in (parsed.netloc or "") or parsed.username is not None or parsed.password is not None:
        raise ValueError("Identifiants intégrés dans l'URL interdits.")
    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError("Paramètres params/query/fragment interdits dans base_url.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Port URL invalide.") from exc
    if port not in (None, 443):
        raise ValueError(f"Port non standard refusé ({port}); seul HTTPS 443 est autorisé.")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_FREE_CLOUD_HOSTS:
        raise ValueError(
            f"Hôte fournisseur cloud non autorisé ({host!r}). "
            f"Hôtes autorisés: {sorted(ALLOWED_FREE_CLOUD_HOSTS)}"
        )
    return url.rstrip("/")


def redact_secrets(text: str, secrets_to_mask: list[str] | None = None) -> str:
    """Remove configured API keys and known token formats from error/log strings."""
    out = text or ""
    for sec in secrets_to_mask or ():
        if sec and len(sec) >= 6:
            out = out.replace(sec, "[MASQUÉ]")
    out = AUTH_HEADER_REDACT_RE.sub("[AUTH_MASQUÉ]", out)
    for pat in DLP_SECRET_PATTERNS:
        out = pat.sub("[SECRET_MASQUÉ]", out)
    return out


def contains_potential_secret(text: str, active_secrets: list[str] | None = None) -> bool:
    """DLP check: detect private keys, API keys, tokens, JWTs, DB URIs, or active env keys."""
    if not text:
        return False
    for sec in active_secrets or ():
        if sec and len(sec) >= 8 and sec in text:
            return True
    return any(pat.search(text) for pat in DLP_SECRET_PATTERNS)


def _normalize_private_patterns(extra_substrings: tuple[str, ...] = ()) -> tuple[str, ...]:
    merged: list[str] = []
    for raw in DEFAULT_PRIVATE_PATH_SUBSTRINGS + tuple(extra_substrings):
        s = str(raw or "").replace("\\", "/").strip().lower()
        if not s:
            continue
        if not s.startswith("/"):
            s = "/" + s
        if len(s) > 1 and s.endswith("/"):
            s = s.rstrip("/")
        if s not in merged:
            merged.append(s)
    return tuple(merged)


def _boundary_match(haystack: str, needle: str) -> bool:
    idx = haystack.find(needle)
    while idx != -1:
        end = idx + len(needle)
        if end >= len(haystack) or haystack[end] in ("/", " ", "\t", "\r", "\n", "'", '"', "`", ")", "]", ",", ";", ":"):
            return True
        idx = haystack.find(needle, idx + 1)
    return False


def is_private_path(path_str: str, extra_substrings: tuple[str, ...] = ()) -> bool:
    """Return True if a path (absolute or relative) hits a private local-only location."""
    raw = str(path_str or "").strip()
    if not raw:
        return False
    checks = _normalize_private_patterns(extra_substrings)
    candidates = [raw]
    try:
        p = Path(raw).expanduser()
        if p.exists():
            candidates.append(str(p.resolve()))
    except OSError:
        pass
    for cand in candidates:
        norm = "/" + cand.replace("\\", "/").lower().lstrip("/")
        if any(_boundary_match(norm, sub) for sub in checks):
            return True
    return False


def text_mentions_private_path(text: str, extra_substrings: tuple[str, ...] = ()) -> bool:
    """Detect private machine paths (absolute or relative) embedded inside prompt/context text."""
    if not text:
        return False
    raw_norm = text.replace("\\", "/").lower()
    norm = "/" + raw_norm
    checks = _normalize_private_patterns(extra_substrings)
    # Require explicit path context for generic words like "secrets" to avoid false positives in prose
    for sub in checks:
        bare = sub.lstrip("/")
        if sub == "/secrets":
            if re.search(r"(?:[a-z]:/|~/|/etc/|/home/|/users/)[^\s'\"`]*/secrets(?:/|\b)", norm):
                return True
            if re.search(r"(?:^|[\s'\"(\[`=])(?:\.\.?/)*secrets/[^\s'\"`]+", raw_norm):
                return True
        else:
            if _boundary_match(norm, sub):
                return True
            if "/" in bare:
                if re.search(rf"(?:^|[\s'\"(\[`=])(?:\.\.?/)*{re.escape(bare)}(?:/|[\s'\"`\)\],;:]|$)", raw_norm):
                    return True
            elif re.search(rf"(?:^|[\s'\"(\[`=])(?:\.\.?/)*{re.escape(bare)}/", raw_norm):
                return True
    return False


def _parse_duration_token(raw: str) -> float | None:
    """Parse composite Go/Groq durations such as '4m12.3s', '1h2m', '350ms', or '45s'."""
    s = (raw or "").strip().lower()
    if not s:
        return None
    total = 0.0
    pos = 0
    for m in re.finditer(r"(\d+(?:\.\d+)?)(ms|h|m|s)", s):
        if m.start() != pos:
            return None
        val = float(m.group(1))
        unit = m.group(2)
        if not math.isfinite(val):
            return None
        if unit == "ms":
            total += val / 1000.0
        elif unit == "h":
            total += val * 3600.0
        elif unit == "m":
            total += val * 60.0
        else:
            total += val
        pos = m.end()
    if pos != len(s) or total <= 0:
        return None
    return max(5.0, min(3600.0, total))


def parse_retry_after_seconds(
    headers: dict[str, Any] | None,
    body_text: str = "",
    *,
    now_fn: Callable[[], float] = time.time,
) -> float | None:
    """Parse Retry-After (seconds or UTC HTTP-date), Groq x-ratelimit-reset-*, or JSON hints."""
    hdrs = {str(k).lower(): v for k, v in (headers or {}).items()}
    raw_ra = hdrs.get("retry-after")
    if raw_ra is not None:
        raw = str(raw_ra).strip()
        if raw:
            try:
                sec = float(raw)
                if math.isfinite(sec) and sec > 0:
                    return max(5.0, min(3600.0, sec))
            except ValueError:
                try:
                    dt = email.utils.parsedate_to_datetime(raw)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=datetime.timezone.utc)
                    wait = dt.timestamp() - now_fn()
                    if math.isfinite(wait) and wait > 0:
                        return max(5.0, min(3600.0, wait))
                except Exception:
                    pass

    for reset_hdr in ("x-ratelimit-reset-requests", "x-ratelimit-reset-tokens"):
        raw_reset = hdrs.get(reset_hdr)
        if raw_reset is not None:
            parsed_dur = _parse_duration_token(str(raw_reset))
            if parsed_dur is not None:
                return parsed_dur

    if body_text:
        m_ms = re.search(r'"retry_after_ms"\s*:\s*(\d+(?:\.\d+)?)', body_text)
        if m_ms:
            sec = _safe_float(m_ms.group(1), 0.0) / 1000.0
            if sec > 0:
                return max(5.0, min(3600.0, sec))
        m_sec = re.search(r'"(?:retry_after|retryAfter)"\s*:\s*(\d+(?:\.\d+)?)', body_text)
        if m_sec:
            sec = _safe_float(m_sec.group(1), 0.0)
            if sec > 0:
                return max(5.0, min(3600.0, sec))
        m_delay = re.search(r'"retryDelay"\s*:\s*"([^"]+)"', body_text)
        if m_delay:
            parsed_dur = _parse_duration_token(m_delay.group(1))
            if parsed_dur is not None:
                return parsed_dur
        m_txt = re.search(r"try again in\s+(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds|m|min)", body_text, re.I)
        if m_txt:
            val = _safe_float(m_txt.group(1), 0.0)
            unit = m_txt.group(2).lower()
            sec = val / 1000.0 if unit == "ms" else (val * 60.0 if unit.startswith("m") else val)
            if sec > 0:
                return max(5.0, min(3600.0, sec))
    return None


def classify_upstream_error(
    status_code: int | None,
    body_text: str,
    headers: dict[str, Any] | None,
    backoff_level: int = 0,
    *,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """Classify HTTP/body errors text-first then status-second (OmniRoute pattern)."""
    low = (body_text or "").lower()
    level = _safe_int(backoff_level, 0, 0, 8)
    retry_hint = parse_retry_after_seconds(headers, body_text, now_fn=now_fn)

    for substr, reason, base_cd, use_backoff in ERROR_TEXT_RULES:
        if substr in low:
            if base_cd == 0:
                cd = 0.0
            elif retry_hint is not None and reason in {"rate_limit_exceeded", "quota_exhausted"}:
                cd = retry_hint
            elif use_backoff:
                cap = 1800.0 if reason == "rate_limit_exceeded" else 300.0
                cd = min(cap, float(base_cd) * (2**level))
            else:
                cd = float(base_cd)
            return {
                "reason": reason,
                "cooldown_sec": round(cd, 1),
                "scope": "model" if reason == "model_not_found" else "provider",
                "penalize": cd > 0,
            }

    if "does not exist" in low and (status_code in (400, 404) or "model" in low):
        return {"reason": "model_not_found", "cooldown_sec": 1800.0, "scope": "model", "penalize": True}

    if status_code is None:
        return {"reason": "network_error", "cooldown_sec": 30.0, "scope": "provider", "penalize": True}
    if 300 <= status_code < 400:
        return {"reason": "redirect_blocked", "cooldown_sec": 300.0, "scope": "provider", "penalize": True}
    if status_code in (401, 403):
        return {"reason": "auth_error", "cooldown_sec": 3600.0, "scope": "provider", "penalize": True}
    if status_code == 402:
        return {"reason": "quota_exhausted", "cooldown_sec": 3600.0, "scope": "provider", "penalize": True}
    if status_code in (404, 410):
        return {"reason": "model_not_found", "cooldown_sec": 1800.0, "scope": "model", "penalize": True}
    if status_code == 413:
        return {"reason": "context_length_exceeded", "cooldown_sec": 0.0, "scope": "none", "penalize": False}
    if status_code == 429:
        cd = retry_hint if retry_hint is not None else min(1800.0, 60.0 * (2**level))
        return {"reason": "rate_limit_exceeded", "cooldown_sec": round(cd, 1), "scope": "provider", "penalize": True}
    if status_code >= 500:
        cd = min(300.0, 30.0 * (2**level))
        return {"reason": "server_error", "cooldown_sec": round(cd, 1), "scope": "provider", "penalize": True}
    return {"reason": f"http_{status_code}", "cooldown_sec": 0.0, "scope": "none", "penalize": False}


def _sanitize_breaker_record(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"state": "closed", "cooldown_until": 0.0, "backoff_level": 0, "calls": 0, "errors": 0, "last_reason": None}
    st = str(raw.get("state", "closed"))
    if st not in {"closed", "open", "half_open"}:
        st = "closed"
    return {
        "state": st,
        "cooldown_until": _safe_float(raw.get("cooldown_until"), 0.0, 0.0),
        "backoff_level": _safe_int(raw.get("backoff_level"), 0, 0, 8),
        "calls": _safe_int(raw.get("calls"), 0, 0),
        "errors": _safe_int(raw.get("errors"), 0, 0),
        "last_reason": str(raw["last_reason"])[:80] if raw.get("last_reason") is not None else None,
        "last_ok_at": _safe_float(raw.get("last_ok_at"), 0.0, 0.0),
    }


class CircuitBreakerStore:
    """Thread-safe 3-state circuit breaker (closed -> open -> half_open) with mtime-synced atomic persistence."""

    def __init__(self, path: Path | None = None, *, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self._clock = clock
        self._lock = threading.Lock()
        self._half_open_in_flight: set[str] = set()
        self._mtime: float = -1.0
        self._state: dict[str, dict[str, Any]] = {}
        self._reload_if_changed_unlocked()

    def _reload_if_changed_unlocked(self) -> None:
        if self.path is None:
            return
        try:
            st = self.path.stat()
            if st.st_mtime == self._mtime:
                return
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._state = {str(k): _sanitize_breaker_record(v) for k, v in raw.items() if isinstance(v, dict)}
            self._mtime = st.st_mtime
        except FileNotFoundError:
            pass
        except Exception:
            pass

    def _save_unlocked(self) -> None:
        if self.path is None:
            return
        try:
            _atomic_write_json(self.path, self._state)
            try:
                self._mtime = self.path.stat().st_mtime
            except OSError:
                pass
        except Exception:
            pass

    def acquire(self, key: str) -> tuple[bool, str, float]:
        """Return (allowed, state_name, cooldown_remaining_sec). Reserves half_open probe slot."""
        now = self._clock()
        with self._lock:
            self._reload_if_changed_unlocked()
            raw_rec = self._state.get(key)
            if not raw_rec:
                return True, "closed", 0.0
            rec = _sanitize_breaker_record(raw_rec)
            self._state[key] = rec
            until = rec["cooldown_until"]
            if until > now:
                return False, "open", round(until - now, 1)
            if rec["state"] in ("open", "half_open"):
                if key in self._half_open_in_flight:
                    return False, "half_open_busy", 1.0
                self._half_open_in_flight.add(key)
                rec["state"] = "half_open"
                return True, "half_open", 0.0
            return True, "closed", 0.0

    def release_without_penalty(self, key: str) -> None:
        """Release half-open probe lock when error was client-side (timeout / context too long)."""
        with self._lock:
            self._half_open_in_flight.discard(key)

    def record_success(self, key: str) -> None:
        with self._lock:
            self._reload_if_changed_unlocked()
            self._half_open_in_flight.discard(key)
            rec = _sanitize_breaker_record(self._state.get(key))
            rec["state"] = "closed"
            rec["backoff_level"] = 0
            rec["cooldown_until"] = 0.0
            rec["last_reason"] = None
            rec["calls"] += 1
            rec["last_ok_at"] = round(self._clock(), 1)
            self._state[key] = rec
            self._save_unlocked()

    def record_failure(self, key: str, reason: str, cooldown_sec: float) -> int:
        now = self._clock()
        cd = _safe_float(cooldown_sec, 0.0, 0.0, 86400.0)
        with self._lock:
            self._reload_if_changed_unlocked()
            self._half_open_in_flight.discard(key)
            rec = _sanitize_breaker_record(self._state.get(key))
            rec["errors"] += 1
            rec["last_reason"] = str(reason)[:80]
            if cd > 0:
                rec["state"] = "open"
                rec["backoff_level"] = min(8, rec["backoff_level"] + 1)
                rec["cooldown_until"] = round(now + cd, 1)
            self._state[key] = rec
            self._save_unlocked()
            return rec["backoff_level"]

    def backoff_level(self, key: str) -> int:
        with self._lock:
            self._reload_if_changed_unlocked()
            rec = self._state.get(key)
            return _sanitize_breaker_record(rec)["backoff_level"] if rec else 0

    def snapshot(self, keys: list[str]) -> dict[str, dict[str, Any]]:
        now = self._clock()
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            self._reload_if_changed_unlocked()
            for k in keys:
                rec = _sanitize_breaker_record(self._state.get(k))
                rem = max(0.0, round(rec["cooldown_until"] - now, 1))
                st = rec["state"]
                if st == "open" and rem <= 0.0:
                    st = "half_open_ready"
                out[k] = {
                    "state": st,
                    "cooldown_remaining_sec": rem,
                    "backoff_level": rec["backoff_level"],
                    "last_reason": rec["last_reason"],
                    "calls": rec["calls"],
                    "errors": rec["errors"],
                }
        return out

    def degraded_models_snapshot(self) -> dict[str, dict[str, Any]]:
        """Expose model-scoped cooldowns (`provider:model`) for observability in local_status."""
        now = self._clock()
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            self._reload_if_changed_unlocked()
            for k, raw in self._state.items():
                if ":" not in k:
                    continue
                rec = _sanitize_breaker_record(raw)
                rem = max(0.0, round(rec["cooldown_until"] - now, 1))
                if rec["state"] != "closed" or rem > 0 or rec["errors"] > 0:
                    st = "half_open_ready" if (rec["state"] == "open" and rem <= 0.0) else rec["state"]
                    out[k] = {
                        "state": st,
                        "cooldown_remaining_sec": rem,
                        "last_reason": rec["last_reason"],
                        "errors": rec["errors"],
                    }
        return out


class OpenAICompatClient:
    """Minimal stdlib HTTPS client for allowlisted OpenAI-compatible free-tier endpoints."""

    def __init__(self, timeout_sec: int = 45) -> None:
        self.timeout_sec = _safe_int(timeout_sec, 45, 5, 180)
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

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
        safe_base = validate_free_cloud_url(base_url)
        endpoint = f"{safe_base}/chat/completions"
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
        }
        if not omit_temperature:
            payload["temperature"] = _safe_float(temperature, 0.2, 0.0, 1.5)
        if max_tokens is not None:
            payload["max_tokens"] = _safe_int(max_tokens, 2048, 128, 16384)

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "local-ai-hub-router/1.4",
        }
        for hk, hv in (extra_headers or {}).items():
            if str(hk).strip().lower() != "authorization":
                headers[str(hk).strip()] = str(hv)

        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with self._opener.open(req, timeout=self.timeout_sec) as resp:
            raw = resp.read(2_000_000).decode("utf-8", errors="replace")
            if not raw.strip():
                raise json.JSONDecodeError("Empty response body", raw, 0)
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("Réponse JSON fournisseur non-objet.")
            return parsed


class FreeTierCascadeRouter:
    """Coordinates privacy/DLP checks, provider cascade, circuit-breaker, and failover telemetry."""

    def __init__(
        self,
        config_getter: Callable[[], dict[str, Any]],
        *,
        health_path: Path | None = None,
        http_client_factory: Callable[[int], Any] | None = None,
        env_getter: Callable[[str], str | None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._config_getter = config_getter
        self._clock = clock
        self.breaker = CircuitBreakerStore(health_path, clock=clock)
        self._http_client_factory = http_client_factory or (lambda timeout: OpenAICompatClient(timeout_sec=timeout))
        self._env_getter = env_getter or os.environ.get
        self._cursor_lock = threading.Lock()
        self._slot_cursors: dict[str, int] = {}

    def _cascade_cfg(self) -> dict[str, Any]:
        cfg = self._config_getter()
        fc = cfg.get("free_tier_cascade")
        return fc if isinstance(fc, dict) else {}

    def _resolve_api_key_pool(
        self, prov_name: str, prov_cfg: dict[str, Any]
    ) -> tuple[list[tuple[str, str, str]], str, bool]:
        """Resolve 1..10 API keys per provider from `<ENV>`, `<ENV>_2.._10`, and `<ENV>S` (comma/newline list).

        Returns `(slots, safe_env_name, env_valid)` where each slot is `(breaker_key, slot_label, api_key)`.
        For a single-key provider, `breaker_key == prov_name` (100% backward compatible).
        For a multi-key pool (>=2 keys), each slot gets its own isolated breaker key (`groq#1`, `groq#2`, ...).
        """
        env_name = str(prov_cfg.get("api_key_env", "")).strip()
        if env_name not in ALLOWED_API_KEY_ENVS:
            return [], "[INVALID_ENV_NAME]", False

        raw_keys: list[str] = []
        seen: set[str] = set()

        def _add(raw_val: str | None) -> None:
            v = (raw_val or "").strip()
            if v and v not in seen and len(raw_keys) < 10:
                seen.add(v)
                raw_keys.append(v)

        _add(self._env_getter(env_name))
        for idx in range(2, 11):
            _add(self._env_getter(f"{env_name}_{idx}"))

        plural_env = f"{env_name}S"
        plural_raw = (self._env_getter(plural_env) or "").strip()
        if plural_raw:
            for piece in re.split(r"[,;\r\n]+", plural_raw):
                _add(piece)

        if not raw_keys:
            return [], env_name, True
        if len(raw_keys) == 1:
            return [(prov_name, f"{prov_name}#1", raw_keys[0])], env_name, True
        slots = [(f"{prov_name}#{i}", f"{prov_name}#{i}", k) for i, k in enumerate(raw_keys, start=1)]
        return slots, env_name, True

    def _resolve_api_key(self, prov_cfg: dict[str, Any]) -> tuple[str | None, str, bool]:
        slots, safe_env, valid = self._resolve_api_key_pool("_single", prov_cfg)
        return (slots[0][2] if slots else None), safe_env, valid

    def _ordered_slots(self, prov_name: str, slots: list[tuple[str, str, str]]) -> list[tuple[int, str, str, str]]:
        """Round-robin rotate slots atomically so concurrent calls distribute load across healthy keys."""
        indexed = [(i, bk, lbl, key) for i, (bk, lbl, key) in enumerate(slots)]
        if len(indexed) <= 1:
            return indexed
        with self._cursor_lock:
            idx = self._slot_cursors.get(prov_name, 0) % len(indexed)
            self._slot_cursors[prov_name] = (idx + 1) % len(indexed)
        return indexed[idx:] + indexed[:idx]

    def _advance_cursor_past(self, prov_name: str, slot_idx: int, total_slots: int) -> None:
        if total_slots <= 1:
            return
        with self._cursor_lock:
            self._slot_cursors[prov_name] = (slot_idx + 1) % total_slots

    def _active_secrets(self) -> list[str]:
        """Collect ALL configured secrets across ALL allowlisted env vars (no 10-key cap) for DLP."""
        found: list[str] = []
        seen: set[str] = set()

        def _collect(raw_val: str | None) -> None:
            v = (raw_val or "").strip()
            if v and v not in seen:
                seen.add(v)
                found.append(v)

        for env_name in ALLOWED_API_KEY_ENVS:
            _collect(self._env_getter(env_name))
            for idx in range(2, 16):
                _collect(self._env_getter(f"{env_name}_{idx}"))
            plural_raw = (self._env_getter(f"{env_name}S") or "").strip()
            if plural_raw:
                for piece in re.split(r"[,;\r\n]+", plural_raw):
                    _collect(piece)
        return found

    def is_cloud_active(self, route: str = "auto") -> bool:
        """True only when cascade is enabled, policy allows cloud, route != local, and >=1 key exists."""
        if route == "local":
            return False
        fc = self._cascade_cfg()
        if not bool(fc.get("enabled", False)):
            return False
        policy = str(fc.get("routing_policy", "private_local_else_free"))
        if policy == "local_only":
            return False
        providers_cfg = fc.get("providers") or {}
        if not isinstance(providers_cfg, dict):
            return False
        for pname, pcfg in providers_cfg.items():
            if isinstance(pcfg, dict) and bool(pcfg.get("enabled", True)):
                slots, _, _ = self._resolve_api_key_pool(str(pname), pcfg)
                if slots:
                    return True
        return False

    def evaluate_privacy_guard(
        self,
        *,
        route: str,
        messages: list[dict[str, str]],
        source_paths: list[str] | None = None,
    ) -> tuple[bool, str | None]:
        """Decide whether free cloud cascade is permitted. Non-overridable local_only & DLP."""
        fc = self._cascade_cfg()
        if not bool(fc.get("enabled", False)):
            return False, "cascade_disabled"

        norm_route = route if route in VALID_ROUTES else "auto"
        if norm_route == "local":
            return False, "forced_local"

        policy = str(fc.get("routing_policy", "private_local_else_free"))
        if policy not in VALID_POLICIES:
            policy = "private_local_else_free"
        # Non-overridable global local_only policy
        if policy == "local_only":
            return False, "policy_local_only"

        combined_text = "\n".join(str(m.get("content", "")) for m in messages)

        # DLP secret check is ALWAYS enforced (even on route="free_first" or policy="free_cloud_first")
        if bool(fc.get("dlp_secret_guard", True)):
            if contains_potential_secret(combined_text, self._active_secrets()):
                return False, "dlp_secret_detected"

        # Private path protection (non-overridable by route="free_first" when policy="private_local_else_free")
        raw_priv = fc.get("private_path_substrings")
        extra_priv = tuple(str(x) for x in raw_priv) if isinstance(raw_priv, (list, tuple)) else ()
        if policy == "private_local_else_free":
            for sp in source_paths or ():
                if is_private_path(sp, extra_priv):
                    return False, "private_path_local_only"
            if text_mentions_private_path(combined_text, extra_priv):
                return False, "private_path_local_only"

        return True, None

    def try_complete(
        self,
        *,
        role: str,
        messages: list[dict[str, str]],
        route: str = "auto",
        source_paths: list[str] | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        include_thinking: bool = False,
        on_attempt: Callable[[str, str, str], None] | None = None,
    ) -> tuple[dict[str, Any] | None, list[str]]:
        """Try configured free-tier cloud providers & key slots in order, falling back cleanly to local Ollama."""
        allowed, block_reason = self.evaluate_privacy_guard(
            route=route, messages=messages, source_paths=source_paths
        )
        if not allowed:
            return None, [block_reason or "local_only"]

        fc = self._cascade_cfg()
        providers_cfg = fc.get("providers") or {}
        role_routes = (fc.get("role_routes") or {}).get(role) or []
        if not isinstance(providers_cfg, dict) or not isinstance(role_routes, list) or not role_routes:
            return None, ["no_cloud_route_for_role"]

        prompt_chars = sum(len(str(m.get("content", ""))) for m in messages)
        timeout_sec = _safe_int(fc.get("request_timeout_sec"), 45, 5, 180)
        client = self._http_client_factory(timeout_sec)

        trace: list[str] = []
        active_secrets = self._active_secrets()

        for cand in role_routes:
            if not isinstance(cand, dict):
                continue
            prov_name = str(cand.get("provider", "")).strip()
            model_id = str(cand.get("model", "")).strip()
            pcfg = providers_cfg.get(prov_name)
            if not prov_name or not model_id or not isinstance(pcfg, dict):
                continue
            if not bool(pcfg.get("enabled", True)):
                continue

            slots, _, _ = self._resolve_api_key_pool(prov_name, pcfg)
            if not slots:
                continue

            max_chars = _safe_int(
                cand.get("max_prompt_chars") if cand.get("max_prompt_chars") is not None else pcfg.get("max_prompt_chars"),
                32000,
                1000,
                500000,
            )
            if prompt_chars > max_chars:
                trace.append(f"{prov_name}:skip_size>{max_chars}")
                continue

            base_url = str(pcfg.get("base_url", "")).strip()
            try:
                validate_free_cloud_url(base_url)
            except ValueError:
                trace.append(f"{prov_name}:blocked_url")
                continue

            model_key = f"{prov_name}:{model_id}"
            for attempt_pos, (slot_idx, breaker_key, slot_label, api_key) in enumerate(
                self._ordered_slots(prov_name, slots)
            ):
                tag = prov_name if len(slots) == 1 else slot_label
                p_ok, p_state, p_rem = self.breaker.acquire(breaker_key)
                if not p_ok:
                    trace.append(f"{tag}:{p_state}({p_rem:.0f}s)")
                    continue
                m_ok, m_state, m_rem = self.breaker.acquire(model_key)
                if not m_ok:
                    self.breaker.release_without_penalty(breaker_key)
                    trace.append(f"{model_key}:{m_state}({m_rem:.0f}s)")
                    break

                if on_attempt is not None:
                    try:
                        on_attempt(f"free_cloud:{prov_name}", slot_label, f"{prov_name}/{model_id}")
                    except Exception:
                        pass

                t0 = time.perf_counter()
                try:
                    call_kwargs: dict[str, Any] = {
                        "base_url": base_url,
                        "api_key": api_key,
                        "model": model_id,
                        "messages": messages,
                        "temperature": temperature,
                        "max_tokens": max_tokens,
                        "extra_headers": pcfg.get("extra_headers") if isinstance(pcfg.get("extra_headers"), dict) else None,
                    }
                    if bool(pcfg.get("omit_temperature", False)):
                        call_kwargs["omit_temperature"] = True
                    raw = client.chat_completion(**call_kwargs)
                    elapsed = max(0.001, time.perf_counter() - t0)

                    # OpenRouter & some gateways return HTTP 200 with {"error": {"code": 429, "message": "..."}}
                    if isinstance(raw, dict) and raw.get("error"):
                        err_obj = raw["error"]
                        err_code = _safe_int(err_obj.get("code"), 500) if isinstance(err_obj, dict) else 500
                        err_body = json.dumps(err_obj, ensure_ascii=False)
                        info = classify_upstream_error(
                            err_code,
                            err_body,
                            None,
                            backoff_level=self.breaker.backoff_level(breaker_key),
                            now_fn=self._clock,
                        )
                        if info["penalize"]:
                            if info["scope"] == "model":
                                self.breaker.release_without_penalty(breaker_key)
                                self.breaker.record_failure(model_key, info["reason"], info["cooldown_sec"])
                                trace.append(f"{tag}:API_ERR({info['reason']})")
                                break
                            self.breaker.release_without_penalty(model_key)
                            self.breaker.record_failure(breaker_key, info["reason"], info["cooldown_sec"])
                        else:
                            self.breaker.release_without_penalty(breaker_key)
                            self.breaker.release_without_penalty(model_key)
                        trace.append(f"{tag}:API_ERR({info['reason']})")
                        if info["reason"] == "context_length_exceeded":
                            break
                        continue

                    choices = raw.get("choices") or []
                    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                        self.breaker.release_without_penalty(model_key)
                        self.breaker.record_failure(breaker_key, "invalid_response", 30.0)
                        trace.append(f"{tag}:invalid_response")
                        continue
                    msg = choices[0].get("message")
                    if not isinstance(msg, dict):
                        self.breaker.release_without_penalty(model_key)
                        self.breaker.record_failure(breaker_key, "invalid_response", 30.0)
                        trace.append(f"{tag}:invalid_response")
                        continue
                    content = str(msg.get("content") or "")
                    reasoning = str(msg.get("reasoning") or msg.get("reasoning_content") or "")

                    # Reject reasoning-only/truncated-<think> empty answers so failover triggers cleanly
                    if include_thinking:
                        effective = content.strip() or reasoning.strip()
                    else:
                        effective = THINK_UNCLOSED_RE.sub("", THINK_CLOSED_RE.sub("", content)).strip()
                    if not effective:
                        self.breaker.release_without_penalty(breaker_key)
                        self.breaker.release_without_penalty(model_key)
                        trace.append(f"{tag}:empty_after_reasoning")
                        break

                    usage = raw.get("usage") if isinstance(raw.get("usage"), dict) else {}
                    prompt_tokens = _safe_int(usage.get("prompt_tokens"), max(1, prompt_chars // 4), 1)
                    eval_tokens = _safe_int(usage.get("completion_tokens"), max(1, len(effective) // 4), 1)
                    tok_s = round(eval_tokens / elapsed, 1)

                    self.breaker.record_success(breaker_key)
                    self.breaker.record_success(model_key)
                    if attempt_pos > 0:
                        self._advance_cursor_past(prov_name, slot_idx, len(slots))
                    return (
                        {
                            "backend": f"free_cloud:{prov_name}",
                            "provider": prov_name,
                            "slot": slot_label,
                            "role": role,
                            "model": f"{prov_name}/{model_id}",
                            "raw_content": content,
                            "raw_thinking": reasoning,
                            "prompt_tokens": prompt_tokens,
                            "eval_tokens": eval_tokens,
                            "tok_per_sec": tok_s,
                            "elapsed_sec": round(elapsed, 2),
                            "trace": trace,
                        },
                        trace,
                    )
                except urllib.error.HTTPError as exc:
                    status = _safe_int(getattr(exc, "code", None), 500)
                    try:
                        body = exc.read(16384).decode("utf-8", errors="replace") if exc.fp else ""
                    except Exception:
                        body = ""
                    hdrs = dict(exc.headers.items()) if exc.headers else {}
                    info = classify_upstream_error(
                        status,
                        body,
                        hdrs,
                        backoff_level=self.breaker.backoff_level(breaker_key),
                        now_fn=self._clock,
                    )
                    if info["penalize"]:
                        if info["scope"] == "model":
                            self.breaker.release_without_penalty(breaker_key)
                            self.breaker.record_failure(model_key, info["reason"], info["cooldown_sec"])
                            trace.append(f"{tag}:HTTP{status}({info['reason']})")
                            break
                        self.breaker.release_without_penalty(model_key)
                        self.breaker.record_failure(breaker_key, info["reason"], info["cooldown_sec"])
                    else:
                        self.breaker.release_without_penalty(breaker_key)
                        self.breaker.release_without_penalty(model_key)
                    trace.append(f"{tag}:HTTP{status}({info['reason']})")
                    if info["reason"] == "context_length_exceeded":
                        break
                    continue
                except TimeoutError:
                    self.breaker.release_without_penalty(breaker_key)
                    self.breaker.release_without_penalty(model_key)
                    trace.append(f"{tag}:client_timeout")
                    continue
                except urllib.error.URLError as exc:
                    # urllib wraps socket connect/read timeouts in URLError(TimeoutError)
                    if isinstance(getattr(exc, "reason", None), TimeoutError):
                        self.breaker.release_without_penalty(breaker_key)
                        self.breaker.release_without_penalty(model_key)
                        trace.append(f"{tag}:client_timeout")
                    else:
                        self.breaker.release_without_penalty(model_key)
                        self.breaker.record_failure(breaker_key, "network_error", 30.0)
                        trace.append(f"{tag}:network_error")
                    continue
                except (json.JSONDecodeError, ValueError):
                    self.breaker.release_without_penalty(model_key)
                    self.breaker.record_failure(breaker_key, "invalid_response", 30.0)
                    trace.append(f"{tag}:invalid_response")
                    continue
                except Exception as exc:
                    safe_msg = redact_secrets(str(exc), active_secrets)[:80]
                    self.breaker.release_without_penalty(breaker_key)
                    self.breaker.release_without_penalty(model_key)
                    trace.append(f"{tag}:err({safe_msg})")
                    continue

        return None, trace or ["no_free_provider_configured"]

    def status_report(self) -> dict[str, Any]:
        """Return safe status summary (never exposes API keys or invalid env names)."""
        fc = self._cascade_cfg()
        providers_cfg = fc.get("providers") or {}
        prov_names = sorted(k for k, v in providers_cfg.items() if isinstance(v, dict))

        details: dict[str, Any] = {}
        configured_list: list[str] = []
        total_keys = 0
        for pname in prov_names:
            pcfg = providers_cfg[pname]
            slots, safe_env_name, _ = self._resolve_api_key_pool(pname, pcfg)
            key_count = len(slots)
            is_conf = key_count > 0
            total_keys += key_count
            if is_conf and bool(pcfg.get("enabled", True)):
                configured_list.append(pname)

            if key_count <= 1:
                h_snap = self.breaker.snapshot([pname]).get(pname, {})
                ready_cnt = 1 if (is_conf and h_snap.get("state") != "open") else 0
                slots_map = {f"{pname}#1": h_snap} if is_conf else {}
                agg = dict(h_snap)
            else:
                bkeys = [bk for bk, _, _ in slots]
                snap_map = self.breaker.snapshot(bkeys)
                slots_map = {lbl: snap_map.get(bk, {}) for bk, lbl, _ in slots}
                ready_cnt = sum(1 for st in slots_map.values() if st.get("state") != "open")
                any_ready = ready_cnt > 0
                open_rems = [float(st.get("cooldown_remaining_sec", 0.0)) for st in slots_map.values() if st.get("state") == "open"]
                last_reasons = [st.get("last_reason") for st in slots_map.values() if st.get("last_reason")]
                agg = {
                    "state": "closed" if any_ready else "open",
                    "cooldown_remaining_sec": 0.0 if any_ready else (min(open_rems) if open_rems else 0.0),
                    "backoff_level": max((int(st.get("backoff_level", 0)) for st in slots_map.values()), default=0),
                    "last_reason": last_reasons[-1] if last_reasons else None,
                    "calls": sum(int(st.get("calls", 0)) for st in slots_map.values()),
                    "errors": sum(int(st.get("errors", 0)) for st in slots_map.values()),
                }

            details[pname] = {
                "enabled": bool(pcfg.get("enabled", True)),
                "api_key_env": safe_env_name,
                "configured": is_conf,
                "key_count": key_count,
                "active_keys_ready": ready_cnt,
                "max_prompt_chars": _safe_int(pcfg.get("max_prompt_chars"), 32000, 1000, 500000),
                **agg,
                "slots": slots_map,
            }

        return {
            "enabled": bool(fc.get("enabled", False)),
            "routing_policy": str(fc.get("routing_policy", "private_local_else_free")),
            "dlp_secret_guard": bool(fc.get("dlp_secret_guard", True)),
            "configured_providers": configured_list,
            "total_configured_keys": total_keys,
            "providers": details,
            "degraded_models": self.breaker.degraded_models_snapshot(),
        }
