#!/usr/bin/env python3
"""Zero-LLM deterministic context-compression tools for local-ai-hub-router.

Pure Python 3.12 stdlib (0 external dependencies, 0 GPU VRAM, <50ms latency):
1. `extract_code_map`: AST + multi-language structural skeleton extractor returning exact
   symbols, signatures, and `Lstart-Lend` line ranges (-80% to -95% discovery tokens).
2. `ContextSandboxStore`: Local SQLite 3.49 FTS5 + BM25 sandbox indexing massive logs,
   diffs, JSON dumps, or docs on disk and returning only top-K relevant line-ranged
   snippets (-85% to -98% context tokens, inspired by mksglu/context-mode).
3. `build_sobriety_summary`: Unified sobriety report across Zero-LLM, Free Cloud LLMs
   (per provider), and Local Ollama GPU Local.
"""

from __future__ import annotations

import ast
import contextlib
import json
import re
import sqlite3
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any, Iterator

# Structural regex extractors for non-Python languages (bounded line-by-line scan, zero ReDoS)
_JS_TS_PATTERNS = (
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(class|interface|type|enum)\s+([A-Za-z_$][\w$]*)"),
    re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(\([^)]{0,120}\))?"),
    re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]{0,100}\)|[A-Za-z_$][\w$]*)\s*=>"),
)
_RUST_PATTERNS = (
    re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|mod|type)\s+([A-Za-z_][\w]*)"),
    re.compile(r"^\s*(impl(?:<[^>]{0,80}>)?\s+[A-Za-z_][\w:<>,\s]{0,80})"),
)
_GO_PATTERNS = (
    re.compile(r"^\s*(func)\s+(?:\([^)]*\)\s*)?([A-Za-z_][\w]*)\s*(\([^)]{0,120}\))?"),
    re.compile(r"^\s*type\s+([A-Za-z_][\w]*)\s+(struct|interface)\b"),
)
_C_LIKE_PATTERNS = (
    re.compile(r"^\s*(?:public|private|protected|internal|static|sealed|abstract|partial|virtual|override|async|\s)*\b(class|struct|interface|enum|record|namespace)\s+([A-Za-z_][\w:]*)"),
    re.compile(r"^\s*(?:public|private|protected|internal|static|async|virtual|override|inline|constexpr|extern|\s)+[A-Za-z_][\w<>:*&,\s\[\]?]{1,60}\s+([A-Za-z_~][\w]*)\s*\([^;]{0,120}\)\s*(?:const\s*)?(?:\{|=>|$)"),
)
_PS1_PATTERNS = (
    re.compile(r"^\s*(function|filter|class)\s+([A-Za-z_][\w\-]*)", re.IGNORECASE),
)
_MD_HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*$")
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


def _short_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Format a compact Python function signature without huge default blobs."""
    parts: list[str] = []
    args = node.args
    for a in args.posonlyargs:
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        parts.append(f"{a.arg}{ann}")
    if args.posonlyargs:
        parts.append("/")
    for a in args.args:
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        parts.append(f"{a.arg}{ann}")
    if args.vararg:
        parts.append(f"*{args.vararg.arg}")
    elif args.kwonlyargs:
        parts.append("*")
    for a in args.kwonlyargs:
        ann = f": {ast.unparse(a.annotation)}" if a.annotation else ""
        parts.append(f"{a.arg}{ann}")
    if args.kwarg:
        parts.append(f"**{args.kwarg.arg}")
    ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
    sig = f"({', '.join(parts)}){ret}"
    return sig if len(sig) <= 130 else sig[:127] + "..."


def _first_docline(node: ast.AST) -> str:
    doc = ast.get_docstring(node, clean=True)  # type: ignore[arg-type]
    if not doc:
        return ""
    first = doc.splitlines()[0].strip()
    return f" — {first[:90]}" if first else ""


def _extract_python_map(text: str, query: str | None = None) -> list[str]:
    q = (query or "").strip().lower()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return _extract_regex_map(
            text,
            (re.compile(r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_][\w]*)"),),
            query=query,
        )

    out: list[str] = []
    imports: list[str] = []
    consts: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module.split(".")[0])
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id.isupper() and len(tgt.id) >= 3:
                    consts.append(f"{tgt.id} (L{node.lineno})")
        elif isinstance(node, ast.ClassDef):
            bases = ", ".join(ast.unparse(b) for b in node.bases) if node.bases else ""
            base_s = f"({bases})" if bases else ""
            cls_line = f"class {node.name}{base_s} [L{node.lineno}-L{node.end_lineno or node.lineno}]{_first_docline(node)}"
            methods: list[str] = []
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    prefix = "async def" if isinstance(child, ast.AsyncFunctionDef) else "def"
                    mline = f"  {prefix} {child.name}{_short_sig(child)} [L{child.lineno}-L{child.end_lineno or child.lineno}]"
                    if not q or q in mline.lower() or q in cls_line.lower():
                        methods.append(mline)
            if not q or q in cls_line.lower() or methods:
                out.append(cls_line)
                out.extend(methods)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            fline = f"{prefix} {node.name}{_short_sig(node)} [L{node.lineno}-L{node.end_lineno or node.lineno}]{_first_docline(node)}"
            if not q or q in fline.lower():
                out.append(fline)

    header: list[str] = []
    if not q:
        uniq_imp = list(dict.fromkeys(imports))
        if uniq_imp:
            header.append(f"imports: {', '.join(uniq_imp[:14])}{'...' if len(uniq_imp) > 14 else ''}")
        if consts:
            header.append(f"consts: {', '.join(consts[:10])}{'...' if len(consts) > 10 else ''}")
    elif consts:
        matched_c = [c for c in consts if q in c.lower()]
        if matched_c:
            header.append(f"consts: {', '.join(matched_c[:10])}")
    return header + out


def _extract_regex_map(text: str, patterns: tuple[re.Pattern[str], ...], query: str | None = None) -> list[str]:
    q = (query or "").strip().lower()
    out: list[str] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if len(line) > 300:
            line = line[:300]
        for pat in patterns:
            if pat.search(line):
                entry = f"L{idx}: {line.strip()[:140]}"
                if not q or q in entry.lower():
                    out.append(entry)
                break
    return out


def _extract_markdown_map(text: str, query: str | None = None) -> list[str]:
    q = (query or "").strip().lower()
    out: list[str] = []
    in_fence = False
    for idx, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if s.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _MD_HEADING_RE.match(line)
        if m:
            entry = f"L{idx}: {m.group(1)} {m.group(2)[:110]}"
            if not q or q in entry.lower():
                out.append(entry)
    return out


def _extract_json_map(text: str, query: str | None = None) -> list[str]:
    q = (query or "").strip().lower()
    try:
        data = json.loads(text)
    except Exception:
        return ["[JSON non valide ou JSONC]"]
    if isinstance(data, list):
        entry = f"root: array[{len(data)}]"
        return [entry] if (not q or q in entry.lower()) else []
    if not isinstance(data, dict):
        return [f"root: {type(data).__name__}"]
    lines = text.splitlines()
    out: list[str] = []
    for k, v in data.items():
        if isinstance(v, dict):
            summary = f"object({len(v)} keys: {', '.join(list(v.keys())[:6])}{'...' if len(v) > 6 else ''})"
        elif isinstance(v, list):
            summary = f"array[{len(v)}]"
        else:
            summary = type(v).__name__
        lno = next((i for i, ln in enumerate(lines, 1) if f'"{k}"' in ln), 1)
        entry = f"L{lno}: {k}: {summary}"
        if not q or q in entry.lower():
            out.append(entry)
    return out


def extract_code_map(path: Path, text: str, query: str | None = None) -> list[str]:
    """Extract a dense structural skeleton with line numbers for any supported source/doc file."""
    ext = path.suffix.lower()
    if ext == ".py":
        return _extract_python_map(text, query=query)
    if ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
        return _extract_regex_map(text, _JS_TS_PATTERNS, query=query)
    if ext == ".rs":
        return _extract_regex_map(text, _RUST_PATTERNS, query=query)
    if ext == ".go":
        return _extract_regex_map(text, _GO_PATTERNS, query=query)
    if ext in {".cs", ".java", ".cpp", ".cc", ".cxx", ".hpp", ".h", ".c"}:
        return _extract_regex_map(text, _C_LIKE_PATTERNS, query=query)
    if ext in {".ps1", ".psm1"}:
        return _extract_regex_map(text, _PS1_PATTERNS, query=query)
    if ext in {".md", ".markdown"}:
        return _extract_markdown_map(text, query=query)
    if ext == ".json":
        return _extract_json_map(text, query=query)
    # Generic lightweight preview: section/key names ONLY (never emit raw values to avoid leaking secrets)
    q = (query or "").strip().lower()
    sec_re = re.compile(r"^\s*(\[[^\]]{1,80}\])")
    key_re = re.compile(r"^\s*([A-Za-z_][\w.-]{1,50})\s*[:=]")
    out: list[str] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        sm = sec_re.match(line)
        if sm:
            entry = f"L{idx}: {sm.group(1)}"
        else:
            km = key_re.match(line)
            if not km:
                continue
            entry = f"L{idx}: {km.group(1)} = <value>"
        if not q or q in entry.lower():
            out.append(entry)
        if len(out) >= 40:
            break
    return out


def _strip_diacritics(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text or "")
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def sanitize_fts5_query(raw_query: str, *, mode: str = "and") -> str:
    """Convert arbitrary user text (including French accents) into a safe SQLite FTS5 MATCH query."""
    ascii_folded = _strip_diacritics(raw_query or "")
    tokens = _FTS_TOKEN_RE.findall(ascii_folded)
    deduped: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in {"and", "or", "not", "near"}:
            continue
        if len(low) >= 2 and low not in deduped:
            deduped.append(low)
        if len(deduped) >= 12:
            break
    if not deduped:
        return ""
    quoted = [f'"{t}"' for t in deduped]
    return " OR ".join(quoted) if mode == "or" else " ".join(quoted)


def _extract_centered_snippet(content: str, raw_query: str, cap: int) -> str:
    """Center the snippet window around the first matched query token (accent-insensitive)."""
    if len(content) <= cap:
        return content
    terms = [t.lower() for t in _FTS_TOKEN_RE.findall(_strip_diacritics(raw_query or "")) if len(t) >= 2]
    folded = _strip_diacritics(content).lower()
    hit_pos = -1
    for term in terms:
        pos = folded.find(term)
        if pos != -1:
            hit_pos = pos
            break
    if hit_pos == -1 or hit_pos < cap // 2:
        return content[:cap]
    # Note: NFKD length can slightly differ on decomposed chars; map safely back to content bounds
    ratio = hit_pos / max(1, len(folded))
    approx_idx = int(ratio * len(content))
    start = max(0, approx_idx - cap // 3)
    end = min(len(content), start + cap)
    if end - start < cap:
        start = max(0, end - cap)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(content) else ""
    return f"{prefix}{content[start:end]}{suffix}"


def _normalize_source_id(source_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.:/\-]", "_", (source_id or "").strip())[:120]


class ContextSandboxStore:
    """Thread-safe local SQLite FTS5 + BM25 sandbox keeping massive outputs out of LLM context."""

    def __init__(
        self,
        db_path: Path,
        *,
        ttl_sec: int = 86400,
        max_sources: int = 40,
        max_chunks_per_source: int = 1500,
        clock: Any = time.time,
    ) -> None:
        self.db_path = Path(db_path)
        self.ttl_sec = max(60, int(ttl_sec))
        self.max_sources = max(5, int(max_sources))
        self.max_chunks_per_source = max(20, int(max_chunks_per_source))
        self._clock = clock
        self._lock = threading.Lock()
        self._init_db()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sources (
                        source_id TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        origin TEXT NOT NULL,
                        raw_bytes INTEGER NOT NULL,
                        raw_lines INTEGER NOT NULL,
                        chunk_count INTEGER NOT NULL,
                        updated_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
                        source_id UNINDEXED,
                        origin UNINDEXED,
                        start_line UNINDEXED,
                        end_line UNINDEXED,
                        content,
                        tokenize='unicode61'
                    )
                    """
                )

    def _prune_unlocked(self, conn: sqlite3.Connection) -> None:
        cutoff = self._clock() - self.ttl_sec
        expired = [r["source_id"] for r in conn.execute("SELECT source_id FROM sources WHERE updated_at < ?", (cutoff,))]
        for sid in expired:
            conn.execute("DELETE FROM chunks_fts WHERE source_id = ?", (sid,))
            conn.execute("DELETE FROM sources WHERE source_id = ?", (sid,))
        rows = list(conn.execute("SELECT source_id FROM sources ORDER BY updated_at ASC"))
        if len(rows) > self.max_sources:
            for r in rows[: len(rows) - self.max_sources]:
                sid = r["source_id"]
                conn.execute("DELETE FROM chunks_fts WHERE source_id = ?", (sid,))
                conn.execute("DELETE FROM sources WHERE source_id = ?", (sid,))

    def index_text(
        self,
        source_id: str,
        text: str,
        *,
        kind: str = "text",
        origin: str = "",
        chunk_lines: int = 40,
        overlap: int = 5,
    ) -> dict[str, Any]:
        sid = _normalize_source_id(source_id)
        if not sid:
            raise ValueError("Le paramètre 'source_id' est obligatoire.")
        return self.index_documents(
            sid,
            [{"origin": origin or sid, "text": text}],
            kind=kind,
            chunk_lines=chunk_lines,
            overlap=overlap,
        )

    def index_documents(
        self,
        source_id: str,
        documents: list[dict[str, str]],
        *,
        kind: str = "files",
        chunk_lines: int = 40,
        overlap: int = 5,
    ) -> dict[str, Any]:
        """Index 1..N documents atomically under ONE logical source_id (zero basename collision/eviction)."""
        sid = _normalize_source_id(source_id)
        if not sid:
            raise ValueError("Le paramètre 'source_id' est obligatoire.")
        c_lines = max(10, min(120, int(chunk_lines)))
        ov = max(0, min(c_lines // 2, int(overlap)))
        step = max(1, c_lines - ov)

        chunks: list[tuple[str, str, int, int, str]] = []
        total_raw_bytes = 0
        total_raw_lines = 0
        truncated_chunks = False
        max_total_chunks = max(self.max_chunks_per_source, 4000)

        for doc in documents:
            origin = str(doc.get("origin") or sid)
            bounded = str(doc.get("text") or "")[:2_000_000]
            total_raw_bytes += len(bounded.encode("utf-8", errors="replace"))
            lines = bounded.splitlines()
            total_raw_lines += len(lines)
            for start in range(0, len(lines), step):
                end = min(len(lines), start + c_lines)
                snippet = "\n".join(lines[start:end]).strip()
                if snippet:
                    chunks.append((sid, origin, start + 1, end, snippet[:4000]))
                if end >= len(lines):
                    break
                if len(chunks) >= max_total_chunks:
                    truncated_chunks = True
                    break
            if truncated_chunks:
                break

        origin_summary = (
            str(documents[0].get("origin") or sid)
            if len(documents) == 1
            else f"{len(documents)} fichiers ({sid})"
        )
        now = float(self._clock())
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM chunks_fts WHERE source_id = ?", (sid,))
                conn.execute("DELETE FROM sources WHERE source_id = ?", (sid,))
                if chunks:
                    conn.executemany(
                        "INSERT INTO chunks_fts(source_id, origin, start_line, end_line, content) VALUES (?, ?, ?, ?, ?)",
                        chunks,
                    )
                conn.execute(
                    """
                    INSERT INTO sources(source_id, kind, origin, raw_bytes, raw_lines, chunk_count, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (sid, kind, origin_summary, total_raw_bytes, total_raw_lines, len(chunks), now),
                )
                self._prune_unlocked(conn)
        return {
            "source_id": sid,
            "kind": kind,
            "origin": origin_summary,
            "files_indexed": len(documents),
            "raw_bytes": total_raw_bytes,
            "raw_lines": total_raw_lines,
            "chunks": len(chunks),
            "truncated_chunks": truncated_chunks,
        }

    def search(
        self,
        query: str,
        *,
        source_id: str | None = None,
        top_k: int = 6,
        max_snippet_chars: int = 900,
    ) -> tuple[list[dict[str, Any]], int]:
        """Run BM25 ranked FTS5 search; returns (hits, indexed_raw_bytes_searched)."""
        k = max(1, min(20, int(top_k)))
        cap = max(150, min(3000, int(max_snippet_chars)))
        norm_sid = _normalize_source_id(source_id) if source_id else None
        q_and = sanitize_fts5_query(query, mode="and")
        if not q_and:
            raise ValueError("Requête de recherche vide ou sans terme alphanumérique exploitable.")
        q_or = sanitize_fts5_query(query, mode="or")

        with self._lock:
            with self._connect() as conn:
                self._prune_unlocked(conn)
                if norm_sid:
                    row = conn.execute(
                        "SELECT COALESCE(SUM(raw_bytes), 0) AS b FROM sources WHERE source_id = ?",
                        (norm_sid,),
                    ).fetchone()
                    searched_bytes = int(row["b"]) if row else 0
                else:
                    row = conn.execute("SELECT COALESCE(SUM(raw_bytes), 0) AS b FROM sources").fetchone()
                    searched_bytes = int(row["b"]) if row else 0

                def _run(expr: str) -> list[sqlite3.Row]:
                    if norm_sid:
                        return list(
                            conn.execute(
                                """
                                SELECT source_id, origin, start_line, end_line, content, bm25(chunks_fts) AS rank
                                FROM chunks_fts
                                WHERE chunks_fts MATCH ? AND source_id = ?
                                ORDER BY rank ASC
                                LIMIT ?
                                """,
                                (expr, norm_sid, k),
                            )
                        )
                    return list(
                        conn.execute(
                            """
                            SELECT source_id, origin, start_line, end_line, content, bm25(chunks_fts) AS rank
                            FROM chunks_fts
                            WHERE chunks_fts MATCH ?
                            ORDER BY rank ASC
                            LIMIT ?
                            """,
                            (expr, k),
                        )
                    )

                rows = _run(q_and)
                if not rows and q_or != q_and:
                    rows = _run(q_or)

        hits = [
            {
                "source_id": str(r["source_id"]),
                "origin": str(r["origin"]),
                "start_line": int(r["start_line"]),
                "end_line": int(r["end_line"]),
                "bm25": round(float(r["rank"]), 3),
                "snippet": _extract_centered_snippet(str(r["content"]), query, cap),
            }
            for r in rows
        ]
        return hits, searched_bytes

    def list_sources(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                self._prune_unlocked(conn)
                rows = conn.execute(
                    "SELECT source_id, kind, origin, raw_bytes, raw_lines, chunk_count, updated_at "
                    "FROM sources ORDER BY updated_at DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def clear(self, source_id: str | None = None) -> int:
        norm_sid = _normalize_source_id(source_id) if source_id else None
        with self._lock:
            with self._connect() as conn:
                if norm_sid:
                    cur = conn.execute("DELETE FROM sources WHERE source_id = ?", (norm_sid,))
                    conn.execute("DELETE FROM chunks_fts WHERE source_id = ?", (norm_sid,))
                    return int(cur.rowcount)
                cur = conn.execute("DELETE FROM sources")
                conn.execute("DELETE FROM chunks_fts")
                return int(cur.rowcount)


def build_sobriety_summary(
    metrics: dict[str, Any],
    cascade_status: dict[str, Any],
    ollama_online: bool,
) -> dict[str, Any]:
    """Build a structured + 1-line sobriety summary covering 0-LLM, Free Cloud LLMs, and Local Ollama."""
    zero_calls = int(metrics.get("zero_llm_calls", 0))
    zero_saved = int(metrics.get("zero_llm_tokens_saved", 0))
    free_calls = int(metrics.get("free_cloud_calls", 0))
    free_prompt = int(metrics.get("free_cloud_prompt_tokens", 0))
    free_eval = int(metrics.get("free_cloud_eval_tokens", 0))
    by_prov = metrics.get("by_provider") if isinstance(metrics.get("by_provider"), dict) else {}
    free_saved = sum(int(v.get("saved_tokens", 0)) for v in by_prov.values() if isinstance(v, dict))

    local_prompt = int(metrics.get("local_prompt_tokens", 0))
    local_eval = int(metrics.get("local_eval_tokens", 0))
    total_saved = int(metrics.get("estimated_cloud_tokens_saved", 0))
    local_saved = max(0, total_saved - free_saved - zero_saved)

    prov_parts = [
        f"{p}:{int(st.get('calls', 0))} (~{int(st.get('saved_tokens', 0)):,} tok)"
        for p, st in sorted(by_prov.items())
        if isinstance(st, dict) and int(st.get("calls", 0)) > 0
    ]
    configured = cascade_status.get("configured_providers") or []
    gpu_state = "Ollama ACTIF (pensez à local_shutdown)" if ollama_online else "Ollama ARRÊTÉ (0 Go VRAM / 0 W)"

    one_liner = (
        f"Bilan de sobriété — Total économisé: ~{total_saved:,} tokens cloud | "
        f"0-LLM (code_map/sandbox): {zero_calls} appels (~{zero_saved:,} tok) | "
        f"Free LLMs ({', '.join(prov_parts) if prov_parts else 'aucun appel encore'}): {free_calls} appels (~{free_saved:,} tok) | "
        f"Local Ollama GPU Local: ~{local_saved:,} tok ({local_prompt + local_eval:,} tok traités) | "
        f"{gpu_state}"
    )
    return {
        "total_cloud_tokens_saved": total_saved,
        "zero_llm": {"calls": zero_calls, "saved_tokens": zero_saved},
        "free_cloud_llms": {
            "configured_providers": configured,
            "calls": free_calls,
            "prompt_tokens": free_prompt,
            "eval_tokens": free_eval,
            "saved_tokens": free_saved,
            "by_provider": by_prov,
        },
        "local_ollama": {
            "online": ollama_online,
            "prompt_tokens": local_prompt,
            "eval_tokens": local_eval,
            "estimated_saved_tokens": local_saved,
        },
        "summary_line": one_liner,
    }
