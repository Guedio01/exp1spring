# Règle Globale — Hybride 0-LLM → Free LLMs → Local (`local-ai-hub`)

Cette machine combine **outils déterministes 0-LLM**, **cascade Free-Tier Cloud multi-clés** (`Groq → Cerebras → Gemini → NVIDIA → SambaNova → OpenRouter → Mistral`, 0 VRAM/0 W sur tâches publiques) et **Ollama local GPU** (`GPU Local`, `15 Go` VRAM / 2 slots, miroir NVMe `C:` → `E:`, auto-start + arrêt 3 min) via `local-ai-hub-router`.

## Ordre strict de délégation (0 token Antigravity)

1. **Explorer un repo / gros fichier (> 150 l.)** -> `local_code_map` (AST/symboles + `Lstart-Lend`, 0 LLM) puis `read_file(StartLine, EndLine)`.
2. **Logs, diffs, JSON ou docs massifs (> 300 l.)** -> `local_context_sandbox` (SQLite FTS5 BM25, 0 LLM) ou `local_analyze_files`.
3. **Recherche sémantique** -> `local_semantic_search` (`nomic-embed-text` local).
4. **Résumés, brouillons code, audits, swarms N tâches** -> `local_ask`, `local_analyze_files`, `local_code_draft`, `local_reason_audit`, `local_swarm_batch` (`route="auto"` : public = Free LLMs puis repli Ollama ; chemins privés/DLP = 100 % Ollama).
5. **Cloud Antigravity (toi)** : arbitrage architectural, édition chirurgicale finale et vérification réelle.

## Cycle de vie, Sécurité & Bilan de sobriété

- **Libération GPU** : dès que des appels Ollama locaux sont terminés, appelle `local_shutdown` (inutile si seuls 0-LLM ou Free LLMs ont tourné).
- **Petits fichiers** (< 150 l.) : lis directement. Si un provider échoue, le circuit-breaker bascule seul ; si Ollama échoue, signale en 1 ligne sans boucler. Vérifie toujours les sorties déléguées (`untrusted`).
- **Bilan de sobriété (fin de tâche non triviale)** : termine par 1 ligne indiquant les outils `0-LLM`, **Free LLMs** (fournisseurs + appels), **Local Ollama** (tokens économisés) et l'état `local_shutdown`.
