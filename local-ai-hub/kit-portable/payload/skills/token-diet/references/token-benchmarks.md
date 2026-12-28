# Benchmarks & Heuristiques Anti-Tokens (2026)

Référence factuelle chargée uniquement à la demande pour `/token-diet`.

## 1. Hiérarchie réelle des gains mesurés (2026)

| Couche | Technique / Référence | Réduction observée | Piège à éviter |
| :--- | :--- | :---: | :--- |
| **Découverte codebase** | `local_code_map` (AST / symboles `Lstart-Lend`, inspiré Serena / Graphify) | **80–95 %** des tokens de lecture | Ne jamais lire 800 lignes brutes avant d'avoir la carte AST. |
| **Gros logs / JSON / docs** | `local_context_sandbox` (SQLite FTS5 BM25, inspiré `mksglu/context-mode`) | **85–98 %** sur gros dumps | Ne jamais `cat` un lockfile ou log > 300 lignes dans le contexte cloud. |
| **Inférence déléguée** | Cascade **Free Cloud LLMs → Ollama local** (`local-ai-hub-router`) | **70–100 %** sur résumés, swarms, brouillons | Garder `private_local_else_free` + DLP actifs ; appeler `local_shutdown` après usage local. |
| **Règles & Skills fixes** | Progressive disclosure (`SkillReducer`, arXiv:2603.29919) | **39–48 %** de taxe fixe/tour | Garder chaque `AGENTS.md` < 2 Ko ; désactiver les plugins dormants. |
| **Hygiène session** | Hook `context-budget-guard` + `/compact` | **30–60 %** sur sessions longues | Éviter l'effet quadratique des transcripts > 450 Ko. |
| **Sorties shell** | `token_compact.py` / `rtk` (filtrage tests/diffs) | **60–90 %** sur la sortie commande | Attention aux benchmarks JetBrains/Quesma : ne pas mutiler les messages d'erreur au point de causer des tours supplémentaires. |
| **Style de sortie** | `/token-diet ultra` (inspiré `caveman` + ASD-STE100) | **40–65 %** sur les tokens de sortie | Ne jamais mettre le mode *caveman* en règle always-on (sinon sa taxe d'entrée annule le gain sur les questions courtes). |

## 2. Préservation du Prompt Cache (jusqu'à -90 % sur tokens cachés)

1. Garder les règles `AGENTS.md` et définitions MCP **stables** pendant une session (pas de horodatage ni variable dynamique dans les règles).
2. Grouper (batch) les appels indépendants (`read_file`, `edit_file`, `search_web`) dans un même tour.
3. Utiliser `StartLine` / `EndLine` après `local_code_map` ou `local_semantic_search`.
