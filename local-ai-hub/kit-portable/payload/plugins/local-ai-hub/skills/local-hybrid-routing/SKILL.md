---
name: local-hybrid-routing
description: >-
  Procédure opérationnelle pour piloter l'architecture hybride Local AI Hub
  (0-LLM AST/FTS5 + Cascade Free-Tier Cloud Groq/Cerebras/Gemini/NVIDIA/SambaNova/OpenRouter
  + Ollama Vulkan sur GPU Local), router intelligemment les tâches, exécuter des
  swarms VRAM-safe et consulter le bilan de sobriété.
---

# Local Hybrid Routing — Manuel d'exploitation (v1.4)

Utilise cette procédure pour consommer **0-LLM d'abord**, puis les **quotas gratuits en ligne** (0 VRAM / 0 W GPU sur tâches publiques), puis **Ollama local GPU Local** (100 % privé, illimité) afin de réduire de 60 à 95 % les tokens cloud Antigravity.

## 1. Matrice de routage rapide (10 outils MCP)

| Besoin | Outil MCP à appeler | Couche / Modèle | Coût GPU |
| :--- | :--- | :--- | :---: |
| État complet, circuit-breakers & bilan de sobriété | `local_status` | 0-LLM (`sobriety_summary`) | 0 W |
| Cartographier symboles & `Lstart-Lend` d'un repo | `local_code_map` | **0-LLM** Python AST / regex (< 50 ms) | 0 W |
| Indexer & chercher gros logs/JSON/docs en BM25 | `local_context_sandbox` | **0-LLM** SQLite FTS5 (< 20 ms) | 0 W |
| Trouver un concept par similarité sémantique | `local_semantic_search` | Local `nomic-embed-text` | Local |
| Résumer 3–50 fichiers / logs / docs | `local_analyze_files` | Cascade Free LLMs → `qwen3:8b`/`14b` | 0 W si public |
| Générer code / tests / scripts / refactor | `local_code_draft` | Cascade Free LLMs → `qwen2.5-coder:14b`/`30b` | 0 W si public |
| Débogage difficile / audit sécurité / algo | `local_reason_audit` | Cascade Free LLMs → `deepseek-r1:14b` | 0 W si public |
| Traiter N fichiers ou N questions (swarm) | `local_swarm_batch` | Hybride (public=Free, privé/DLP=Ollama) | Mixte / 0 W |
| Question ciblée à un spécialiste | `local_ask` | Cascade Free LLMs → Ollama | 0 W si public |
| Fermer Ollama & libérer 100 % GPU/RAM/CPU | `local_shutdown` | Extinction immédiate serveur | 0 W |

## 2. Garde-fous Confidentialité, Parallélisme VRAM & Stockage NVMe `C:` / `E:`

1. **Privacy-First + DLP non contournables** : `routing_policy: "private_local_else_free"` et `dlp_secret_guard: true` forcent en 100 % local Ollama tout fichier/texte mentionnant un chemin privé (`.gemini/config`, `secrets/`, `.ssh`, `AppData`…) ou un secret (incluant toutes les clés de tous les pools).
2. **Pools multi-clés + Circuit-breaker par slot** : chaque provider accepte 1 à 10 clés (`GROQ_API_KEY`, `GROQ_API_KEY_2`, `GROQ_API_KEY_3` ou `GROQ_API_KEYS="k1,k2,k3"`) avec rotation round-robin et circuit-breaker isolé par slot (`groq#1`, `groq#2`, `groq#3`).
3. **Parallélisme strict 100 % GPU (`max_vram_gb: 15.0`)** : 4 workers parallèles sur Free Cloud LLMs ; jusqu'à 2 modèles/requêtes Ollama simultanés (`OLLAMA_MAX_LOADED_MODELS=2`, `OLLAMA_NUM_PARALLEL=2`) admis par `VRAMBudgetScheduler` uniquement s'ils tiennent dans les `15 Go` VRAM (0 spill RAM, 0 OOM).
4. **Miroir NVMe `C:\OllamaModels` → secours `E:\OllamaModels`** : Ollama charge prioritairement `C:\OllamaModels` (NVMe) ; si supprimé pour libérer de la place, bascule automatiquement sur `E:\OllamaModels`, et alerte explicitement de brancher le SSD `E:` si aucun des deux n'est trouvé.
5. **Cycle de vie 0 empreinte hors usage** : Ollama démarre à la demande et s'éteint après `180s` d'inactivité (ou via `local_shutdown` / `local_hub_cli.py stop`).

## 3. Maintenance, Stockage, Moniteur Live & Benchmarks CLI

```powershell
# Lancer le mini outil maison temps réel (Dashboard Web 127.0.0.1:18765 ou --tui)
%USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\launch-monitor.cmd
%USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\launch-monitor-tui.cmd

# État complet, cascade multi-clés, stockage C:/E: et bilan de sobriété
python %USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\local_hub_cli.py sobriety
python %USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\local_hub_cli.py storage

# Synchroniser le miroir NVMe E:\ -> C:\ ou libérer C:\OllamaModels en 1 clic
python %USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\local_hub_cli.py mirror
python %USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\local_hub_cli.py clean-mirror

# Fermer immédiatement Ollama et récupérer 100 % des performances PC
python %USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\local_hub_cli.py stop
```

Pour les profils matériels et le détail de `config/models.json`, consulter [model-profiles.md](./references/model-profiles.md).
