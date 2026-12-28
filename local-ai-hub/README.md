# Local AI Hub — infra recréée pour Guedio

Ce dossier reprend l'infrastructure IA hybride de ton pote (`guedjo/`) et l'adapte pour **Cursor / Grok Build**, Linux, macOS et Windows.

Architecture en 5 couches :

1. **0-LLM** : carte de code AST, sandbox SQLite FTS5, hooks anti-dump
2. **Free-tier cloud** : Groq, Cerebras, Gemini, NVIDIA, SambaNova, OpenRouter, Mistral (clés en variables d'environnement uniquement)
3. **Ollama local** : modèles calibrés à la VRAM, démarrage à la demande, arrêt après 180 s
4. **Stockage** : dossier modèles principal + secours
5. **Moniteur** : `http://127.0.0.1:18765` ou mode `--tui`

Le plan d'origine est dans [`01_PLAN_INFRASTRUCTURE_EXPLICATION.md`](./01_PLAN_INFRASTRUCTURE_EXPLICATION.md).

## Installation (Cursor)

Prérequis : Python 3.11+ . Ollama est optionnel au début.

```bash
cd local-ai-hub/kit-portable
python3 install_infra.py --dry-run --ide cursor
python3 install_infra.py --apply --ide cursor
```

L'installeur écrit dans `~/.cursor/local-ai-hub/` et génère `mcp.cursor.json`. Copie le bloc `mcpServers` dans `~/.cursor/mcp.json` (sans coller de clé API).

Windows :

```powershell
python kit-portable\install_infra.py --dry-run --ide cursor --primary-models C:\OllamaModels
python kit-portable\install_infra.py --apply --ide cursor --primary-models C:\OllamaModels
```

Antigravity (comme ton pote) :

```bash
python3 install_infra.py --apply --ide antigravity
```

## Clés gratuites (jamais dans le chat)

Définis-les seulement en local, par exemple :

```bash
export GROQ_API_KEY="..."
export OPENROUTER_API_KEY="..."
export GEMINI_API_KEY="..."
```

Plusieurs clés : `GROQ_API_KEY_2`, `GROQ_API_KEY_3`, ou `GROQ_API_KEYS="k1,k2"`.

## Vérification

```bash
python3 -B -m unittest discover -s ~/.cursor/local-ai-hub/plugins/local-ai-hub/tests -p "test_*.py"
python3 -B ~/.cursor/local-ai-hub/plugins/local-ai-hub/scripts/local_hub_cli.py storage
python3 -B ~/.cursor/local-ai-hub/plugins/local-ai-hub/scripts/local_hub_monitor.py --tui --once
```

Moniteur web :

```bash
~/.cursor/local-ai-hub/plugins/local-ai-hub/scripts/launch-monitor.sh
```

## Modèles Ollama selon la machine

| Profil | Modèles |
| :--- | :--- |
| CPU / ≤ 6 Go | `qwen3:4b`, `qwen2.5-coder:7b`, `nomic-embed-text` |
| 8 Go | `qwen3:8b`, `qwen2.5-coder:7b`, `nomic-embed-text` |
| 12 Go+ | voir le JSON de `install_infra.py --dry-run` |

## Sur ta machine (pas seulement ce cloud)

Cette VM cloud n'a pas de GPU. Ollama s'installe, mais le téléchargement des modèles peut échouer ici. Sur ton PC :

1. Installe Python 3.11+ et Ollama.
2. Lance `install_infra.py --apply --ide cursor`.
3. Tire les modèles indiqués par le dry-run (`ollama pull ...`).
4. Ajoute tes clés gratuites en variables d'environnement, jamais dans le chat.

## Correctifs par rapport au kit d'origine

- Cible Cursor par défaut (`~/.cursor/local-ai-hub`)
- Profil CPU réel si aucun GPU n'est détecté (plus de faux 8 Go VRAM)
- `sg` Linux n'est plus confondu avec `ast-grep`
- Chemins Windows `.aws` / `.ssh` bloqués aussi sous Linux
- Scripts `*.sh` en plus des `*.cmd`
- Détection du stockage Ollama 0.40 (`manifests-v2/`, y compris les liens vers les blobs)
