---
name: token-diet
description: >-
  Mode ultra-sobre en tokens (inspiré de caveman, context-mode, rtk et SkillReducer)
  à chargement paresseux (0 taxe fixe hors usage). Utiliser sur `/token-diet`
  (`normal|ultra|audit|report`), ou quand l'utilisateur demande de minimiser
  au maximum les tokens d'entrée/sortie, compresser des logs/diffs ou auditer le
  budget contexte Antigravity. Ne pas utiliser pour de la rédaction longue ou créative.
---

# Token Diet — Protocole Ultra-Sobre en Tokens

Réduit de **40 à 95 %** la consommation de tokens cloud Antigravity sans sacrifier la précision technique ni la sécurité, en combinant : **0-LLM déterministe → Free Cloud LLMs → Local Ollama → Cloud chirurgical → Sortie dense**.

## Modes d'invocation

| Commande | Effet |
| :--- | :--- |
| `/token-diet` (`normal`) | Active la cascade 4 étages + réponses concises sans remplissage (listes/tableaux/code directs). |
| `/token-diet ultra` | Mode *Caveman-pro* : phrases télégraphiques techniques (zéro préambule, zéro transition, conservation 100 % intacte du code, des `fichier:ligne`, avertissements sécurité et erreurs). |
| `/token-diet audit` | Exécute `scripts/token_compact.py budget` (0 token LLM) pour auditer la taxe fixe de tous les plugins/règles/skills/agents actifs. |
| `/token-diet report` | Appelle `local_status` et affiche le **Bilan de sobriété complet** (`0-LLM` + `Free Cloud LLMs` par fournisseur + `Local Ollama` + état GPU). |

## Cascade d'économie d'entrée (ordre strict)

1. **Étage 0 — Déterministe 0 token LLM (< 50 ms, 0 VRAM)** :
   - Avant de lire un gros fichier (> 150 lignes) ou un dossier : appelle `local_code_map` pour obtenir uniquement les symboles et plages `Lstart-Lend`, puis lis uniquement les lignes utiles via `read_file(StartLine=..., EndLine=...)`.
   - Pour de gros logs, dumps JSON, diffs ou docs (> 300 lignes) : indexe avec `local_context_sandbox(action="index_files"|"index_text")` puis interroge en BM25 via `action="search"`.
   - Pour des commandes shell verbeuses (`git diff`, `git log`, `pytest`/`unittest`, logs) : passe par le compacteur local Windows :
     ```powershell
     python %USERPROFILE%\.gemini\config\skills\token-diet\scripts\token_compact.py git-diff
     python %USERPROFILE%\.gemini\config\skills\token-diet\scripts\token_compact.py test python -m pytest -q
     ```
2. **Étage 1 — Free Cloud LLMs (0 token Antigravity, 0 VRAM)** :
   - Pour les tâches publiques (sans chemin privé ni secret) : `local_ask`, `local_analyze_files`, `local_code_draft`, `local_reason_audit`, `local_swarm_batch` (`route="auto"`) consomment d'abord `Groq → Cerebras → Gemini → NVIDIA → SambaNova → OpenRouter`.
3. **Étage 2 — Local Ollama GPU Local (0 token Antigravity, 100 % privé)** :
   - Repli automatique si chemin privé, DLP secret détecté, `route="local"`, ou quotas gratuits épuisés. Appelle `local_shutdown` dès la fin des tâches locales.
4. **Étage 3 — Cloud Antigravity chirurgical** :
   - Réservé à l'orchestration, l'édition exacte (`edit_file`), la vérification réelle et la synthèse finale.

## Hygiène de session & Prompt Cache

- **Grouper (batch)** toutes les lectures/éditions indépendantes dans un même tour pour éviter de renvoyer tout l'historique inutilement.
- **Compacter tôt** : dès que le hook `context-budget-guard` prévient (> 450 Ko), suggérer `/compact`.
- **Conserver le préfixe stable** : ne jamais modifier les règles `AGENTS.md` en cours de tâche ni gonfler une règle au-delà de `2 Ko`.
- **Références chiffrées** : charger [token-benchmarks.md](./references/token-benchmarks.md) uniquement si l'utilisateur demande les benchmarks détaillés.

## Bilan de sobriété obligatoire (1–2 lignes)

En fin de tâche sous `/token-diet`, afficher la synthèse exacte issue de `local_status.sobriety_summary` :
- Outils `0-LLM` utilisés (`local_code_map`, `local_context_sandbox`, `token_compact.py`),
- Modèles **Free Cloud LLMs** utilisés (fournisseurs + appels + tokens économisés),
- Modèles **Local Ollama** utilisés + confirmation `local_shutdown` (0 Go VRAM / 0 W).
