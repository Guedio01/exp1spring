# Plan Complet de l'Infrastructure IA Hybride (0-LLM → Free Cloud → Ollama Local)

Ce document explique **comment fonctionne l'ensemble de l'infrastructure**, pourquoi elle divise la consommation de tokens payants par **5 à 15×** tout en gardant **100 % de confidentialité** sur les fichiers privés, et comment la déployer sur **n'importe quel PC** (GPU NVIDIA, AMD, Apple Silicon ou CPU seul).

---

## 1. Le principe en 30 secondes (Architecture en 5 couches)

Au lieu d'envoyer des fichiers entiers, des logs géants ou 20 sous-tâches directement à ton LLM principal payant, chaque demande passe par un **entonnoir intelligent à 5 couches** du **moins cher (0 token)** au **plus intelligent** :

```mermaid
flowchart TD
    User["Utilisateur (IDE / Antigravity / Agent Groq)"] --> HookIn["Hook PreInvocation : Budget Contexte"]
    HookIn --> Main["Couche 0 : Agent Principal (Arbitrage, Edits finaux, Tests)"]

    Main --> HookSh["Hook PreToolUse : Filtre Shell anti-dump"]
    HookSh --> CLIs["Couche 1 : CLIs Rust 0-LLM (rg, fd, ast-grep, rtk)"]
    Main --> MCP["Serveur MCP local-ai-hub-router (Python pur, 10 outils)"]

    MCP --> Zero["Couche 1 : Outils 0-LLM (local_code_map AST, local_context_sandbox FTS5)"]
    MCP --> Gate{"Barriere Confidentialite / DLP + route"}

    Gate -- "Public + route=auto" --> Free["Couche 2 : Cascade Free-Tier Cloud (7 Providers, Multi-Cles, 4 Workers)"]
    Free -- "Quota epuise / 429 / Cooldown" --> Local
    Gate -- "Prive / Secret DLP / route=local / Embeddings" --> Local["Couche 3 : Ollama Local GPU (VRAMBudgetScheduler + Auto-Start/Stop)"]

    Local --> Store{"Stockage Hybride"}
    Store -- "Prioritaire" --> NVMe["NVMe Principal (rapide)"]
    Store -- "Secours auto" --> SSD["Disque / SSD Secondaire (si NVMe nettoye)"]

    Zero --> State["Couche 4 : Telemetrie (active_calls.json + activity_feed.jsonl)"]
    Free --> State
    Local --> State
    State --> Mon["Moniteur Live Compagnon (Web SSE 127.0.0.1:18765 ou Terminal TUI)"]
```

---

## 2. Comment chaque couche fonctionne concrètement

### Couche 0 — L'Agent Principal (Arbitre, pas manœuvre)
- **Rôle** : planifier, relire les plages critiques (`StartLine..EndLine`), appliquer les éditions chirurgicales, exécuter les tests réels et rendre le verdict final.
- **Économie** : ne lit plus jamais 3 000 lignes de code brut ou un log complet de 2 Mo dans sa fenêtre de contexte.

### Couche 1 — Outils Déterministes **0-LLM** (`0 token`, `0 W`, `< 50 ms`)
1. **`local_code_map` (MCP)** : parse le code (AST Python + regex TS/JS/Rust/Go/MD/JSON) et renvoie uniquement la **carte des classes, fonctions et numéros de lignes (`Lstart-Lend`)**.
   - *Gain mesuré* : **-88 % à -91 %** de tokens avant lecture ciblée.
2. **`local_context_sandbox` (MCP)** : indexe les gros logs, diffs, JSON ou docs (> 300 lignes) dans une base **SQLite FTS5 BM25** locale et ne remonte que les 5–6 extraits pertinents.
   - *Gain mesuré* : **-95 %** de tokens.
3. **4 CLIs Rust natifs** :
   - `rg` (*ripgrep*) : recherche texte ultra-rapide.
   - `fd` : parcours de fichiers instantané.
   - `ast-grep` (`sg`) : recherche/refactor structurel par AST.
   - `rtk` : compresse automatiquement les sorties verbeuses de commandes terminal (`git`, tests, builds).
4. **Hooks de garde-fou natifs (`hooks.json` + `token_hooks.py`)** :
   - `context-budget-guard` : alerte si une règle always-on `AGENTS.md` dépasse `2 Ko`.
   - `token-safe-shell-guard` : freine les commandes qui risquent de dumper des secrets ou un énorme lockfile dans le contexte.
5. **Skills paresseux (0 taxe fixe hors usage)** :
   - `/token-diet` : compresseur déterministe (`token_compact.py`) + mode réponses ultra-sobres.
   - `/ponytail` : discipline YAGNI anti-sur-ingénierie + revue/audit de dépôt déportée.
6. **Optionnel (`Graphify`)** : serveur MCP de graphe de code (callers, impact, dépendances, mémoire repo).

### Couche 2 — Cascade **Free-Tier Cloud Multi-Clés** (`0 token payant`, `0 VRAM`, `0 W`)
Pilotée par `free_tier_cascade.py` (Python stdlib pur, 0 dépendance externe) :
- **7 fournisseurs gratuits OpenAI-compatibles** :
  1. **Groq** (`GROQ_API_KEY`) — ultra-rapide (`200–560 tok/s`).
  2. **Cerebras** (`CEREBRAS_API_KEY`) — très haut débit gratuit.
  3. **Gemini AI Studio** (`GEMINI_API_KEY`) — large contexte (`120K` car.).
  4. **NVIDIA NIM** (`NVIDIA_API_KEY`) — gros modèles ouverts gratuits.
  5. **SambaNova** (`SAMBANOVA_API_KEY`) — modèles 31B/120B rapides.
  6. **OpenRouter `:free`** (`OPENROUTER_API_KEY`) — routeur gratuit universel.
  7. **Mistral** (`MISTRAL_API_KEY`) — `codestral-latest` / `mistral-small-latest`.
- **Pools Multi-Clés + Round-Robin** : tu peux déclarer jusqu'à **10 clés par fournisseur** (`GROQ_API_KEY`, `GROQ_API_KEY_2`, `GROQ_API_KEY_3` ou `GROQ_API_KEYS="k1,k2,k3"`).
- **Circuit-Breaker par slot** : si `groq#1` tape un `429 Rate Limit`, seul `groq#1` passe en cooldown et l'appel bascule aussitôt sur `groq#2` ou le provider suivant (sans jamais crasher ni boucler).
- **Parallélisme** : `local_swarm_batch` exécute jusqu'à **4 workers gratuits en parallèle**.
- **Barrière Sécurité / Vie Privée (DLP non contournable)** : avant tout appel réseau, le routeur scanne les chemins (chemins privés configurés dans `private_path_substrings` : `/.ssh`, `/.aws`, `/secrets`, `/.gemini/config`, etc.) **et** le contenu (regex de clés API, tokens, certificats, valeurs des variables d'environnement). Au moindre signal privé → **zéro octet envoyé sur Internet**, routage forcé sur **Couche 3 (Ollama Local)**.

### Couche 3 — **Ollama Local GPU** (`100 % privé`, illimité, `0 empreinte hors usage`)
Pilotée par `mcp_local_router.py` + `hub_runtime.py` :
- **Démarrage & extinction automatiques** : Ollama est retiré du démarrage Windows/OS. Il démarre en silence uniquement lorsqu'un appel local est requis, et **s'éteint complètement** après `180 s` d'inactivité (ou instantanément via `local_shutdown` / `stop-ollama.cmd`) → **0 Go VRAM / 0 W** quand tu joues ou travailles hors IA.
- **Ordonnanceur VRAM Strict (`VRAMBudgetScheduler`)** : empêche les OOM et les débordements RAM en ne laissant tourner en parallèle que ce qui tient réellement dans la VRAM disponible (`policy: strict_100pct_gpu`).
- **Stockage Double-Niveau (`ModelsStorageResolver`)** : charge depuis un dossier **NVMe prioritaire** (rapide) avec **bascule automatique** sur un disque secondaire/SSD externe si le miroir NVMe est supprimé pour libérer de la place (`local_hub_cli.py mirror` / `clean-mirror`), et alerte explicite si aucun des deux disques n'est détecté.

### Couche 4 — Observabilité Temps Réel (Mini Outil Maison)
- **`local_hub_monitor.py`** :
  - **Mode Web Live SSE** (`http://127.0.0.1:18765`, loopback strict, zéro exposition réseau, protection Host/Origin/CSRF) : affiche en temps réel les appels en cours, le flux chronologique filtrable (`0-LLM` / `Free` / `Local`), les pools de clés, la VRAM/RAM, le stockage et un bouton d'arrêt Ollama.
  - **Mode Console TUI** (`--tui`) : tableau de bord léger dans un terminal.
- **`local_hub_cli.py`** : `status`, `sobriety`, `storage`, `mirror`, `clean-mirror`, `stop`.

---

## 3. Flux complet d'une requête (de bout en bout)

```mermaid
sequenceDiagram
    participant U as Utilisateur
    participant A as Agent Principal
    participant M as MCP local-ai-hub-router
    participant Z as 0-LLM (AST / FTS5)
    participant F as Cascade Free-Tier (7 Providers)
    participant O as Ollama Local GPU
    participant D as Moniteur Live

    U->>A: Demande complexe (repo / logs / code / audit)
    A->>M: local_code_map ou local_context_sandbox
    M->>Z: Extraction deterministe (0 token LLM)
    Z-->>M: Resume compact (-90% a -96%)
    M->>D: Log evenement 0-LLM
    M-->>A: Plages Lstart-Lend / Extraits BM25

    A->>M: local_analyze_files / local_code_draft / local_swarm_batch
    M->>D: start_call() -> active_calls.json
    alt Donnees publiques + 0 secret DLP
        M->>F: Round-robin Multi-Cles (jusqu'a 4 workers)
        alt Succes Free-Tier
            F-->>M: Resultat (0 VRAM / 0 W)
        else Quotas satures / 429
            M->>O: Repli transparent Ollama Local
        end
    else Chemin prive / DLP / route=local / Embeddings
        M->>O: Execution 100% locale privee
    end
    M->>D: finish_call() -> activity_feed.jsonl
    M-->>A: Brouillon untrusted verifie par l'Agent Principal
    opt Si Ollama a tourne
        A->>M: local_shutdown (0 Go VRAM / 0 W)
    end
    A-->>U: Livrable final verifie + Bilan de sobriete (1 ligne)
```

---

## 4. Choix automatique des modèles Ollama selon le PC de ton ami

L'installeur `install_infra.py` (ou l'agent) choisit le profil adapté à la VRAM réelle pour rester **100 % GPU** :

| Profil VRAM GPU | Plafond VRAM (`max_vram_gb`) | Modèles recommandés (`fast` / `research` / `code` / `reason`) | Parallélisme local |
| :--- | :---: | :--- | :--- |
| **<= 6 Go VRAM** *(ou CPU/iGPU)* | `5.0 Go` | `qwen3:4b` + `qwen2.5-coder:7b` (ou `qwen3:4b` partout) + `nomic-embed-text` | `1` modèle / `1` slot (privilégier Free Cloud au max) |
| **8 Go VRAM** *(RTX 3060 Ti / 4060 / RX 6600)* | `7.2 Go` | `qwen3:8b` (`fast`/`research`/`reason`) + `qwen2.5-coder:7b` (`code`) + `nomic-embed-text` | `1` modèle / `2` slots (`qwen3:8b` seul) |
| **12 Go VRAM** *(RTX 3060 12G / 4070 / RX 6700 XT)* | `11.0 Go` | `qwen3:8b` + `qwen2.5-coder:14b` (ou `qwen3:14b`) + `nomic-embed-text` | `2` modèles légers / `2` slots |
| **16 Go VRAM** *(RX 9070 XT / RTX 4080 / 5070 Ti)* | `15.0 Go` | `qwen3:8b`, `qwen3:14b`, `qwen2.5-coder:14b`, `deepseek-r1:14b`, `qwen3-coder:30b` (MoE), `nomic-embed-text` | `2` modèles / `2` slots (`30b` exclusif) |
| **24 Go+ VRAM** *(RTX 3090 / 4090 / 5090 / Mac 32 Go+)* | `22.5 Go` | Profil 16 Go + `qwen3-coder:30b` / `qwen3:32b` en confort | `2–3` modèles / `2–4` slots |

---

## 5. Feuille de route d'installation (15 min, coût quasi-nul en tokens)

1. **Copier ce dossier `guedjo/`** sur le PC de ton ami.
2. **Prérequis rapides (2 min)** : Python 3.11+ et (optionnel) Ollama installé (`ollama.com`).
3. **Récupérer 1 à 3 clés gratuites (3 min)** :
   - Groq (`console.groq.com` — 1 à 3 comptes = `GROQ_API_KEY`, `GROQ_API_KEY_2`, `GROQ_API_KEY_3`)
   - OpenRouter (`openrouter.ai` — modèles `:free`)
   - Gemini AI Studio (`aistudio.google.com`) ou Cerebras (`cloud.cerebras.ai`)
4. **Lancer le prompt forgé** ([02_PROMPT_INSTALLATION_AGENT_GROQ.md](./02_PROMPT_INSTALLATION_AGENT_GROQ.md)) dans son agent Groq (en remplissant simplement les 5 champs `[À COMPLÉTER : ...]`).
   - L'agent exécute `kit-portable/install_infra.py` (0-LLM), installe les 4 CLIs Rust (`rg`, `fd`, `ast-grep`, `rtk`), configure son MCP et lance les **44 tests unitaires** de vérification !
5. **Vérifier en 10 secondes** :
   - Lancer `launch-monitor.cmd` → ouvrir `http://127.0.0.1:18765`.
   - Lancer `local_hub_cli.py sobriety` → confirmer `0-LLM + Free LLMs + Local Ollama` opérationnels.
