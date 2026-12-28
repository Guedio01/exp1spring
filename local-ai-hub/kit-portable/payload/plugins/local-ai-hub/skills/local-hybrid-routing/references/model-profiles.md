# Profils Matériels & Tuning GPU Local (v1.4)

## Stockage hybride NVMe `C:` → Secours SSD `E:` & Variables d'exécution

- **Stockage prioritaire (`ModelsStorageResolver`)** : `OLLAMA_MODELS=C:\OllamaModels` (miroir NVMe rapide `47.79 Go`, 6 manifests vérifiés). En cas de suppression pour libérer de l'espace (`local_hub_cli.py clean-mirror`), bascule automatique sur `E:\OllamaModels` (SSD secours) ; si aucun des deux n'est disponible, alerte explicite `[SSD E: NON DÉTECTÉ]`.
- `OLLAMA_VULKAN=1` : backend Vulkan natif AMD/NVIDIA GPU sous Windows.
- `OLLAMA_FLASH_ATTENTION=1` : accélère le pré-remplissage et réduit l'empreinte KV cache.
- `OLLAMA_KV_CACHE_TYPE=q8_0` : quantifie le cache KV en 8 bits (~50 % de VRAM en moins sur 32K).
- `OLLAMA_MAX_LOADED_MODELS=2` & `OLLAMA_NUM_PARALLEL=2` : parallélisme strictement borné par `VRAMBudgetScheduler` (`policy: strict_100pct_gpu`, plafond `15.0 Go` VRAM, 0 spill RAM / 0 OOM, exclusivité 1 slot pour `qwen3-coder:30b`).
- `OLLAMA_KEEP_ALIVE=2m` : décharge rapidement la VRAM en 2 min si le serveur reste ouvert.
- `OLLAMA_HOST=127.0.0.1:11434` : écoute strictement en boucle locale.
- **Cycle de vie automatique (`config/models.json -> lifecycle`)** : `auto_start=true`, `auto_shutdown_idle_sec=180` (fermeture complète d'`ollama.exe` / `llama-server.exe` après 3 min d'inactivité), et extinction instantanée via `local_shutdown` (avec garde anti-coupure d'appel actif) ou `scripts/stop-ollama.cmd`. Ollama est retiré du démarrage Windows.

## Ajout, Miroir ou Remplacement d'un Modèle

1. Télécharger le nouveau modèle puis synchroniser le miroir NVMe (`E:\ -> C:\`) :
   ```powershell
   ollama pull <nom:tag>
   python %USERPROFILE%\.gemini\config\plugins\local-ai-hub\scripts\local_hub_cli.py mirror
   ```
2. Éditer `%USERPROFILE%\.gemini\config\plugins\local-ai-hub\config\models.json` et mettre à jour `"model"` et `"concurrency.model_vram_gb"`.
3. Aucun redémarrage d'Antigravity nécessaire : `mcp_local_router.py` recharge `config/models.json` automatiquement dès que sa date de modification change.
