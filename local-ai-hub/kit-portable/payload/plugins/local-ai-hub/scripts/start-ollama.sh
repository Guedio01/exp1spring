#!/usr/bin/env bash
set -euo pipefail
PRIMARY="{{MODELS_PRIMARY}}"
FALLBACK="{{MODELS_FALLBACK}}"
OLLAMA_EXE="{{OLLAMA_EXE}}"
if [[ ! -x "${OLLAMA_EXE}" ]]; then
  OLLAMA_EXE="$(command -v ollama || true)"
fi
if [[ -z "${OLLAMA_EXE}" ]]; then
  echo "Ollama introuvable. Installe-le depuis https://ollama.com puis relance." >&2
  exit 1
fi
if [[ ! -d "${PRIMARY}/manifests" && -d "${FALLBACK}/manifests" ]]; then
  export OLLAMA_MODELS="${FALLBACK}"
else
  export OLLAMA_MODELS="${PRIMARY}"
fi
export OLLAMA_FLASH_ATTENTION=1
export OLLAMA_KV_CACHE_TYPE=q8_0
export OLLAMA_MAX_LOADED_MODELS="{{MAX_LOADED}}"
export OLLAMA_NUM_PARALLEL="{{NUM_PARALLEL}}"
export OLLAMA_KEEP_ALIVE=2m
export OLLAMA_HOST=127.0.0.1:11434
exec "${OLLAMA_EXE}" serve
