#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_EXE="{{PYTHON_EXE}}"
if [[ ! -x "${PYTHON_EXE}" ]]; then
  PYTHON_EXE="$(command -v python3 || command -v python)"
fi
exec "${PYTHON_EXE}" -B "${SCRIPT_DIR}/local_hub_monitor.py" --tui "$@"
