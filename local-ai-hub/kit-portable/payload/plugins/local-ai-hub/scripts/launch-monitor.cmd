@echo off
setlocal
set "SCRIPT=%~dp0local_hub_monitor.py"
start "" "http://127.0.0.1:18765"
"{{PYTHON_EXE}}" -B "%SCRIPT%" --host 127.0.0.1 --port 18765
