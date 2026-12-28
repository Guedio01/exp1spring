@echo off
setlocal
set "SCRIPT=%~dp0local_hub_monitor.py"
"{{PYTHON_EXE}}" -B "%SCRIPT%" --tui
