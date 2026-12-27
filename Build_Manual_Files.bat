@echo off
chcp 65001 >nul
cd /d "%~dp0"
python -I "standalone\standalone_cli.py" export-manual %*
pause
