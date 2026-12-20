@echo off
rem Yuba — double-click launcher for Windows.
rem Starts the Yuba web page on this computer only (127.0.0.1).
rem Uses the project virtual environment when it exists, else Python.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m aegis.cli serve
) else (
    python -m aegis.cli serve
)
echo.
echo Yuba has stopped. Press any key to close this window.
pause >nul
