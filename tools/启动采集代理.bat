@echo off
chcp 65001 >nul
title Shuaifu Lock - Collect Agent
echo ============================================================
echo   Shuaifu Smart Lock - Collect Agent  (MR210 + FMPlugin)
echo ============================================================
echo.
echo   This window bridges your local card reader / fingerprint
echo   sensor to the platform, so the web page can read them
echo   even when opened from http://IP:8900 or https://domain.
echo.
echo   Usage:
echo     1. Make sure MR210 reader and FMPlugin service are running
echo     2. Keep this window open
echo     3. Go back to browser, click Read Card / Start Capture
echo.
echo   Auto-restart is ON: if the agent drops it comes back itself.
echo   Close this window or press Ctrl+C to stop completely.
echo ============================================================
echo.

cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 goto nopython

python -c "import websockets" >nul 2>nul
if errorlevel 1 python -m pip install -q websockets

:loop
echo.
echo [%TIME%] starting collect agent ...
python collect_agent.py --server http://114.107.251.107:8900 --token Shuaifu@Collect2026
if errorlevel 2 goto already
echo.
echo [%TIME%] agent exited, restart in 3 seconds (Ctrl+C to stop) ...
timeout /t 3 /nobreak >nul
goto loop

:already
echo.
echo [INFO] Another collect agent is already running on this PC.
echo        This window is NOT needed - close it.
echo        The running agent keeps working, do not worry.
echo.
pause
exit /b 0

:nopython
echo [ERROR] python not found in PATH.
echo Install Python 3 first and check "Add Python to PATH".
pause
exit /b 1
