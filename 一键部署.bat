@echo off
setlocal enabledelayedexpansion
title Shuaifu Lock Platform - One Click Deploy
color 0F

echo ============================================================
echo   Shuaifu Smart Lock Platform - One Click Deploy
echo ------------------------------------------------------------
echo   Steps done by this script:
echo     1) pack this folder into a temporary archive
echo     2) upload it to the Linux server (scp)
echo     3) run install.sh on the server (build + start + check)
echo.
echo   Requirement: Windows 10/11 with built-in ssh / scp / tar
echo   You will be asked for the SSH password TWO times.
echo     - first for scp (upload)
echo     - then for ssh  (install)
echo ============================================================
echo.

where tar >nul 2>nul || goto notool
where ssh >nul 2>nul || goto notool
where scp >nul 2>nul || goto notool

set "DEF_HOST=114.107.251.107"
set /p HOST=Server IP [%DEF_HOST%]: 
if "%HOST%"=="" set "HOST=%DEF_HOST%"

set /p RUSER=SSH user [root]: 
if "%RUSER%"=="" set "RUSER=root"

set /p SPORT=SSH port [22]: 
if "%SPORT%"=="" set "SPORT=22"

set "DEF_DIR=/root/shuaifu"
set /p RDIR=Remote install dir [%DEF_DIR%]: 
if "%RDIR%"=="" set "RDIR=%DEF_DIR%"

set /p NGINX=Start HTTPS gateway (nginx)? [Y/n]: 
set /p FACE=Use face algorithm container if image exists? [Y/n]: 

set "EXTRA="
if /i "%NGINX%"=="n" set "EXTRA=%EXTRA% --no-nginx"
if /i "%FACE%"=="n" set "EXTRA=%EXTRA% --no-face"

set "TMP_TGZ=%TEMP%\shuaifu_pkg.tgz"
cd /d "%~dp0"
if exist "%TMP_TGZ%" del /q "%TMP_TGZ%" >nul 2>nul

echo.
echo [1/3] packing "%CD%" ...
tar -czf "%TMP_TGZ%" .
if errorlevel 1 goto packfail
for %%A in ("%TMP_TGZ%") do echo       archive: %TMP_TGZ%  (%%~zA bytes)

echo.
echo [2/3] uploading to %RUSER%@%HOST% ...
scp -P %SPORT% -o StrictHostKeyChecking=no -o ConnectTimeout=20 "%TMP_TGZ%" "%RUSER%@%HOST%:/tmp/shuaifu_pkg.tgz"
if errorlevel 1 goto upfail

echo.
echo [3/3] installing on server (first build takes 2-5 minutes) ...
echo ------------------------------------------------------------
ssh -p %SPORT% -t -o StrictHostKeyChecking=no -o ConnectTimeout=20 "%RUSER%@%HOST%" "mkdir -p %RDIR% && tar -xzf /tmp/shuaifu_pkg.tgz -C %RDIR% && cd %RDIR% && bash install.sh %EXTRA%"
if errorlevel 1 goto runfail

del /q "%TMP_TGZ%" >nul 2>nul
echo.
echo ============================================================
echo   DONE. Open in browser:
echo     http://%HOST%:8900        (admin / admin123)
echo.
echo   Remember to allow TCP 9000 and TCP 8900 in the cloud
echo   security group, or devices cannot connect.
echo ============================================================
pause
exit /b 0

:notool
echo.
echo [ERROR] ssh / scp / tar not found.
echo         Install "OpenSSH Client" in Windows optional features.
echo         Settings - Apps - Optional features - Add - OpenSSH Client
pause
exit /b 1

:packfail
echo.
echo [ERROR] packing failed. Check disk space or antivirus lock.
pause
exit /b 1

:upfail
echo.
echo [ERROR] upload failed.
echo   - wrong IP / port / password ?
echo   - server unreachable ?  try: ssh %RUSER%@%HOST%
pause
exit /b 1

:runfail
echo.
echo [ERROR] install failed on server. See messages above.
echo   Useful commands on the server:
echo     cd %RDIR%
echo     bash install.sh status
echo     bash install.sh logs web
pause
exit /b 1
