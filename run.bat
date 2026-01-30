@echo off
title TextShare v5.0 Ultimate

cd /d %~dp0

echo.
echo ========================================
echo       TextShare v5.0 Ultimate
echo ========================================
echo.

if not exist "php\php.exe" (
    rem Try system PHP if local php/php.exe not found
    php -v >nul 2>&1
    if %errorlevel% neq 0 (
        echo ERROR: PHP not found!
        echo.
        echo Please ensure PHP is installed and in your PATH,
        echo or place php.exe in a "php" subdirectory.
        echo.
        pause
        exit
    )
    set PHP_CMD=php
) else (
    set PHP_CMD=php\php.exe
)

set RESTART_COUNT=0
set MAX_RESTARTS=10

:START_SERVER
echo [1/3] Cleaning up old PHP processes on port 8080...
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8080" ^| findstr "LISTENING"') do (
    taskkill /F /PID %%a >nul 2>&1
)
timeout /t 1 /nobreak >nul

echo [2/3] Starting server (Restart #%RESTART_COUNT%)...
echo URL: http://127.0.0.1:8080
echo.
echo Press Ctrl+C to stop
echo.
echo ========================================
echo.

if %RESTART_COUNT%==0 (
    start http://127.0.0.1:8080
)

%PHP_CMD% -S 127.0.0.1:8080 index.php

echo.
echo [!] Server stopped unexpectedly!
set /a RESTART_COUNT+=1

if %RESTART_COUNT% geq %MAX_RESTARTS% (
    echo [!] Maximum restarts reached (%MAX_RESTARTS%). Stopping.
    pause
    exit
)

echo [!] Waiting 3 seconds before restart...
timeout /t 3 /nobreak >nul
echo.
echo Restarting...
goto START_SERVER