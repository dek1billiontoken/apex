@echo off
rem Switch the console to UTF-8; otherwise the text in this file is garbled in a GBK terminal.
chcp 65001 >nul 2>&1
rem APEX / ARTEX supervisor start script (Windows)
rem
rem Usage:
rem   start.bat                  run in the foreground (Ctrl-C to stop)
rem   start.bat -addr :9000      extra arguments are passed through to apex as-is
rem
rem   0      user stopped normally -> exit the loop
rem   other  crash                 -> rerun after backoff (1->2->4... up to 60 seconds)

setlocal enabledelayedexpansion
cd /d "%~dp0"

if exist "apex.exe" (
	set "BIN=apex.exe"
) else if exist "artex.exe" (
	set "BIN=artex.exe"
) else (
	echo [apex] executable apex.exe or artex.exe not found 1>&2
	exit /b 1
)

set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [apex] exited normally
	exit /b 0
)

echo [apex] abnormal exit ^(code=!code!^), restarting in !delay!s 1>&2
rem timeout fails in a redirected console, so fall back to ping (delaying N seconds needs N+1 pings).
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
