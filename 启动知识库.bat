@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
title Power KB Launcher

rem ============================================================
rem  Power KB one-click launcher.
rem  ASCII-only on purpose: cmd.exe reads .bat in the system
rem  code page, so Chinese text inside a .bat can be garbled.
rem  All Chinese messages are printed by power_kb/launcher.py.
rem
rem  Dependencies are vendored in .\libs, so this folder is
rem  self-contained and does NOT rely on libs installed on the
rem  machine. Only a Python 3.9+ interpreter is required.
rem ============================================================

set "PYTHONUTF8=1"
set "PYTHONNOUSERSITE=1"
set "PYTHONPATH="
chcp 65001 >nul 2>&1

set "PYEXE="
set "PYARGS="

rem 0) portable runtime shipped inside this folder (optional)
if exist "%~dp0runtime\python.exe" set "PYEXE=%~dp0runtime\python.exe"

rem 1) explicit override: set POWER_KB_PYTHON to a full python.exe path
if not defined PYEXE if defined POWER_KB_PYTHON if exist "!POWER_KB_PYTHON!" set "PYEXE=!POWER_KB_PYTHON!"

rem 2) known-good local interpreter (fast path, keeps boot instant)
if not defined PYEXE if exist "C:\Python311\python.exe" set "PYEXE=C:\Python311\python.exe"

rem 3) standard py launcher
if not defined PYEXE (
    where py >nul 2>&1
    if not errorlevel 1 (
        set "PYEXE=py"
        set "PYARGS=-3"
    )
)

rem 4) python on PATH
if not defined PYEXE (
    where python >nul 2>&1
    if not errorlevel 1 set "PYEXE=python"
)

rem 5) other common install locations
if not defined PYEXE if exist "C:\Python313\python.exe" set "PYEXE=C:\Python313\python.exe"
if not defined PYEXE if exist "C:\Python314\python.exe" set "PYEXE=C:\Python314\python.exe"
if not defined PYEXE if exist "C:\Python312\python.exe" set "PYEXE=C:\Python312\python.exe"
if not defined PYEXE if exist "%LOCALAPPDATA%\Programs\Python\Python313\python.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
if not defined PYEXE if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"

if not defined PYEXE (
    echo [ERROR] Python not found.
    echo         Need Python 3.9+ : https://www.python.org/downloads/
    echo         Or drop a portable runtime into .\runtime\python.exe
    echo         then double-click this file again.
    pause
    exit /b 1
)

echo [INFO] Interpreter : !PYEXE! !PYARGS!
echo [INFO] Working dir : %CD%
echo [INFO] Local libs  : %CD%\libs

"!PYEXE!" !PYARGS! -c "import sys; sys.exit(0 if sys.version_info>=(3,9) else 1)" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python version too old, need 3.9 or newer.
    pause
    exit /b 1
)

"!PYEXE!" !PYARGS! -m power_kb.launcher %*
set "RC=!errorlevel!"
if not "!RC!"=="0" (
    echo.
    echo [ERROR] launcher exited with code !RC!
    echo         Run this file from the knowledge-base folder and check the log above.
    pause
    exit /b !RC!
)

exit /b 0
