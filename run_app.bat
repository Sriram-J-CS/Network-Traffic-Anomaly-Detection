@echo off
setlocal enabledelayedexpansion
title NetSentinel AI Launcher

:: Change directory to script folder
cd /d "%~dp0"

echo ========================================================
echo        NetSentinel AI - Real-Time Anomaly Detector
echo ========================================================
echo.
echo Current Directory: %CD%
echo.

:: Check python availability
where python >nul 2>nul
if %errorlevel% neq 0 (
    where py >nul 2>nul
    if %errorlevel% neq 0 (
        echo [ERROR] Python is not found in your PATH!
        echo Please install Python 3.9+ from https://www.python.org/
        echo Make sure to check "Add Python to PATH" during installation.
        echo.
        pause
        exit /b 1
    ) else (
        set PYTHON_CMD=py -3
    )
) else (
    set PYTHON_CMD=python
)

echo Using Python launcher command: !PYTHON_CMD!
echo.
echo Running diagnostic check & installing dependencies if needed...
!PYTHON_CMD! check_env.py

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Application failed to launch.
    echo See error details above.
    echo.
    pause
)
