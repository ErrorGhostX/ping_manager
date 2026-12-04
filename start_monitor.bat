@echo off
chcp 65001 >nul
cd /d "%~dp0"
python overnight_monitor.py
if errorlevel 1 (
    echo.
    echo ========================================================
    echo  Python script exited with error code %errorlevel%
    echo ========================================================
    pause
)
