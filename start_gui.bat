@echo off
chcp 65001 >nul
cd /d "%~dp0"
title EGX.SU Pro Infrastructure Monitor & Crash Forensics
cls
python monitor_gui.py
pause
