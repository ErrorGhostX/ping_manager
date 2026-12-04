@echo off
chcp 65001 >nul
cd /d "%~dp0"
title EGX.SU Live Traffic & Resource Monitor
cls
python live_traffic_monitor.py
pause
