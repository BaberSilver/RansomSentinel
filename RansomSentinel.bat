@echo off
rem Double-click to start RansomSentinel. It asks for Administrator rights, then opens the page.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
if exist venv\Scripts\python.exe (set PYEXE=venv\Scripts\python.exe) else (set PYEXE=python)
%PYEXE% console\server.py
pause
