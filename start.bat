@echo off
title ThreatScope Launcher
cd /d "%~dp0"

echo Starting ThreatScope Backend (FastAPI)...
start "ThreatScope Backend" cmd /k "cd /d "%~dp0backend" && .venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000"

echo Starting ThreatScope Frontend (React + Vite)...
start "ThreatScope Frontend" cmd /k "cd /d "%~dp0frontend" && npm.cmd run dev -- --host 127.0.0.1 --port 5173"

timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:5173/"

echo.
echo ThreatScope is running!
echo Frontend: http://127.0.0.1:5173/
echo Backend API Docs: http://127.0.0.1:8000/docs
