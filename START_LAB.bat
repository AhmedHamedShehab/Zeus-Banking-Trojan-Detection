@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (echo Install Python 3.10+ first. & pause & exit /b 1)
if not exist .venv python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install -r requirements.txt
start "Zeus Detection Lab" cmd /k "cd /d %~dp0 && .venv\Scripts\python.exe app\server.py"
timeout /t 3 >nul
start http://127.0.0.1:8091
echo Run GENERATE_EVIDENCE.bat to populate sample events.
pause
