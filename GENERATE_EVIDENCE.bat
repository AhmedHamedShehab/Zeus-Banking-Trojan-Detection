@echo off
cd /d "%~dp0"
if exist .venv\Scripts\python.exe (
 .venv\Scripts\python.exe scripts\generate_telemetry.py
 .venv\Scripts\python.exe app\detector.py
 .venv\Scripts\python.exe app\analyzer.py --input data\sample_artifact.txt
) else (
 python scripts\generate_telemetry.py
 python app\detector.py
 python app\analyzer.py --input data\sample_artifact.txt
)
echo Refresh http://127.0.0.1:8091
pause
