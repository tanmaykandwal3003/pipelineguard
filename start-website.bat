@echo off
rem Double-click to start the PipelineGuard website, then keep this window open while presenting.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo Python environment not found. Run:  python -m venv .venv  and  .venv\Scripts\pip install -r requirements.txt
    pause
    exit /b 1
)
echo Starting PipelineGuard (loading the model takes about 20 seconds)...
start "" /b cmd /c "timeout /t 20 /nobreak >nul & start http://127.0.0.1:8077"
".venv\Scripts\python.exe" -X utf8 -m pipelineguard serve --port 8077
pause
