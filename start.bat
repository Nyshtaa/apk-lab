@echo off
setlocal
chcp 65001 >nul
if not exist .venv (
    echo Спочатку запустіть setup.bat
    exit /b 1
)
call .venv\Scripts\activate.bat
echo Сервер: http://127.0.0.1:8000
start "" http://127.0.0.1:8000
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
