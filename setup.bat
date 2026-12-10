@echo off
setlocal
chcp 65001 >nul
echo === Налаштування apk-lab ===

where python >nul 2>nul
if errorlevel 1 (
    echo [ПОМИЛКА] Python не знайдено. Встановіть Python 3.11 або 3.12 з python.org і додайте його до PATH.
    exit /b 1
)

if not exist .venv (
    echo Створення основного віртуального середовища...
    python -m venv .venv || goto :fail
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip || goto :fail
pip install -r requirements.txt || goto :fail

if not exist tools\venvs mkdir tools\venvs

call :install_tool apkid apkid
call :install_tool quark quark-engine
call :install_tool semgrep semgrep

if not exist config.yaml (
    copy config.example.yaml config.yaml >nul
    echo Створено config.yaml з прикладу.
)
if not exist data mkdir data

echo.
echo === Готово ===
echo Далі:
echo   1. Встановіть jadx вручну: розпакуйте реліз у tools\jadx (див. README).
echo   2. Для MobSF: docker compose up -d mobsf, потім вставте API-ключ у config.yaml.
echo   3. Запустіть start.bat
exit /b 0

:install_tool
echo Встановлення %1 ...
python -m venv tools\venvs\%1 || exit /b 1
tools\venvs\%1\Scripts\python.exe -m pip install --upgrade pip
tools\venvs\%1\Scripts\python.exe -m pip install %2
if errorlevel 1 (
    echo [ПОПЕРЕДЖЕННЯ] Не вдалося встановити %1. Застосунок запуститься, але цей сканер буде позначено як недоступний.
)
exit /b 0

:fail
echo [ПОМИЛКА] Налаштування перервано.
exit /b 1
