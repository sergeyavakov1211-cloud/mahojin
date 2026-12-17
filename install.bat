@echo off
setlocal
cd /d "%~dp0"

echo === Mahojin: установка ===
echo.

set "PY="
where py >nul 2>&1 && set "PY=py -3"
if not defined PY where python >nul 2>&1 && set "PY=python"
if not defined PY (
  echo Python 3 не найден. Установите с https://www.python.org/downloads/
  echo При установке отметьте "Add Python to PATH".
  pause
  exit /b 1
)

echo Python: %PY%
%PY% --version
echo.

if not exist ".venv\Scripts\python.exe" (
  echo Создаю виртуальное окружение .venv ...
  %PY% -m venv .venv
  if errorlevel 1 (
    echo Не удалось создать venv.
    pause
    exit /b 1
  )
)

echo Устанавливаю зависимости ...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
  echo Ошибка установки пакетов.
  pause
  exit /b 1
)

if not exist "data\wallets.txt" (
  echo. > "data\wallets.txt"
  echo Создан пустой data\wallets.txt — добавьте кошельки.
)
if not exist "data\proxies.txt" (
  echo. > "data\proxies.txt"
  echo Создан пустой data\proxies.txt — добавьте прокси.
)

echo.
echo Готово. Запуск: start.bat
pause
