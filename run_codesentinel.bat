@echo off
cd /d "%~dp0"
echo ========================================
echo       CodeSentinel - Local Launcher
echo ========================================
where py >nul 2>nul
if %errorlevel%==0 (set PY=py) else (set PY=python)
if not exist .venv (
  echo Creating virtual environment...
  %PY% -m venv .venv
)
call .venv\Scripts\activate.bat
echo Installing CodeSentinel dependencies...
python -m pip install --upgrade pip
python -m pip install -r requirements-codesentinel.txt
if not defined CODESENTINEL_SECRET (
  for /f %%i in ('python -c "import secrets; print(secrets.token_urlsafe(48))"') do set CODESENTINEL_SECRET=%%i
)
echo Starting CodeSentinel at http://127.0.0.1:8000
echo Press CTRL+C to stop.
python -m uvicorn codesentinel.app:app --host 127.0.0.1 --port 8000
pause
