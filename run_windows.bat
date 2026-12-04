@echo off
cd /d "%~dp0"
if not exist .venv (
  py -m venv .venv
)
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
if "%HE3AM_ADMIN_PASSWORD%"=="" (
  echo.
  echo Set HE3AM_ADMIN_PASSWORD and HE3AM_SECRET_KEY before first run.
  echo Example in PowerShell:
  echo $env:HE3AM_ADMIN_PASSWORD="a-long-unique-password"
  echo $env:HE3AM_SECRET_KEY="a-long-random-secret"
  echo $env:HE3AM_ALLOWED_DOMAINS="your-domain.com"
  echo.
  pause
  exit /b 1
)
python app.py
