@echo off
setlocal
cd /d "%~dp0"
if exist "%ProgramFiles%\OpenSSL-Win64\bin\openssl.exe" set "PATH=%ProgramFiles%\OpenSSL-Win64\bin;%PATH%"
".venv\Scripts\python.exe" "menu-imoetz.py"
pause
