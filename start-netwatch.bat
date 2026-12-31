@echo off
cd /d "%~dp0"
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo Python is not installed.
    echo Get it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
    pause
    exit /b 1
)

python -c "import scapy" >nul 2>nul
if errorlevel 1 (
    echo Installing the one program netwatch needs...
    python -m pip install -r requirements.txt
)

net session >nul 2>nul
if errorlevel 1 (
    echo Asking for administrator rights...
    powershell -NoProfile -Command "Start-Process python -ArgumentList 'netwatch.py' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b 0
)

python netwatch.py %*
pause
