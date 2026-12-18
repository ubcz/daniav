@echo off
setlocal EnableExtensions
chcp 65001 >nul
title DaniAV - build .exe

cd /d "%~dp0"

set "PYTHON_CMD="
where py >nul 2>&1
if %errorlevel%==0 set "PYTHON_CMD=py"
if not defined PYTHON_CMD (
    where python >nul 2>&1
    if %errorlevel%==0 set "PYTHON_CMD=python"
)
if not defined PYTHON_CMD (
    echo Python was not found.
    echo Install Python 3.9 or newer from python.org and tick "Add python.exe to PATH".
    echo.
    pause
    exit /b 1
)

echo Creating build environment in .buildvenv ...
%PYTHON_CMD% -m venv .buildvenv
if %errorlevel% neq 0 (
    echo Could not create the virtual environment.
    pause
    exit /b 1
)
call ".buildvenv\Scripts\activate.bat"

echo Installing requirements ...
python -m pip install --disable-pip-version-check --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-build.txt
if %errorlevel% neq 0 (
    echo.
    echo Requirements could not be installed. Check your internet connection.
    pause
    exit /b 1
)

echo.
echo Building dist\DaniAV.exe (this takes a minute or two) ...
pyinstaller --noconfirm --clean --onefile --console --name DaniAV ^
    --hidden-import psutil --collect-submodules psutil ^
    --hidden-import pypresence --collect-submodules pypresence ^
    DaniAV_V1.py

if exist "dist\DaniAV.exe" (
    echo.
    echo ================================================================
    echo  Build succeeded: dist\DaniAV.exe
    echo  Copy DaniAV.exe anywhere and run it directly - no Python needed.
    echo ================================================================
) else (
    echo.
    echo Build failed. Scroll up for the PyInstaller error.
)
pause
