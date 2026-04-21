@echo off
setlocal
rem ============================================================================
rem NetCredentials Studio launcher
rem Copyright (c) Ayman Elbanhawy / Softwaremile.com
rem Code updates by OpenAI Codex for repository modernization and documentation.
rem Repository: https://github.com/Ayman-Elbanhawy/NetCredentialsStudio
rem ============================================================================

cd /d "%~dp0"
set "APP_NAME=NetCredentials Studio"
set "APP_ROOT=%CD%"
for %%I in ("%APP_ROOT%") do set "APP_FOLDER=%%~nxI"

echo.
echo Launching %APP_NAME%
echo Application folder: %APP_ROOT%
echo Repository: https://github.com/Ayman-Elbanhawy/NetCredentialsStudio
echo.

rem Rebuild the environment if it was copied from a differently named folder.
if exist ".venv\Scripts\activate.bat" (
    findstr /I /C:"%APP_FOLDER%" ".venv\Scripts\activate.bat" >nul
    if errorlevel 1 (
        echo Existing virtual environment belongs to a different folder.
        echo Rebuilding it for %APP_NAME%...
        rmdir /s /q ".venv"
    )
)

rem Create the isolated runtime the first time the launcher is used.
if not exist ".venv\Scripts\python.exe" (
    echo Creating %APP_NAME% virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Failed to create Python virtual environment.
        pause
        exit /b 1
    )
)

call ".venv\Scripts\activate.bat"

rem Install dependencies and pre-compile the package once per environment.
if not exist ".venv\.studio-ready" (
    echo Installing %APP_NAME% dependencies...
    python -m pip install --index-url https://pypi.org/simple --upgrade pip setuptools wheel
    python -m pip install --index-url https://pypi.org/simple -r requirements-studio.txt
    python -m compileall netcredentials_studio
    echo ready > ".venv\.studio-ready"
)

echo.
echo Starting %APP_NAME% GUI...
".venv\Scripts\python.exe" -m netcredentials_studio

pause
