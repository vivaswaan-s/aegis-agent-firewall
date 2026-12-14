@echo off
rem Aegis launcher for Windows.
rem   run.bat            set up (first time only) and open the dashboard
rem   run.bat demo       any other words are passed to aegis, e.g. "run.bat demo --all"
setlocal
cd /d "%~dp0"

rem ---- find Python 3.10 or newer
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if %errorlevel%==0 (set "PY=python" & goto :have_python)
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if %errorlevel%==0 (set "PY=py -3" & goto :have_python)
echo.
echo   Python 3.10 or newer was not found.
echo   1. Download it from https://www.python.org/downloads/
echo   2. In the installer, tick "Add python.exe to PATH", then click Install Now.
echo   3. Close this window, open a new one and run this again.
echo.
pause
exit /b 1

:have_python
rem ---- first run: create a private environment and install Aegis into it
if exist ".venv\.aegis-installed" goto :ready
echo Setting up Aegis for the first time. This takes about a minute...
if not exist ".venv\Scripts\python.exe" %PY% -m venv .venv
if errorlevel 1 goto :fail
".venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -e .
if errorlevel 1 goto :fail
echo ok> ".venv\.aegis-installed"
echo Setup finished.

:ready
set PYTHONUTF8=1
if not "%~1"=="" (
  ".venv\Scripts\python.exe" -m aegis %*
  goto :end
)
echo.
echo   Aegis is starting. Your browser will open http://127.0.0.1:8000
echo   Keep this window open while you use it. Close it to stop Aegis.
echo.
start "" cmd /c "timeout /t 4 /nobreak >nul & start http://127.0.0.1:8000"
".venv\Scripts\python.exe" -m aegis serve
goto :end

:fail
echo.
echo   Setup failed. Read the error above, or open an issue on GitHub with it.
echo   To start the setup again from scratch, delete the .venv folder and run this again.
pause
exit /b 1

:end
endlocal
