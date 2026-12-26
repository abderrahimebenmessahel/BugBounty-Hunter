@echo off
REM =====================================================================
REM  BugBounty-Hunter operator GUI launcher (Windows command prompt).
REM
REM  A thin delegator, NOT a second server: it runs the application's own
REM  entry point (python -m bugbounty gui) from the repository root, with
REM  every argument passed through untouched.  The repository is not an
REM  installed distribution, so there is no `bbh` console script here, and
REM  `python -m bugbounty` only resolves from the repository root; this
REM  launcher fixes both without adding an implementation of its own.
REM
REM  Usage:  gui.cmd [--port 8080] [--no-browser] [--data-dir PATH]
REM  Stop:   Ctrl+C, or close this window.
REM =====================================================================
setlocal
cd /d "%~dp0"
echo project root : %CD%

set "PYTHON=python"
if exist ".venv\Scripts\python.exe" (
    set "PYTHON=.venv\Scripts\python.exe"
    echo interpreter : %PYTHON% (project virtualenv)
) else (
    echo interpreter : python (PATH)
)

%PYTHON% -c "import bugbounty" >nul 2>&1
if errorlevel 1 (
    echo.
    echo ERROR: this interpreter cannot import the BugBounty-Hunter package.
    echo   The supported entry point is: python -m bugbounty gui
    echo   Run this launcher from the repository root, or create .venv\ with an
    echo   interpreter that can see the repository.
    exit /b 3
)

REM --- the port: a conflict is a diagnostic, not a stack trace -------------
set "PORT=7431"
:parseargs
if "%~1"=="--port" (
    set "PORT=%~2"
    shift
    shift
    goto parseargs
)
if "%~1"=="" goto argsdone
shift
goto parseargs
:argsdone
%PYTHON% tools/check_gui_port.py --port %PORT% >nul 2>&1
if errorlevel 1 (
    echo.
    echo ERROR: the GUI cannot listen on port %PORT%.
    echo   Stop whatever holds it, or launch on another port:  gui.cmd --port 8080
    exit /b 4
)

echo data dir     : data
echo GUI URL      : http://127.0.0.1:7431/  ^(override with --port^)
echo studio route : http://127.0.0.1:7431/#/studio  ^(Operations -^> Campaign Studio^)
echo.

%PYTHON% -m bugbounty gui %*
exit /b %ERRORLEVEL%
