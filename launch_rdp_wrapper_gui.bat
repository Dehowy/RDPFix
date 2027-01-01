@echo off
rem Copyright 2027 Dehowy
rem SPDX-License-Identifier: Apache-2.0
chcp 65001 >nul
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
set "TARGET_PY=%SCRIPT_DIR%rdp_wrapper_manager.py"

if not exist "%TARGET_PY%" (
    echo [ERROR] Cannot find "%TARGET_PY%".
    pause
    exit /b 1
)

set "PY_EXEC="

for /f "delims=" %%I in ('where pythonw 2^>nul') do (
    echo "%%I" | findstr /i "WindowsApps" >nul
    if errorlevel 1 (
        if not defined PY_EXEC set "PY_EXEC=%%I"
    )
)

if not defined PY_EXEC (
    for /f "delims=" %%I in ('where pyw 2^>nul') do (
        if not defined PY_EXEC set "PY_EXEC=%%I"
    )
)

if not defined PY_EXEC (
    for /f "delims=" %%I in ('where python 2^>nul') do (
        echo "%%I" | findstr /i "WindowsApps" >nul
        if errorlevel 1 (
            if not defined PY_EXEC set "PY_EXEC=%%I"
        )
    )
)

if not defined PY_EXEC (
    echo [ERROR] Python executable not found in PATH.
    pause
    exit /b 1
)

start "" /D "%SCRIPT_DIR%" "%PY_EXEC%" "%TARGET_PY%" %*
endlocal
exit /b 0
