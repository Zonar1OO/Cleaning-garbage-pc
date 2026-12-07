@echo off
cd /d "%~dp0"
where pyw >nul 2>&1
if %errorlevel% equ 0 (
    start "" pyw -3 "%~dp0cleaner.py"
) else (
    python "%~dp0cleaner.py"
    if errorlevel 1 pause
)
