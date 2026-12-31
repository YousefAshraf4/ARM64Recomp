@echo off
rem Windows launcher for ARM64Recomp. Usage: arm64recomp.cmd <command> [options]
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m arm64recomp %*
) else (
  python -m arm64recomp %*
)
exit /b %errorlevel%
