@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "WCD_CONSOLE_SCRIPT=%~dp0Windows-Cyber-Drill.ps1"
set "WCD_CONSOLE_ACTION=Menu"
if /i "%~1"=="--status" set "WCD_CONSOLE_ACTION=Status"
set "WCD_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "WCD_POWERSHELL=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%WCD_CONSOLE_SCRIPT%" (
    echo Windows-Cyber-Drill.ps1 must be beside this launcher.
    exit /b 1
)
"%WCD_POWERSHELL%" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -Command "try { $ErrorActionPreference = 'Stop'; if ((Get-ExecutionPolicy) -in @('Restricted', 'AllSigned')) { throw 'The governing policy blocks unsigned scripts. Use an approved lab policy or signed distribution.' }; Unblock-File -LiteralPath $env:WCD_CONSOLE_SCRIPT -ErrorAction Stop; & $env:WCD_CONSOLE_SCRIPT -Action $env:WCD_CONSOLE_ACTION } catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }"
exit /b %ERRORLEVEL%
