@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Keep paths in an environment variable instead of embedding them in PowerShell code.
set "WCD_PREPARE_SCRIPT=%~dp0Prepare-Lab.ps1"
set "WCD_POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "WCD_POWERSHELL=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
set "WCD_KEEP_OPEN=-NoExit"
rem Diagnostic mode prepares files and exits; it does not leave a usable prepared session.
if /i "%~1"=="--check" set "WCD_KEEP_OPEN="
if not exist "%WCD_PREPARE_SCRIPT%" (
    echo Prepare-Lab.ps1 is missing. Extract the entire repository ZIP first.
    exit /b 1
)
"%WCD_POWERSHELL%" -NoLogo -NoProfile %WCD_KEEP_OPEN% -ExecutionPolicy RemoteSigned -Command "try { $ErrorActionPreference = 'Stop'; if ((Get-ExecutionPolicy) -in @('Restricted', 'AllSigned')) { throw 'Group Policy requires blocked or signed scripts. Ask the lab administrator to configure the governing policy or provide signed scripts.' }; Unblock-File -LiteralPath $env:WCD_PREPARE_SCRIPT -ErrorAction Stop; & $env:WCD_PREPARE_SCRIPT } catch { Write-Host ('Preparation failed: ' + $_.Exception.Message) -ForegroundColor Red; exit 1 }"
exit /b %ERRORLEVEL%
