#requires -Version 5.1
<#
.SYNOPSIS
Prepares the current PowerShell session and reviewed repository files for lab scripts.
.DESCRIPTION
When script loading is blocked, start Prepare-Lab.cmd instead. The launcher
opens a prepared child session so the process-scoped policy remains effective.
.EXAMPLE
.\Prepare-Lab.cmd
.EXAMPLE
.\Prepare-Lab.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell 5.1. Prepare-Lab.cmd selects it automatically on 64-bit Windows.'
}
$repositoryRoot = Split-Path -Parent $PSScriptRoot
$scriptsDirectory = Join-Path $repositoryRoot 'scripts'
$sourceDirectory = Join-Path $repositoryRoot 'src'
foreach ($relativePath in @('scripts\Disable-All.ps1', 'scripts\Disable-Firewall.ps1',
    'scripts\Disable-Antivirus.ps1', 'src\WindowsCyberDrill.psm1')) {
    if (-not (Test-Path -LiteralPath (Join-Path $repositoryRoot $relativePath) -PathType Leaf)) {
        throw 'The repository layout is incomplete. Extract the entire ZIP before running Prepare-Lab.cmd.'
    }
}

$governingPolicy = 'Undefined'
foreach ($scope in @('MachinePolicy', 'UserPolicy')) {
    $policy = [string](Get-ExecutionPolicy -Scope $scope)
    if ($policy -ne 'Undefined') {
        $governingPolicy = $policy
        if ($policy -in @('Restricted', 'AllSigned')) {
            throw "$scope enforces $policy. The lab administrator must adjust the governing policy or supply signed scripts."
        }
        break
    }
}
if (-not $PSCmdlet.ShouldProcess($repositoryRoot, 'Prepare this session and unblock the repository PowerShell files')) { return }

if ($governingPolicy -eq 'Undefined') {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop
}
$effectivePolicy = [string](Get-ExecutionPolicy)
if ($effectivePolicy -notin @('RemoteSigned', 'Unrestricted', 'Bypass')) {
    throw "Script execution is still blocked by $effectivePolicy. Inspect Get-ExecutionPolicy -List."
}

$files = @(Get-ChildItem -LiteralPath $scriptsDirectory, $sourceDirectory -File -ErrorAction Stop |
    Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' })
foreach ($file in $files) {
    Unblock-File -LiteralPath $file.FullName -ErrorAction Stop
}
Set-Location -LiteralPath $repositoryRoot

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$platform = 'Unknown'
$tamperProtection = 'Unknown'
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $platform = if ($os.ProductType -eq 1) { 'Client' } else { 'Server' }
    $defender = Get-MpComputerStatus -ErrorAction Stop
    $tamperProtection = if ($defender.IsTamperProtected) { 'Enabled' } else { 'Disabled' }
} catch {
    Write-Warning "Defender readiness could not be read: $($_.Exception.Message)"
}
Write-Host 'Script execution is ready in this PowerShell session.' -ForegroundColor Green
Write-Host "Repository: $repositoryRoot"
if (-not $isAdministrator) {
    Write-Warning 'This session is not elevated. For configuration changes, open PowerShell as Administrator and run Prepare-Lab.cmd there.'
}
if ($platform -eq 'Client') {
    Write-Warning 'Client All/Antivirus profiles change real-time protection only. Full persistent antivirus removal is not available in this mode.'
}
if ($tamperProtection -eq 'Enabled') {
    Write-Warning 'Tamper Protection is enabled. Defender changes will stop until this lab prerequisite is resolved.'
    Write-Host 'For an unmanaged disposable lab VM: Windows Security > Virus & threat protection > Manage settings > Tamper Protection > Off.'
    Write-Host 'For a managed device, use the approved management policy or troubleshooting window. Then run preparation again.'
}
Write-Host 'Choose one profile:'
Write-Host '  .\scripts\Disable-All.ps1        (platform-specific Defender mode)'
Write-Host '  .\scripts\Disable-Firewall.ps1   (Windows client or Server)'
Write-Host '  .\scripts\Disable-Antivirus.ps1  (client real-time / Server feature removal)'
Write-Host 'After a reboot or a new terminal, run Prepare-Lab.cmd again.'
[pscustomobject]@{
    RepositoryRoot = $repositoryRoot
    ExecutionPolicy = $effectivePolicy
    FilesPrepared = $files.Count
    IsAdministrator = $isAdministrator
    Platform = $platform
    TamperProtection = $tamperProtection
}
