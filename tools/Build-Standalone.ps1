#requires -Version 5.1
[CmdletBinding()]
param([switch]$Check)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$core = Get-Content -LiteralPath (Join-Path $root 'src\WindowsCyberDrill.psm1') -Raw
$core = $core -replace '(?m)^#requires -Version 5\.1\r?\n', ''
$core = $core -replace '(?m)^Export-ModuleMember[^\r\n]*\r?\n?', ''
$console = Get-Content -LiteralPath (Join-Path $root 'src\LabConsole.ps1') -Raw
$appBrowser = Get-Content -LiteralPath (Join-Path $root 'src\AppBrowserControls.ps1') -Raw
$header = @'
#requires -Version 5.1
# Generated from the repository sources. This file runs independently.
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Menu', 'Status', 'AppBrowserStatus', 'Prepare', 'PrepareDefender', 'DisableDefender', 'DisableFirewall', 'DisableAppBrowser', 'Restore')]
    [string]$Action = 'Menu',
    [switch]$NoRun
)
'@
$entryPoint = @'
if (-not $NoRun) {
    switch ($Action) {
        'Menu' { Start-LabConsole }
        'Status' { Get-ConsoleStatus }
        'AppBrowserStatus' { Get-AppBrowserStatus }
        'Prepare' { Show-ConsolePreparation }
        default { Invoke-ConsoleAction -Action $Action }
    }
}
'@
$content = (($header, $core, $appBrowser, $console, $entryPoint) -join "`n`n") -replace "`r`n", "`n"
$content = $content.TrimEnd() + "`n"
$destination = Join-Path $root 'Windows-Cyber-Drill.ps1'
if ($Check) {
    $existing = (Get-Content -LiteralPath $destination -Raw) -replace "`r`n", "`n"
    if ($existing -cne $content) { throw 'The standalone file is stale. Run tools/Build-Standalone.ps1.' }
    Write-Output 'Standalone file matches its sources.'
} else {
    [IO.File]::WriteAllText($destination, $content, (New-Object Text.UTF8Encoding($false)))
}
