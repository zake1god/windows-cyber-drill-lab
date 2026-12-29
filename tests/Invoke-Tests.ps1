#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Import-Module Pester -RequiredVersion 5.7.1 -Force
$config = New-PesterConfiguration
$config.Run.Path = Join-Path $PSScriptRoot 'WindowsCyberDrill.Tests.ps1'
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Detailed'
$result = Invoke-Pester -Configuration $config
if ($result.FailedCount -gt 0 -or $result.TotalCount -eq 0) { exit 1 }
