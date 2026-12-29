#requires -Version 5.1
<#
.SYNOPSIS
Verifies the selected snapshot profile, including post-reboot antivirus removal.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Test-DrillCheckpoint
