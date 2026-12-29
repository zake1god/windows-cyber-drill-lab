#requires -Version 5.1
<#
.SYNOPSIS
Disables Defender real-time protection on Windows client, or removes its feature on Windows Server.
#>
[CmdletBinding(SupportsShouldProcess)]
param([ValidateNotNullOrEmpty()][string]$SnapshotReference = 'operator-managed-pre-drill-checkpoint')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Invoke-DrillDisableProfile -Profile Antivirus @PSBoundParameters
