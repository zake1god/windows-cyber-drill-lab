#requires -Version 5.1
<#
.SYNOPSIS
Removes the Windows Server Defender Antivirus feature for a persistent lab checkpoint.
#>
[CmdletBinding(SupportsShouldProcess)]
param([ValidateNotNullOrEmpty()][string]$SnapshotReference = 'operator-managed-pre-drill-checkpoint')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Invoke-DrillDisableProfile -Profile Antivirus @PSBoundParameters
