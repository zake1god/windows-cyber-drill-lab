#requires -Version 5.1
<#
.SYNOPSIS
Removes Windows Server Defender Antivirus, disables all firewall profiles,
and disables administrator UAC consent prompts for a lab checkpoint.
#>
[CmdletBinding(SupportsShouldProcess)]
param([ValidateNotNullOrEmpty()][string]$SnapshotReference = 'operator-managed-pre-drill-checkpoint')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Invoke-DrillDisableProfile -Profile All @PSBoundParameters
