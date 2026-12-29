#requires -Version 5.1
<#
.SYNOPSIS
Disables all firewall profiles and administrator UAC consent prompts.
Windows client uses Defender real-time-only changes; Windows Server removes its antivirus feature.
#>
[CmdletBinding(SupportsShouldProcess)]
param([ValidateNotNullOrEmpty()][string]$SnapshotReference = 'operator-managed-pre-drill-checkpoint')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Invoke-DrillDisableProfile -Profile All @PSBoundParameters
