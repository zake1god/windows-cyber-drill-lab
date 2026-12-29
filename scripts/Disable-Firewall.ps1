#requires -Version 5.1
<#
.SYNOPSIS
Disables the Domain, Private, and Public firewall profiles on the local lab VM.
#>
[CmdletBinding(SupportsShouldProcess)]
param([ValidateNotNullOrEmpty()][string]$SnapshotReference = 'operator-managed-pre-drill-checkpoint')
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Invoke-DrillDisableProfile -Profile Firewall @PSBoundParameters
