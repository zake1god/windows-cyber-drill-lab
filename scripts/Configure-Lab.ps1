#requires -Version 5.1
<#
.SYNOPSIS
Audits, applies, or restores explicit Windows cyber drill settings.
.EXAMPLE
.\Configure-Lab.ps1 -Mode Audit
.EXAMPLE
.\Configure-Lab.ps1 -Mode Apply -Controls DefenderRealtime,Firewall -LabMachineName DRILL-WIN11 -SnapshotReference pre-drill -WhatIf
.EXAMPLE
.\Configure-Lab.ps1 -Mode Restore
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Audit', 'Apply', 'Restore')][string]$Mode = 'Audit',
    [ValidateSet('DefenderRealtime', 'Firewall', 'UacAdminPrompt')][string[]]$Controls,
    [ValidateSet('Domain', 'Private', 'Public')][string[]]$FirewallProfiles = @('Private'),
    [string]$LabMachineName,
    [string]$SnapshotReference
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Invoke-DrillConfiguration @PSBoundParameters
