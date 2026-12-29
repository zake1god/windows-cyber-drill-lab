#requires -Version 5.1
<#
.SYNOPSIS
Inspects local event channels and optionally emits an Application event marker.
.EXAMPLE
.\Test-LabTelemetry.ps1 -EmitMarker | ConvertTo-Json -Depth 6
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$EmitMarker)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force
Test-DrillTelemetry @PSBoundParameters
