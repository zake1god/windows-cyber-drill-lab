#requires -Version 5.1
# Generated from the repository sources. This file runs independently.
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Menu', 'Status', 'Prepare', 'PrepareDefender', 'DisableDefender', 'DisableFirewall', 'Restore')]
    [string]$Action = 'Menu',
    [switch]$NoRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:UacPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$script:EventSource = 'WindowsCyberDrill'

function Assert-DrillAdministrator {
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell 5.1.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open Windows PowerShell with Run as administrator.'
    }
}

function Get-DrillMachineId {
    (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
}

function Get-DrillStateDirectory {
    Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'WindowsCyberDrill'
}

function Initialize-DrillStateDirectory {
    $path = Get-DrillStateDirectory
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The state directory must be a regular local directory.'
        }
        $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin @('S-1-5-18', 'S-1-5-32-544')) {
            throw 'The existing state directory is not owned by SYSTEM or Administrators. Inspect it manually.'
        }
        if (@(Get-ChildItem -LiteralPath $path -Force | Where-Object {
            $_.Attributes -band [IO.FileAttributes]::ReparsePoint
        }).Count) { throw 'Reparse points are not allowed in the state directory.' }
    } else {
        New-Item -ItemType Directory -Path $path | Out-Null
    }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $acl.SetOwner($admins)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl
    $path
}

function Read-DrillControl {
    param([string]$Kind, [string]$Name)
    switch ($Kind) {
        'DefenderRealtime' {
            $preference = Get-MpPreference
            $status = Get-MpComputerStatus
            return [pscustomobject]@{
                Disabled = [bool]$preference.DisableRealtimeMonitoring
                EffectiveEnabled = [bool]$status.RealTimeProtectionEnabled
            }
        }
        'Firewall' {
            $local = Get-NetFirewallProfile -Name $Name -PolicyStore PersistentStore
            $effective = Get-NetFirewallProfile -Name $Name -PolicyStore ActiveStore
            return [pscustomobject]@{ Enabled = [string]$local.Enabled; EffectiveEnabled = [string]$effective.Enabled }
        }
        'UacAdminPrompt' {
            $key = Get-Item -LiteralPath $script:UacPath
            $exists = $key.GetValueNames() -contains 'ConsentPromptBehaviorAdmin'
            if ($exists -and $key.GetValueKind('ConsentPromptBehaviorAdmin').ToString() -ne 'DWord') {
                throw 'Unexpected UAC registry value type; refusing to overwrite it.'
            }
            return [pscustomobject]@{
                Exists = $exists
                Value = $(if ($exists) { [int]$key.GetValue('ConsentPromptBehaviorAdmin') } else { $null })
            }
        }
        default { throw "Unknown control: $Kind" }
    }
}

function Set-DrillControl {
    param($Entry, $Value)
    switch ($Entry.Kind) {
        'DefenderRealtime' { Set-MpPreference -DisableRealtimeMonitoring $Value.Disabled -ErrorAction Stop }
        'Firewall' { Set-NetFirewallProfile -Name $Entry.Name -PolicyStore PersistentStore -Enabled $Value.Enabled -ErrorAction Stop }
        'UacAdminPrompt' {
            if ($Value.Exists) {
                New-ItemProperty -LiteralPath $script:UacPath -Name ConsentPromptBehaviorAdmin -PropertyType DWord -Value $Value.Value -Force | Out-Null
            } elseif ((Read-DrillControl -Kind UacAdminPrompt).Exists) {
                Remove-ItemProperty -LiteralPath $script:UacPath -Name ConsentPromptBehaviorAdmin
            }
        }
        default { throw "Unknown control: $($Entry.Kind)" }
    }
}

function Test-DrillControlValue {
    param($Entry, $Expected)
    $actual = Read-DrillControl -Kind $Entry.Kind -Name $Entry.Name
    switch ($Entry.Kind) {
        'DefenderRealtime' { return ($actual.Disabled -eq $Expected.Disabled -and $actual.EffectiveEnabled -eq $Expected.EffectiveEnabled) }
        'Firewall' { return ($actual.Enabled -eq $Expected.Enabled -and $actual.EffectiveEnabled -eq $Expected.EffectiveEnabled) }
        'UacAdminPrompt' { return ($actual.Exists -eq $Expected.Exists -and $actual.Value -eq $Expected.Value) }
    }
    return $false
}

function Wait-DrillControlValue {
    param($Entry, $Expected)
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        if (Test-DrillControlValue -Entry $Entry -Expected $Expected) { return }
        if ($attempt -lt 5) { Start-Sleep -Seconds 1 }
    }
    throw "Verification failed for $($Entry.Kind)/$($Entry.Name). Policy or protection may override the change."
}

function New-DrillPlan {
    param([string[]]$Controls, [string[]]$FirewallProfiles)
    foreach ($control in ($Controls | Select-Object -Unique)) {
        $names = @('Local')
        if ($control -eq 'Firewall') { $names = @($FirewallProfiles | Select-Object -Unique) }
        foreach ($name in $names) {
            $target = switch ($control) {
                'DefenderRealtime' { [pscustomobject]@{ Disabled = $true; EffectiveEnabled = $false } }
                'Firewall' { [pscustomobject]@{ Enabled = 'False'; EffectiveEnabled = 'False' } }
                'UacAdminPrompt' { [pscustomobject]@{ Exists = $true; Value = 0 } }
            }
            [pscustomobject]@{ Kind = $control; Name = $name; Before = (Read-DrillControl -Kind $control -Name $name); Target = $target }
        }
    }
}

function Assert-DrillPreflight {
    param([string[]]$Controls)
    if ($Controls -contains 'DefenderRealtime') {
        $status = Get-MpComputerStatus
        if ($status.IsTamperProtected) {
            throw 'Tamper Protection is enabled. Use the authorized lab management policy or supported troubleshooting mode, then retry.'
        }
        if (-not $status.AMServiceEnabled -or $status.AMRunningMode -ne 'Normal') {
            throw 'Defender must be running in active (Normal) mode for this scenario.'
        }
    }
    if ($Controls -contains 'UacAdminPrompt') {
        if ((Get-ItemProperty -LiteralPath $script:UacPath -Name EnableLUA).EnableLUA -ne 1) {
            throw 'UAC must be enabled to exercise the administrator prompt scenario.'
        }
    }
}

function Initialize-DrillEventSource {
    if (-not [Diagnostics.EventLog]::SourceExists($script:EventSource)) {
        New-EventLog -LogName Application -Source $script:EventSource
    }
    if ([Diagnostics.EventLog]::LogNameFromSourceName($script:EventSource, '.') -ne 'Application') {
        throw 'WindowsCyberDrill event source is registered to an unexpected log.'
    }
}

function Write-DrillRecord {
    param([string]$Directory, [string]$RunId, [string]$Action, [string]$Detail)
    $record = [ordered]@{
        SchemaVersion = 1; TimestampUtc = [DateTime]::UtcNow.ToString('o')
        Computer = $env:COMPUTERNAME; RunId = $RunId; Action = $Action; Detail = $Detail
    }
    $json = $record | ConvertTo-Json -Compress
    Add-Content -LiteralPath (Join-Path $Directory 'journal.jsonl') -Value $json -Encoding UTF8
    try { Write-EventLog -LogName Application -Source $script:EventSource -EventId 1000 -EntryType Information -Message $json -ErrorAction Stop }
    catch { Write-Warning "Application event delivery failed; the local journal is available. $($_.Exception.Message)" }
}

function Assert-DrillSnapshot {
    param($Snapshot)
    if ($Snapshot.SchemaVersion -ne 1 -or $Snapshot.Computer -ne $env:COMPUTERNAME -or $Snapshot.MachineId -ne (Get-DrillMachineId)) {
        throw 'Snapshot schema or machine identity does not match this machine.'
    }
    $parsed = [guid]::Empty
    if (-not [guid]::TryParse($Snapshot.RunId, [ref]$parsed)) { throw 'Invalid snapshot run ID.' }
    if (@($Snapshot.Entries).Count -lt 1 -or @($Snapshot.Entries).Count -gt 5) { throw 'Invalid snapshot entry count.' }
    $seen = @{}
    foreach ($entry in $Snapshot.Entries) {
        $id = "$($entry.Kind)/$($entry.Name)"
        if ($seen.ContainsKey($id)) { throw 'Duplicate snapshot control.' }
        $seen[$id] = $true
        switch ($entry.Kind) {
            'DefenderRealtime' {
                if ($entry.Name -ne 'Local' -or $entry.Before.Disabled -isnot [bool] -or $entry.Before.EffectiveEnabled -isnot [bool]) {
                    throw 'Invalid Defender baseline.'
                }
            }
            'Firewall' {
                if ($entry.Name -notin @('Domain', 'Private', 'Public') -or
                    $entry.Before.Enabled -notin @('True', 'False') -or $entry.Before.EffectiveEnabled -notin @('True', 'False')) {
                    throw 'Invalid firewall baseline.'
                }
            }
            'UacAdminPrompt' {
                if ($entry.Name -ne 'Local' -or $entry.Before.Exists -isnot [bool]) { throw 'Invalid UAC baseline.' }
                if ($entry.Before.Exists -and ($entry.Before.Value -isnot [long] -and $entry.Before.Value -isnot [int])) { throw 'Invalid UAC value type.' }
                if ($entry.Before.Exists -and ($entry.Before.Value -lt 0 -or $entry.Before.Value -gt 5)) { throw 'Invalid UAC baseline value.' }
                if (-not $entry.Before.Exists -and $null -ne $entry.Before.Value) { throw 'Invalid absent UAC baseline.' }
            }
            default { throw 'Unknown control in snapshot.' }
        }
    }
}

function Restore-DrillEntries {
    param([object[]]$Entries)
    $failures = @()
    for ($index = $Entries.Count - 1; $index -ge 0; $index--) {
        $entry = $Entries[$index]
        try {
            Set-DrillControl -Entry $entry -Value $entry.Before
            Wait-DrillControlValue -Entry $entry -Expected $entry.Before
        } catch { $failures += "$($entry.Kind)/$($entry.Name): $($_.Exception.Message)" }
    }
    if ($failures.Count) { throw ($failures -join '; ') }
}

function Get-DrillStatus {
    [CmdletBinding()]
    param()
    $results = foreach ($control in @('DefenderRealtime', 'Firewall', 'UacAdminPrompt')) {
        $names = @('Local')
        if ($control -eq 'Firewall') { $names = @('Domain', 'Private', 'Public') }
        foreach ($name in $names) {
            try { [pscustomobject]@{ Control = $control; Name = $name; State = (Read-DrillControl -Kind $control -Name $name); Error = $null } }
            catch { [pscustomobject]@{ Control = $control; Name = $name; State = $null; Error = $_.Exception.Message } }
        }
    }
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; TimestampUtc = [DateTime]::UtcNow.ToString('o'); Controls = @($results) }
}

function Invoke-DrillConfiguration {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [ValidateSet('Audit', 'Apply', 'Restore')][string]$Mode = 'Audit',
        [ValidateSet('DefenderRealtime', 'Firewall', 'UacAdminPrompt')][string[]]$Controls,
        [ValidateSet('Domain', 'Private', 'Public')][string[]]$FirewallProfiles = @('Private'),
        [string]$LabMachineName,
        [string]$SnapshotReference
    )
    if ($Mode -eq 'Audit') { return Get-DrillStatus }
    if ($Mode -eq 'Apply') {
        if (-not $Controls -or [string]::IsNullOrWhiteSpace($SnapshotReference) -or $LabMachineName -ne $env:COMPUTERNAME) {
            throw 'Apply requires explicit Controls, SnapshotReference, and LabMachineName matching this computer.'
        }
        if ($Controls -contains 'Firewall' -and -not $FirewallProfiles) { throw 'Select at least one firewall profile.' }
    }
    $description = if ($Mode -eq 'Apply') { "Apply lab controls: $($Controls -join ', '); firewall profiles: $($FirewallProfiles -join ', ')" } else { 'Restore every control in the active baseline' }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $description)) { return }
    Assert-DrillAdministrator
    $directory = Initialize-DrillStateDirectory
    $lock = $null
    try {
        $lock = [IO.File]::Open((Join-Path $directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        $activePath = Join-Path $directory 'active.json'
        if (Test-Path -LiteralPath (Join-Path $directory 'console-active.json')) {
            throw 'The menu console has an active baseline. Use option 4 in Windows-Cyber-Drill.ps1 to restore it.'
        }
        if (Test-Path -LiteralPath (Join-Path $directory 'snapshot-profile.json')) {
            throw 'A persistent snapshot profile exists. Recover it by reverting the pre-drill VM snapshot before starting another drill.'
        }
        if ($Mode -eq 'Restore') {
            if (-not (Test-Path -LiteralPath $activePath)) { throw 'No active baseline exists. Nothing was changed.' }
            $snapshot = Get-Content -LiteralPath $activePath -Raw | ConvertFrom-Json
            Assert-DrillSnapshot -Snapshot $snapshot
            # Restore proceeds even when the event source or journal is unavailable.
            try { Restore-DrillEntries -Entries @($snapshot.Entries) }
            catch {
                $restoreError = $_.Exception.Message
                try { Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action RestoreFailed -Detail $restoreError }
                catch { Write-Warning "Journal delivery failed: $($_.Exception.Message)" }
                throw "Restore incomplete. Baseline retained at $activePath. $restoreError"
            }
            Move-Item -LiteralPath $activePath -Destination (Join-Path $directory "$($snapshot.RunId).restored.json") -ErrorAction Stop
            try { Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Restored -Detail 'All baseline values and observed effective states verified.' }
            catch { Write-Warning "Restore succeeded, but journal delivery failed: $($_.Exception.Message)" }
            return [pscustomobject]@{ RunId = $snapshot.RunId; Status = 'Restored'; StateDirectory = $directory }
        }
        if (Test-Path -LiteralPath $activePath) { throw 'An active baseline already exists. Restore it before starting another drill.' }
        Assert-DrillPreflight -Controls $Controls
        $entries = @(New-DrillPlan -Controls $Controls -FirewallProfiles $FirewallProfiles)
        $snapshot = [pscustomobject]@{
            SchemaVersion = 1; RunId = [guid]::NewGuid().ToString(); Computer = $env:COMPUTERNAME
            MachineId = Get-DrillMachineId; CreatedUtc = [DateTime]::UtcNow.ToString('o')
            SnapshotReference = $SnapshotReference; Entries = $entries
        }
        Assert-DrillSnapshot -Snapshot $snapshot
        # The complete baseline reaches disk before the first security setting changes.
        $temp = Join-Path $directory "$($snapshot.RunId).tmp"
        $snapshot | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $temp -Encoding UTF8
        Move-Item -LiteralPath $temp -Destination $activePath -ErrorAction Stop
        $attempted = @()
        try {
            Initialize-DrillEventSource
            Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Started -Detail $description
            foreach ($entry in $entries) {
                # Include a setter that throws after a partial change in rollback.
                $attempted += $entry
                Set-DrillControl -Entry $entry -Value $entry.Target
                Wait-DrillControlValue -Entry $entry -Expected $entry.Target
                Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Applied -Detail "$($entry.Kind)/$($entry.Name) verified."
            }
            Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Completed -Detail 'All requested controls verified. Restore the baseline after the exercise.'
        } catch {
            $original = $_.Exception.Message
            $rollbackError = $null
            try { Restore-DrillEntries -Entries $attempted }
            catch { $rollbackError = $_.Exception.Message }
            try { Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Failed -Detail "$original Rollback error: $rollbackError" }
            catch { Write-Warning "Journal delivery failed: $($_.Exception.Message)" }
            # Retain the baseline after any failed run for an explicit, repeatable Restore.
            $rollbackStatus = if ($rollbackError) { "Automatic rollback incomplete: $rollbackError" } else { 'Automatic rollback of attempted changes succeeded.' }
            throw "Apply failed: $original $rollbackStatus Baseline retained at $activePath. Run Restore and verify."
        }
        [pscustomobject]@{ RunId = $snapshot.RunId; Status = 'Applied'; StateDirectory = $directory }
    } finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Test-DrillTelemetry {
    [CmdletBinding(SupportsShouldProcess)]
    param([switch]$EmitMarker)
    $channels = @('Application', 'Security', 'System', 'Microsoft-Windows-PowerShell/Operational',
        'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
        'Microsoft-Windows-Sysmon/Operational')
    $logs = foreach ($channel in $channels) {
        try {
            $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
            [pscustomobject]@{ Channel = $channel; Enabled = $log.IsEnabled; RecordCount = $log.RecordCount; Error = $null }
        } catch { [pscustomobject]@{ Channel = $channel; Enabled = $null; RecordCount = $null; Error = $_.Exception.Message } }
    }
    $services = foreach ($name in @('EventLog', 'WinDefend', 'Sense', 'Sysmon', 'Sysmon64', 'WinRM', 'Wecsvc', 'Winlogbeat', 'WazuhSvc')) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($service) { [pscustomobject]@{ Name = $name; Status = [string]$service.Status } }
    }
    $markerId = $null
    if ($EmitMarker -and $PSCmdlet.ShouldProcess('Application log', 'Write a WindowsCyberDrill telemetry marker')) {
        Assert-DrillAdministrator
        Initialize-DrillEventSource
        $markerId = [guid]::NewGuid().ToString()
        $message = [ordered]@{ MarkerId = $markerId; Computer = $env:COMPUTERNAME; TimestampUtc = [DateTime]::UtcNow.ToString('o'); Action = 'TelemetryCheck' } | ConvertTo-Json -Compress
        Write-EventLog -LogName Application -Source $script:EventSource -EventId 1001 -EntryType Information -Message $message -ErrorAction Stop
    }
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; Logs = @($logs); Services = @($services); MarkerId = $markerId; IngestionVerified = $false }
}

function Get-DrillBootId {
    (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
}

function Get-DrillPlatformKind {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    switch ($os.ProductType) {
        1 { return 'Client' }
        2 { return 'Server' }
        3 { return 'Server' }
        default { throw 'The Windows platform could not be identified.' }
    }
}

function Assert-DrillFullAntivirusPlatform {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    if ($os.ProductType -eq 1) {
        throw 'Full persistent Defender removal is not supported by this toolkit on Windows 10/11. The Windows Server feature-removal interface is unavailable. No settings were changed; use the Firewall profile on this OS.'
    }
    if ($os.ProductType -notin @(2, 3) -or [int]$os.BuildNumber -lt 20348) {
        throw 'Full antivirus removal requires Windows Server 2022/2025.'
    }
    Get-Command Get-WindowsFeature, Uninstall-WindowsFeature -ErrorAction Stop | Out-Null
}

function Read-DrillServerAntivirus {
    $feature = Get-WindowsFeature -Name Windows-Defender -ErrorAction Stop
    if ($null -eq $feature -or $feature.Name -ne 'Windows-Defender') {
        throw 'The Windows-Defender server feature was not found.'
    }
    # Enumerating services distinguishes an absent service from an access/query failure.
    $service = Get-Service -ErrorAction Stop | Where-Object Name -eq 'WinDefend'
    [pscustomobject]@{
        Installed = [bool]$feature.Installed
        InstallState = [string]$feature.InstallState
        ServiceRunning = [bool]($service -and $service.Status -ne 'Stopped')
    }
}

function Remove-DrillServerAntivirus {
    # Keep the feature payload and never restart the computer automatically.
    $result = Uninstall-WindowsFeature -Name Windows-Defender -ErrorAction Stop
    if (-not $result.Success) { throw "Windows-Defender removal failed: $($result.ExitCode)" }
}

function Assert-DrillPersistentSnapshot {
    param($Snapshot)
    if ($Snapshot.SchemaVersion -ne 1 -or $Snapshot.Profile -notin @('All', 'Antivirus') -or
        $Snapshot.Computer -ne $env:COMPUTERNAME -or $Snapshot.MachineId -ne (Get-DrillMachineId)) {
        throw 'Persistent snapshot schema, profile, or machine identity does not match.'
    }
    $runId = [guid]::Empty
    if (-not [guid]::TryParse($Snapshot.RunId, [ref]$runId) -or
        $Snapshot.AntivirusBefore.Installed -isnot [bool] -or
        [string]::IsNullOrWhiteSpace($Snapshot.BootBefore)) { throw 'Invalid persistent snapshot metadata.' }
    $expected = @(if ($Snapshot.Profile -eq 'All') { 'Firewall/Domain'; 'Firewall/Private'; 'Firewall/Public'; 'UacAdminPrompt/Local' })
    $entries = @($Snapshot.Entries)
    if ($entries.Count -ne $expected.Count) { throw 'Unexpected controls in persistent snapshot.' }
    if ($entries.Count) {
        Assert-DrillSnapshot -Snapshot $Snapshot
        $actual = @($entries | ForEach-Object { "$($_.Kind)/$($_.Name)" })
        if (@(Compare-Object -ReferenceObject $expected -DifferenceObject $actual).Count) {
            throw 'Unexpected control selection in persistent snapshot.'
        }
    }
}

function Invoke-DrillDisableProfile {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][ValidateSet('All', 'Firewall', 'Antivirus')][string]$Profile,
        [ValidateNotNullOrEmpty()][string]$SnapshotReference = 'operator-managed-pre-drill-checkpoint'
    )
    $description = if ($Profile -eq 'Firewall') { 'Disable Domain, Private, and Public firewall profiles' } else { "Apply $Profile controls: real-time-only Defender changes on Windows client, feature removal on Windows Server" }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $description)) { return }
    if ($Profile -eq 'Firewall') {
        # The existing reversible transaction handles all three firewall profiles.
        Invoke-DrillConfiguration -Mode Apply -Controls Firewall -FirewallProfiles Domain,Private,Public `
            -LabMachineName $env:COMPUTERNAME -SnapshotReference $SnapshotReference `
            -Confirm:$false
        return
    }
    Assert-DrillAdministrator
    if ((Get-DrillPlatformKind) -eq 'Client') {
        Write-Warning 'Windows client antivirus mode is RealtimeOnly. Windows or policy can re-enable it; persistent full antivirus disablement is not provided.'
        $clientControls = @('DefenderRealtime')
        if ($Profile -eq 'All') { $clientControls += @('Firewall', 'UacAdminPrompt') }
        $result = Invoke-DrillConfiguration -Mode Apply -Controls $clientControls -FirewallProfiles Domain,Private,Public `
            -LabMachineName $env:COMPUTERNAME -SnapshotReference $SnapshotReference -Confirm:$false
        return [pscustomobject]@{
            RunId = $result.RunId; Profile = $Profile; Status = 'AppliedRealtimeOnly'
            AntivirusMode = 'RealtimeOnly'; PersistentAntivirusDisabled = $false
            RestartRequired = $false; ReadyForCheckpoint = $false; StateDirectory = $result.StateDirectory
        }
    }
    # Server feature removal is a distinct capability from client real-time changes.
    Assert-DrillFullAntivirusPlatform
    $controls = if ($Profile -eq 'All') { @('Firewall', 'UacAdminPrompt') } else { @() }
    Assert-DrillPreflight -Controls $controls
    $directory = Initialize-DrillStateDirectory
    $lock = $null
    try {
        $lock = [IO.File]::Open((Join-Path $directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        $baselinePath = Join-Path $directory 'snapshot-profile.json'
        if (Test-Path -LiteralPath (Join-Path $directory 'console-active.json')) {
            throw 'The menu console has an active baseline. Use its restore option before starting a separate profile.'
        }
        if ((Test-Path -LiteralPath $baselinePath) -or (Test-Path -LiteralPath (Join-Path $directory 'active.json'))) {
            throw 'An active drill already exists. Restore its baseline or revert its pre-drill VM snapshot before selecting another profile.'
        }
        $before = Read-DrillServerAntivirus
        if ($before.Installed) {
            $status = Get-MpComputerStatus -ErrorAction Stop
            if ($status.IsTamperProtected) {
                throw 'Tamper Protection is enabled. Resolve the approved lab management policy before removing the server feature.'
            }
        } elseif ($before.ServiceRunning) {
            throw 'Defender removal is incomplete. Restart the VM and inspect its feature/service state before applying a profile.'
        }
        $entries = @(New-DrillPlan -Controls $controls -FirewallProfiles Domain,Private,Public)
        $snapshot = [pscustomobject]@{
            SchemaVersion = 1; RunId = [guid]::NewGuid().ToString(); Profile = $Profile
            Computer = $env:COMPUTERNAME; MachineId = Get-DrillMachineId
            CreatedUtc = [DateTime]::UtcNow.ToString('o'); BootBefore = Get-DrillBootId
            SnapshotReference = $SnapshotReference; AntivirusBefore = $before; Entries = $entries
        }
        Assert-DrillPersistentSnapshot -Snapshot $snapshot
        $temp = Join-Path $directory "$($snapshot.RunId).tmp"
        $snapshot | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $temp -Encoding UTF8
        Move-Item -LiteralPath $temp -Destination $baselinePath -ErrorAction Stop
        $attempted = @()
        $removalAttempted = $false
        try {
            Initialize-DrillEventSource
            Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Started -Detail "Persistent $Profile snapshot profile."
            foreach ($entry in $entries) {
                $attempted += $entry
                Set-DrillControl -Entry $entry -Value $entry.Target
                Wait-DrillControlValue -Entry $entry -Expected $entry.Target
                Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Applied -Detail "$($entry.Kind)/$($entry.Name) verified."
            }
            if ($before.Installed) {
                $removalAttempted = $true
                Remove-DrillServerAntivirus
            }
            Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action RemovalSubmitted -Detail 'Verify the feature and service state after restart before creating the checkpoint.'
            # A success receipt prevents a failed or interrupted run from passing verification.
            [pscustomobject]@{ RunId = $snapshot.RunId; Success = $true } | ConvertTo-Json |
                Set-Content -LiteralPath (Join-Path $directory 'snapshot-profile-complete.json') -Encoding UTF8
        } catch {
            $failure = $_.Exception.Message
            $rollbackFailure = $null
            try { Restore-DrillEntries -Entries $attempted }
            catch { $rollbackFailure = $_.Exception.Message }
            try { Write-DrillRecord -Directory $directory -RunId $snapshot.RunId -Action Failed -Detail "$failure Control rollback error: $rollbackFailure" }
            catch { Write-Warning "Journal delivery failed: $($_.Exception.Message)" }
            throw "Profile failed: $failure. Feature removal attempted: $removalAttempted. Control rollback error: $rollbackFailure. Revert the pre-drill VM snapshot; the baseline is retained at $baselinePath."
        }
        [pscustomobject]@{
            RunId = $snapshot.RunId; Profile = $Profile
            Status = $(if ($before.Installed) { 'RestartRequired' } else { 'VerificationRequired' })
            AntivirusMode = 'ServerFeatureRemoval'; PersistentAntivirusDisabled = $false
            RestartRequired = $before.Installed; ReadyForCheckpoint = $false; StateDirectory = $directory
        }
    } finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Test-DrillCheckpoint {
    [CmdletBinding()]
    param()
    Assert-DrillAdministrator
    $directory = Get-DrillStateDirectory
    $profilePath = Join-Path $directory 'snapshot-profile.json'
    $realtimeOnly = $false
    $antivirusRemoved = $false
    if (Test-Path -LiteralPath $profilePath) {
        $snapshot = Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
        Assert-DrillPersistentSnapshot -Snapshot $snapshot
        $receipt = Get-Content -LiteralPath (Join-Path $directory 'snapshot-profile-complete.json') -Raw | ConvertFrom-Json
        if ($receipt.RunId -ne $snapshot.RunId -or $receipt.Success -isnot [bool] -or -not $receipt.Success) {
            throw 'The profile did not complete successfully. Revert the pre-drill VM snapshot.'
        }
        Assert-DrillFullAntivirusPlatform
        if ($snapshot.AntivirusBefore.Installed -and $snapshot.BootBefore -eq (Get-DrillBootId)) {
            throw 'Restart the VM before verifying the antivirus-disabled checkpoint.'
        }
        $antivirus = Read-DrillServerAntivirus
        if ($antivirus.Installed -or $antivirus.ServiceRunning -or $antivirus.InstallState -notin @('Available', 'Removed')) {
            throw 'Defender Antivirus is still installed, running, or pending removal. The checkpoint is not ready.'
        }
        $profile = $snapshot.Profile
        $antivirusRemoved = $true
        $expectedEntries = @(New-DrillPlan -Controls $(if ($profile -eq 'All') { @('Firewall', 'UacAdminPrompt') } else { @() }) -FirewallProfiles Domain,Private,Public)
    } else {
        $snapshot = Get-Content -LiteralPath (Join-Path $directory 'active.json') -Raw | ConvertFrom-Json
        Assert-DrillSnapshot -Snapshot $snapshot
        if (@($snapshot.Entries | Where-Object Kind -eq 'DefenderRealtime').Count) {
            $realtimeOnly = $true
            $profile = if (@($snapshot.Entries).Count -eq 1) { 'Antivirus' } else { 'All' }
            $controls = @('DefenderRealtime')
            if ($profile -eq 'All') { $controls += @('Firewall', 'UacAdminPrompt') }
            $expectedEntries = @(New-DrillPlan -Controls $controls -FirewallProfiles Domain,Private,Public)
        } else {
            $profile = 'Firewall'
            $expectedEntries = @(New-DrillPlan -Controls Firewall -FirewallProfiles Domain,Private,Public)
        }
        $expectedIds = @($expectedEntries | ForEach-Object { "$($_.Kind)/$($_.Name)" })
        $actualIds = @($snapshot.Entries | ForEach-Object { "$($_.Kind)/$($_.Name)" })
        if (@(Compare-Object -ReferenceObject $expectedIds -DifferenceObject $actualIds).Count) {
            throw 'Checkpoint verification requires the complete All, Firewall, or Antivirus profile.'
        }
    }
    # Reconstruct expected profile targets rather than trusting targets in saved JSON.
    foreach ($entry in $expectedEntries) {
        if (-not (Test-DrillControlValue -Entry $entry -Expected $entry.Target)) {
            throw "Checkpoint verification failed for $($entry.Kind)/$($entry.Name)."
        }
    }
    if ($realtimeOnly) {
        Write-Warning 'Current real-time protection state is verified. A persistent antivirus-disabled checkpoint cannot be certified from this control.'
    }
    [pscustomobject]@{
        RunId = $snapshot.RunId; Profile = $profile
        Status = $(if ($realtimeOnly) { 'VerifiedRealtimeOnly' } else { 'ReadyForCheckpoint' })
        CurrentStateVerified = $true; ReadyForCheckpoint = (-not $realtimeOnly)
        PersistentAntivirusDisabled = $antivirusRemoved
        VerifiedUtc = [DateTime]::UtcNow.ToString('o'); IngestionVerified = $false
    }
}



# Console functions are bundled with the core into Windows-Cyber-Drill.ps1.
function Get-ConsoleTroubleshootingMode {
    param($DefenderStatus)
    $property = $DefenderStatus.PSObject.Properties['TroubleShootingMode']
    if ($null -ne $property -and [string]$property.Value -in @('Enabled', 'Disabled')) { return [string]$property.Value }
    'Unknown'
}

function Set-ConsoleTamperProtection {
    param([Parameter(Mandatory)][bool]$Enabled)
    $status = Get-MpComputerStatus -ErrorAction Stop
    if ($status.IsTamperProtected -isnot [bool]) { throw 'Tamper Protection status is unknown. No change was requested.' }
    if ($status.IsTamperProtected -eq $Enabled) { return }
    if ((Get-ConsoleTroubleshootingMode -DefenderStatus $status) -ne 'Enabled') {
        throw 'Defender troubleshooting mode is not active. Use Windows Security or the authorized management policy.'
    }
    $command = Get-Command Set-MpPreference -ErrorAction Stop
    if (-not $command.Parameters.ContainsKey('DisableTamperProtection')) {
        throw 'This Defender installation does not expose the supported Tamper Protection parameter.'
    }
    Set-MpPreference -DisableTamperProtection (-not $Enabled) -ErrorAction Stop
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        $current = Get-MpComputerStatus -ErrorAction Stop
        if ($current.IsTamperProtected -is [bool] -and $current.IsTamperProtected -eq $Enabled) { return }
        if ($attempt -lt 4) { Start-Sleep -Milliseconds 200 }
    }
    throw 'Tamper Protection did not reach the requested state. The policy or troubleshooting window may have changed.'
}

function Get-ConsoleStatus {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $realtime = 'Unknown'; $tamper = 'Unknown'; $troubleshooting = 'Unknown'; $defenderError = $null
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        if ($defender.RealTimeProtectionEnabled -is [bool]) { $realtime = if ($defender.RealTimeProtectionEnabled) { 'On' } else { 'Off' } }
        if ($defender.IsTamperProtected -is [bool]) { $tamper = if ($defender.IsTamperProtected) { 'On' } else { 'Off' } }
        $troubleshooting = Get-ConsoleTroubleshootingMode -DefenderStatus $defender
    } catch { $defenderError = $_.Exception.Message }
    $featureText = 'Unknown platform'
    if ($os.ProductType -eq 1) { $featureText = 'Built into Windows client; full removal unavailable' }
    elseif ($os.ProductType -in @(2, 3)) {
        try {
            $feature = Read-DrillServerAntivirus
            $featureText = "$($feature.InstallState) | WinDefend active: $($feature.ServiceRunning)"
        } catch { $featureText = 'Unknown: ' + $_.Exception.Message }
    }
    try {
        $firewall = (Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join '  '
    } catch { $firewall = 'Unavailable: ' + $_.Exception.Message }
    $directory = Get-DrillStateDirectory
    $recovery = 'No recorded changes'
    try {
        if (Test-Path -LiteralPath (Join-Path $directory 'console-active.json') -ErrorAction Stop) { $recovery = 'Saved baseline - option 4 restores it' }
        elseif ((Test-Path -LiteralPath (Join-Path $directory 'active.json')) -or (Test-Path -LiteralPath (Join-Path $directory 'snapshot-profile.json'))) { $recovery = 'Earlier toolkit baseline - option 4 can recover it' }
    } catch { $recovery = 'Open as Administrator to read the baseline' }
    [pscustomobject]@{
        Computer = $env:COMPUTERNAME; OperatingSystem = $os.Caption
        IsAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        RealtimeProtection = $realtime; TamperProtection = $tamper
        TroubleshootingMode = $troubleshooting
        DefenderError = $defenderError; DefenderFeature = $featureText; Firewall = $firewall; Recovery = $recovery
    }
}

function Get-ConsoleMenuText {
    param($Status)
    @"
======================================================================
                      WINDOWS CYBER DRILL LAB
                     Configuration and Recovery
======================================================================
 System       : $($Status.OperatingSystem)
 Administrator: $($Status.IsAdministrator)
 Defender     : Real-time $($Status.RealtimeProtection) | Tamper $($Status.TamperProtection)
 Troubleshoot : $($Status.TroubleshootingMode)
 Feature      : $($Status.DefenderFeature)
 Firewall     : $($Status.Firewall)
 Recovery     : $($Status.Recovery)
----------------------------------------------------------------------
 [1] Prepare and troubleshoot       - Tamper Protection and prerequisites
 [2] Disable Defender real-time     - Windows 10/11 and Windows Server
 [3] Disable Windows Firewall       - Domain, Private, and Public
 [4] Restore all recorded changes   - Recover the saved baseline

 [S] Check current status
 [H] Help and platform support
 [0] Exit
----------------------------------------------------------------------
 For isolated lab VMs. Disabling controls reduces protection.
"@
}

function Show-ConsolePreparation {
    [CmdletBinding()]
    param([switch]$Interactive)
    $prepareOnRefresh = $true
    $settingsOpened = $false
    do {
        $status = Get-ConsoleStatus
        if ($Interactive -and $prepareOnRefresh -and $status.IsAdministrator -and
            $status.TamperProtection -eq 'On' -and $status.TroubleshootingMode -eq 'Enabled') {
            $prepareOnRefresh = $false
            try {
                Invoke-ConsoleAction -Action PrepareDefender | Format-List
                $status = Get-ConsoleStatus
            } catch { Write-Warning $_.Exception.Message }
        }
        Write-Host 'PREPARATION AND TROUBLESHOOTING' -ForegroundColor Cyan
        Write-Host "Administrator: $($status.IsAdministrator) | Real-time: $($status.RealtimeProtection) | Tamper Protection: $($status.TamperProtection)"
        Write-Host "Execution policy: $(Get-ExecutionPolicy)"
        Write-Host "Defender troubleshooting mode: $($status.TroubleshootingMode)"
        if (-not $status.IsAdministrator) { Write-Warning 'Open this tool using Run as administrator before changing controls.' }
        if ($status.TamperProtection -eq 'On') {
            Write-Host 'Local Administrator rights do not override Tamper Protection during normal operation.' -ForegroundColor Yellow
            Write-Host 'For an unmanaged disposable VM: Windows Security > Virus & threat protection > Manage settings > Tamper Protection > Off.'
            Write-Host 'For an enrolled device: enable troubleshooting mode for this device in the Defender portal, then select R.'
            Write-Host 'When that mode is active, preparation can temporarily turn off Tamper Protection and verify the result.'
            if ($Interactive -and -not $settingsOpened -and $status.TroubleshootingMode -ne 'Enabled') {
                $settingsOpened = $true
                Open-ConsoleSecuritySettings
            }
        } elseif ($status.TamperProtection -eq 'Off') {
            Write-Host 'Tamper Protection is off. Option 2 still verifies Defender mode and the effective result.' -ForegroundColor Green
        } else { Write-Warning 'Defender status is unavailable. The feature may be absent or its provider may not be accessible.' }
        Write-Host 'Firewall changes do not require Tamper Protection to be disabled.'
        Write-Host 'Option 4 restores recorded changes. Restore manual Tamper Protection changes through the UI or policy.'
        Write-Host 'Troubleshooting changes are temporary and may revert when the management window ends.'
        if (-not $Interactive) { return $status }
        $choice = (Read-Host '[O] Windows Security  [M] Defender portal  [R] Refresh and prepare  [0] Back').Trim().ToUpperInvariant()
        switch ($choice) {
            'O' { Open-ConsoleSecuritySettings }
            'M' {
                try { Start-Process -FilePath 'https://security.microsoft.com/machines' -WindowStyle Normal -ErrorAction Stop | Out-Null }
                catch { Write-Warning 'Open https://security.microsoft.com/machines in your browser to manage this device.' }
            }
            'R' { $prepareOnRefresh = $true }
        }
    } while ($choice -ne '0')
}

function Open-ConsoleSecuritySettings {
    try { Start-Process -FilePath 'windowsdefender:' -WindowStyle Normal -ErrorAction Stop | Out-Null }
    catch { Write-Warning 'Windows Security could not be opened. Use the settings UI or management console available on this device.' }
}

function Save-ConsoleState {
    param([string]$Directory, $State)
    $destination = Join-Path $Directory 'console-active.json'
    $temporary = Join-Path $Directory ($State.RunId + '.console.tmp')
    $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding UTF8
    if (Test-Path -LiteralPath $destination) { [IO.File]::Replace($temporary, $destination, (Join-Path $Directory 'console-previous.json')) }
    else { Move-Item -LiteralPath $temporary -Destination $destination -ErrorAction Stop }
}

function Assert-ConsoleState {
    param($State)
    if ($State.ConsoleSchema -ne 1 -or $State.SchemaVersion -ne 1 -or $State.Computer -ne $env:COMPUTERNAME -or $State.MachineId -ne (Get-DrillMachineId)) {
        throw 'The console baseline does not match this computer or schema.'
    }
    $id = [guid]::Empty
    if (-not [guid]::TryParse($State.RunId, [ref]$id)) { throw 'Invalid console run ID.' }
    if (@($State.Entries).Count) { Assert-DrillSnapshot -Snapshot $State }
    if ($State.FeaturePhase -notin @('None', 'RemovalRequested', 'InstallRequested', 'Verified')) { throw 'Invalid feature recovery phase.' }
    $tamper = $State.PSObject.Properties['TamperBefore']
    if ($null -ne $tamper -and $null -ne $tamper.Value -and $tamper.Value -isnot [bool]) { throw 'Invalid Tamper Protection baseline.' }
    if ($null -ne $State.FeatureBefore) {
        if ($State.FeatureBefore.Installed -isnot [bool] -or $State.FeatureBefore.ServiceRunning -isnot [bool]) { throw 'Invalid feature baseline.' }
    } elseif ($State.FeaturePhase -ne 'None') { throw 'Feature recovery metadata has no baseline.' }
    if ($State.FeaturePhase -in @('RemovalRequested', 'InstallRequested') -and [string]::IsNullOrWhiteSpace($State.FeatureBoot)) {
        throw 'Feature recovery metadata has no boot identity.'
    }
    foreach ($name in @($State.LegacyFiles)) {
        if ($name -notin @('active.json', 'snapshot-profile.json', 'snapshot-profile-complete.json')) { throw 'Invalid legacy baseline reference.' }
    }
}

function Read-ConsoleState {
    param([string]$Directory)
    $path = Join-Path $Directory 'console-active.json'
    if (Test-Path -LiteralPath $path) {
        $state = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        Assert-ConsoleState -State $state
        if ($null -eq $state.PSObject.Properties['TamperBefore']) { $state | Add-Member -NotePropertyName TamperBefore -NotePropertyValue $null }
        return $state
    }
    $state = [pscustomobject]@{
        ConsoleSchema = 1; SchemaVersion = 1; RunId = [guid]::NewGuid().ToString()
        Computer = $env:COMPUTERNAME; MachineId = Get-DrillMachineId
        CreatedUtc = [DateTime]::UtcNow.ToString('o'); Entries = @()
        FeatureBefore = $null; FeaturePhase = 'None'; FeatureBoot = $null; LegacyFiles = @(); TamperBefore = $null
    }
    $oldActive = Join-Path $Directory 'active.json'
    $oldProfile = Join-Path $Directory 'snapshot-profile.json'
    if ((Test-Path -LiteralPath $oldActive) -and (Test-Path -LiteralPath $oldProfile)) {
        throw 'Multiple older baselines exist. Inspect them or recover the VM snapshot before continuing.'
    }
    if (Test-Path -LiteralPath $oldActive) {
        $old = Get-Content -LiteralPath $oldActive -Raw | ConvertFrom-Json
        Assert-DrillSnapshot -Snapshot $old
        $state.Entries = @($old.Entries)
        $state.LegacyFiles = @('active.json')
    } elseif (Test-Path -LiteralPath $oldProfile) {
        $old = Get-Content -LiteralPath $oldProfile -Raw | ConvertFrom-Json
        Assert-DrillPersistentSnapshot -Snapshot $old
        $state.Entries = @($old.Entries)
        $state.FeatureBefore = $old.AntivirusBefore
        $state.FeaturePhase = if ($old.AntivirusBefore.Installed) { 'RemovalRequested' } else { 'None' }
        $state.FeatureBoot = $old.BootBefore
        $state.LegacyFiles = @('snapshot-profile.json', 'snapshot-profile-complete.json')
    }
    Assert-ConsoleState -State $state
    $state
}

function Install-ConsoleDefenderFeature {
    $result = Install-WindowsFeature -Name Windows-Defender -ErrorAction Stop
    if (-not $result.Success) { throw "Defender feature installation failed: $($result.ExitCode). A matching Windows source or management policy may be required." }
}

function Restore-ConsoleState {
    param([string]$Directory, $State)
    $errors = @()
    $reboot = $false
    $featureReady = $true
    # Firewall/UAC restoration continues even when Defender servicing is incomplete.
    $otherEntries = @($State.Entries | Where-Object Kind -ne 'DefenderRealtime')
    try { Restore-DrillEntries -Entries $otherEntries }
    catch { $errors += $_.Exception.Message }
    if ($null -ne $State.FeatureBefore -and $State.FeatureBefore.Installed) {
        try {
            Assert-DrillFullAntivirusPlatform
            $current = Read-DrillServerAntivirus
            $sameBoot = $State.FeatureBoot -and $State.FeatureBoot -eq (Get-DrillBootId)
            if ($sameBoot -and $State.FeaturePhase -in @('RemovalRequested', 'InstallRequested')) {
                $reboot = $true; $featureReady = $false
            } elseif (-not $current.Installed) {
                $State.FeaturePhase = 'InstallRequested'
                $State.FeatureBoot = Get-DrillBootId
                Save-ConsoleState -Directory $Directory -State $State
                Install-ConsoleDefenderFeature
                $reboot = $true; $featureReady = $false
            } elseif ($State.FeatureBefore.ServiceRunning -and -not $current.ServiceRunning) {
                throw 'Defender is installed but its service is not running. Check service health and policy, then retry option 4.'
            } else {
                $State.FeaturePhase = 'Verified'
                Save-ConsoleState -Directory $Directory -State $State
            }
        } catch { $featureReady = $false; $errors += $_.Exception.Message }
    }
    if ($featureReady) {
        try { Restore-DrillEntries -Entries @($State.Entries | Where-Object Kind -eq 'DefenderRealtime') }
        catch { $errors += $_.Exception.Message }
    }
    # Restore Tamper Protection last so it does not block pending Defender recovery.
    if (-not $errors.Count -and -not $reboot -and $null -ne $State.TamperBefore) {
        try { Set-ConsoleTamperProtection -Enabled $State.TamperBefore }
        catch { $errors += $_.Exception.Message }
    }
    if ($errors.Count -or $reboot) {
        return [pscustomobject]@{
            Status = $(if ($errors.Count) { 'RestoreIncomplete' } else { 'RestartRequired' })
            RestartRequired = $reboot; Restored = $false; Errors = ($errors -join '; ')
            NextStep = 'Keep the baseline. Restart if requested, then run option 4 again.'
        }
    }
    foreach ($name in @($State.LegacyFiles)) {
        $legacyPath = Join-Path $Directory $name
        if (Test-Path -LiteralPath $legacyPath) {
            Move-Item -LiteralPath $legacyPath -Destination (Join-Path $Directory "$($State.RunId).legacy.$name") -ErrorAction Stop
        }
    }
    Move-Item -LiteralPath (Join-Path $Directory 'console-active.json') -Destination (Join-Path $Directory "$($State.RunId).console-restored.json") -ErrorAction Stop
    [pscustomobject]@{ Status = 'Restored'; RestartRequired = $false; Restored = $true; Errors = $null; NextStep = 'Restore any Tamper Protection setting changed manually and confirm collector health.' }
}

function Invoke-ConsoleAction {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][ValidateSet('PrepareDefender', 'DisableDefender', 'DisableFirewall', 'Restore')][string]$Action)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $Action)) { return }
    Assert-DrillAdministrator
    $prepareTamper = $false
    if ($Action -in @('PrepareDefender', 'DisableDefender')) {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if ($status.IsTamperProtected -isnot [bool]) { throw 'Tamper Protection status is unknown. No change was requested.' }
        if ($status.IsTamperProtected) {
            if ((Get-ConsoleTroubleshootingMode -DefenderStatus $status) -ne 'Enabled') {
                return [pscustomobject]@{ Status = 'Blocked'; Detail = 'Local Administrator rights do not override Tamper Protection. Use option 1 for Windows Security or an authorized Defender troubleshooting window. No security setting was changed.' }
            }
            $prepareTamper = $true
        } elseif ($Action -eq 'PrepareDefender') {
            return [pscustomobject]@{ Status = 'Ready'; Detail = 'Tamper Protection is already off. No change was needed.' }
        }
        if ($Action -eq 'DisableDefender' -and -not $prepareTamper) { Assert-DrillPreflight -Controls DefenderRealtime }
    }
    $directory = Initialize-DrillStateDirectory
    $lock = $null
    try {
        $lock = [IO.File]::Open((Join-Path $directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        $state = Read-ConsoleState -Directory $directory
        if ($Action -eq 'Restore' -and -not @($state.Entries).Count -and $null -eq $state.FeatureBefore -and $null -eq $state.TamperBefore) {
            return [pscustomobject]@{ Status = 'NoBaseline'; Detail = 'There are no recorded changes to restore. Manual or unrelated changes are not inferred.' }
        }
        if ($Action -eq 'Restore') {
            Save-ConsoleState -Directory $directory -State $state
            $result = Restore-ConsoleState -Directory $directory -State $state
            try { Write-DrillRecord -Directory $directory -RunId $state.RunId -Action $result.Status -Detail $result.NextStep }
            catch { Write-Warning "Recovery result could not be written to the journal: $($_.Exception.Message)" }
            return $result
        }
        if ($state.FeaturePhase -in @('RemovalRequested', 'InstallRequested') -and $state.FeatureBoot -eq (Get-DrillBootId)) {
            return [pscustomobject]@{ Status = 'RestartRequired'; Detail = 'Complete the pending feature change by restarting before another change.' }
        }
        if ($prepareTamper) {
            if ($null -eq $state.TamperBefore) { $state.TamperBefore = $true }
            Save-ConsoleState -Directory $directory -State $state
            Initialize-DrillEventSource
            Write-DrillRecord -Directory $directory -RunId $state.RunId -Action Started -Detail 'Temporary Tamper Protection change in active Defender troubleshooting mode.'
            try {
                Set-ConsoleTamperProtection -Enabled $false
                Write-DrillRecord -Directory $directory -RunId $state.RunId -Action Applied -Detail 'Tamper Protection is off and its original value is recorded.'
            } catch { throw "Preparation failed: $($_.Exception.Message). Baseline retained; use option 4 to recover." }
        }
        if ($Action -eq 'PrepareDefender') {
            return [pscustomobject]@{ Status = 'Ready'; Detail = 'Tamper Protection is temporarily off. Option 4 restores its recorded state; the management window can also expire.' }
        }
        if ($prepareTamper) { Assert-DrillPreflight -Controls DefenderRealtime }
        $controls = if ($Action -eq 'DisableFirewall') { @('Firewall') } else { @('DefenderRealtime') }
        $plan = @(New-DrillPlan -Controls $controls -FirewallProfiles Domain,Private,Public)
        foreach ($entry in $plan) {
            if (-not @($state.Entries | Where-Object { $_.Kind -eq $entry.Kind -and $_.Name -eq $entry.Name }).Count) {
                $state.Entries = @($state.Entries) + $entry
            }
        }
        Assert-ConsoleState -State $state
        Save-ConsoleState -Directory $directory -State $state
        $attempted = @()
        try {
            Initialize-DrillEventSource
            Write-DrillRecord -Directory $directory -RunId $state.RunId -Action Started -Detail $Action
            foreach ($entry in $plan) {
                $attempted += $entry
                Set-DrillControl -Entry $entry -Value $entry.Target
                Wait-DrillControlValue -Entry $entry -Expected $entry.Target
            }
            Write-DrillRecord -Directory $directory -RunId $state.RunId -Action Applied -Detail "$Action verified."
        } catch {
            $failure = $_.Exception.Message
            $rollbackError = $null
            try { Restore-DrillEntries -Entries $attempted }
            catch { $rollbackError = $_.Exception.Message }
            throw "$Action failed: $failure. Rollback error: $rollbackError. Baseline retained; use option 4."
        }
        [pscustomobject]@{
            Status = 'Applied'; Action = $Action; RunId = $state.RunId
            Detail = $(if ($Action -eq 'DisableDefender') { 'Real-time protection is off. Full persistent antivirus disablement is not established.' } else { 'Domain, Private, and Public firewall profiles are disabled.' })
        }
    } finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Show-ConsoleHelp {
    Write-Host 'This console manages Microsoft Defender and Windows Firewall on the local lab VM.'
    Write-Host '1: Prepare Defender. In active troubleshooting mode, temporarily disable Tamper Protection and verify it; otherwise open Windows Security.'
    Write-Host '2: Prepare Tamper Protection when the supported mode permits it, then disable real-time protection. Windows or policy may re-enable it.'
    Write-Host '3: Disable all three firewall profiles. It does not depend on Tamper Protection.'
    Write-Host '4: Restore saved values, including recorded Tamper Protection and earlier toolkit baselines.'
    Write-Host 'Recovery can reinstall a Server feature removed by an earlier version; reboot and select 4 again to finish.'
    Write-Host 'Restore manual Tamper Protection changes in the UI. Feature reinstall does not reconstruct antivirus history or unrecorded settings.'
    Write-Host 'Third-party antivirus products are not disabled or uninstalled by this tool.'
    Write-Host 'Keep a pre-drill VM snapshot. No reboot is automatic. Event logging and forwarding are preserved.'
}

function Start-LabConsole {
    while ($true) {
        try { Clear-Host } catch { }
        Write-Host (Get-ConsoleMenuText -Status (Get-ConsoleStatus)) -ForegroundColor Cyan
        $choice = (Read-Host 'Choose a menu option using your keyboard [1,2,3,4,S,H,0]').Trim().ToUpperInvariant()
        if ($choice -eq '0') { return }
        try {
            switch ($choice) {
                '1' { Show-ConsolePreparation -Interactive }
                '2' { Invoke-ConsoleAction -Action DisableDefender | Format-List }
                '3' { Invoke-ConsoleAction -Action DisableFirewall | Format-List }
                '4' { Invoke-ConsoleAction -Action Restore | Format-List }
                'S' { Get-ConsoleStatus | Format-List }
                'H' { Show-ConsoleHelp }
                default { Write-Host 'Choose 1-4, S, H, or 0.' -ForegroundColor Yellow }
            }
        } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow }
        if ($choice -ne '1') { Read-Host 'Press Enter to return to the menu' | Out-Null }
    }
}


if (-not $NoRun) {
    switch ($Action) {
        'Menu' { Start-LabConsole }
        'Status' { Get-ConsoleStatus }
        'Prepare' { Show-ConsolePreparation }
        default { Invoke-ConsoleAction -Action $Action }
    }
}
