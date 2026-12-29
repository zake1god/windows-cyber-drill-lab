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
 [5] Disable App & browser controls - Supported settings + manual review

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
    $appBrowser = $State.PSObject.Properties['AppBrowserEntries']
    if ($null -ne $appBrowser) { Assert-AppBrowserEntries -Entries @($appBrowser.Value) }
    $appBoot = $State.PSObject.Properties['AppBrowserRestartBoot']
    if ($null -ne $appBoot -and $null -ne $appBoot.Value -and
        ($appBoot.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($appBoot.Value) -or $appBoot.Value.Length -gt 128)) { throw 'Invalid App & browser boot identity.' }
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
        if ($null -eq $state.PSObject.Properties['AppBrowserEntries']) { $state | Add-Member -NotePropertyName AppBrowserEntries -NotePropertyValue @() }
        if ($null -eq $state.PSObject.Properties['AppBrowserRestartBoot']) { $state | Add-Member -NotePropertyName AppBrowserRestartBoot -NotePropertyValue $null }
        return $state
    }
    $state = [pscustomobject]@{
        ConsoleSchema = 1; SchemaVersion = 1; RunId = [guid]::NewGuid().ToString()
        Computer = $env:COMPUTERNAME; MachineId = Get-DrillMachineId
        CreatedUtc = [DateTime]::UtcNow.ToString('o'); Entries = @()
        FeatureBefore = $null; FeaturePhase = 'None'; FeatureBoot = $null; LegacyFiles = @(); TamperBefore = $null
        AppBrowserEntries = @(); AppBrowserRestartBoot = $null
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
    if (@($State.AppBrowserEntries).Count) {
        try {
            $mitigationChange = $false
            foreach ($entry in @($State.AppBrowserEntries | Where-Object Id -like 'Exploit.*')) {
                try {
                    if (-not (Test-AppBrowserValue -Definition (Get-AppBrowserDefinition -Id $entry.Id) -Expected $entry.Before)) { $mitigationChange = $true }
                } catch { $mitigationChange = $true }
            }
            if ($mitigationChange) {
                $State.AppBrowserRestartBoot = Get-DrillBootId
                Save-ConsoleState -Directory $Directory -State $State
            }
            Restore-AppBrowserEntries -Entries @($State.AppBrowserEntries)
        } catch { $errors += $_.Exception.Message }
        if ($State.AppBrowserRestartBoot -and $State.AppBrowserRestartBoot -eq (Get-DrillBootId)) { $reboot = $true }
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
    param([Parameter(Mandatory)][ValidateSet('PrepareDefender', 'DisableDefender', 'DisableFirewall', 'DisableAppBrowser', 'Restore')][string]$Action)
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
        if ($Action -eq 'Restore' -and -not @($state.Entries).Count -and -not @($state.AppBrowserEntries).Count -and $null -eq $state.FeatureBefore -and $null -eq $state.TamperBefore) {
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
        if ($Action -eq 'DisableAppBrowser') { return Invoke-AppBrowserConfiguration -Directory $directory -State $state }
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
    Write-Host '5: Configure supported App & browser controls off and open the review page. Smart App Control and per-program exploit overrides require manual review.'
    Write-Host 'App & browser policy readback does not verify runtime enforcement. Restart after system mitigation changes; option 4 restores recorded preferences.'
    Write-Host 'Recovery can reinstall a Server feature removed by an earlier version; reboot and select 4 again to finish.'
    Write-Host 'Restore manual Tamper Protection changes in the UI. Feature reinstall does not reconstruct antivirus history or unrecorded settings.'
    Write-Host 'Third-party antivirus products are not disabled or uninstalled by this tool.'
    Write-Host 'Keep a pre-drill VM snapshot. No reboot is automatic. Event logging and forwarding are preserved.'
}

function Start-LabConsole {
    while ($true) {
        try { Clear-Host } catch { }
        Write-Host (Get-ConsoleMenuText -Status (Get-ConsoleStatus)) -ForegroundColor Cyan
        $choice = (Read-Host 'Choose a menu option using your keyboard [1,2,3,4,5,S,H,0]').Trim().ToUpperInvariant()
        if ($choice -eq '0') { return }
        try {
            switch ($choice) {
                '1' { Show-ConsolePreparation -Interactive }
                '2' { Invoke-ConsoleAction -Action DisableDefender | Format-List }
                '3' { Invoke-ConsoleAction -Action DisableFirewall | Format-List }
                '4' { Invoke-ConsoleAction -Action Restore | Format-List }
                '5' { Show-AppBrowserAction }
                'S' { Get-ConsoleStatus | Format-List }
                'H' { Show-ConsoleHelp }
                default { Write-Host 'Choose 1-5, S, H, or 0.' -ForegroundColor Yellow }
            }
        } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow }
        if ($choice -ne '1') { Read-Host 'Press Enter to return to the menu' | Out-Null }
    }
}
