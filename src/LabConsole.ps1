# Console functions are bundled with the core into Windows-Cyber-Drill.ps1.
function Get-ConsoleStatus {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $realtime = 'Unknown'; $tamper = 'Unknown'; $defenderError = $null
    try {
        $defender = Get-MpComputerStatus -ErrorAction Stop
        if ($defender.RealTimeProtectionEnabled -is [bool]) { $realtime = if ($defender.RealTimeProtectionEnabled) { 'On' } else { 'Off' } }
        if ($defender.IsTamperProtected -is [bool]) { $tamper = if ($defender.IsTamperProtected) { 'On' } else { 'Off' } }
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
        if (Test-Path -LiteralPath (Join-Path $directory 'console-active.json') -ErrorAction Stop) { $recovery = 'Saved baseline - option 5 restores it' }
        elseif ((Test-Path -LiteralPath (Join-Path $directory 'active.json')) -or (Test-Path -LiteralPath (Join-Path $directory 'snapshot-profile.json'))) { $recovery = 'Earlier toolkit baseline - option 5 can recover it' }
    } catch { $recovery = 'Open as Administrator to read the baseline' }
    [pscustomobject]@{
        Computer = $env:COMPUTERNAME; OperatingSystem = $os.Caption
        IsAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        RealtimeProtection = $realtime; TamperProtection = $tamper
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
 Feature      : $($Status.DefenderFeature)
 Firewall     : $($Status.Firewall)
 Recovery     : $($Status.Recovery)
----------------------------------------------------------------------
 [1] Prepare and troubleshoot       - Tamper Protection and prerequisites
 [2] Disable Defender real-time     - Windows 10/11 and Windows Server
 [3] Uninstall Defender Antivirus   - Windows Server feature removal
 [4] Disable Windows Firewall       - Domain, Private, and Public
 [5] Restore all recorded changes   - Includes Server feature reinstall

 [S] Check current status
 [H] Help and platform support
 [0] Exit
----------------------------------------------------------------------
 For isolated lab VMs. Disable/uninstall actions reduce protection.
"@
}

function Show-ConsolePreparation {
    [CmdletBinding()]
    param([switch]$Interactive)
    do {
        $status = Get-ConsoleStatus
        Write-Host 'PREPARATION AND TROUBLESHOOTING' -ForegroundColor Cyan
        Write-Host "Administrator: $($status.IsAdministrator) | Real-time: $($status.RealtimeProtection) | Tamper Protection: $($status.TamperProtection)"
        Write-Host "Execution policy: $(Get-ExecutionPolicy)"
        if (-not $status.IsAdministrator) { Write-Warning 'Open this tool using Run as administrator before changing controls.' }
        if ($status.TamperProtection -eq 'On') {
            Write-Host 'Defender changes are currently blocked by Tamper Protection.' -ForegroundColor Yellow
            Write-Host 'For an unmanaged disposable VM: Windows Security > Virus & threat protection > Manage settings > Tamper Protection > Off.'
            Write-Host 'For managed devices, use the authorized management policy or Defender troubleshooting window.'
            Write-Host 'This tool opens the settings and checks the result. It cannot force a protected setting off.'
        } elseif ($status.TamperProtection -eq 'Off') {
            Write-Host 'Tamper Protection is off. Option 2 still verifies Defender mode and the effective result.' -ForegroundColor Green
        } else { Write-Warning 'Defender status is unavailable. The feature may be absent or its provider may not be accessible.' }
        Write-Host 'Firewall changes do not require Tamper Protection to be disabled.'
        Write-Host 'After the exercise, restore any Tamper Protection setting you changed manually.'
        if (-not $Interactive) { return $status }
        $choice = (Read-Host '[O] Open Windows Security  [R] Refresh status  [0] Back').Trim().ToUpperInvariant()
        if ($choice -eq 'O') {
            try { Start-Process -FilePath 'windowsdefender:' -WindowStyle Normal -ErrorAction Stop | Out-Null }
            catch { Write-Warning 'Windows Security could not be opened. Use the settings UI or management console available on this device.' }
        }
    } while ($choice -ne '0')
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
        return $state
    }
    $state = [pscustomobject]@{
        ConsoleSchema = 1; SchemaVersion = 1; RunId = [guid]::NewGuid().ToString()
        Computer = $env:COMPUTERNAME; MachineId = Get-DrillMachineId
        CreatedUtc = [DateTime]::UtcNow.ToString('o'); Entries = @()
        FeatureBefore = $null; FeaturePhase = 'None'; FeatureBoot = $null; LegacyFiles = @()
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
                throw 'Defender is installed but its service is not running. Check service health and policy, then retry option 5.'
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
    if ($errors.Count -or $reboot) {
        return [pscustomobject]@{
            Status = $(if ($errors.Count) { 'RestoreIncomplete' } else { 'RestartRequired' })
            RestartRequired = $reboot; Restored = $false; Errors = ($errors -join '; ')
            NextStep = 'Keep the baseline. Restart if requested, then run option 5 again.'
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
    param([Parameter(Mandatory)][ValidateSet('DisableDefender', 'UninstallDefender', 'DisableFirewall', 'Restore')][string]$Action)
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, $Action)) { return }
    Assert-DrillAdministrator
    if ($Action -eq 'UninstallDefender') {
        if ((Get-DrillPlatformKind) -eq 'Client') {
            return [pscustomobject]@{ Status = 'Unsupported'; Detail = 'Windows 10/11 has no supported Defender feature-removal path in this tool. Option 2 changes real-time protection only.' }
        }
        Assert-DrillFullAntivirusPlatform
        $feature = Read-DrillServerAntivirus
        if (-not $feature.Installed) {
            return [pscustomobject]@{
                Status = $(if ($feature.ServiceRunning) { 'RestartRequired' } else { 'AlreadyAbsent' })
                Detail = 'The feature is already absent or awaiting reboot. Use option 5 to recover a recorded uninstall.'
            }
        }
    }
    if ($Action -in @('DisableDefender', 'UninstallDefender')) {
        $status = Get-MpComputerStatus -ErrorAction Stop
        if ($status.IsTamperProtected) {
            return [pscustomobject]@{ Status = 'Blocked'; Detail = 'Tamper Protection is on. Choose option 1 to open settings and refresh its state. No security setting was changed.' }
        }
        if ($Action -eq 'DisableDefender') { Assert-DrillPreflight -Controls DefenderRealtime }
    }
    $directory = Initialize-DrillStateDirectory
    $lock = $null
    try {
        $lock = [IO.File]::Open((Join-Path $directory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
        $state = Read-ConsoleState -Directory $directory
        if ($Action -eq 'Restore' -and -not @($state.Entries).Count -and $null -eq $state.FeatureBefore) {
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
        if ($Action -eq 'UninstallDefender') {
            $before = Read-DrillServerAntivirus
            if (-not $before.Installed) {
                if ($before.ServiceRunning) { throw 'Defender feature removal is incomplete. Restart and inspect the service state.' }
                return [pscustomobject]@{ Status = 'AlreadyAbsent'; Detail = 'The Defender Antivirus feature is already absent.' }
            }
            if ($null -eq $state.FeatureBefore) { $state.FeatureBefore = $before }
            $state.FeaturePhase = 'RemovalRequested'
            $state.FeatureBoot = Get-DrillBootId
            Save-ConsoleState -Directory $directory -State $state
            Initialize-DrillEventSource
            Write-DrillRecord -Directory $directory -RunId $state.RunId -Action Started -Detail 'Server Defender feature removal requested.'
            try { Remove-DrillServerAntivirus }
            catch { throw "Feature removal failed or may be incomplete: $($_.Exception.Message). Keep the baseline, restart if needed, and use option 5." }
            Write-DrillRecord -Directory $directory -RunId $state.RunId -Action RestartRequired -Detail 'Server Defender removal submitted; verify after restart.'
            return [pscustomobject]@{ Status = 'RestartRequired'; Detail = 'Defender removal was submitted. Restart, then check status. Option 5 can reinstall the feature.' }
        }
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
            throw "$Action failed: $failure. Rollback error: $rollbackError. Baseline retained; use option 5."
        }
        [pscustomobject]@{
            Status = 'Applied'; Action = $Action; RunId = $state.RunId
            Detail = $(if ($Action -eq 'DisableDefender') { 'Real-time protection is off. Full persistent antivirus disablement is not established.' } else { 'Domain, Private, and Public firewall profiles are disabled.' })
        }
    } finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Show-ConsoleHelp {
    Write-Host 'This console manages Microsoft Defender and Windows Firewall on the local lab VM.'
    Write-Host '1: Diagnose prerequisites and open Windows Security. Tamper Protection is changed through supported UI or management controls.'
    Write-Host '2: Disable Defender real-time protection. Windows or policy may re-enable it.'
    Write-Host '3: Remove the Defender feature on Windows Server 2022/2025. Full uninstall on Windows 10/11 is not implemented.'
    Write-Host '4: Disable all three firewall profiles. It does not depend on Tamper Protection.'
    Write-Host '5: Restore saved values, including earlier toolkit baselines. Reinstall a Server feature removed by this tool; reboot and select 5 again to finish.'
    Write-Host 'Restore covers recorded settings. Restore manual Tamper Protection changes in the UI. Feature reinstall does not reconstruct antivirus history or unrecorded settings.'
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
                '3' { Invoke-ConsoleAction -Action UninstallDefender | Format-List }
                '4' { Invoke-ConsoleAction -Action DisableFirewall | Format-List }
                '5' { Invoke-ConsoleAction -Action Restore | Format-List }
                'S' { Get-ConsoleStatus | Format-List }
                'H' { Show-ConsoleHelp }
                default { Write-Host 'Choose 1-5, S, H, or 0.' -ForegroundColor Yellow }
            }
        } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow }
        if ($choice -ne '1') { Read-Host 'Press Enter to return to the menu' | Out-Null }
    }
}
