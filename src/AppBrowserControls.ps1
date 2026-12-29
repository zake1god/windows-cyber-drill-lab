# App & browser controls use fixed identifiers; saved state never supplies registry paths.
function Get-AppBrowserDefinitions {
    $system = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
    $edge = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    $phishing = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WTDS\Components'
    @(
        [pscustomobject]@{ Id = 'CheckAppsFiles'; Kind = 'Registry'; Path = $system; Name = 'EnableSmartScreen'; MinBuild = 15063; Policy = $true; User = $false }
        [pscustomobject]@{ Id = 'EdgeSmartScreen'; Kind = 'Registry'; Path = $edge; Name = 'SmartScreenEnabled'; MinBuild = 15063; Policy = $true; User = $false }
        [pscustomobject]@{ Id = 'EdgePuaDownloads'; Kind = 'Registry'; Path = $edge; Name = 'SmartScreenPuaEnabled'; MinBuild = 15063; Policy = $true; User = $false }
        [pscustomobject]@{ Id = 'StoreAppSmartScreen'; Kind = 'Registry'; Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost'; Name = 'EnableWebContentEvaluation'; MinBuild = 15063; Policy = $false; User = $true }
        foreach ($name in @('ServiceEnabled', 'NotifyMalicious', 'NotifyPasswordReuse', 'NotifyUnsafeApp', 'CaptureThreatWindow')) {
            [pscustomobject]@{ Id = "Phishing.$name"; Kind = 'Registry'; Path = $phishing; Name = $name; MinBuild = $(if ($name -eq 'CaptureThreatWindow') { 26100 } else { 22621 }); Policy = $true; User = $false }
        }
        [pscustomobject]@{ Id = 'PuaApps'; Kind = 'Pua'; MinBuild = 15063; Policy = $false; User = $false }
        foreach ($mapping in @(
            @('DEP', 'Dep', 'Enable'), @('SEHOP', 'Sehop', 'Enable'),
            @('ForceRelocateImages', 'Aslr', 'ForceRelocateImages'), @('BottomUp', 'Aslr', 'BottomUp'),
            @('HighEntropy', 'Aslr', 'HighEntropy'), @('CFG', 'Cfg', 'Enable'), @('TerminateOnError', 'Heap', 'TerminateOnError')
        )) {
            [pscustomobject]@{ Id = "Exploit.$($mapping[0])"; Kind = 'Mitigation'; Name = $mapping[0]; Group = $mapping[1]; Field = $mapping[2]; MinBuild = 16299; Policy = $false; User = $false }
        }
    )
}

function Get-AppBrowserDefinition {
    param([string]$Id)
    $match = @(Get-AppBrowserDefinitions | Where-Object Id -eq $Id)
    if ($match.Count -ne 1) { throw "Unknown App & browser control: $Id" }
    $match[0]
}

function Get-AppBrowserUserSid { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }

function Get-AppBrowserPlatform {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $edition = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction Stop).EditionID
    [pscustomobject]@{ Client = ($os.ProductType -eq 1); Build = [int]$os.BuildNumber; PolicyEdition = ($edition -match '^(Professional|Enterprise|Education|IoTEnterprise)') }
}

function Read-AppBrowserValue {
    param($Definition)
    switch ($Definition.Kind) {
        'Registry' {
            $exists = $false; $value = $null
            if (Test-Path -LiteralPath $Definition.Path -ErrorAction Stop) {
                $key = Get-Item -LiteralPath $Definition.Path -ErrorAction Stop
                $exists = $key.GetValueNames() -contains $Definition.Name
                if ($exists) {
                    if ($key.GetValueKind($Definition.Name).ToString() -ne 'DWord') { throw 'Expected a DWORD setting; no replacement is permitted.' }
                    $rawValue = $key.GetValue($Definition.Name)
                    if ($null -eq $rawValue) { throw 'The registry value changed during inspection. Retry the operation.' }
                    $value = [int]$rawValue
                    if ($value -notin @(0, 1)) { throw 'Unexpected policy value; inspect this setting manually.' }
                }
            }
            return [pscustomobject]@{ Exists = $exists; Value = $value }
        }
        'Pua' {
            $rawValue = (Get-MpPreference -ErrorAction Stop).PUAProtection
            if ($null -eq $rawValue) { throw 'Defender PUA preference is unavailable.' }
            $value = [int]$rawValue
            if ($value -notin @(0, 1, 2)) { throw 'Unknown Defender PUA preference.' }
            return [pscustomobject]@{ Value = $value }
        }
        'Mitigation' {
            $mitigations = Get-ProcessMitigation -System -ErrorAction Stop
            $value = [string]$mitigations.($Definition.Group).($Definition.Field)
            if ($value -notin @('ON', 'OFF', 'NOTSET')) { throw 'The system mitigation value is unavailable or unsupported.' }
            return [pscustomobject]@{ Value = $value }
        }
    }
}

function Set-AppBrowserValue {
    param($Definition, $Value)
    switch ($Definition.Kind) {
        'Registry' {
            if ($Value.Exists) {
                if (-not (Test-Path -LiteralPath $Definition.Path)) { New-Item -Path $Definition.Path -Force -ErrorAction Stop | Out-Null }
                New-ItemProperty -LiteralPath $Definition.Path -Name $Definition.Name -PropertyType DWord -Value $Value.Value -Force -ErrorAction Stop | Out-Null
            } elseif ((Read-AppBrowserValue -Definition $Definition).Exists) {
                Remove-ItemProperty -LiteralPath $Definition.Path -Name $Definition.Name -ErrorAction Stop
            }
        }
        'Pua' { Set-MpPreference -PUAProtection $Value.Value -ErrorAction Stop }
        'Mitigation' {
            if ($Value.Value -eq 'NOTSET') { Set-ProcessMitigation -System -Remove -Disable $Definition.Name -ErrorAction Stop | Out-Null }
            elseif ($Value.Value -eq 'ON') { Set-ProcessMitigation -System -Enable $Definition.Name -ErrorAction Stop | Out-Null }
            else { Set-ProcessMitigation -System -Disable $Definition.Name -ErrorAction Stop | Out-Null }
        }
    }
}

function Test-AppBrowserValue {
    param($Definition, $Expected)
    $actual = Read-AppBrowserValue -Definition $Definition
    if ($Definition.Kind -eq 'Registry' -and $actual.Exists -ne $Expected.Exists) { return $false }
    $actual.Value -eq $Expected.Value
}

function Wait-AppBrowserValue {
    param($Definition, $Expected)
    for ($attempt = 0; $attempt -lt 5; $attempt++) {
        if (Test-AppBrowserValue -Definition $Definition -Expected $Expected) { return }
        if ($attempt -lt 4) { Start-Sleep -Milliseconds 200 }
    }
    throw "Configuration readback failed for $($Definition.Id). Check management policy and refresh the status."
}

function Assert-AppBrowserEntries {
    param([object[]]$Entries)
    if ($Entries.Count -gt @(Get-AppBrowserDefinitions).Count) { throw 'Invalid App & browser baseline count.' }
    $seen = @{}
    foreach ($entry in $Entries) {
        $definition = Get-AppBrowserDefinition -Id $entry.Id
        if ($seen.ContainsKey($entry.Id)) { throw 'Duplicate App & browser baseline entry.' }
        $seen[$entry.Id] = $true
        if ($definition.User) {
            try { $null = New-Object Security.Principal.SecurityIdentifier($entry.UserSid) }
            catch { throw 'Invalid user identity in App & browser baseline.' }
        }
        if ($definition.Kind -eq 'Registry') {
            if ($entry.Before.Exists -isnot [bool]) { throw 'Invalid registry baseline presence flag.' }
            if ($entry.Before.Exists) {
                if (($entry.Before.Value -isnot [int] -and $entry.Before.Value -isnot [long]) -or $entry.Before.Value -notin @(0, 1)) { throw 'Invalid registry baseline value.' }
            } elseif ($null -ne $entry.Before.Value) { throw 'Absent registry baseline must not contain a value.' }
        } elseif ($definition.Kind -eq 'Pua') {
            if (($entry.Before.Value -isnot [int] -and $entry.Before.Value -isnot [long]) -or $entry.Before.Value -notin @(0, 1, 2)) { throw 'Invalid PUA baseline.' }
        } elseif ($entry.Before.Value -notin @('ON', 'OFF', 'NOTSET')) { throw 'Invalid mitigation baseline.' }
    }
}

function Get-AppBrowserPlan {
    param($Platform)
    $entries = @(); $skipped = @()
    foreach ($definition in Get-AppBrowserDefinitions) {
        if ($Platform.Build -lt $definition.MinBuild -or ($definition.Policy -and -not $Platform.PolicyEdition)) {
            $skipped += "$($definition.Id): unsupported Windows build or edition."
            continue
        }
        try {
            if ($definition.Kind -eq 'Pua') {
                $defender = Get-MpComputerStatus -ErrorAction Stop
                if ($defender.IsTamperProtected -isnot [bool] -or $defender.IsTamperProtected) { throw 'Tamper Protection must permit the change; use option 1, then retry option 5.' }
            }
            $before = Read-AppBrowserValue -Definition $definition
            $target = if ($definition.Kind -eq 'Registry') { [pscustomobject]@{ Exists = $true; Value = 0 } }
                elseif ($definition.Kind -eq 'Pua') { [pscustomobject]@{ Value = 0 } }
                else { [pscustomobject]@{ Value = 'OFF' } }
            $entries += [pscustomobject]@{ Id = $definition.Id; UserSid = $(if ($definition.User) { Get-AppBrowserUserSid } else { $null }); Before = $before; Target = $target }
        } catch { $skipped += "$($definition.Id): $($_.Exception.Message)" }
    }
    [pscustomobject]@{ Entries = $entries; Skipped = $skipped }
}

function Restore-AppBrowserEntries {
    param([object[]]$Entries)
    $errors = @()
    for ($index = $Entries.Count - 1; $index -ge 0; $index--) {
        $entry = $Entries[$index]
        try {
            $definition = Get-AppBrowserDefinition -Id $entry.Id
            if ($definition.User -and $entry.UserSid -ne (Get-AppBrowserUserSid)) { throw 'Run recovery as the same user who captured the Store app setting.' }
            if (-not (Test-AppBrowserValue -Definition $definition -Expected $entry.Before)) {
                Set-AppBrowserValue -Definition $definition -Value $entry.Before
                Wait-AppBrowserValue -Definition $definition -Expected $entry.Before
            }
        } catch { $errors += "$($entry.Id): $($_.Exception.Message)" }
    }
    if ($errors.Count) { throw ($errors -join '; ') }
}

function Invoke-AppBrowserConfiguration {
    param([string]$Directory, $State)
    $platform = Get-AppBrowserPlatform
    if (-not $platform.Client -or $platform.Build -lt 15063) {
        return [pscustomobject]@{ Status = 'Unsupported'; Detail = 'This App & browser profile targets Windows 10/11 client. No changes were made.' }
    }
    $plan = Get-AppBrowserPlan -Platform $platform
    if (-not @($plan.Entries).Count) {
        return [pscustomobject]@{ Status = 'Blocked'; AllControlsOff = $false; Skipped = $plan.Skipped; Detail = 'No available controls could be prepared.' }
    }
    foreach ($entry in $plan.Entries) {
        $existing = @($State.AppBrowserEntries | Where-Object Id -eq $entry.Id)
        if ($existing.Count -and $entry.UserSid -and $existing[0].UserSid -ne $entry.UserSid) { throw 'An App & browser baseline already belongs to another user. Restore it first.' }
        if (-not $existing.Count) { $State.AppBrowserEntries = @($State.AppBrowserEntries) + $entry }
    }
    Assert-AppBrowserEntries -Entries @($State.AppBrowserEntries)
    Save-ConsoleState -Directory $Directory -State $State
    $attempted = @()
    try {
        Initialize-DrillEventSource
        Write-DrillRecord -Directory $Directory -RunId $State.RunId -Action Started -Detail 'App & browser control configuration requested.'
        foreach ($entry in $plan.Entries) {
            $definition = Get-AppBrowserDefinition -Id $entry.Id
            if (-not (Test-AppBrowserValue -Definition $definition -Expected $entry.Target)) {
                if ($definition.Kind -eq 'Mitigation' -and $State.AppBrowserRestartBoot -ne (Get-DrillBootId)) {
                    $State.AppBrowserRestartBoot = Get-DrillBootId
                    Save-ConsoleState -Directory $Directory -State $State
                }
                $attempted += $entry
                Set-AppBrowserValue -Definition $definition -Value $entry.Target
                Wait-AppBrowserValue -Definition $definition -Expected $entry.Target
            }
        }
        Write-DrillRecord -Directory $Directory -RunId $State.RunId -Action ConfigurationVerified -Detail 'App & browser stored settings verified; runtime and remaining controls require review.'
    } catch {
        $failure = $_.Exception.Message; $rollbackError = $null
        try { Restore-AppBrowserEntries -Entries $attempted } catch { $rollbackError = $_.Exception.Message }
        throw "App & browser configuration failed: $failure. Rollback error: $rollbackError. Baseline retained; use option 4. Restart if exploit settings were attempted."
    }
    [pscustomobject]@{
        Status = 'ConfiguredReviewRequired'; AllControlsOff = $false; RunId = $State.RunId
        ConfigurationVerified = $true; RuntimeVerified = $false
        Configured = @($plan.Entries | ForEach-Object Id); Skipped = @($plan.Skipped)
        RestartRequired = [bool]($State.AppBrowserRestartBoot -and $State.AppBrowserRestartBoot -eq (Get-DrillBootId))
        ManualSteps = @('Review Smart App Control on Windows 11 if present.', 'Review program-specific exploit overrides and any isolated browsing feature.', 'Verify Edge settings and edge://policy; unmanaged Edge may ignore its policies.', 'Verify Windows Security toggles after restart; local policy values do not prove effective behavior.')
        Detail = 'Option 4 restores recorded settings. Smart App Control and program-specific mitigations are not changed automatically.'
    }
}

function Get-AppBrowserStatus {
    $rows = foreach ($definition in Get-AppBrowserDefinitions) {
        try { [pscustomobject]@{ Control = $definition.Id; Configuration = (Read-AppBrowserValue -Definition $definition); Error = $null } }
        catch { [pscustomobject]@{ Control = $definition.Id; Configuration = $null; Error = $_.Exception.Message } }
    }
    $smartApp = 'Unknown'
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        $property = $status.PSObject.Properties['SmartAppControlState']
        if ($null -ne $property -and -not [string]::IsNullOrWhiteSpace([string]$property.Value)) { $smartApp = [string]$property.Value }
    } catch { }
    [pscustomobject]@{ Controls = @($rows); SmartAppControl = $smartApp; RuntimeVerified = $false; Detail = 'Configuration readback only. Review Windows Security and browser policy before taking a checkpoint.' }
}

function Show-AppBrowserAction {
    $result = Invoke-ConsoleAction -Action DisableAppBrowser
    if ($null -eq $result) { return }
    $result | Format-List Status, ConfigurationVerified, RuntimeVerified, AllControlsOff, RestartRequired, Detail
    foreach ($field in @('Configured', 'Skipped', 'ManualSteps')) {
        if ($null -ne $result.PSObject.Properties[$field]) {
            Write-Host "$($field):" -ForegroundColor Cyan
            foreach ($item in @($result.$field)) { Write-Host "  - $item" }
        }
    }
    Write-Host 'Review the remaining controls in Windows Security > App & browser control.'
    try { Start-Process -FilePath 'windowsdefender://appbrowser' -WindowStyle Normal -ErrorAction Stop | Out-Null }
    catch { Write-Warning 'Open Windows Security > App & browser control manually.' }
}
