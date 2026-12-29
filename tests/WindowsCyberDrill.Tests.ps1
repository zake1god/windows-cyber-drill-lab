#requires -Version 5.1
# Every security-setting adapter is mocked. These tests never alter host defenses.
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force

Describe 'PowerShell source syntax' {
    It 'parses every repository PowerShell file' {
        $root = Split-Path $PSScriptRoot -Parent
        foreach ($folder in @('src', 'scripts', 'tests')) {
            foreach ($file in (Get-ChildItem (Join-Path $root $folder) -Recurse -File | Where-Object Extension -in '.ps1', '.psm1')) {
                $errors = $null
                $tokens = $null
                [Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors) | Out-Null
                @($errors).Count | Should -Be 0 -Because $file.Name
            }
        }
    }
}

InModuleScope WindowsCyberDrill {
    Describe 'Configuration transaction and rollback' {
        BeforeEach {
            $script:TestStateDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            New-Item -ItemType Directory $script:TestStateDirectory | Out-Null
            $script:MockState = @{
                'DefenderRealtime/Local' = [pscustomobject]@{ Disabled = $false; EffectiveEnabled = $true }
                'Firewall/Private' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'Firewall/Domain' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'Firewall/Public' = [pscustomobject]@{ Enabled = 'False'; EffectiveEnabled = 'False' }
                'UacAdminPrompt/Local' = [pscustomobject]@{ Exists = $false; Value = $null }
            }
            Mock Assert-DrillAdministrator {}
            Mock Initialize-DrillStateDirectory { $script:TestStateDirectory }
            Mock Get-DrillStateDirectory { $script:TestStateDirectory }
            Mock Get-DrillMachineId { 'test-machine-id' }
            Mock Assert-DrillPreflight {}
            Mock Initialize-DrillEventSource {}
            Mock Write-DrillRecord {}
            Mock Start-Sleep {}
            Mock Read-DrillControl { param($Kind, $Name) $script:MockState["$Kind/$Name"] }
            Mock Set-DrillControl { param($Entry, $Value) $script:MockState["$($Entry.Kind)/$($Entry.Name)"] = $Value }
            $script:ApplyParameters = @{
                Mode = 'Apply'; Controls = @('DefenderRealtime', 'Firewall', 'UacAdminPrompt')
                FirewallProfiles = @('Domain', 'Private', 'Public')
                LabMachineName = $env:COMPUTERNAME; SnapshotReference = 'test-snapshot'
                Confirm = $false
            }
        }

        It 'defaults to read-only audit' {
            $result = Invoke-DrillConfiguration
            $result.Controls.Count | Should -Be 5
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
        }

        It 'reports an unavailable audit control without claiming it is disabled' {
            Mock Read-DrillControl { throw 'Unavailable' } -ParameterFilter { $Kind -eq 'DefenderRealtime' }
            $result = Invoke-DrillConfiguration
            $result.Controls[0].Error | Should -Be 'Unavailable'
            $result.Controls[0].State | Should -BeNullOrEmpty
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'makes no writes during Apply WhatIf' {
            Invoke-DrillConfiguration @script:ApplyParameters -WhatIf
            Should -Invoke Assert-DrillAdministrator -Times 0 -Exactly
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'makes no writes during Restore WhatIf' {
            Invoke-DrillConfiguration -Mode Restore -WhatIf
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'rejects a different target machine before any writes' {
            $script:ApplyParameters.LabMachineName = 'not-this-machine'
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*LabMachineName*'
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
        }

        It 'requires a snapshot reference' {
            $script:ApplyParameters.SnapshotReference = ' '
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*SnapshotReference*'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'requires explicit controls' {
            $script:ApplyParameters.Controls = @()
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*Controls*'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'does not create a baseline if preflight fails' {
            Mock Assert-DrillPreflight { throw 'Tamper Protection is enabled.' }
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*Tamper Protection*'
            Test-Path (Join-Path $script:TestStateDirectory 'active.json') | Should -BeFalse
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'saves the complete baseline before the first setter' {
            Mock Set-DrillControl {
                param($Entry, $Value)
                $saved = Get-Content (Join-Path $script:TestStateDirectory 'active.json') -Raw | ConvertFrom-Json
                $saved.Entries.Count | Should -Be 5
                $script:MockState["$($Entry.Kind)/$($Entry.Name)"] = $Value
            }
            $result = Invoke-DrillConfiguration @script:ApplyParameters
            $result.Status | Should -Be 'Applied'
            $saved = Get-Content (Join-Path $script:TestStateDirectory 'active.json') -Raw | ConvertFrom-Json
            ($saved.Entries | Where-Object Kind -eq 'DefenderRealtime').Before.Disabled | Should -BeFalse
            ($saved.Entries | Where-Object Name -eq 'Public').Before.Enabled | Should -Be 'False'
        }

        It 'restores the exact baseline including an absent UAC value and an already disabled profile' {
            $applied = Invoke-DrillConfiguration @script:ApplyParameters
            $result = Invoke-DrillConfiguration -Mode Restore -Confirm:$false
            $result.Status | Should -Be 'Restored'
            $script:MockState['DefenderRealtime/Local'].Disabled | Should -BeFalse
            $script:MockState['Firewall/Private'].Enabled | Should -Be 'True'
            $script:MockState['Firewall/Public'].Enabled | Should -Be 'False'
            $script:MockState['UacAdminPrompt/Local'].Exists | Should -BeFalse
            Test-Path (Join-Path $script:TestStateDirectory 'active.json') | Should -BeFalse
            Test-Path (Join-Path $script:TestStateDirectory "$($applied.RunId).restored.json") | Should -BeTrue
        }

        It 'rejects repeat Apply without overwriting the baseline' {
            $result = Invoke-DrillConfiguration @script:ApplyParameters
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*active baseline*'
            $saved = Get-Content (Join-Path $script:TestStateDirectory 'active.json') -Raw | ConvertFrom-Json
            $saved.RunId | Should -Be $result.RunId
            Should -Invoke Set-DrillControl -Times 5 -Exactly
        }

        It 'deduplicates controls and profiles' {
            $script:ApplyParameters.Controls = @('Firewall', 'Firewall')
            $script:ApplyParameters.FirewallProfiles = @('Private', 'Private')
            Invoke-DrillConfiguration @script:ApplyParameters
            Should -Invoke Set-DrillControl -Times 1 -Exactly
        }

        It 'rolls back a setter that throws after partially changing state' {
            Mock Set-DrillControl {
                param($Entry, $Value)
                $script:MockState["$($Entry.Kind)/$($Entry.Name)"] = $Value
                if ($Entry.Kind -eq 'Firewall' -and $Entry.Name -eq 'Domain' -and $Value.Enabled -eq 'False') { throw 'Partial setter failure' }
            }
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*Partial setter failure*'
            $script:MockState['DefenderRealtime/Local'].Disabled | Should -BeFalse
            $script:MockState['Firewall/Domain'].Enabled | Should -Be 'True'
            Test-Path (Join-Path $script:TestStateDirectory 'active.json') | Should -BeTrue
            Should -Invoke Set-DrillControl -Times 0 -Exactly -ParameterFilter { $Entry.Kind -eq 'UacAdminPrompt' }
        }

        It 'fails when the effective state does not match even if the setter succeeds' {
            Mock Set-DrillControl {} -ParameterFilter { $Entry.Kind -eq 'DefenderRealtime' }
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*Verification failed*'
            Test-Path (Join-Path $script:TestStateDirectory 'active.json') | Should -BeTrue
            Should -Invoke Set-DrillControl -Times 0 -Exactly -ParameterFilter { $Entry.Kind -eq 'Firewall' }
        }

        It 'rolls back if the journal fails after a setting changes' {
            Mock Write-DrillRecord { throw 'Disk unavailable' } -ParameterFilter { $Action -eq 'Applied' }
            { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw '*Disk unavailable*'
            $script:MockState['DefenderRealtime/Local'].Disabled | Should -BeFalse
        }

        It 'retains the baseline and attempts every control when Restore partially fails' {
            Invoke-DrillConfiguration @script:ApplyParameters
            Mock Set-DrillControl { throw 'Restore blocked' } -ParameterFilter { $Entry.Kind -eq 'UacAdminPrompt' }
            { Invoke-DrillConfiguration -Mode Restore -Confirm:$false } | Should -Throw '*Restore blocked*'
            Test-Path (Join-Path $script:TestStateDirectory 'active.json') | Should -BeTrue
            $script:MockState['DefenderRealtime/Local'].Disabled | Should -BeFalse
            $script:MockState['Firewall/Private'].Enabled | Should -Be 'True'
        }

        It 'allows Restore to be retried after a partial failure' {
            Invoke-DrillConfiguration @script:ApplyParameters
            Mock Wait-DrillControlValue { throw 'Policy delay' }
            { Invoke-DrillConfiguration -Mode Restore -Confirm:$false } | Should -Throw '*Policy delay*'
            Mock Wait-DrillControlValue {}
            (Invoke-DrillConfiguration -Mode Restore -Confirm:$false).Status | Should -Be 'Restored'
        }

        It 'does not block a successful Restore when the journal is unavailable' {
            Invoke-DrillConfiguration @script:ApplyParameters
            Mock Write-DrillRecord { throw 'Disk unavailable' }
            (Invoke-DrillConfiguration -Mode Restore -Confirm:$false -WarningAction SilentlyContinue).Status | Should -Be 'Restored'
        }

        It 'rejects a snapshot from another machine before invoking setters' {
            Invoke-DrillConfiguration @script:ApplyParameters
            Mock Get-DrillMachineId { 'different-machine-id' }
            { Invoke-DrillConfiguration -Mode Restore -Confirm:$false } | Should -Throw '*machine identity*'
            Should -Invoke Set-DrillControl -Times 5 -Exactly
        }

        It 'rejects malformed boolean values before invoking setters' {
            Invoke-DrillConfiguration @script:ApplyParameters
            $path = Join-Path $script:TestStateDirectory 'active.json'
            $saved = Get-Content $path -Raw | ConvertFrom-Json
            $saved.Entries[0].Before.Disabled = 'false'
            $saved | ConvertTo-Json -Depth 10 | Set-Content $path
            { Invoke-DrillConfiguration -Mode Restore -Confirm:$false } | Should -Throw '*Invalid Defender*'
            Should -Invoke Set-DrillControl -Times 5 -Exactly
        }

        It 'rejects unknown snapshot controls' {
            Invoke-DrillConfiguration @script:ApplyParameters
            $path = Join-Path $script:TestStateDirectory 'active.json'
            $saved = Get-Content $path -Raw | ConvertFrom-Json
            $saved.Entries[0].Kind = 'Unknown'
            $saved | ConvertTo-Json -Depth 10 | Set-Content $path
            { Invoke-DrillConfiguration -Mode Restore -Confirm:$false } | Should -Throw '*Unknown control*'
            Should -Invoke Set-DrillControl -Times 5 -Exactly
        }

        It 'rejects concurrent mutation using an exclusive file lock' {
            $lock = [IO.File]::Open((Join-Path $script:TestStateDirectory 'operation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
            try { { Invoke-DrillConfiguration @script:ApplyParameters } | Should -Throw }
            finally { $lock.Dispose() }
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'does not invent a baseline for Restore' {
            { Invoke-DrillConfiguration -Mode Restore -Confirm:$false } | Should -Throw '*No active baseline*'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }
    }

    Describe 'Telemetry markers' {
        BeforeEach {
            Mock Get-WinEvent { [pscustomobject]@{ IsEnabled = $true; RecordCount = 10 } }
            Mock Get-Service { [pscustomobject]@{ Status = 'Running' } }
            Mock Assert-DrillAdministrator {}
            Mock Initialize-DrillEventSource {}
            Mock Write-EventLog {}
        }

        It 'inspects channels without emitting an event by default' {
            $result = Test-DrillTelemetry
            $result.Logs.Count | Should -Be 7
            $result.MarkerId | Should -BeNullOrEmpty
            $result.IngestionVerified | Should -BeFalse
            Should -Invoke Write-EventLog -Times 0 -Exactly
            Should -Invoke Initialize-DrillEventSource -Times 0 -Exactly
        }

        It 'does not register an event source or write a marker with WhatIf' {
            $result = Test-DrillTelemetry -EmitMarker -WhatIf
            $result.MarkerId | Should -BeNullOrEmpty
            Should -Invoke Initialize-DrillEventSource -Times 0 -Exactly
            Should -Invoke Write-EventLog -Times 0 -Exactly
        }

        It 'returns a marker matching the local event without claiming remote delivery' {
            $result = Test-DrillTelemetry -EmitMarker -Confirm:$false
            $result.MarkerId | Should -Match '^[0-9a-f-]{36}$'
            $result.IngestionVerified | Should -BeFalse
            $script:ExpectedMarkerId = $result.MarkerId
            Should -Invoke Write-EventLog -Times 1 -Exactly -ParameterFilter {
                $EventId -eq 1001 -and $Source -eq 'WindowsCyberDrill' -and
                ($Message | ConvertFrom-Json).MarkerId -eq $script:ExpectedMarkerId
            }
        }

        It 'reports a failed marker write as an error' {
            Mock Write-EventLog { throw 'Event service unavailable' }
            { Test-DrillTelemetry -EmitMarker -Confirm:$false } | Should -Throw '*Event service unavailable*'
        }

        It 'reports inaccessible channels as unknown' {
            Mock Get-WinEvent { throw 'Access denied' }
            $result = Test-DrillTelemetry
            $result.Logs[0].Enabled | Should -BeNullOrEmpty
            $result.Logs[0].Error | Should -Match 'Access denied'
        }
    }

    Describe 'Preflight and native command adapters' {
        BeforeEach {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $false; AMServiceEnabled = $true; AMRunningMode = 'Normal' } }
            Mock Set-MpPreference {}
            Mock Set-NetFirewallProfile {}
            Mock New-ItemProperty {}
            Mock Remove-ItemProperty {}
            Mock Read-DrillControl { [pscustomobject]@{ Exists = $true; Value = 0 } }
        }

        It 'blocks Defender changes when Tamper Protection is active' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true; AMServiceEnabled = $true; AMRunningMode = 'Normal' } }
            { Assert-DrillPreflight -Controls DefenderRealtime } | Should -Throw '*Tamper Protection*'
            Should -Invoke Set-MpPreference -Times 0 -Exactly
        }

        It 'rejects passive Defender mode' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $false; AMServiceEnabled = $true; AMRunningMode = 'Passive Mode' } }
            { Assert-DrillPreflight -Controls DefenderRealtime } | Should -Throw '*active*'
        }

        It 'changes only the documented Defender real-time preference' {
            Set-DrillControl -Entry ([pscustomobject]@{ Kind = 'DefenderRealtime'; Name = 'Local' }) -Value ([pscustomobject]@{ Disabled = $true })
            Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -eq $true }
        }

        It 'targets only the chosen local firewall profile' {
            Set-DrillControl -Entry ([pscustomobject]@{ Kind = 'Firewall'; Name = 'Private' }) -Value ([pscustomobject]@{ Enabled = 'False' })
            Should -Invoke Set-NetFirewallProfile -Times 1 -Exactly -ParameterFilter { $Name -eq 'Private' -and $PolicyStore -eq 'PersistentStore' -and $Enabled -eq 'False' }
        }

        It 'restores an absent UAC value by removing only that value' {
            Set-DrillControl -Entry ([pscustomobject]@{ Kind = 'UacAdminPrompt'; Name = 'Local' }) -Value ([pscustomobject]@{ Exists = $false; Value = $null })
            Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $Name -eq 'ConsentPromptBehaviorAdmin' -and $LiteralPath -eq $script:UacPath }
            Should -Invoke New-ItemProperty -Times 0 -Exactly
        }
    }
}
