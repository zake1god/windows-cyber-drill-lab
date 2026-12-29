#requires -Version 5.1
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsCyberDrill.psm1') -Force

InModuleScope WindowsCyberDrill {
    Describe 'Direct disable profiles and checkpoint verification' {
        BeforeEach {
            $script:ProfileDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            New-Item -ItemType Directory $script:ProfileDirectory | Out-Null
            $script:ProfileState = @{
                'DefenderRealtime/Local' = [pscustomobject]@{ Disabled = $false; EffectiveEnabled = $true }
                'Firewall/Domain' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'Firewall/Private' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'Firewall/Public' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'UacAdminPrompt/Local' = [pscustomobject]@{ Exists = $true; Value = 5 }
            }
            $script:FeatureState = [pscustomobject]@{ Installed = $true; InstallState = 'Installed'; ServiceRunning = $true }
            $script:BootId = 'boot-before'
            Mock Assert-DrillAdministrator {}
            Mock Get-DrillPlatformKind { 'Server' }
            Mock Assert-DrillFullAntivirusPlatform {}
            Mock Assert-DrillPreflight {}
            Mock Get-DrillMachineId { 'profile-machine-id' }
            Mock Get-DrillBootId { $script:BootId }
            Mock Get-DrillStateDirectory { $script:ProfileDirectory }
            Mock Initialize-DrillStateDirectory { $script:ProfileDirectory }
            Mock Initialize-DrillEventSource {}
            Mock Write-DrillRecord {}
            Mock Start-Sleep {}
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $false } }
            Mock Read-DrillServerAntivirus { $script:FeatureState }
            Mock Remove-DrillServerAntivirus {
                $script:FeatureState = [pscustomobject]@{ Installed = $false; InstallState = 'Available'; ServiceRunning = $false }
            }
            Mock Read-DrillControl { param($Kind, $Name) $script:ProfileState["$Kind/$Name"] }
            Mock Set-DrillControl { param($Entry, $Value) $script:ProfileState["$($Entry.Kind)/$($Entry.Name)"] = $Value }
        }

        It 'routes Firewall to all three profiles without changing antivirus or UAC' {
            Mock Invoke-DrillConfiguration {}
            Invoke-DrillDisableProfile -Profile Firewall
            Should -Invoke Invoke-DrillConfiguration -Times 1 -Exactly -ParameterFilter {
                $Mode -eq 'Apply' -and $Controls.Count -eq 1 -and $Controls[0] -eq 'Firewall' -and
                ($FirewallProfiles -join ',') -eq 'Domain,Private,Public'
            }
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'makes no writes for any profile with WhatIf' {
            Mock Invoke-DrillConfiguration {}
            foreach ($profile in @('All', 'Firewall', 'Antivirus')) { Invoke-DrillDisableProfile -Profile $profile -WhatIf }
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Invoke-DrillConfiguration -Times 0 -Exactly
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
        }

        It 'rejects an unidentified platform before changing firewall or UAC' {
            Mock Get-DrillPlatformKind { throw 'Platform cannot be identified' }
            { Invoke-DrillDisableProfile -Profile All } | Should -Throw '*cannot be identified*'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
        }

        It 'blocks removal when Tamper Protection is enabled' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true } }
            { Invoke-DrillDisableProfile -Profile Antivirus } | Should -Throw '*Tamper Protection*'
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
            Test-Path (Join-Path $script:ProfileDirectory 'snapshot-profile.json') | Should -BeFalse
        }

        It 'saves the full profile before any mutation and returns a pending restart' {
            Mock Set-DrillControl {
                param($Entry, $Value)
                $saved = Get-Content (Join-Path $script:ProfileDirectory 'snapshot-profile.json') -Raw | ConvertFrom-Json
                $saved.Entries.Count | Should -Be 4
                $saved.AntivirusBefore.Installed | Should -BeTrue
                $script:ProfileState["$($Entry.Kind)/$($Entry.Name)"] = $Value
            }
            $result = Invoke-DrillDisableProfile -Profile All
            $result.Status | Should -Be 'RestartRequired'
            $result.ReadyForCheckpoint | Should -BeFalse
            Should -Invoke Set-DrillControl -Times 4 -Exactly
            Should -Invoke Remove-DrillServerAntivirus -Times 1 -Exactly
        }

        It 'does not change firewall or UAC for the Antivirus profile' {
            $result = Invoke-DrillDisableProfile -Profile Antivirus
            $result.RestartRequired | Should -BeTrue
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Remove-DrillServerAntivirus -Times 1 -Exactly
        }

        It 'does not remove a feature that is already absent' {
            $script:FeatureState = [pscustomobject]@{ Installed = $false; InstallState = 'Available'; ServiceRunning = $false }
            $result = Invoke-DrillDisableProfile -Profile Antivirus
            $result.RestartRequired | Should -BeFalse
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
            (Test-DrillCheckpoint).ReadyForCheckpoint | Should -BeTrue
        }

        It 'retains the baseline and rolls back firewall and UAC when feature removal fails' {
            Mock Remove-DrillServerAntivirus { throw 'Feature servicing failed' }
            { Invoke-DrillDisableProfile -Profile All } | Should -Throw '*Feature servicing failed*'
            $script:ProfileState['Firewall/Domain'].Enabled | Should -Be 'True'
            $script:ProfileState['UacAdminPrompt/Local'].Value | Should -Be 5
            Test-Path (Join-Path $script:ProfileDirectory 'snapshot-profile.json') | Should -BeTrue
            Test-Path (Join-Path $script:ProfileDirectory 'snapshot-profile-complete.json') | Should -BeFalse
            { Test-DrillCheckpoint } | Should -Throw
        }

        It 'does not mark a checkpoint ready before reboot' {
            Invoke-DrillDisableProfile -Profile Antivirus
            { Test-DrillCheckpoint } | Should -Throw '*Restart the VM*'
        }

        It 'verifies full removal after reboot and checks all selected controls' {
            Invoke-DrillDisableProfile -Profile All
            $script:BootId = 'boot-after'
            $result = Test-DrillCheckpoint
            $result.Profile | Should -Be 'All'
            $result.ReadyForCheckpoint | Should -BeTrue
            $result.IngestionVerified | Should -BeFalse
        }

        It 'rejects a checkpoint if the feature remains installed after reboot' {
            Invoke-DrillDisableProfile -Profile Antivirus
            $script:BootId = 'boot-after'
            $script:FeatureState = [pscustomobject]@{ Installed = $true; InstallState = 'Installed'; ServiceRunning = $false }
            { Test-DrillCheckpoint } | Should -Throw '*still installed*'
        }

        It 'rejects a checkpoint if the antivirus service is still active' {
            Invoke-DrillDisableProfile -Profile Antivirus
            $script:BootId = 'boot-after'
            $script:FeatureState = [pscustomobject]@{ Installed = $false; InstallState = 'Available'; ServiceRunning = $true }
            { Test-DrillCheckpoint } | Should -Throw '*running*'
        }

        It 'rejects a checkpoint if policy reenables a selected firewall profile' {
            Invoke-DrillDisableProfile -Profile All
            $script:BootId = 'boot-after'
            $script:ProfileState['Firewall/Public'] = [pscustomobject]@{ Enabled = 'False'; EffectiveEnabled = 'True' }
            { Test-DrillCheckpoint } | Should -Throw '*Firewall/Public*'
        }

        It 'rejects a receipt with a different run ID' {
            Invoke-DrillDisableProfile -Profile Antivirus
            @{ RunId = 'other-run'; Success = $true } | ConvertTo-Json | Set-Content (Join-Path $script:ProfileDirectory 'snapshot-profile-complete.json')
            { Test-DrillCheckpoint } | Should -Throw '*did not complete*'
        }

        It 'rejects repeat profile application without overwriting the baseline' {
            $run = Invoke-DrillDisableProfile -Profile Antivirus
            { Invoke-DrillDisableProfile -Profile Antivirus } | Should -Throw '*active drill*'
            $saved = Get-Content (Join-Path $script:ProfileDirectory 'snapshot-profile.json') -Raw | ConvertFrom-Json
            $saved.RunId | Should -Be $run.RunId
            Should -Invoke Remove-DrillServerAntivirus -Times 1 -Exactly
        }

        It 'does not allow the reversible Restore command to claim recovery of a removed feature' {
            Invoke-DrillDisableProfile -Profile Antivirus
            { Invoke-DrillConfiguration -Mode Restore } | Should -Throw '*reverting the pre-drill VM snapshot*'
        }

        It 'verifies the firewall-only profile on a client without calling server commands' {
            Invoke-DrillDisableProfile -Profile Firewall
            (Test-DrillCheckpoint).Profile | Should -Be 'Firewall'
            Should -Invoke Assert-DrillFullAntivirusPlatform -Times 0 -Exactly
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
        }

        It 'applies all five client settings without using server feature removal' {
            Mock Get-DrillPlatformKind { 'Client' }
            $result = Invoke-DrillDisableProfile -Profile All -WarningAction SilentlyContinue
            $result.Status | Should -Be 'AppliedRealtimeOnly'
            $result.PersistentAntivirusDisabled | Should -BeFalse
            $script:ProfileState['DefenderRealtime/Local'].Disabled | Should -BeTrue
            $script:ProfileState['Firewall/Public'].Enabled | Should -Be 'False'
            $script:ProfileState['UacAdminPrompt/Local'].Value | Should -Be 0
            Should -Invoke Set-DrillControl -Times 5 -Exactly
            Should -Invoke Assert-DrillFullAntivirusPlatform -Times 0 -Exactly
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
        }

        It 'applies only Defender real-time settings for client Antivirus' {
            Mock Get-DrillPlatformKind { 'Client' }
            Invoke-DrillDisableProfile -Profile Antivirus -WarningAction SilentlyContinue
            Should -Invoke Set-DrillControl -Times 1 -Exactly -ParameterFilter { $Entry.Kind -eq 'DefenderRealtime' }
            Should -Invoke Set-DrillControl -Times 0 -Exactly -ParameterFilter { $Entry.Kind -ne 'DefenderRealtime' }
        }

        It 'blocks client All before changing settings when preflight fails' {
            Mock Get-DrillPlatformKind { 'Client' }
            Mock Assert-DrillPreflight { throw 'Tamper Protection is enabled' }
            { Invoke-DrillDisableProfile -Profile All -WarningAction SilentlyContinue } | Should -Throw '*Tamper Protection*'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'restores a client All profile using its recorded baseline' {
            Mock Get-DrillPlatformKind { 'Client' }
            Invoke-DrillDisableProfile -Profile All -WarningAction SilentlyContinue
            (Invoke-DrillConfiguration -Mode Restore).Status | Should -Be 'Restored'
            $script:ProfileState['DefenderRealtime/Local'].Disabled | Should -BeFalse
            $script:ProfileState['Firewall/Public'].Enabled | Should -Be 'True'
            $script:ProfileState['UacAdminPrompt/Local'].Value | Should -Be 5
        }

        It 'verifies client settings without certifying persistent antivirus disablement' {
            Mock Get-DrillPlatformKind { 'Client' }
            Invoke-DrillDisableProfile -Profile All -WarningAction SilentlyContinue
            $result = Test-DrillCheckpoint -WarningAction SilentlyContinue
            $result.Status | Should -Be 'VerifiedRealtimeOnly'
            $result.CurrentStateVerified | Should -BeTrue
            $result.ReadyForCheckpoint | Should -BeFalse
            $result.PersistentAntivirusDisabled | Should -BeFalse
        }

        It 'detects client Defender reactivation during checkpoint verification' {
            Mock Get-DrillPlatformKind { 'Client' }
            Invoke-DrillDisableProfile -Profile Antivirus -WarningAction SilentlyContinue
            $script:ProfileState['DefenderRealtime/Local'] = [pscustomobject]@{ Disabled = $true; EffectiveEnabled = $true }
            { Test-DrillCheckpoint } | Should -Throw '*DefenderRealtime*'
        }
    }

    Describe 'Server feature adapters' {
        BeforeAll {
            # These throw-only stubs prevent native servicing on every test host.
            function script:Get-WindowsFeature { param($Name) throw 'Get-WindowsFeature must be mocked in tests.' }
            function script:Uninstall-WindowsFeature { param($Name, [switch]$Restart, [switch]$Remove) throw 'Uninstall-WindowsFeature must be mocked in tests.' }
        }
        BeforeEach {
            Mock Get-CimInstance { [pscustomobject]@{ ProductType = 3; BuildNumber = '20348' } }
            Mock Get-WindowsFeature { [pscustomobject]@{ Name = 'Windows-Defender'; Installed = $true; InstallState = 'Installed' } }
            Mock Uninstall-WindowsFeature { [pscustomobject]@{ Success = $true; ExitCode = 'SuccessRestartRequired' } }
            Mock Get-Service { [pscustomobject]@{ Name = 'WinDefend'; Status = 'Running' } }
        }

        It 'rejects Windows client editions regardless of their build number' {
            Mock Get-CimInstance { [pscustomobject]@{ ProductType = 1; BuildNumber = '26100' } }
            { Assert-DrillFullAntivirusPlatform } | Should -Throw '*Windows 10/11*'
        }

        It 'removes only Windows-Defender without automatic restart or payload deletion' {
            Remove-DrillServerAntivirus
            Should -Invoke Uninstall-WindowsFeature -Times 1 -Exactly -ParameterFilter { $Name -eq 'Windows-Defender' -and -not $Restart -and -not $Remove }
        }

        It 'surfaces servicing failures' {
            Mock Uninstall-WindowsFeature { [pscustomobject]@{ Success = $false; ExitCode = 'Failed' } }
            { Remove-DrillServerAntivirus } | Should -Throw '*removal failed*'
        }

        It 'reports a running Defender service independently of feature installation' {
            Mock Get-WindowsFeature { [pscustomobject]@{ Name = 'Windows-Defender'; Installed = $false; InstallState = 'Available' } }
            (Read-DrillServerAntivirus).ServiceRunning | Should -BeTrue
        }

        It 'recognizes a removed feature with no service after reboot' {
            Mock Get-WindowsFeature { [pscustomobject]@{ Name = 'Windows-Defender'; Installed = $false; InstallState = 'Available' } }
            Mock Get-Service { @() }
            $state = Read-DrillServerAntivirus
            $state.Installed | Should -BeFalse
            $state.ServiceRunning | Should -BeFalse
        }
    }
}
