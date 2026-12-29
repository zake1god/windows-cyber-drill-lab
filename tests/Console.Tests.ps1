#requires -Version 5.1
$standalone = Join-Path $PSScriptRoot '..\Windows-Cyber-Drill.ps1'
New-Module -Name DrillConsoleTests -ArgumentList $standalone -ScriptBlock {
    param($ScriptPath)
    . $ScriptPath -NoRun
    Export-ModuleMember -Function *
} | Import-Module -Force

InModuleScope DrillConsoleTests {
    Describe 'Standalone menu transactions and recovery' {
        BeforeAll {
            function script:New-PreviousConsoleRemovalFixture {
                $state = Read-ConsoleState -Directory $script:ConsoleDirectory
                $state.FeatureBefore = $script:ConsoleFeature
                $state.FeaturePhase = 'RemovalRequested'
                $state.FeatureBoot = $script:ConsoleBoot
                $state.PSObject.Properties.Remove('TamperBefore')
                Save-ConsoleState -Directory $script:ConsoleDirectory -State $state
                $script:ConsoleFeature = [pscustomobject]@{ Installed = $false; ServiceRunning = $false; InstallState = 'Available' }
            }
        }
        BeforeEach {
            $script:ConsoleDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            New-Item -ItemType Directory -Path $script:ConsoleDirectory | Out-Null
            $script:Controls = @{
                'DefenderRealtime/Local' = [pscustomobject]@{ Disabled = $false; EffectiveEnabled = $true }
                'Firewall/Domain' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'Firewall/Private' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'Firewall/Public' = [pscustomobject]@{ Enabled = 'True'; EffectiveEnabled = 'True' }
                'UacAdminPrompt/Local' = [pscustomobject]@{ Exists = $true; Value = 5 }
            }
            $script:ConsoleFeature = [pscustomobject]@{ Installed = $true; ServiceRunning = $true; InstallState = 'Installed' }
            $script:ConsoleBoot = 'boot-one'
            $script:ConsoleTamper = $false
            $script:ConsoleTroubleshooting = 'Disabled'
            Mock Assert-DrillAdministrator {}
            Mock Get-DrillPlatformKind { 'Server' }
            Mock Assert-DrillFullAntivirusPlatform {}
            Mock Assert-DrillPreflight {}
            Mock Get-DrillMachineId { 'console-machine' }
            Mock Get-DrillBootId { $script:ConsoleBoot }
            Mock Initialize-DrillStateDirectory { $script:ConsoleDirectory }
            Mock Get-DrillStateDirectory { $script:ConsoleDirectory }
            Mock Initialize-DrillEventSource {}
            Mock Write-DrillRecord {}
            Mock Start-Sleep {}
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $script:ConsoleTamper; TroubleShootingMode = $script:ConsoleTroubleshooting } }
            Mock Set-ConsoleTamperProtection { param($Enabled) $script:ConsoleTamper = $Enabled }
            Mock Read-DrillControl { param($Kind, $Name) $script:Controls["$Kind/$Name"] }
            Mock Set-DrillControl { param($Entry, $Value) $script:Controls["$($Entry.Kind)/$($Entry.Name)"] = $Value }
            Mock Read-DrillServerAntivirus { $script:ConsoleFeature }
            Mock Remove-DrillServerAntivirus { $script:ConsoleFeature = [pscustomobject]@{ Installed = $false; ServiceRunning = $false; InstallState = 'Available' } }
            Mock Install-ConsoleDefenderFeature { $script:ConsoleFeature = [pscustomobject]@{ Installed = $true; ServiceRunning = $true; InstallState = 'Installed' } }
        }

        It 'reports Tamper Protection as blocked without changing settings' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true } }
            (Invoke-ConsoleAction -Action DisableDefender).Status | Should -Be 'Blocked'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Set-ConsoleTamperProtection -Times 0 -Exactly
        }

        It 'prepares Tamper Protection automatically only inside active troubleshooting mode' {
            $script:ConsoleTamper = $true
            $script:ConsoleTroubleshooting = 'Enabled'
            Mock Set-ConsoleTamperProtection {
                param($Enabled)
                $saved = Get-Content -LiteralPath (Join-Path $script:ConsoleDirectory 'console-active.json') -Raw | ConvertFrom-Json
                $saved.TamperBefore | Should -BeTrue
                $script:ConsoleTamper = $Enabled
            }
            (Invoke-ConsoleAction -Action DisableDefender).Status | Should -Be 'Applied'
            $script:ConsoleTamper | Should -BeFalse
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            $script:ConsoleTamper | Should -BeTrue
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeFalse
        }

        It 'records and restores preparation without another control change' {
            $script:ConsoleTamper = $true
            $script:ConsoleTroubleshooting = 'Enabled'
            (Invoke-ConsoleAction -Action PrepareDefender).Status | Should -Be 'Ready'
            (Invoke-ConsoleAction -Action PrepareDefender).Status | Should -Be 'Ready'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            $script:ConsoleTamper | Should -BeTrue
        }

        It 'retains the baseline and stops Defender changes when preparation fails' {
            $script:ConsoleTamper = $true
            $script:ConsoleTroubleshooting = 'Enabled'
            Mock Set-ConsoleTamperProtection { throw 'Troubleshooting window expired' }
            { Invoke-ConsoleAction -Action DisableDefender } | Should -Throw '*Preparation failed*'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            (Read-ConsoleState -Directory $script:ConsoleDirectory).TamperBefore | Should -BeTrue
        }

        It 'keeps recovery incomplete when recorded Tamper Protection cannot be restored' {
            $script:ConsoleTamper = $true
            $script:ConsoleTroubleshooting = 'Enabled'
            Invoke-ConsoleAction -Action DisableDefender
            Mock Set-ConsoleTamperProtection { throw 'Management policy requires attention' }
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'RestoreIncomplete'
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeFalse
            Test-Path (Join-Path $script:ConsoleDirectory 'console-active.json') | Should -BeTrue
        }

        It 'can disable the firewall while Tamper Protection is on' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true } }
            (Invoke-ConsoleAction -Action DisableFirewall).Status | Should -Be 'Applied'
            Should -Invoke Get-MpComputerStatus -Times 0 -Exactly
            Should -Invoke Set-DrillControl -Times 3 -Exactly
        }

        It 'combines sequential Defender and firewall changes under their original baseline' {
            Invoke-ConsoleAction -Action DisableDefender
            Invoke-ConsoleAction -Action DisableFirewall
            Invoke-ConsoleAction -Action DisableDefender
            $state = Read-ConsoleState -Directory $script:ConsoleDirectory
            $state.Entries.Count | Should -Be 4
            ($state.Entries | Where-Object Kind -eq 'DefenderRealtime').Before.Disabled | Should -BeFalse
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeFalse
            $script:Controls['Firewall/Public'].Enabled | Should -Be 'True'
            Test-Path (Join-Path $script:ConsoleDirectory 'console-active.json') | Should -BeFalse
        }

        It 'rolls back a failed firewall action while retaining an earlier Defender action' {
            Invoke-ConsoleAction -Action DisableDefender
            Mock Set-DrillControl {
                param($Entry, $Value)
                $script:Controls["$($Entry.Kind)/$($Entry.Name)"] = $Value
                if ($Entry.Kind -eq 'Firewall' -and $Entry.Name -eq 'Private' -and $Value.Enabled -eq 'False') { throw 'Partial firewall failure' }
            }
            { Invoke-ConsoleAction -Action DisableFirewall } | Should -Throw '*Partial firewall failure*'
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeTrue
            $script:Controls['Firewall/Domain'].Enabled | Should -Be 'True'
            $script:Controls['Firewall/Private'].Enabled | Should -Be 'True'
        }

        It 'restores other controls when one firewall restore fails' {
            Invoke-ConsoleAction -Action DisableDefender
            Invoke-ConsoleAction -Action DisableFirewall
            Mock Set-DrillControl { throw 'Firewall policy blocked' } -ParameterFilter { $Entry.Kind -eq 'Firewall' -and $Entry.Name -eq 'Private' }
            $result = Invoke-ConsoleAction -Action Restore
            $result.Status | Should -Be 'RestoreIncomplete'
            $result.Restored | Should -BeFalse
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeFalse
            $script:Controls['Firewall/Domain'].Enabled | Should -Be 'True'
            Test-Path (Join-Path $script:ConsoleDirectory 'console-active.json') | Should -BeTrue
        }

        It 'rejects the removed uninstall action before any change' {
            { Invoke-ConsoleAction -Action UninstallDefender } | Should -Throw '*ValidateSet*'
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
        }

        It 'reinstalls a removed feature and requires a subsequent boot before final restore' {
            Invoke-ConsoleAction -Action DisableFirewall
            New-PreviousConsoleRemovalFixture
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'RestartRequired'
            Should -Invoke Install-ConsoleDefenderFeature -Times 0 -Exactly
            $script:Controls['Firewall/Private'].Enabled | Should -Be 'True'
            $script:ConsoleBoot = 'boot-two'
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'RestartRequired'
            Should -Invoke Install-ConsoleDefenderFeature -Times 1 -Exactly
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeFalse
            $script:ConsoleBoot = 'boot-three'
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'Restored'
        }

        It 'restores the original real-time preference after a Server reinstall' {
            Invoke-ConsoleAction -Action DisableDefender
            New-PreviousConsoleRemovalFixture
            $script:ConsoleBoot = 'boot-two'
            Invoke-ConsoleAction -Action Restore
            $script:ConsoleBoot = 'boot-three'
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeFalse
        }

        It 'retains the baseline when feature installation fails' {
            New-PreviousConsoleRemovalFixture
            $script:ConsoleBoot = 'boot-two'
            Mock Install-ConsoleDefenderFeature { throw 'Component source unavailable' }
            $result = Invoke-ConsoleAction -Action Restore
            $result.Status | Should -Be 'RestoreIncomplete'
            $result.Errors | Should -Match 'source unavailable'
            Test-Path (Join-Path $script:ConsoleDirectory 'console-active.json') | Should -BeTrue
        }

        It 'migrates and restores earlier client/profile baselines' {
            Invoke-DrillConfiguration -Mode Apply -Controls DefenderRealtime,Firewall,UacAdminPrompt -FirewallProfiles Domain,Private,Public -LabMachineName $env:COMPUTERNAME -SnapshotReference test
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            $script:Controls['UacAdminPrompt/Local'].Value | Should -Be 5
            Test-Path (Join-Path $script:ConsoleDirectory 'active.json') | Should -BeFalse
        }

        It 'migrates and reinstalls an earlier persistent Server profile' {
            Invoke-DrillDisableProfile -Profile All
            $script:ConsoleBoot = 'boot-two'
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'RestartRequired'
            $script:ConsoleBoot = 'boot-three'
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            Test-Path (Join-Path $script:ConsoleDirectory 'snapshot-profile.json') | Should -BeFalse
            Test-Path (Join-Path $script:ConsoleDirectory 'snapshot-profile-complete.json') | Should -BeFalse
        }

        It 'blocks old entry points while the console owns the baseline' {
            Invoke-ConsoleAction -Action DisableFirewall
            { Invoke-DrillConfiguration -Mode Restore } | Should -Throw '*menu console*'
        }

        It 'does not invent settings for a restore without a baseline' {
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'NoBaseline'
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Install-ConsoleDefenderFeature -Times 0 -Exactly
        }

        It 'makes no writes for preview actions' {
            foreach ($action in @('PrepareDefender', 'DisableDefender', 'DisableFirewall', 'DisableAppBrowser', 'Restore')) {
                Invoke-ConsoleAction -Action $action -WhatIf
            }
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Set-ConsoleTamperProtection -Times 0 -Exactly
        }

        It 'rejects a baseline copied from another machine' {
            Invoke-ConsoleAction -Action DisableFirewall
            Mock Get-DrillMachineId { 'another-machine' }
            { Invoke-ConsoleAction -Action Restore } | Should -Throw '*does not match*'
            Should -Invoke Set-DrillControl -Times 3 -Exactly
        }
    }

    Describe 'Supported Tamper Protection adapter' {
        BeforeAll {
            function script:Set-MpPreference {
                [CmdletBinding()]
                param([bool]$DisableTamperProtection)
                throw 'Set-MpPreference must be mocked in tests.'
            }
        }
        BeforeEach {
            $script:TamperAdapterState = $true
            $script:TamperAdapterMode = 'Enabled'
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $script:TamperAdapterState; TroubleShootingMode = $script:TamperAdapterMode } }
            Mock Get-Command { [pscustomobject]@{ Parameters = @{ DisableTamperProtection = $true } } } -ParameterFilter { $Name -eq 'Set-MpPreference' }
            Mock Set-MpPreference { param($DisableTamperProtection) $script:TamperAdapterState = -not $DisableTamperProtection }
            Mock Start-Sleep {}
        }

        It 'uses the supported parameter and verifies its effective result' {
            Set-ConsoleTamperProtection -Enabled $false
            $script:TamperAdapterState | Should -BeFalse
            Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableTamperProtection -eq $true }
        }

        It 'refuses changes outside the management troubleshooting window' {
            $script:TamperAdapterMode = 'Disabled'
            { Set-ConsoleTamperProtection -Enabled $false } | Should -Throw '*not active*'
            Should -Invoke Set-MpPreference -Times 0 -Exactly
        }

        It 'does not infer an active window from missing status metadata' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true } }
            { Set-ConsoleTamperProtection -Enabled $false } | Should -Throw '*not active*'
            Should -Invoke Set-MpPreference -Times 0 -Exactly
        }

        It 'reports an unsupported Defender version without attempting a fallback' {
            Mock Get-Command { [pscustomobject]@{ Parameters = @{} } } -ParameterFilter { $Name -eq 'Set-MpPreference' }
            { Set-ConsoleTamperProtection -Enabled $false } | Should -Throw '*does not expose*'
            Should -Invoke Set-MpPreference -Times 0 -Exactly
        }

        It 'rejects a successful command when protection stays on' {
            Mock Set-MpPreference {}
            { Set-ConsoleTamperProtection -Enabled $false } | Should -Throw '*did not reach*'
        }

        It 'restores protection during the active window' {
            $script:TamperAdapterState = $false
            Set-ConsoleTamperProtection -Enabled $true
            Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableTamperProtection -eq $false }
            $script:TamperAdapterState | Should -BeTrue
        }

        It 'accepts protection already restored by policy after expiration' {
            $script:TamperAdapterMode = 'Disabled'
            Set-ConsoleTamperProtection -Enabled $true
            Should -Invoke Set-MpPreference -Times 0 -Exactly
        }
    }

    Describe 'Status and feature installation adapters' {
        BeforeAll {
            function script:Install-WindowsFeature { param($Name, [switch]$Restart) throw 'Install-WindowsFeature must be mocked in tests.' }
        }
        BeforeEach {
            Mock Get-CimInstance { [pscustomobject]@{ Caption = 'Windows Server Lab'; ProductType = 3 } }
            Mock Get-MpComputerStatus { throw 'Defender provider unavailable' }
            Mock Get-NetFirewallProfile { [pscustomobject]@{ Name = 'Private'; Enabled = 'True' } }
            Mock Get-DrillStateDirectory { $TestDrive }
            Mock Read-DrillServerAntivirus { [pscustomobject]@{ Installed = $false; InstallState = 'Available'; ServiceRunning = $false } }
            Mock Install-WindowsFeature { [pscustomobject]@{ Success = $true; ExitCode = 'SuccessRestartRequired' } }
        }

        It 'reports unknown protection separately from the Server feature and service' {
            $status = Get-ConsoleStatus
            $status.RealtimeProtection | Should -Be 'Unknown'
            $status.TamperProtection | Should -Be 'Unknown'
            $status.DefenderFeature | Should -Match 'Available.*False'
            $status.DefenderError | Should -Match 'provider unavailable'
        }

        It 'does not call Server feature APIs on a Windows client' {
            Mock Get-CimInstance { [pscustomobject]@{ Caption = 'Windows 11 Lab'; ProductType = 1 } }
            Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $null; IsTamperProtected = $null } }
            $status = Get-ConsoleStatus
            $status.RealtimeProtection | Should -Be 'Unknown'
            $status.TamperProtection | Should -Be 'Unknown'
            $status.DefenderFeature | Should -Match 'full removal unavailable'
            Should -Invoke Read-DrillServerAntivirus -Times 0 -Exactly
        }

        It 'reinstalls only Defender without an automatic restart' {
            Install-ConsoleDefenderFeature
            Should -Invoke Install-WindowsFeature -Times 1 -Exactly -ParameterFilter { $Name -eq 'Windows-Defender' -and -not $Restart }
        }

        It 'surfaces a failed installation result' {
            Mock Install-WindowsFeature { [pscustomobject]@{ Success = $false; ExitCode = 'Failed' } }
            { Install-ConsoleDefenderFeature } | Should -Throw '*installation failed*'
        }
    }

    Describe 'Menu navigation and preparation' {
        BeforeEach {
            $script:DisplayState = [pscustomobject]@{
                OperatingSystem = 'Windows 11 Lab'; IsAdministrator = $true
                RealtimeProtection = 'On'; TamperProtection = 'On'
                TroubleshootingMode = 'Disabled'
                DefenderFeature = 'Built into Windows client; full removal unavailable'
                Firewall = 'Domain=True Private=True Public=True'; Recovery = 'No recorded changes'
            }
            Mock Get-ConsoleStatus { $script:DisplayState }
            Mock Clear-Host {}
            Mock Write-Host {}
            Mock Start-Process {}
            Mock Invoke-ConsoleAction {}
        }

        It 'shows five actions including App and browser controls with no uninstall menu' {
            $text = Get-ConsoleMenuText -Status $script:DisplayState
            foreach ($number in 1..5) { $text | Should -Match "\[$number\]" }
            $text | Should -Match 'Tamper On'
            $text | Should -Match 'Disable Defender real-time'
            $text | Should -Not -Match 'Uninstall'
            $text | Should -Match 'App & browser'
        }

        It 'exits without making a configuration change' {
            Mock Read-Host { '0' }
            Start-LabConsole
            Should -Invoke Invoke-ConsoleAction -Times 0 -Exactly
        }

        It 'opens Windows Security automatically when interactive preparation is blocked' {
            $script:Answers = New-Object 'System.Collections.Generic.Queue[string]'
            $script:Answers.Enqueue('0')
            Mock Read-Host { $script:Answers.Dequeue() }
            Show-ConsolePreparation -Interactive
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq 'windowsdefender:' -and $WindowStyle -eq 'Normal' }
            Should -Invoke Invoke-ConsoleAction -Times 0 -Exactly
        }

        It 'automatically prepares an active troubleshooting window' {
            $script:DisplayState.TroubleshootingMode = 'Enabled'
            Mock Read-Host { '0' }
            Mock Invoke-ConsoleAction { $script:DisplayState.TamperProtection = 'Off'; [pscustomobject]@{ Status = 'Ready' } }
            Show-ConsolePreparation -Interactive
            Should -Invoke Invoke-ConsoleAction -Times 1 -Exactly -ParameterFilter { $Action -eq 'PrepareDefender' }
            Should -Invoke Start-Process -Times 0 -Exactly
        }

        It 'keeps noninteractive diagnostics read only' {
            $script:DisplayState.TroubleshootingMode = 'Enabled'
            Show-ConsolePreparation
            Should -Invoke Invoke-ConsoleAction -Times 0 -Exactly
            Should -Invoke Start-Process -Times 0 -Exactly
        }

        It 'routes the new firewall and restore menu numbers correctly' {
            $script:Answers = New-Object 'System.Collections.Generic.Queue[string]'
            foreach ($answer in @('3', '', '4', '', '0')) { $script:Answers.Enqueue($answer) }
            Mock Read-Host { $script:Answers.Dequeue() }
            Start-LabConsole
            Should -Invoke Invoke-ConsoleAction -Times 1 -Exactly -ParameterFilter { $Action -eq 'DisableFirewall' }
            Should -Invoke Invoke-ConsoleAction -Times 1 -Exactly -ParameterFilter { $Action -eq 'Restore' }
        }

        It 'routes option five to App and browser configuration and opens its review page' {
            $script:Answers = New-Object 'System.Collections.Generic.Queue[string]'
            foreach ($answer in @('5', '', '0')) { $script:Answers.Enqueue($answer) }
            Mock Read-Host { $script:Answers.Dequeue() }
            Mock Invoke-ConsoleAction { [pscustomobject]@{ Status = 'ConfiguredReviewRequired'; Detail = 'Review required.' } }
            Start-LabConsole
            Should -Invoke Invoke-ConsoleAction -Times 1 -Exactly -ParameterFilter { $Action -eq 'DisableAppBrowser' }
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq 'windowsdefender://appbrowser' -and $WindowStyle -eq 'Normal' }
        }

        It 'does not open a review window when the App and browser action returns no result' {
            Show-AppBrowserAction
            Should -Invoke Start-Process -Times 0 -Exactly
        }
    }
}

Describe 'Standalone distribution' {
    It 'runs with only the single PowerShell file and its optional launcher present' {
        $isolated = Join-Path $TestDrive "Console's [ZIP] & files"
        New-Item -ItemType Directory -Path $isolated | Out-Null
        foreach ($name in @('Windows-Cyber-Drill.ps1', 'Windows-Cyber-Drill.cmd')) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\$name") -Destination (Join-Path $isolated $name)
        }
        Set-Content -LiteralPath (Join-Path $isolated 'Windows-Cyber-Drill.ps1') -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
        $prior = [Environment]::GetEnvironmentVariable('WCD_TEST_CONSOLE', 'Process')
        try {
            [Environment]::SetEnvironmentVariable('WCD_TEST_CONSOLE', (Join-Path $isolated 'Windows-Cyber-Drill.cmd'), 'Process')
            $output = & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Restricted -Command '& $env:WCD_TEST_CONSOLE --status; exit $LASTEXITCODE' 2>&1 | Out-String
            $LASTEXITCODE | Should -Be 0 -Because $output
            $output | Should -Match 'TamperProtection'
        } finally { [Environment]::SetEnvironmentVariable('WCD_TEST_CONSOLE', $prior, 'Process') }
    }
}
