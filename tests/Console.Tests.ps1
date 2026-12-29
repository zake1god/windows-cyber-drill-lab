#requires -Version 5.1
$standalone = Join-Path $PSScriptRoot '..\Windows-Cyber-Drill.ps1'
New-Module -Name DrillConsoleTests -ArgumentList $standalone -ScriptBlock {
    param($ScriptPath)
    . $ScriptPath -NoRun
    Export-ModuleMember -Function *
} | Import-Module -Force

InModuleScope DrillConsoleTests {
    Describe 'Standalone menu transactions and recovery' {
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
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $false } }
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

        It 'does not attempt a Server feature uninstall on Windows client' {
            Mock Get-DrillPlatformKind { 'Client' }
            (Invoke-ConsoleAction -Action UninstallDefender).Status | Should -Be 'Unsupported'
            Should -Invoke Remove-DrillServerAntivirus -Times 0 -Exactly
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
        }

        It 'reinstalls a removed feature and requires a subsequent boot before final restore' {
            Invoke-ConsoleAction -Action DisableFirewall
            (Invoke-ConsoleAction -Action UninstallDefender).Status | Should -Be 'RestartRequired'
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
            Invoke-ConsoleAction -Action UninstallDefender
            $script:ConsoleBoot = 'boot-two'
            Invoke-ConsoleAction -Action Restore
            $script:ConsoleBoot = 'boot-three'
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            $script:Controls['DefenderRealtime/Local'].Disabled | Should -BeFalse
        }

        It 'retains the baseline when feature installation fails' {
            Invoke-ConsoleAction -Action UninstallDefender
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
            foreach ($action in @('DisableDefender', 'UninstallDefender', 'DisableFirewall', 'Restore')) {
                Invoke-ConsoleAction -Action $action -WhatIf
            }
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Set-DrillControl -Times 0 -Exactly
        }

        It 'rejects a baseline copied from another machine' {
            Invoke-ConsoleAction -Action DisableFirewall
            Mock Get-DrillMachineId { 'another-machine' }
            { Invoke-ConsoleAction -Action Restore } | Should -Throw '*does not match*'
            Should -Invoke Set-DrillControl -Times 3 -Exactly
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
                DefenderFeature = 'Built into Windows client; full removal unavailable'
                Firewall = 'Domain=True Private=True Public=True'; Recovery = 'No recorded changes'
            }
            Mock Get-ConsoleStatus { $script:DisplayState }
            Mock Clear-Host {}
            Mock Write-Host {}
            Mock Start-Process {}
            Mock Invoke-ConsoleAction {}
        }

        It 'shows all five requested actions and accurate protection labels' {
            $text = Get-ConsoleMenuText -Status $script:DisplayState
            foreach ($number in 1..5) { $text | Should -Match "\[$number\]" }
            $text | Should -Match 'Tamper On'
            $text | Should -Match 'Disable Defender real-time'
        }

        It 'exits without making a configuration change' {
            Mock Read-Host { '0' }
            Start-LabConsole
            Should -Invoke Invoke-ConsoleAction -Times 0 -Exactly
        }

        It 'opens Windows Security only when the operator selects it' {
            $script:Answers = New-Object 'System.Collections.Generic.Queue[string]'
            $script:Answers.Enqueue('O'); $script:Answers.Enqueue('0')
            Mock Read-Host { $script:Answers.Dequeue() }
            Show-ConsolePreparation -Interactive
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq 'windowsdefender:' -and $WindowStyle -eq 'Normal' }
            Should -Invoke Invoke-ConsoleAction -Times 0 -Exactly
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
