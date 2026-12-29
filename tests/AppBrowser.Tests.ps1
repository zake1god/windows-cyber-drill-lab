#requires -Version 5.1
$standalone = Join-Path $PSScriptRoot '..\Windows-Cyber-Drill.ps1'
New-Module -Name AppBrowserTests -ArgumentList $standalone -ScriptBlock {
    param($ScriptPath)
    . $ScriptPath -NoRun
    Export-ModuleMember -Function *
} | Import-Module -Force

InModuleScope AppBrowserTests {
    Describe 'App and browser configuration transactions' {
        BeforeEach {
            $script:AppDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            New-Item -ItemType Directory -Path $script:AppDirectory | Out-Null
            $script:AppBoot = 'boot-one'
            $script:AppSid = 'S-1-5-21-1-2-3-1001'
            $script:AppValues = @{}
            foreach ($definition in Get-AppBrowserDefinitions) {
                $script:AppValues[$definition.Id] = switch ($definition.Kind) {
                    'Registry' { [pscustomobject]@{ Exists = $false; Value = $null } }
                    'Pua' { [pscustomobject]@{ Value = 2 } }
                    'Mitigation' { [pscustomobject]@{ Value = 'NOTSET' } }
                }
            }
            Mock Assert-DrillAdministrator {}
            Mock Get-DrillMachineId { 'app-browser-test-machine' }
            Mock Get-DrillBootId { $script:AppBoot }
            Mock Get-AppBrowserUserSid { $script:AppSid }
            Mock Get-AppBrowserPlatform { [pscustomobject]@{ Client = $true; Build = 26100; PolicyEdition = $true } }
            Mock Initialize-DrillStateDirectory { $script:AppDirectory }
            Mock Initialize-DrillEventSource {}
            Mock Write-DrillRecord {}
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $false } }
            Mock Start-Sleep {}
            Mock Read-AppBrowserValue { param($Definition) $script:AppValues[$Definition.Id] }
            Mock Set-AppBrowserValue { param($Definition, $Value) $script:AppValues[$Definition.Id] = $Value }
            Mock Set-DrillControl { throw 'Unrelated controls must not be changed.' }
            Mock Set-ConsoleTamperProtection { throw 'Tamper Protection must not be changed by this profile.' }
        }

        It 'saves the complete baseline before the first setting and reports review requirements' {
            Mock Set-AppBrowserValue {
                param($Definition, $Value)
                $baseline = Get-Content -LiteralPath (Join-Path $script:AppDirectory 'console-active.json') -Raw | ConvertFrom-Json
                $baseline.AppBrowserEntries.Count | Should -Be 17
                $script:AppValues[$Definition.Id] = $Value
            }
            $result = Invoke-ConsoleAction -Action DisableAppBrowser
            $result.Status | Should -Be 'ConfiguredReviewRequired'
            $result.Configured.Count | Should -Be 17
            $result.ConfigurationVerified | Should -BeTrue
            $result.RuntimeVerified | Should -BeFalse
            $result.AllControlsOff | Should -BeFalse
            $result.RestartRequired | Should -BeTrue
            Should -Invoke Set-DrillControl -Times 0 -Exactly
            Should -Invoke Set-ConsoleTamperProtection -Times 0 -Exactly
        }

        It 'keeps original values on repeat apply and restores absent policies and mitigation defaults' {
            Invoke-ConsoleAction -Action DisableAppBrowser
            Invoke-ConsoleAction -Action DisableAppBrowser
            Should -Invoke Set-AppBrowserValue -Times 17 -Exactly
            $state = Read-ConsoleState -Directory $script:AppDirectory
            ($state.AppBrowserEntries | Where-Object Id -eq 'PuaApps').Before.Value | Should -Be 2
            $script:AppBoot = 'boot-two'
            (Invoke-ConsoleAction -Action Restore).Status | Should -Be 'RestartRequired'
            $script:AppValues.CheckAppsFiles.Exists | Should -BeFalse
            $script:AppValues.PuaApps.Value | Should -Be 2
            $script:AppValues['Exploit.DEP'].Value | Should -Be 'NOTSET'
            $script:AppBoot = 'boot-three'
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
            Test-Path (Join-Path $script:AppDirectory 'console-active.json') | Should -BeFalse
        }

        It 'does not require a reboot when all mitigation targets were already off' {
            foreach ($key in @($script:AppValues.Keys | Where-Object { $_ -like 'Exploit.*' })) { $script:AppValues[$key] = [pscustomobject]@{ Value = 'OFF' } }
            (Invoke-ConsoleAction -Action DisableAppBrowser).RestartRequired | Should -BeFalse
            (Invoke-ConsoleAction -Action Restore).Restored | Should -BeTrue
        }

        It 'reports PUA blocked by Tamper Protection while configuring independent controls' {
            Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true } }
            $result = Invoke-ConsoleAction -Action DisableAppBrowser
            $result.Configured.Count | Should -Be 16
            $result.Skipped -join ';' | Should -Match 'PuaApps.*Tamper Protection'
            Should -Invoke Set-AppBrowserValue -Times 0 -Exactly -ParameterFilter { $Definition.Id -eq 'PuaApps' }
        }

        It 'skips unsupported edition policies and build-specific phishing controls' {
            Mock Get-AppBrowserPlatform { [pscustomobject]@{ Client = $true; Build = 19045; PolicyEdition = $false } }
            $result = Invoke-ConsoleAction -Action DisableAppBrowser
            $result.Configured.Count | Should -Be 9
            $result.Skipped.Count | Should -Be 8
            Should -Invoke Set-AppBrowserValue -Times 0 -Exactly -ParameterFilter { $Definition.Policy }
        }

        It 'makes no changes on Windows Server' {
            Mock Get-AppBrowserPlatform { [pscustomobject]@{ Client = $false; Build = 26100; PolicyEdition = $true } }
            (Invoke-ConsoleAction -Action DisableAppBrowser).Status | Should -Be 'Unsupported'
            Should -Invoke Set-AppBrowserValue -Times 0 -Exactly
            Test-Path (Join-Path $script:AppDirectory 'console-active.json') | Should -BeFalse
        }

        It 'makes no writes during preview' {
            Invoke-ConsoleAction -Action DisableAppBrowser -WhatIf
            Should -Invoke Initialize-DrillStateDirectory -Times 0 -Exactly
            Should -Invoke Set-AppBrowserValue -Times 0 -Exactly
        }

        It 'rolls back a setter that fails after changing a value' {
            Mock Set-AppBrowserValue {
                param($Definition, $Value)
                $script:AppValues[$Definition.Id] = $Value
                if ($Definition.Id -eq 'EdgeSmartScreen' -and $Value.Exists) { throw 'Partial policy write' }
            }
            { Invoke-ConsoleAction -Action DisableAppBrowser } | Should -Throw '*Partial policy write*'
            $script:AppValues.CheckAppsFiles.Exists | Should -BeFalse
            $script:AppValues.EdgeSmartScreen.Exists | Should -BeFalse
            Test-Path (Join-Path $script:AppDirectory 'console-active.json') | Should -BeTrue
        }

        It 'rejects a successful setter whose configuration readback does not match' {
            Mock Set-AppBrowserValue {} -ParameterFilter { $Definition.Id -eq 'CheckAppsFiles' }
            { Invoke-ConsoleAction -Action DisableAppBrowser } | Should -Throw '*readback failed*'
        }

        It 'keeps the baseline and attempts other controls after a restore failure' {
            Invoke-ConsoleAction -Action DisableAppBrowser
            Mock Set-AppBrowserValue { throw 'Policy conflict' } -ParameterFilter { $Definition.Id -eq 'EdgeSmartScreen' }
            $result = Invoke-ConsoleAction -Action Restore
            $result.Status | Should -Be 'RestoreIncomplete'
            $script:AppValues.CheckAppsFiles.Exists | Should -BeFalse
            $script:AppValues.PuaApps.Value | Should -Be 2
            Test-Path (Join-Path $script:AppDirectory 'console-active.json') | Should -BeTrue
        }

        It 'protects a current-user baseline from a different administrator account' {
            Invoke-ConsoleAction -Action DisableAppBrowser
            $script:AppSid = 'S-1-5-21-1-2-3-1002'
            { Invoke-ConsoleAction -Action DisableAppBrowser } | Should -Throw '*another user*'
            (Invoke-ConsoleAction -Action Restore).Errors | Should -Match 'same user'
            $script:AppValues.StoreAppSmartScreen.Exists | Should -BeTrue
            $script:AppValues.CheckAppsFiles.Exists | Should -BeFalse
        }

        It 'rejects unknown control identifiers before restoring anything' {
            Invoke-ConsoleAction -Action DisableAppBrowser
            $state = Read-ConsoleState -Directory $script:AppDirectory
            $state.AppBrowserEntries[0].Id = 'ArbitraryRegistryPath'
            Save-ConsoleState -Directory $script:AppDirectory -State $state
            { Invoke-ConsoleAction -Action Restore } | Should -Throw '*Unknown App & browser*'
            Should -Invoke Set-AppBrowserValue -Times 17 -Exactly
        }

        It 'reads older console baselines without App and browser fields' {
            $state = Read-ConsoleState -Directory $script:AppDirectory
            $state.PSObject.Properties.Remove('AppBrowserEntries')
            $state.PSObject.Properties.Remove('AppBrowserRestartBoot')
            Save-ConsoleState -Directory $script:AppDirectory -State $state
            $loaded = Read-ConsoleState -Directory $script:AppDirectory
            $loaded.AppBrowserEntries.Count | Should -Be 0
            $loaded.AppBrowserRestartBoot | Should -BeNullOrEmpty
        }
    }

    Describe 'App and browser status reads' {
        It 'does not report an unavailable PUA preference as disabled' {
            Mock Get-MpPreference { [pscustomobject]@{ PUAProtection = $null } }
            { Read-AppBrowserValue -Definition (Get-AppBrowserDefinition PuaApps) } | Should -Throw '*unavailable*'
        }

        It 'retains an unconfigured mitigation as NOTSET' {
            Mock Get-ProcessMitigation { [pscustomobject]@{ Dep = [pscustomobject]@{ Enable = 'NOTSET' } } }
            (Read-AppBrowserValue -Definition (Get-AppBrowserDefinition Exploit.DEP)).Value | Should -Be 'NOTSET'
        }
    }

    Describe 'App and browser native adapters' {
        BeforeAll {
            function script:Set-MpPreference { param($PUAProtection) throw 'Set-MpPreference must be mocked.' }
            function script:Set-ProcessMitigation { param([switch]$System, [switch]$Remove, $Disable, $Enable, $Name) throw 'Set-ProcessMitigation must be mocked.' }
        }
        BeforeEach {
            Mock Set-MpPreference {}
            Mock Set-ProcessMitigation {}
            Mock New-ItemProperty {}
            Mock New-Item {}
            Mock Remove-ItemProperty {}
            Mock Test-Path { $true }
            Mock Read-AppBrowserValue { [pscustomobject]@{ Exists = $true; Value = 0 } }
        }

        It 'writes the documented SmartScreen policy without touching unrelated values' {
            Set-AppBrowserValue -Definition (Get-AppBrowserDefinition CheckAppsFiles) -Value ([pscustomobject]@{ Exists = $true; Value = 0 })
            Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -and $Name -eq 'EnableSmartScreen' -and $PropertyType -eq 'DWord' -and $Value -eq 0 }
        }

        It 'restores an originally absent Store setting by removing only that value' {
            Set-AppBrowserValue -Definition (Get-AppBrowserDefinition StoreAppSmartScreen) -Value ([pscustomobject]@{ Exists = $false; Value = $null })
            Should -Invoke Remove-ItemProperty -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost' -and $Name -eq 'EnableWebContentEvaluation' }
        }

        It 'changes only the PUA preference' {
            Set-AppBrowserValue -Definition (Get-AppBrowserDefinition PuaApps) -Value ([pscustomobject]@{ Value = 0 })
            Should -Invoke Set-MpPreference -Times 1 -Exactly -ParameterFilter { $PUAProtection -eq 0 }
        }

        It 'sets a mitigation at system scope without selecting a program' {
            Set-AppBrowserValue -Definition (Get-AppBrowserDefinition Exploit.CFG) -Value ([pscustomobject]@{ Value = 'OFF' })
            Should -Invoke Set-ProcessMitigation -Times 1 -Exactly -ParameterFilter { $System -and $Disable -eq 'CFG' -and -not $Remove -and -not $Name }
        }

        It 'restores NOTSET using removal instead of assuming the default is on' {
            Set-AppBrowserValue -Definition (Get-AppBrowserDefinition Exploit.DEP) -Value ([pscustomobject]@{ Value = 'NOTSET' })
            Should -Invoke Set-ProcessMitigation -Times 1 -Exactly -ParameterFilter { $System -and $Remove -and $Disable -eq 'DEP' }
        }

        It 'restores an explicit ON mitigation' {
            Set-AppBrowserValue -Definition (Get-AppBrowserDefinition Exploit.SEHOP) -Value ([pscustomobject]@{ Value = 'ON' })
            Should -Invoke Set-ProcessMitigation -Times 1 -Exactly -ParameterFilter { $System -and $Enable -eq 'SEHOP' -and -not $Remove }
        }
    }
}
