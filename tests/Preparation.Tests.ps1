#requires -Version 5.1
Describe 'PowerShell session preparation' {
    BeforeAll {
        $script:PreparationSource = Join-Path $PSScriptRoot '..\scripts\Prepare-Lab.ps1'
    }
    BeforeEach {
        $script:PreviousLocation = (Get-Location).Path
        $script:PreparationRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path (Join-Path $script:PreparationRoot 'scripts'), (Join-Path $script:PreparationRoot 'src') | Out-Null
        $script:PreparationFile = Join-Path $script:PreparationRoot 'scripts\Prepare-Lab.ps1'
        Copy-Item -LiteralPath $script:PreparationSource -Destination $script:PreparationFile
        foreach ($relative in @('scripts\Disable-All.ps1', 'scripts\Disable-Firewall.ps1', 'scripts\Disable-Antivirus.ps1', 'src\WindowsCyberDrill.psm1', 'scripts\notes.txt')) {
            Set-Content -LiteralPath (Join-Path $script:PreparationRoot $relative) -Value '# Test fixture; never execute a disable profile.'
        }
        Mock Get-ExecutionPolicy { param($Scope) if ($Scope) { 'Undefined' } else { 'RemoteSigned' } }
        Mock Set-ExecutionPolicy {}
        Mock Unblock-File {}
        Mock Get-CimInstance { [pscustomobject]@{ ProductType = 1 } }
        Mock Get-MpComputerStatus { [pscustomobject]@{ IsTamperProtected = $true } }
        Mock Write-Host {}
    }
    AfterEach { Set-Location -LiteralPath $script:PreviousLocation }

    It 'prepares only repository PowerShell files and the current process policy' {
        $result = & $script:PreparationFile -WarningAction SilentlyContinue
        $result.FilesPrepared | Should -Be 5
        $result.RepositoryRoot | Should -Be $script:PreparationRoot
        $result.TamperProtection | Should -Be 'Enabled'
        (Get-Location).Path | Should -Be $script:PreparationRoot
        Should -Invoke Set-ExecutionPolicy -Times 1 -Exactly -ParameterFilter { $Scope -eq 'Process' -and $ExecutionPolicy -eq 'RemoteSigned' }
        Should -Invoke Unblock-File -Times 5 -Exactly
        Should -Invoke Unblock-File -Times 0 -Exactly -ParameterFilter { $LiteralPath -like '*.txt' }
    }

    It 'makes no changes during preview' {
        & $script:PreparationFile -WhatIf
        Should -Invoke Set-ExecutionPolicy -Times 0 -Exactly
        Should -Invoke Unblock-File -Times 0 -Exactly
        (Get-Location).Path | Should -Be $script:PreviousLocation
    }

    It 'stops for an AllSigned machine policy before unblocking files' {
        Mock Get-ExecutionPolicy { 'AllSigned' } -ParameterFilter { $Scope -eq 'MachinePolicy' }
        { & $script:PreparationFile } | Should -Throw '*MachinePolicy enforces AllSigned*'
        Should -Invoke Set-ExecutionPolicy -Times 0 -Exactly
        Should -Invoke Unblock-File -Times 0 -Exactly
    }

    It 'stops for a Restricted user policy' {
        Mock Get-ExecutionPolicy { 'Restricted' } -ParameterFilter { $Scope -eq 'UserPolicy' }
        { & $script:PreparationFile } | Should -Throw '*UserPolicy enforces Restricted*'
        Should -Invoke Unblock-File -Times 0 -Exactly
    }

    It 'respects machine policy precedence without changing a governing policy' {
        Mock Get-ExecutionPolicy { 'RemoteSigned' } -ParameterFilter { $Scope -eq 'MachinePolicy' }
        Mock Get-ExecutionPolicy { 'AllSigned' } -ParameterFilter { $Scope -eq 'UserPolicy' }
        (& $script:PreparationFile -WarningAction SilentlyContinue).ExecutionPolicy | Should -Be 'RemoteSigned'
        Should -Invoke Set-ExecutionPolicy -Times 0 -Exactly
        Should -Invoke Get-ExecutionPolicy -Times 0 -Exactly -ParameterFilter { $Scope -eq 'UserPolicy' }
    }

    It 'rejects an incomplete ZIP before changing policy' {
        Remove-Item -LiteralPath (Join-Path $script:PreparationRoot 'src\WindowsCyberDrill.psm1')
        { & $script:PreparationFile } | Should -Throw '*layout is incomplete*'
        Should -Invoke Set-ExecutionPolicy -Times 0 -Exactly
    }

    It 'surfaces an unblocking failure instead of reporting success' {
        Mock Unblock-File { throw 'File access denied' }
        { & $script:PreparationFile } | Should -Throw '*File access denied*'
    }
}

Describe 'Preparation launcher with downloaded ZIP files' {
    BeforeEach {
        $script:OldLauncherVariable = [Environment]::GetEnvironmentVariable('WCD_TEST_LAUNCHER', 'Process')
        $script:LauncherRoot = Join-Path $TestDrive ("Drill's [ZIP] & tools " + [guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path (Join-Path $script:LauncherRoot 'scripts'), (Join-Path $script:LauncherRoot 'src') | Out-Null
        foreach ($name in @('Prepare-Lab.ps1', 'Prepare-Lab.cmd')) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot "..\scripts\$name") -Destination (Join-Path $script:LauncherRoot "scripts\$name")
        }
        foreach ($relative in @('scripts\Disable-All.ps1', 'scripts\Disable-Firewall.ps1', 'scripts\Disable-Antivirus.ps1', 'src\WindowsCyberDrill.psm1')) {
            Set-Content -LiteralPath (Join-Path $script:LauncherRoot $relative) -Value 'throw "A disable profile must never execute during preparation."'
        }
        foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:LauncherRoot 'scripts'), (Join-Path $script:LauncherRoot 'src') -File | Where-Object Extension -in '.ps1', '.psm1')) {
            Set-Content -LiteralPath $file.FullName -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
        }
        [Environment]::SetEnvironmentVariable('WCD_TEST_LAUNCHER', (Join-Path $script:LauncherRoot 'scripts\Prepare-Lab.cmd'), 'Process')
    }
    AfterEach { [Environment]::SetEnvironmentVariable('WCD_TEST_LAUNCHER', $script:OldLauncherVariable, 'Process') }

    It 'starts under Restricted and unblocks the fixture without changing parent policy' {
        $before = Get-ExecutionPolicy -List | ConvertTo-Json -Compress
        $output = & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Restricted -Command '& $env:WCD_TEST_LAUNCHER --check; exit $LASTEXITCODE' 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0 -Because $output
        $output | Should -Match 'Script execution is ready'
        (Get-ExecutionPolicy -List | ConvertTo-Json -Compress) | Should -Be $before
        foreach ($relative in @('scripts\Prepare-Lab.ps1', 'scripts\Disable-All.ps1', 'src\WindowsCyberDrill.psm1')) {
            @(Get-Item -LiteralPath (Join-Path $script:LauncherRoot $relative) -Stream Zone.Identifier -ErrorAction SilentlyContinue).Count | Should -Be 0
        }
    }

    It 'returns a failure exit code for an incomplete extracted repository' {
        Remove-Item -LiteralPath (Join-Path $script:LauncherRoot 'src\WindowsCyberDrill.psm1')
        $output = & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Restricted -Command '& $env:WCD_TEST_LAUNCHER --check; exit $LASTEXITCODE' 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 1 -Because $output
        $output | Should -Match 'layout is incomplete'
    }
}
