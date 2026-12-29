# Windows Cyber Drill Lab

**Windows lab profiles and checkpoint verification for cyber ranges, purple teams, and SIEM/XDR validation.**

[![PowerShell validation](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml/badge.svg)](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Prepare an isolated Windows VM, apply one security-control profile, verify its resulting state, and create your exercise checkpoint. The full antivirus profiles remove the Microsoft Defender Antivirus feature on Windows Server. Removal remains effective across reboots until the feature is installed again or the VM is reverted.

Keep a separate pre-drill recovery snapshot and hypervisor console access. These scripts configure the guest OS; they do not create hypervisor snapshots or verify network isolation.

## Quick start

Open **64-bit Windows PowerShell 5.1 as Administrator** inside the lab VM. If you already downloaded and extracted the GitHub ZIP, use that extracted repository; cloning again is unnecessary. Otherwise, clone it, or run `git pull` in an existing Git checkout:

```powershell
git clone https://github.com/zake1god/windows-cyber-drill-lab.git
Set-Location windows-cyber-drill-lab
```

**Prepare script execution before running any `.ps1` file.** This resolves `running scripts is disabled on this system` for an unmanaged default execution policy. Paste the following commands directly into the PowerShell prompt. A blocked script cannot configure its own execution policy because PowerShell refuses to load it.

Review the downloaded code first, then run this from the repository root or its `scripts` folder:

```powershell
# Normalize the location if the prompt is already inside the scripts folder.
if ((Test-Path -LiteralPath '.\Disable-All.ps1') -and
    (Test-Path -LiteralPath '..\src\WindowsCyberDrill.psm1')) {
    Set-Location ..
}
if (-not ((Test-Path -LiteralPath '.\scripts\Disable-All.ps1') -and
          (Test-Path -LiteralPath '.\src\WindowsCyberDrill.psm1'))) {
    throw 'Open the extracted repository folder containing README.md, scripts, and src.'
}

# Allow local scripts in this PowerShell session.
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force -ErrorAction Stop

# Remove the download mark from the reviewed scripts and their imported module.
Get-ChildItem -LiteralPath '.\scripts', '.\src' -Recurse -File -ErrorAction Stop |
    Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' } |
    ForEach-Object { Unblock-File -LiteralPath $_.FullName -ErrorAction Stop }

Get-ExecutionPolicy
```

The expected effective policy is `RemoteSigned`. `Process` scope lasts for this PowerShell session and its child processes. Repeat this preparation in a new PowerShell window, including after a reboot. Unblocking also covers the imported `.psm1` module, which may carry the download mark from the ZIP. See Microsoft's [execution policy documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).

If preparation reports a policy override or scripts are still blocked, inspect:

```powershell
Get-ExecutionPolicy -List
```

`MachinePolicy` and `UserPolicy` take precedence over the session setting. If either enforces `Restricted` or `AllSigned`, the lab administrator must permit script execution through the governing policy or provide signed scripts where required. `-Force` does not override Group Policy.

Choose **one** command for the intended checkpoint:

```powershell
# 1. Disable all supported controls: Defender Antivirus, all firewall profiles,
#    and administrator UAC consent prompts. Windows Server 2022/2025 only.
.\scripts\Disable-All.ps1

# 2. Disable firewall only: Domain, Private, and Public profiles.
#    Windows 10/11 and Windows Server 2022/2025.
.\scripts\Disable-Firewall.ps1

# 3. Disable Microsoft Defender Antivirus only by removing its server feature.
#    Windows Server 2022/2025 only.
.\scripts\Disable-Antivirus.ps1
```

**All and Antivirus are not supported on Windows 10/11.** They stop before changing settings on client editions. See the [platform support table](#platform-support) below. "All" refers to the three controls listed above; it does not disable every Windows security feature or third-party antivirus.

After All or Antivirus reports `RestartRequired`, restart the VM to complete feature removal:

```powershell
Restart-Computer
```

After signing back in, open an elevated PowerShell session in the repository, repeat the script-execution preparation above, and verify the selected profile:

```powershell
.\scripts\Test-LabCheckpoint.ps1
```

Create the exercise checkpoint only after this returns `ReadyForCheckpoint = True`. For antivirus removal, verification requires a different boot, an uninstalled Defender feature, and no active `WinDefend` service. For All and Firewall, it also checks every selected firewall profile's effective state. Firewall-only configuration does not normally require a restart.

All three disable scripts accept `-WhatIf` for a preview and optional `-SnapshotReference pre-drill-001` to record your actual recovery snapshot label. Without that parameter, the label is `operator-managed-pre-drill-checkpoint`; no snapshot existence check is performed. Preview makes no changes and does not establish platform compatibility.

## Platform support

| Profile | Windows 10/11 | Windows Server 2022/2025 | Effect |
| --- | --- | --- | --- |
| `Disable-All.ps1` | Stops with an unsupported-platform error | Supported interface | Remove Defender Antivirus, disable Domain/Private/Public firewall profiles, set administrator UAC consent behavior to 0 |
| `Disable-Firewall.ps1` | Supported interface | Supported interface | Disable Domain/Private/Public firewall profiles |
| `Disable-Antivirus.ps1` | Stops with an unsupported-platform error | Supported interface | Remove the `Windows-Defender` feature and verify completion after reboot |

On Windows Server, the antivirus profiles use Microsoft's documented `Uninstall-WindowsFeature -Name Windows-Defender` interface. They keep the component payload and leave the restart to the operator. Microsoft documents [feature removal and the required restart](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility).

On current Windows 10/11, this toolkit does not implement a supported full-removal path. Microsoft documents that legacy [`DisableAntiSpyware` and `DisableAntivirus` settings](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware) were removed or are ignored in modern configurations. Real-time monitoring changes do not establish that the antivirus engine is disabled across reboots. The client error does not fall back to real-time-only changes.

The UAC setting affects consent prompts for existing administrators. It does not disable UAC itself or make standard users administrators.

"Supported interface" describes the implementation target. Automated tests use mocks; live VM, platform, policy, and collector acceptance testing is still required.

## Telemetry

Configure your collector and verify ingestion before applying a profile:

```powershell
.\scripts\Test-LabTelemetry.ps1 -EmitMarker | ConvertTo-Json -Depth 6
```

Find the returned `MarkerId` in your collector. A successful local event write or checkpoint verification does not prove SIEM delivery.

The scripts preserve Event Log, audit policy, PowerShell logging, Sysmon, and forwarding configuration. They do not explicitly remove an XDR agent. Full Defender Antivirus removal also removes its protection and antivirus telemetry, and affects Defender for Endpoint features that depend on the antivirus engine. Validate the remaining XDR capabilities in your exercise. Microsoft documents these [antivirus and endpoint capability dependencies](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility#how-microsoft-defender-antivirus-affects-defender-for-endpoint-functionality).

- [Telemetry setup and ingestion checks](docs/TELEMETRY.md)
- [Winlogbeat configuration](examples/winlogbeat.example.yml)
- [Wazuh agent configuration fragment](examples/wazuh-agent-fragment.xml)
- [Microsoft Sentinel hunting examples](detections/sentinel.kql)
- [Microsoft Defender XDR hunting examples](detections/defender-xdr.kql)

Collection examples require your collector address, enrollment, and credentials. The repository does not connect to a SIEM automatically.

## Recovery and state

For **All or Antivirus**, revert the **pre-drill recovery snapshot** to restore the full VM baseline. `Configure-Lab.ps1 -Mode Restore` does not reinstall a removed antivirus feature and rejects persistent profiles explicitly. If a profile fails, the script attempts to restore any firewall/UAC changes already made; feature servicing still requires recovery through the pre-drill snapshot.

For **Firewall only**, the recorded configuration can be restored directly:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Restore
```

Restore returns the recorded firewall values, including profiles that were already disabled. Revert the VM snapshot after attack execution to recover changes outside this toolkit.

State resides in `%ProgramData%\WindowsCyberDrill`, accessible to SYSTEM and local Administrators:

| File | Purpose |
| --- | --- |
| `snapshot-profile.json` | All/Antivirus baseline, machine identity, profile, and original boot identity |
| `snapshot-profile-complete.json` | Successful profile-submission receipt checked before checkpoint verification |
| `active.json` | Baseline for Firewall or advanced reversible controls |
| `<run-id>.restored.json` | Archived baseline after a verified reversible Restore |
| `journal.jsonl` | UTC timestamps, run IDs, and configuration outcomes |
| `operation.lock` | Prevent concurrent mutations |

Only one profile can be active. Revert the recovery snapshot or restore the reversible profile before selecting another profile. Evidence remains available for collection. Application event provider `WindowsCyberDrill` uses ID **1000** for configuration records and **1001** for markers.

## Advanced reversible controls

`Configure-Lab.ps1` retains its read-only default and explicit per-control interface:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Audit | ConvertTo-Json -Depth 6
```

The advanced `DefenderRealtime` control changes real-time monitoring only and can be reversed by Windows or central policy. It is not used by the All/Antivirus snapshot profiles. Advanced Firewall selection defaults to Private, while the direct Firewall script always selects all three profiles.

## Development

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force
.\tests\Invoke-Tests.ps1
```

Tests mock all security-changing commands and native feature servicing. They cover profile selection, platform rejection, baseline persistence, partial failures, rollback, reboot requirements, and checkpoint verification. CI runs them in Windows PowerShell 5.1.

See the [operator runbook](docs/RUNBOOK.md), [acceptance record](docs/ACCEPTANCE.md), [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md), and [MIT license](LICENSE).
