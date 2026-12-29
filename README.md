# Windows Cyber Drill Lab

**Windows lab profiles and checkpoint verification for cyber ranges, purple teams, and SIEM/XDR validation.**

[![PowerShell validation](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml/badge.svg)](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Prepare an isolated Windows VM, apply one security-control profile, and verify its resulting state. All three profiles run on Windows 10/11 and Windows Server, with different Defender capabilities: Windows client changes real-time protection, while Windows Server removes the antivirus feature. Only the Server removal path verifies a persistent antivirus-disabled checkpoint after reboot.

Keep a separate pre-drill recovery snapshot and hypervisor console access. These scripts configure the guest OS; they do not create hypervisor snapshots or verify network isolation.

## Quick start

Open **64-bit Windows PowerShell 5.1 as Administrator** inside the lab VM. If you already downloaded and extracted the GitHub ZIP, use that extracted repository; cloning again is unnecessary. Otherwise, clone it, or run `git pull` in an existing Git checkout:

```powershell
git clone https://github.com/zake1god/windows-cyber-drill-lab.git
Set-Location windows-cyber-drill-lab
```

**Prepare script execution with one launcher.** After reviewing the downloaded code, run this from the repository root:

```powershell
.\scripts\Prepare-Lab.cmd
```

If your prompt is already inside the `scripts` folder, use:

```powershell
.\Prepare-Lab.cmd
```

The launcher runs [Prepare-Lab.ps1](scripts/Prepare-Lab.ps1), unblocks the repository scripts and module, and leaves a **new PowerShell session** open at the repository root. Continue with the profile commands in that prepared prompt. It inherits administrator privileges from the terminal you started it in. The preparation itself does not run a disable profile.

A `.cmd` entry point is necessary when `.ps1` loading is blocked: the PowerShell preparation file cannot start itself in that state. The launcher selects 64-bit Windows PowerShell, requests `RemoteSigned` for its child process, and loads the preparation file. It does not change the `CurrentUser` or `LocalMachine` execution policy. Typing `exit` returns to the original shell, whose policy is unchanged. Run the launcher again after opening a new terminal or rebooting. Microsoft documents [session execution policy](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1) and the [`-NoExit` startup option](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1).

If preparation reports a policy override or scripts are still blocked, inspect:

```powershell
Get-ExecutionPolicy -List
```

`MachinePolicy` and `UserPolicy` take precedence over the session setting. If the effective governing policy requires `Restricted` or `AllSigned`, the launcher reports the block. The lab administrator must configure the governing policy or provide signed scripts where required.

Preparation also displays the platform and Tamper Protection status. If Tamper Protection is enabled, Defender changes stop at preflight. On an unmanaged disposable lab VM, use **Windows Security > Virus & threat protection > Manage settings > Tamper Protection > Off**, then run preparation again. For managed devices, use the approved management policy or troubleshooting window. PowerShell cannot configure Tamper Protection during normal operation; see [Microsoft's configuration guidance](https://learn.microsoft.com/defender-endpoint/tamper-protection-windows-configure).

Choose **one** command for the intended checkpoint:

```powershell
# 1. Disable all supported controls on Windows 10/11 or Windows Server:
#    Defender's platform-specific mode, all firewall profiles, and admin UAC prompts.
.\scripts\Disable-All.ps1

# 2. Disable firewall only: Domain, Private, and Public profiles.
#    Windows 10/11 and Windows Server 2022/2025.
.\scripts\Disable-Firewall.ps1

# 3. Defender only: real-time protection on Windows 10/11,
#    or full antivirus feature removal on Windows Server 2022/2025.
.\scripts\Disable-Antivirus.ps1
```

**Windows 10/11 All and Antivirus use `RealtimeOnly`.** This can be reversed by Windows or management policy and does not mean the entire antivirus engine is persistently disabled. The script reports that limitation in its output. "All" refers to the supported controls listed above; it does not disable every Windows security feature or third-party antivirus.

After All or Antivirus reports `RestartRequired`, restart the VM to complete feature removal:

```powershell
Restart-Computer
```

After signing back in, open PowerShell as Administrator, run `Prepare-Lab.cmd` again, and verify the selected profile in the prepared prompt:

```powershell
.\scripts\Test-LabCheckpoint.ps1
```

For Server removal or Firewall, create the exercise checkpoint after `ReadyForCheckpoint = True`. Antivirus removal requires a different boot, an uninstalled Defender feature, and no active `WinDefend` service. All and Firewall also verify every selected firewall profile's effective state. Firewall-only configuration does not normally require a restart.

For Windows client All/Antivirus, successful verification returns `VerifiedRealtimeOnly` and `CurrentStateVerified = True`, while `ReadyForCheckpoint` and `PersistentAntivirusDisabled` remain `False`. This confirms the current controls, not persistent full antivirus disablement. A client snapshot does not change that limitation; recheck state after restoring or rebooting it.

All three disable scripts accept `-WhatIf` for a preview and optional `-SnapshotReference pre-drill-001` to record your actual recovery snapshot label. Without that parameter, the label is `operator-managed-pre-drill-checkpoint`; no snapshot existence check is performed. Preview makes no changes and does not establish platform compatibility.

## Platform support

| Profile | Windows 10/11 | Windows Server 2022/2025 | Effect |
| --- | --- | --- | --- |
| `Disable-All.ps1` | Defender real-time off, all firewall profiles off, administrator UAC consent behavior 0 | Defender feature removal plus the same firewall/UAC controls | Platform-specific Defender mode plus Firewall and UAC |
| `Disable-Firewall.ps1` | Supported interface | Supported interface | Disable Domain/Private/Public firewall profiles |
| `Disable-Antivirus.ps1` | Defender real-time protection off | Defender feature removal | Client `RealtimeOnly`; Server removal verified after reboot |

On Windows Server, the antivirus profiles use Microsoft's documented `Uninstall-WindowsFeature -Name Windows-Defender` interface. They keep the component payload and leave the restart to the operator. Microsoft documents [feature removal and the required restart](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility).

On current Windows 10/11, this toolkit does not implement full antivirus removal. Microsoft documents that legacy [`DisableAntiSpyware` and `DisableAntivirus` settings](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware) were removed or are ignored in modern configurations. The client profile explicitly uses `DefenderRealtime`, with preflight checks and effective-state verification. It requires Defender to be active and Tamper Protection to permit the change.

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

For **Server All or Antivirus**, revert the **pre-drill recovery snapshot** to restore the full VM baseline. `Configure-Lab.ps1 -Mode Restore` does not reinstall a removed antivirus feature and rejects persistent profiles explicitly. If a profile fails, the script attempts to restore any firewall/UAC changes already made; feature servicing still requires recovery through the pre-drill snapshot.

For **Windows client All/Antivirus or Firewall on either platform**, restore the recorded configuration directly:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Restore
```

Restore returns the recorded selected values, including controls that were already disabled. Revert the VM snapshot after attack execution to recover changes outside this toolkit.

State resides in `%ProgramData%\WindowsCyberDrill`, accessible to SYSTEM and local Administrators:

| File | Purpose |
| --- | --- |
| `snapshot-profile.json` | Server All/Antivirus baseline, machine identity, profile, and original boot identity |
| `snapshot-profile-complete.json` | Successful profile-submission receipt checked before checkpoint verification |
| `active.json` | Baseline for client All/Antivirus, Firewall, or advanced reversible controls |
| `<run-id>.restored.json` | Archived baseline after a verified reversible Restore |
| `journal.jsonl` | UTC timestamps, run IDs, and configuration outcomes |
| `operation.lock` | Prevent concurrent mutations |

Only one profile can be active. Revert the recovery snapshot or restore the reversible profile before selecting another profile. Evidence remains available for collection. Application event provider `WindowsCyberDrill` uses ID **1000** for configuration records and **1001** for markers.

## Advanced reversible controls

`Configure-Lab.ps1` retains its read-only default and explicit per-control interface:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Audit | ConvertTo-Json -Depth 6
```

The `DefenderRealtime` control is used by Windows client All/Antivirus and is also available explicitly. Windows or central policy can reverse it. Server All/Antivirus use feature removal instead. Advanced Firewall selection defaults to Private, while the direct Firewall script always selects all three profiles.

## Development

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force
.\tests\Invoke-Tests.ps1
```

Tests mock all security-changing commands and native feature servicing. They cover profile selection, platform rejection, baseline persistence, partial failures, rollback, reboot requirements, and checkpoint verification. Preparation tests use mocks and disposable repository copies; launcher checks only prepare those copies and never run a disable profile. CI runs the tests in Windows PowerShell 5.1.

See the [operator runbook](docs/RUNBOOK.md), [acceptance record](docs/ACCEPTANCE.md), [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md), and [MIT license](LICENSE).
