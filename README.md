# Windows Cyber Drill Lab

**A standalone PowerShell console for Windows lab preparation, Defender and firewall controls, recovery, and SIEM/XDR validation.**

[![PowerShell validation](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml/badge.svg)](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Run [Windows-Cyber-Drill.ps1](Windows-Cyber-Drill.ps1) as a single, self-contained file. Choose preparation, Defender real-time disablement, Server Defender removal, firewall disablement, or recovery from one keyboard menu. The console displays actual protection status and retains original settings across successive actions.

Use a disposable, isolated VM with a pre-drill recovery snapshot and hypervisor console access. Disabling or uninstalling protection reduces security. The tool does not create VM snapshots or verify network isolation.

## Quick start

Download and extract the [latest repository ZIP](https://github.com/zake1god/windows-cyber-drill-lab/archive/refs/heads/main.zip), or update your Git checkout. Open **64-bit Windows PowerShell 5.1 as Administrator** in the extracted repository root, then run:

```powershell
.\Windows-Cyber-Drill.cmd
```

This short launcher handles the common **"running scripts is disabled on this system"** case and opens the menu. You can also right-click `Windows-Cyber-Drill.cmd` and choose **Run as administrator**.

Keep the launcher beside `Windows-Cyber-Drill.ps1`. The PowerShell file contains all runtime functions; it does not require `src`, `scripts`, or any repository module. If script execution is already allowed, run the single PowerShell file directly:

```powershell
.\Windows-Cyber-Drill.ps1
```

```text
======================================================================
                      WINDOWS CYBER DRILL LAB
                     Configuration and Recovery
======================================================================
 [1] Prepare and troubleshoot       - Tamper Protection and prerequisites
 [2] Disable Defender real-time     - Windows 10/11 and Windows Server
 [3] Uninstall Defender Antivirus   - Windows Server feature removal
 [4] Disable Windows Firewall       - Domain, Private, and Public
 [5] Restore all recorded changes   - Includes Server feature reinstall

 [S] Check current status
 [H] Help and platform support
 [0] Exit
----------------------------------------------------------------------
Choose a menu option using your keyboard [1,2,3,4,5,S,H,0]:
```

Select **1** to check prerequisites, then choose the required action. You can select **2** and **4** in succession; **5** restores both from their original baseline. Opening the menu does not disable anything.

### Script execution and downloaded files

After you review the code, the optional `.cmd` launcher unblocks only the adjacent PowerShell file and requests `RemoteSigned` for its child process. It leaves user and machine execution policies unchanged. A blocked `.ps1` cannot bootstrap itself, which is why the loading helper uses `.cmd`.

`MachinePolicy` and `UserPolicy` take precedence. If an effective governing policy requires `Restricted` or `AllSigned`, the launcher reports the block. Use an approved lab policy or a signed distribution. Inspect precedence with `Get-ExecutionPolicy -List`. See Microsoft's [execution policy documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).

## Menu behavior and platform support

| Option | Windows 10/11 | Windows Server 2022/2025 |
| --- | --- | --- |
| **1 - Prepare** | Check elevation, execution policy, and Tamper Protection; open Windows Security and refresh status | Same checks; use management controls when the settings UI is unavailable |
| **2 - Disable Defender real-time** | Disable and verify real-time protection | Same behavior when Defender is installed and active |
| **3 - Uninstall Defender** | Returns `Unsupported`; no client removal method is implemented | Remove the `Windows-Defender` feature; reboot required |
| **4 - Disable firewall** | Disable and verify Domain, Private, and Public profiles | Same behavior |
| **5 - Restore** | Restore recorded local values | Restore values and reinstall a Defender feature removed through this tool |

These are implementation targets. Automated tests mock security changes; live acceptance on your Windows build, policies, and collector is still required. Third-party antivirus products are not disabled or uninstalled.

### Tamper Protection

Option **1** provides **[O] Open Windows Security**, **[R] Refresh status**, and **[0] Back**. On an unmanaged disposable VM, use **Windows Security > Virus & threat protection > Manage settings > Tamper Protection > Off**, then refresh. On a managed device, use its authorized management policy or Defender troubleshooting window.

The console cannot force Tamper Protection off through ordinary PowerShell. Protected changes can be ignored even when a command appears to succeed. See [Microsoft's configuration guidance](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-windows-configure). Option **4** is independent of Tamper Protection. Restore manually changed Tamper Protection through the UI or management policy after the exercise.

### Real-time disablement versus feature removal

Option **2** changes real-time protection only. Windows or policy can re-enable it; it does not establish permanent full antivirus disablement, including on Windows 10/11 snapshots. Defender must be active and Tamper Protection must permit the change. Legacy [`DisableAntiSpyware` and `DisableAntivirus` settings](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/security-malware-windows-defender-disableantispyware) are removed or ignored in modern configurations.

Option **3** uses `Uninstall-WindowsFeature -Name Windows-Defender` on Server, retains the component payload, and never restarts automatically. After `RestartRequired`, reboot and use **S** to inspect the feature and `WinDefend` service. A submitted removal or unavailable Defender provider does not prove removal completed. Microsoft documents [Server removal](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility) and [installation and verification](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows-server-configure).

## Recovery

Select **5** to restore every recorded setting. Original values are retained when you repeat or combine actions. A control already disabled before the drill remains disabled after restore.

For a Server uninstall, complete the removal reboot first. Option **5** then installs `Windows-Defender`, requests a reboot, and keeps the baseline. After reboot, select **5** again to verify the feature/service and restore any recorded real-time preference. A failed installation may require a matching Windows component source or a policy correction. Firewall and earlier UAC settings are restored even when Defender recovery is incomplete.

Restore includes baselines created by earlier repository scripts. It does not restore manually changed Tamper Protection, antivirus history, unrecorded settings, or attack side effects. Revert the pre-drill VM snapshot for complete system recovery.

State resides in `%ProgramData%\WindowsCyberDrill`, restricted to SYSTEM and local Administrators:

| File | Purpose |
| --- | --- |
| `console-active.json` | Original values, machine identity, and feature recovery phase |
| `console-previous.json` | Previous atomic-save version for inspection; not automatically replayed |
| `<run-id>.console-restored.json` | Archived baseline after verified recovery |
| `<run-id>.legacy.*.json` | Earlier baselines archived after successful console recovery |
| `journal.jsonl` | UTC configuration records and run IDs |
| `operation.lock` | Prevent concurrent mutations |

Evidence remains after restore. Incomplete recovery retains the active baseline. Earlier profile commands cannot mutate settings while a console baseline is active; use **5** first.

## Telemetry

Configure and enroll your collector before changing controls. The console preserves Event Log, audit policy, PowerShell logging, Sysmon, and forwarding configuration. Application events from provider `WindowsCyberDrill`, ID **1000**, record configuration activity.

Defender removal also removes antivirus telemetry and can affect engine-dependent XDR capabilities. Verify the remaining functionality after reboot. Microsoft documents these [antivirus dependencies](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility#how-microsoft-defender-antivirus-affects-defender-for-endpoint-functionality).

For an optional ingestion marker using only the standalone file, load its functions without opening the menu, then emit the marker:

```powershell
. .\Windows-Cyber-Drill.ps1 -NoRun
Test-DrillTelemetry -EmitMarker | ConvertTo-Json -Depth 6
```

Use an elevated session where script execution is permitted. Find the returned `MarkerId` in your collector. Application event **1001** proves a local write, not remote ingestion or a detection alert. The repository does not enroll an agent or connect to a SIEM automatically.

- [Telemetry setup and ingestion checks](docs/TELEMETRY.md)
- [Winlogbeat configuration](examples/winlogbeat.example.yml)
- [Wazuh agent configuration fragment](examples/wazuh-agent-fragment.xml)
- [Microsoft Sentinel hunting examples](detections/sentinel.kql)
- [Microsoft Defender XDR hunting examples](detections/defender-xdr.kql)

## Automation and earlier profiles

The standalone file accepts explicit actions:

```powershell
.\Windows-Cyber-Drill.ps1 -Action Status
.\Windows-Cyber-Drill.ps1 -Action Prepare
.\Windows-Cyber-Drill.ps1 -Action DisableDefender -WhatIf
.\Windows-Cyber-Drill.ps1 -Action DisableFirewall -WhatIf
.\Windows-Cyber-Drill.ps1 -Action UninstallDefender -WhatIf
.\Windows-Cyber-Drill.ps1 -Action Restore
```

`-WhatIf` previews mutation without establishing platform compatibility. Inspect statuses such as `Blocked`, `Unsupported`, `RestartRequired`, or `RestoreIncomplete`; invocation alone does not prove success.

Earlier scripts remain available for existing workflows. Their UAC and checkpoint behavior is documented in [legacy profiles](docs/LEGACY-PROFILES.md). The new menu does not introduce UAC changes, but can restore UAC values saved by an earlier All profile.

## Development

Edit `src/WindowsCyberDrill.psm1` and `src/LabConsole.ps1`, then regenerate the standalone file:

```powershell
.\tools\Build-Standalone.ps1
.\tools\Build-Standalone.ps1 -Check
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force
.\tests\Invoke-Tests.ps1
```

Commit the generated file with its sources. CI checks they match and runs Pester in Windows PowerShell 5.1. Tests mock security-changing commands, exercise rollback and reboot-aware recovery, and run read-only launcher checks in disposable copies. Passing tests do not substitute for live VM acceptance.

See the [runbook](docs/RUNBOOK.md), [acceptance record](docs/ACCEPTANCE.md), [contribution guide](CONTRIBUTING.md), [security policy](SECURITY.md), and [MIT license](LICENSE).
