# Earlier script profiles

The [standalone menu](../README.md#quick-start) is the primary entry point. Earlier scripts remain for existing automation and explicit UAC/checkpoint workflows. Use one workflow at a time. A console-owned baseline blocks earlier mutating commands until console option **5** completes recovery.

## Preparation and commands

Open 64-bit Windows PowerShell 5.1 as Administrator in the repository root:

```powershell
.\scripts\Prepare-Lab.cmd
```

This older launcher opens a prepared child prompt at the repository root and unblocks repository PowerShell files. Continue in that prompt. If already inside `scripts`, run `.\Prepare-Lab.cmd` instead. Preparation does not apply a disable profile or override protected settings. Governing execution policies still take precedence.

Choose one profile:

```powershell
# Windows 10/11 and Windows Server: platform-specific Defender mode,
# all firewall profiles, and administrator UAC consent behavior.
.\scripts\Disable-All.ps1

# Firewall only: Domain, Private, and Public.
.\scripts\Disable-Firewall.ps1

# Defender only: client real-time change or Server feature removal.
.\scripts\Disable-Antivirus.ps1
```

All three accept `-WhatIf` and `-SnapshotReference pre-drill-001`. The snapshot reference is an operator-supplied label; no hypervisor or snapshot existence check occurs. Only one earlier profile can be active at a time.

## Behavior

| Profile | Windows 10/11 | Windows Server 2022/2025 |
| --- | --- | --- |
| All | Defender real-time off, all firewall profiles off, admin UAC consent behavior 0 | Defender feature removal plus the same firewall/UAC settings |
| Antivirus | Defender real-time off | Defender feature removal |
| Firewall | All three firewall profiles off | All three firewall profiles off |

The UAC value affects consent prompts for existing administrators. It does not make standard users administrators or disable UAC itself. See [Microsoft's UAC configuration reference](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration).

Client real-time changes can be reversed by Windows or policy. They do not fully or permanently disable the antivirus engine. Server removal requires reboot and retains the component payload.

## Verify the earlier profile

After any required reboot, reopen `Prepare-Lab.cmd` and run:

```powershell
.\scripts\Test-LabCheckpoint.ps1
```

For Server removal, verification requires the completed profile receipt, a changed boot identity, an absent Defender feature, and an inactive or absent WinDefend service. All and Firewall also verify selected controls. Create the exercise checkpoint after `ReadyForCheckpoint = True` and keep the recovery snapshot separately.

For client All/Antivirus, `VerifiedRealtimeOnly` and `CurrentStateVerified = True` confirm current values. `ReadyForCheckpoint` and `PersistentAntivirusDisabled` remain `False` because persistent full antivirus disablement is not established.

This verifier reads earlier profile state. It does not verify actions created by the standalone console.

## Recovery and migration

Console option **5** imports earlier `active.json` or `snapshot-profile.json` baselines, restores recorded values, and can reinstall the Server Defender feature. After reinstall, reboot and select **5** again. Earlier baselines remain until successful recovery, then are archived. Revert the pre-drill snapshot for complete VM recovery.

The older restore command remains available for client All/Antivirus, Firewall, and advanced reversible changes:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Restore
```

That command does not reinstall Server features and rejects persistent Server profiles. Use console **5** or VM snapshot recovery for those profiles. It also rejects a console-owned active baseline.

The advanced interface defaults to read-only audit:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Audit | ConvertTo-Json -Depth 6
.\scripts\Test-LabTelemetry.ps1 -EmitMarker | ConvertTo-Json -Depth 6
```

Earlier state files in `%ProgramData%\WindowsCyberDrill` include `active.json`, `snapshot-profile.json`, and `snapshot-profile-complete.json`. Preserve them for recovery and evidence. Do not delete a baseline to permit another profile.
