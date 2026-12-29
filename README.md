# Windows Cyber Drill Lab

**Reversible Windows security-control scenarios for cyber ranges, purple teams, and SIEM/XDR validation.**

[![PowerShell validation](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml/badge.svg)](https://github.com/zake1god/windows-cyber-drill-lab/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Prepare a dedicated Windows lab VM for an exercise, observe the resulting events, and restore its recorded configuration. PowerShell scripts provide explicit control selection, a read-only default, `-WhatIf`, effective-state verification, and rollback after failed changes.

Use disposable, isolated lab VMs with a hypervisor snapshot and console access. Disabling host controls increases exposure. The scripts do not verify network isolation or create a hypervisor snapshot; `SnapshotReference` records the snapshot you created.

## Scenarios

| Control | Lab change | What is verified |
| --- | --- | --- |
| `DefenderRealtime` | Temporarily disable Microsoft Defender Antivirus real-time monitoring | Preference and observed real-time protection state |
| `Firewall` | Disable the explicitly selected Windows Firewall profiles | Local configuration and resultant active policy |
| `UacAdminPrompt` | Set administrator elevation behavior to "Elevate without prompting" | Presence and DWORD value of `ConsentPromptBehaviorAdmin` |

Firewall defaults to the **Private** profile. Select `Domain` or `Public` explicitly if your lab uses those profiles. All three controls are opt-in. The UAC scenario changes administrator prompt behavior; UAC itself remains enabled and standard users do not become administrators.

The toolkit preserves Event Log, auditing, PowerShell logging, Sysmon, XDR sensors, and forwarding agents. It uses supported administrative configuration interfaces. Tamper Protection, centrally enforced policy, or an unexpected effective state causes a failure and rollback attempt. It does not provide protection bypasses, permanent Defender removal, or changes to cryptographic protections.

## Requirements

- A dedicated Windows 11 or Windows Server 2022/2025 lab VM with a recoverable snapshot.
- 64-bit **Windows PowerShell 5.1**. Use an elevated session for Apply, Restore, and marker emission.
- The Defender and NetSecurity modules for their corresponding scenarios. Defender must be in active (`Normal`) mode for `DefenderRealtime`.
- A lab policy that permits the selected settings. For managed Defender devices, arrange the approved troubleshooting window or lab policy before running.
- A configured collector or XDR sensor. Start with [telemetry setup](docs/TELEMETRY.md), and prove ingestion with a marker before changing controls.

Windows versions above are intended targets, not a completed compatibility certification. Automated tests exercise mocked behavior on Windows PowerShell 5.1. Live VM, policy, and collector acceptance testing is required for your environment.

## Quick start

Clone the repository inside the lab VM. Review the scripts and use your organization's approved script execution policy or signing process.

```powershell
git clone https://github.com/zake1god/windows-cyber-drill-lab.git
Set-Location windows-cyber-drill-lab

# Read-only inventory. No parameters also means Audit.
.\scripts\Configure-Lab.ps1 -Mode Audit | ConvertTo-Json -Depth 6

# Inspect local channels and emit a unique Application event for ingestion testing.
.\scripts\Test-LabTelemetry.ps1 -EmitMarker | ConvertTo-Json -Depth 6
```

Find the returned `MarkerId` in your SIEM before proceeding. A successful local write does not establish delivery to a collector.

Create a VM snapshot, replace the example hostname with your VM's actual name, then preview:

```powershell
$drill = @{
    Mode = 'Apply'
    Controls = @('DefenderRealtime', 'Firewall')
    FirewallProfiles = @('Private')
    LabMachineName = 'DRILL-WIN11'
    SnapshotReference = 'pre-drill-001'
}
.\scripts\Configure-Lab.ps1 @drill -WhatIf

# Apply and retain the returned RunId for correlation.
$run = .\scripts\Configure-Lab.ps1 @drill
$run
```

`-WhatIf` describes the requested action without writing files or changing settings. It does not run preflight, test permissions, or guarantee that Apply will succeed.

For a scenario that explicitly requires all supported controls and firewall profiles:

```powershell
# Restore a previous drill before applying another one.
.\scripts\Configure-Lab.ps1 -Mode Apply `
    -Controls DefenderRealtime,Firewall,UacAdminPrompt `
    -FirewallProfiles Domain,Private,Public `
    -LabMachineName DRILL-WIN11 `
    -SnapshotReference pre-drill-002
```

During the exercise, audit again to detect policy refresh or Defender re-enablement. At completion:

```powershell
.\scripts\Configure-Lab.ps1 -Mode Restore
.\scripts\Configure-Lab.ps1 -Mode Audit | ConvertTo-Json -Depth 6
.\scripts\Test-LabTelemetry.ps1 -EmitMarker | ConvertTo-Json -Depth 6
```

Restore returns the **recorded baseline**, including settings that were already disabled. It does not guarantee a hardened machine. After exercises that execute attack tooling, revert the VM snapshot or rebuild the VM; configuration rollback does not remove persistence or undo arbitrary exercise activity.

## State and recovery

`%ProgramData%\WindowsCyberDrill` contains:

| File | Purpose |
| --- | --- |
| `active.json` | Complete baseline saved before any selected security setting changes |
| `journal.jsonl` | UTC timestamps, run IDs, and configuration outcomes |
| `<run-id>.restored.json` | Archived baseline after a fully verified Restore |
| `operation.lock` | Exclusive file handle used to prevent concurrent Apply/Restore |

The directory grants access to SYSTEM and local Administrators. Baselines are bound to the computer name and Windows machine identity. One drill can be active at a time. A failed Apply retains the baseline even if its automatic rollback succeeds; run Restore explicitly to verify and close the drill.

Application events use provider `WindowsCyberDrill`: event **1000** records configuration activity, and **1001** is an ingestion marker. Event-source registration and evidence files remain after Restore. Archive evidence according to your lab policy before reverting the VM.

If the process is interrupted, rollback is not scheduled automatically. Run Restore from the VM console. If policy prevents recovery or the baseline is unavailable, revert the hypervisor snapshot. See the [operator runbook](docs/RUNBOOK.md).

## Telemetry and detections

- [Telemetry setup and ingestion checks](docs/TELEMETRY.md)
- [Winlogbeat example](examples/winlogbeat.example.yml)
- [Wazuh agent configuration fragment](examples/wazuh-agent-fragment.xml)
- [Microsoft Sentinel hunting examples](detections/sentinel.kql)
- [Microsoft Defender XDR hunting examples](detections/defender-xdr.kql)
- [Lab acceptance record](docs/ACCEPTANCE.md)

Collection examples require your collector address, enrollment, and credentials. This repository does not connect to a SIEM automatically. Custom Application events require an event-log collection pipeline; an XDR sensor alone may not ingest them.

## Development

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force
.\tests\Invoke-Tests.ps1
```

Tests mock security-changing commands and use temporary test directories. They cover preview behavior, baseline persistence, effective-state checks, partial failures, rollback, snapshot validation, and concurrent operations. CI runs the same tests in Windows PowerShell 5.1.

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and the [MIT license](LICENSE).
