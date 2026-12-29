# Operator runbook

## 1. Prepare the range

Use a disposable VM on an isolated virtual network. Permit only the connectivity needed for management, time synchronization, and your collector. Keep hypervisor console access available when testing firewall changes. Create a snapshot and record its identifier.

Before invoking a profile, run the [Quick start preparation launcher](../README.md#quick-start): `.\scripts\Prepare-Lab.cmd` from the repository root, or `.\Prepare-Lab.cmd` from its `scripts` folder. It opens a child PowerShell session, runs `Prepare-Lab.ps1`, and unblocks the reviewed scripts and module. Continue in the prepared prompt at the repository root. Run the launcher again after opening a new terminal or rebooting.

Install and enroll your chosen event forwarder or XDR sensor using its supported deployment process. Configure logging through your existing lab policy. Confirm that audit and script logging match the detection you intend to test.

Keep two exercises distinct: protection enabled to evaluate prevention and blocking telemetry, and selected controls disabled to evaluate downstream behavior. Turning off prevention can remove the prevention events you would otherwise expect.

## 2. Establish the baseline

Run Audit and Test-LabTelemetry, then generate a marker. Record its GUID and confirm its arrival in the collector. Record the relevant firewall network category, Defender mode, and policy assignments. An error in Audit means unknown state, not a disabled control.

`Get-NetConnectionProfile` displays active network categories. A Private-only scenario has no firewall effect on an interface currently using the Public or Domain profile.

## 3. Apply one planned scenario

Choose one direct script: `Disable-All.ps1`, `Disable-Firewall.ps1`, or `Disable-Antivirus.ps1`. Each accepts `-WhatIf` and an optional recovery `-SnapshotReference`. Preserve the returned RunId and the journal. The direct Firewall profile always selects Domain, Private, and Public. All adds the UAC administrator consent setting and the platform-specific Defender mode.

On Windows Server 2022/2025, All and Antivirus use feature removal. On Windows 10/11, they use `DefenderRealtime`, which verifies a real-time-only change and does not establish persistent full antivirus disablement. Tamper Protection causes preflight to stop before any selected setting changes. Preparation displays the prerequisite and its supported configuration route; it does not override protected settings.

For feature removal, restart the VM when `RestartRequired` is returned. Run `Test-LabCheckpoint.ps1` after reboot. It requires a completed profile receipt, a changed boot identity, an absent Defender feature, and an inactive or absent `WinDefend` service. It also checks the selected firewall and UAC state. Create the exercise checkpoint only after verification succeeds. Keep the pre-drill recovery snapshot separately.

For client All/Antivirus, verification reports `VerifiedRealtimeOnly` with `CurrentStateVerified = True`. It deliberately leaves `ReadyForCheckpoint = False` because persistent full antivirus disablement is not established. Check state again after any reboot, checkpoint restore, or policy refresh.

The UAC scenario changes the administrator consent policy described in [Microsoft's UAC configuration reference](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration). The script verifies the registry setting; interactive elevation behavior still needs a VM acceptance check.

## 4. Observe and correlate

Record UTC start/end times, hostname, RunId, MarkerId, native events, and analyst observations. Confirm both event arrival and the intended rule or investigation outcome. A custom marker establishes pipeline delivery only. A log record is not proof that an analytic fired or that an attack succeeded.

Audit periodically. Central policy or subsequent servicing can change settings during the exercise. The toolkit verifies the observed state and does not continually reapply weakened settings. With full antivirus removal, Defender Antivirus detections are no longer available; validate the remaining collection and XDR capabilities independently.

## 5. Restore and close

For Server All or Antivirus, revert the pre-drill VM snapshot to recover the complete system baseline. The reversible Restore command rejects these feature-removal profiles because it does not reinstall the antivirus feature.

For client All/Antivirus, Firewall, or an advanced reversible configuration, run `Configure-Lab.ps1 -Mode Restore` from an elevated Windows PowerShell session. Restore attempts every recorded control even if one fails. Its baseline stays active until all selected settings match their recorded state.

Run Audit and generate another marker. Save a sanitized acceptance record. Revert the VM snapshot after attack execution and before returning the machine to shared use.

## Recovery cases

| Situation | Response |
| --- | --- |
| `running scripts is disabled on this system` | Run `Prepare-Lab.cmd`; the blocked `.ps1` preparation file cannot bootstrap itself |
| Downloaded script or module is reported as unsigned | Review the repository and run `Prepare-Lab.cmd` to unblock its PowerShell files |
| Session policy is overridden by `MachinePolicy` or `UserPolicy` | Inspect `Get-ExecutionPolicy -List`; have the lab administrator configure the governing policy or supply signed scripts |
| `scripts\scripts` or a script path cannot be found | The launcher leaves the prepared prompt at the repository root; use the profile paths printed there |
| Preparation succeeded but a different terminal still blocks scripts | Use the launcher's prepared prompt or run the launcher in the other terminal |
| Tamper Protection or managed policy blocks Apply | Resolve the approved lab policy or troubleshooting window; retry after confirming the intended state |
| Persistent profile fails after a partial change | Firewall/UAC rollback is attempted; revert the pre-drill VM snapshot to recover feature servicing |
| Reversible Apply fails after a partial change | Inspect the error, run Restore, and verify every control; automatic rollback is best effort |
| Process killed during feature removal | Revert the pre-drill VM snapshot; an incomplete run cannot pass checkpoint verification |
| Process killed during a reversible drill | Run Restore from the VM console; no watchdog or scheduled restore is installed |
| Client profile reports `RealtimeOnly` | This is the supported client mode; it does not certify full or persistent antivirus disablement |
| Checkpoint verification requests a reboot | Restart the VM to complete server feature removal, then verify again |
| Another operation holds the lock | Wait for it to finish; do not start concurrent runs |
| Active baseline already exists | Restore a reversible baseline or revert the recovery snapshot for a persistent profile |
| Restore cannot match effective policy | Resolve the policy conflict and retry Restore, or revert the VM snapshot |
| Baseline missing, malformed, or from another machine | Recover the correct baseline through your lab backup process or revert the VM snapshot |
| Application events missing but local journal exists | Check source registration, agent collection filters, channel access, transport, and collector indexing |
| Marker is local but absent from the SIEM | Treat ingestion as unverified; troubleshoot the collector path before continuing |

## Implementation limits

- Local administrators can alter both state and code. Machine binding and directory ACLs prevent common mistakes; they are not protection against a malicious administrator.
- The baseline restores local preferences and checks effective values. It cannot override domain or device-management authority.
- Snapshot references are operator-supplied labels. No hypervisor API is called.
- Restoring an already weakened baseline leaves it weakened.
- Event-source registration, the state directory, and evidence remain after Restore.
- No live exploitation, vulnerable software installation, credential changes, remote execution, or vulnerability scan is included.
