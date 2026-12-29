# Operator runbook

## 1. Prepare the range

Use a disposable VM on an isolated virtual network. Permit the connectivity needed for management, time synchronization, and collection. Keep hypervisor console access and create a pre-drill recovery snapshot.

Install and enroll your forwarder or XDR sensor through its supported process. Configure audit and script logging for the intended detection. A prevention-disabled exercise produces different events from an exercise that tests blocking.

Open 64-bit Windows PowerShell 5.1 as Administrator in the extracted repository root and run `.\Windows-Cyber-Drill.cmd`. The [Quick start](../README.md#quick-start) explains execution-policy precedence and direct `.ps1` use.

## 2. Establish the baseline

Select **S** and record Defender real-time state, Tamper Protection, Server feature/service state where applicable, and effective firewall profiles. Unknown or unavailable state is not a disabled control.

Complete the [telemetry marker check](TELEMETRY.md#prove-delivery). Confirm collector arrival before changing controls. Record the VM snapshot identifier and relevant policy assignments privately.

## 3. Prepare and select controls

Select **1** to inspect prerequisites. **O** opens Windows Security. On an unmanaged disposable VM, use Virus & threat protection > Manage settings > Tamper Protection. For managed devices, use the authorized policy or troubleshooting window. **R** refreshes; **0** returns to the main menu. The console does not override protected settings.

| Option | Action | Verification |
| --- | --- | --- |
| **2** | Disable Defender real-time protection | Preference and effective real-time state must match |
| **3** | Remove the Server Defender feature | Reboot, then check the feature is absent and WinDefend is inactive |
| **4** | Disable Domain, Private, and Public firewall profiles | All selected effective values must match; Tamper Protection is independent |

Options **2** and **4** can be used successively under one original baseline. Repeating an action does not overwrite original values. A failed reversible action attempts to roll back its own changes and retains recovery information.

Option **2** does not establish persistent full antivirus disablement. Recheck state after reboot, policy refresh, or snapshot restore. Option **3** is unavailable on Windows client. Neither action changes third-party antivirus products.

After Server removal reports `RestartRequired`, restart the VM yourself. Use **S** to inspect the feature and service after reboot. A removal request or unavailable provider is not successful-removal evidence. Create the exercise checkpoint after observing the intended state and retain the pre-drill snapshot separately. The console does not call hypervisor APIs or certify checkpoint readiness.

## 4. Observe and correlate

Record UTC start/end times, hostname, RunId, MarkerId, native events, and analyst observations. Confirm event arrival and the intended analytic result. A marker establishes pipeline delivery only.

Use **S** periodically. Central policy or servicing can change controls during the exercise; the tool does not continually reapply weakened settings. Full antivirus removal eliminates subsequent Defender Antivirus detections and can affect dependent XDR capabilities. Verify the remaining collection path independently.

## 5. Restore and close

Select **5**. Recovery attempts all recorded reversible controls even if one fails. The active baseline remains until applicable recovery checks pass.

For Server Defender removal, complete the removal reboot first. Option **5** reinstalls the feature and reports another required reboot. After reboot, select **5** again to verify installation/service health and restore any recorded real-time preference. No reboot is automatic. A matching component source or policy correction may be needed if installation fails.

Restore manually changed Tamper Protection through Windows Security or management policy. Run **S**, emit another marker, and verify collector arrival. Recovery returns recorded values, including originally disabled settings. Revert the pre-drill snapshot after attack execution to recover unrelated changes and before returning the VM to shared use.

## Recovery cases

| Situation | Response |
| --- | --- |
| `running scripts is disabled on this system` | Run `Windows-Cyber-Drill.cmd`; a blocked `.ps1` cannot bootstrap itself |
| Downloaded standalone file is blocked | Review it and use the adjacent `.cmd` launcher |
| Governing policy is `Restricted` or `AllSigned` | Inspect `Get-ExecutionPolicy -List`; configure the approved policy or use a signed distribution |
| Not running as Administrator | Reopen the launcher with Run as administrator |
| Tamper Protection blocks Defender | Use option 1 and the supported UI or management workflow, then refresh |
| Windows Security is unavailable on Server Core | Use authorized management controls for that device |
| Client uninstall returns `Unsupported` | Full client removal is unavailable; real-time-only behavior is documented separately |
| A reversible action fails | Inspect the error and select 5; rollback is best effort |
| Removal or reinstall is pending | Restart, reopen the console, and select 5 when recovering |
| Feature installation fails | Preserve the baseline; inspect servicing, policy, and component-source availability before retrying |
| Process is interrupted | Reopen the console and select 5; no scheduled restore or watchdog is installed |
| Restore is incomplete | Correct the reported policy/service issue, retry 5, or revert the pre-drill snapshot |
| Baseline is missing, malformed, or for another machine | Recover the correct baseline from backup or revert the VM snapshot |
| Earlier scripts report a console-owned baseline | Use option 5 before returning to the earlier workflow |
| Another operation holds the lock | Wait for it to finish |
| Marker is local but missing from SIEM | Treat ingestion as unverified and troubleshoot collection |

## Implementation limits

- Baselines are machine-bound and stored with restricted directory ACLs. Local administrators can still alter code or state.
- Documented local interfaces cannot override domain or device-management authority.
- Restore covers recorded preferences and feature installation, not antivirus history or arbitrary system changes.
- Event-source registration, archives, and evidence remain after restore.
- Earlier profile migration includes saved firewall, real-time, and UAC values. See [legacy profiles](LEGACY-PROFILES.md).
- No exploitation, credential changes, remote execution, or vulnerability scan is included.
