# Operator runbook

## 1. Prepare the range

Use a disposable VM on an isolated virtual network. Permit only the connectivity needed for management, time synchronization, and your collector. Keep hypervisor console access available when testing firewall changes. Create a snapshot and record its identifier.

Install and enroll your chosen event forwarder or XDR sensor using its supported deployment process. Configure logging through your existing lab policy. Confirm that audit and script logging match the detection you intend to test.

Keep two exercises distinct: protection enabled to evaluate prevention and blocking telemetry, and selected controls disabled to evaluate downstream behavior. Turning off prevention can remove the prevention events you would otherwise expect.

## 2. Establish the baseline

Run Audit and Test-LabTelemetry, then generate a marker. Record its GUID and confirm its arrival in the collector. Record the relevant firewall network category, Defender mode, and policy assignments. An error in Audit means unknown state, not a disabled control.

`Get-NetConnectionProfile` displays active network categories. A Private-only scenario has no firewall effect on an interface currently using the Public or Domain profile.

## 3. Apply one planned scenario

Preview with `-WhatIf`, then Apply with explicit controls, the VM hostname, and snapshot reference. Preserve the returned RunId and the journal. Each control is verified against the observed state immediately after its setter returns, with a short retry window.

For Defender, the supported precondition is active mode with a lab management configuration that permits real-time monitoring changes. Tamper Protection causes preflight to stop. Consult Microsoft's [always-on protection guidance](https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus) and your lab administrator's troubleshooting policy.

The UAC scenario changes the administrator consent policy described in [Microsoft's UAC configuration reference](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration). The script verifies the registry setting; interactive elevation behavior still needs a VM acceptance check.

## 4. Observe and correlate

Record UTC start/end times, hostname, RunId, MarkerId, native events, and analyst observations. Confirm both event arrival and the intended rule or investigation outcome. A custom marker establishes pipeline delivery only. A log record is not proof that an analytic fired or that an attack succeeded.

Audit periodically. Defender or central policy may restore settings during the exercise. The toolkit reports the immediate state and does not continually reapply weakened settings.

## 5. Restore and close

Run Restore from an elevated Windows PowerShell session. Restore attempts every recorded control even if one fails. The baseline stays active until all settings and their observed effective states match the baseline.

Run Audit and generate another marker. Save a sanitized acceptance record. Revert the VM snapshot after attack execution and before returning the machine to shared use.

## Recovery cases

| Situation | Response |
| --- | --- |
| Tamper Protection or managed policy blocks Apply | Resolve the approved lab policy or troubleshooting window; retry after confirming the intended state |
| Apply fails after a partial change | Inspect the error, run Restore, and verify every control; automatic rollback is best effort |
| Process killed or VM restarted | Run Restore from the VM console; no watchdog or scheduled restore is installed |
| Another operation holds the lock | Wait for it to finish; do not start concurrent runs |
| Active baseline already exists | Restore the previous baseline first |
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
