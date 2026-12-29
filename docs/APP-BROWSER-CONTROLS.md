# App & browser control profile

Choose **5 - Disable App & browser controls** in the standalone console. One action configures the available settings below, records their previous values, verifies configuration readback, and opens Windows Security for review. **4 - Restore** recovers the recorded values.

Microsoft groups several distinct features under [App & browser control](https://support.microsoft.com/en-us/windows/security/windows-security/app-browser-control-in-the-windows-security-app). There is no single switch that the tool can reliably report as disabling every protection on every Windows build. The result therefore uses `ConfiguredReviewRequired`, with `AllControlsOff = False` and `RuntimeVerified = False`. Review the printed `Configured`, `Skipped`, and `ManualSteps` lists.

## Automated configuration

| Area | Configuration requested | Scope and verification |
| --- | --- | --- |
| Check apps and files | Explorer SmartScreen policy disabled | Local machine policy readback |
| SmartScreen for Microsoft Edge | SmartScreen and PUA download blocking policies disabled | Local machine policy readback; verify acceptance in Edge |
| SmartScreen for Microsoft Store apps | Web content evaluation disabled | Current elevated user's preference; verify the UI |
| Potentially unwanted app blocking | Defender PUA preference set to Disabled | Defender preference readback; skipped if Tamper Protection blocks preparation |
| Enhanced phishing protection | Service, malicious-site, password-reuse, and unsafe-storage notification policies disabled | Windows 11 22H2 and later; local policy readback |
| Phishing automatic data collection | CaptureThreatWindow policy disabled | Windows 11 24H2 and later; local policy readback |
| Exploit protection system settings | DEP, SEHOP, mandatory ASLR, bottom-up ASLR, high-entropy ASLR, CFG, and heap-integrity preferences set to Off | System configuration readback; restart required after changes |

The profile targets Windows 10/11 client. Machine policy settings are attempted on Pro, Enterprise, Education, and applicable IoT Enterprise editions. Unsupported build/edition settings are listed as skipped. Windows Server returns `Unsupported` for this profile; its other console actions remain available.

Microsoft documents the [Explorer SmartScreen policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-smartscreen), [Edge SmartScreen policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/SmartScreenEnabled), and [Edge PUA policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/SmartScreenPuaEnabled). Edge restricts these policies to supported managed environments. An unmanaged browser can ignore a written policy. Open `edge://policy`, reload policies, inspect errors, and verify the browser's security settings. Local readback alone cannot establish that Edge accepted the configuration.

The Store setting uses Microsoft's documented `EnableWebContentEvaluation` preference under the current user's `AppHost` key. Its [configuration reference](https://learn.microsoft.com/en-us/windows/privacy/manage-connections-from-windows-operating-system-components-to-microsoft-services#181-general) covers older Windows versions; verify availability and behavior on your current build. Running the console as a different administrator targets that administrator's profile, not every signed-in user.

The remaining interfaces are documented in [Defender PUA configuration](https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus), [Enhanced phishing protection policies](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense), and [Set-ProcessMitigation](https://learn.microsoft.com/en-us/powershell/module/processmitigations/set-processmitigation?view=windowsserver2025-ps). If PUA is skipped because Tamper Protection is on, complete console option **1**, then retry **5**. Independent controls can still be configured.

## Manual review and runtime limits

- **Smart App Control:** Use its Windows Security settings on Windows 11. The console reads its reported status but does not modify code-integrity policies or claim automatic recovery of a manual change. Current Windows updates can support re-enabling it without reinstalling; availability depends on the device. See the [Smart App Control FAQ](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/smart-app-control-frequently-asked-questions).
- **Exploit protection Program settings:** Per-program overrides remain unchanged. Review them for the specific exercise applications. A system preference does not prove that a running process, an application-specific override, or a mandatory platform mitigation is disabled.
- **Isolated browsing, if present:** Review it separately in Windows Security. This profile does not remove optional Windows features.
- **Managed settings:** Domain, MDM, browser-cloud, or other management policies can override or reapply local configuration. Correct the authorized policy assignment and verify again.

Restart after system mitigation changes and inspect Windows Security before taking an exercise checkpoint. Microsoft distinguishes system and application mitigation scope and restart requirements in its [exploit protection guidance](https://learn.microsoft.com/en-us/defender-endpoint/enable-exploit-protection). No restart or application termination is automatic.

## Recovery

Option **4** restores recorded registry values, including removal of values that originally did not exist, the prior PUA mode, and mitigation preferences including `NOTSET`. It does not assume the original state was enabled. Repeat applications preserve the first baseline.

Store-app preference recovery requires the same Windows user identity. If another administrator runs recovery, machine settings can be restored while that user's setting remains pending. The baseline is retained until recovery completes.

Restoring changed system mitigations requires another restart. After restarting, select **4** again to finish configuration verification and archive the baseline. A failed operation retains recovery data and attempts rollback of that operation's changes. Restore manual Smart App Control and program-specific changes separately, or revert the pre-drill VM snapshot.

State uses `AppBrowserEntries` and `AppBrowserRestartBoot` inside `console-active.json`. Entries contain fixed control identifiers; registry destinations are resolved from the code, not from paths supplied by a saved state file. Older console baselines remain readable.

## Automation and inspection

```powershell
# Preview without changing controls.
.\Windows-Cyber-Drill.ps1 -Action DisableAppBrowser -WhatIf

# Configure supported controls and inspect every result field.
.\Windows-Cyber-Drill.ps1 -Action DisableAppBrowser | ConvertTo-Json -Depth 8

# Read configuration and reported Smart App Control status.
.\Windows-Cyber-Drill.ps1 -Action AppBrowserStatus | ConvertTo-Json -Depth 8

# Restore the recorded baseline.
.\Windows-Cyber-Drill.ps1 -Action Restore
```

Use an elevated session with script execution permitted. Automation does not open Windows Security; the interactive menu does. These checks establish configuration state, not a successful attack or remote event delivery. Disabling PUA or phishing protection can remove related detection telemetry even though the logging and forwarding infrastructure remains configured.
