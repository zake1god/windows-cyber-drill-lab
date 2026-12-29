# Lab acceptance record

Copy this template into your private exercise evidence directory. Do not commit hostnames, tenant identifiers, credentials, or raw endpoint logs to the public repository.

| Item | Observed result |
| --- | --- |
| Exercise owner and UTC window | |
| Windows edition, build, and PowerShell version | |
| VM snapshot identifier and isolation method | |
| Defender mode, version, and relevant policy | |
| Tamper Protection preparation and manual/managed restoration result | |
| Troubleshooting mode status, automatic preparation result, and expiry behavior | |
| Selected controls and firewall profiles | |
| App & browser option 5: configured settings and skipped reasons | |
| App & browser option 5: Windows Security toggles and Edge policy acceptance | |
| App & browser option 5: post-restart runtime checks for exercise applications | |
| Manual Smart App Control, program-specific, and isolated browsing changes | |
| Baseline audit result | |
| Pre-drill MarkerId and collector arrival time | |
| Apply RunId and verified effective state | |
| Persistent profile: pre/post boot identity and checkpoint verification result | |
| Persistent profile: Defender feature install state and WinDefend service state | |
| Native event IDs and timestamps observed | |
| SIEM analytic or XDR investigation outcome | |
| Mid-exercise state and policy refresh observations | |
| Reversible Restore or pre-drill snapshot recovery result and subsequent audit | |
| Console option 4: Server reinstall, subsequent reboot, and service verification | |
| Console option 4: combined actions restored to original values | |
| Console option 4: App & browser settings, same-user recovery, and post-restore reboot | |
| Manual App & browser changes restored through UI/policy or VM snapshot | |
| Post-drill MarkerId and collector arrival time | |
| Snapshot reversion or rebuild result | |
| Limitations, missing data, and follow-up | |

Acceptance requires observed ingestion and recovery in a disposable VM. Passing mocked unit tests alone is not a live acceptance result.
