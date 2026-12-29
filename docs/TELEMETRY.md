# Telemetry setup and validation

Choose an existing collection route: Winlogbeat to Elasticsearch, an enrolled Wazuh agent, Windows Event Forwarding to a collector with SIEM ingestion, or your SIEM's supported Windows agent. Configure the route before applying the drill.

## Channel selection

| Channel | Useful observations | Prerequisite |
| --- | --- | --- |
| Application | WindowsCyberDrill 1000 configuration records and 1001 markers | Toolkit event-source registration and Application collection |
| Microsoft-Windows-Windows Defender/Operational | 5001 real-time protection disabled; 5007 configuration changed | Active Defender and the corresponding event being generated |
| Microsoft-Windows-Windows Firewall With Advanced Security/Firewall | Firewall configuration activity | Channel available and enabled on the target |
| Security | 4688 process creation; 4950 firewall setting changes | Relevant advanced audit policies; command-line detail needs its own policy |
| Microsoft-Windows-PowerShell/Operational | 4104 script-block records | PowerShell script-block logging policy |
| Microsoft-Windows-Sysmon/Operational | Process creation and selected registry changes | Sysmon installed with matching event filters |
| System | Service and system context | System log collection |

Microsoft documents Defender [5001 and 5007](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus). Security [4950](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4950) depends on the MPSSVC Rule-Level Policy Change audit subcategory and is not generated for changes made through Group Policy. Do not treat any one native event as guaranteed across every configuration.

The toolkit inspects channels and emits markers. It does not enable audit policies, install Sysmon, enroll agents, create WEF subscriptions, or modify collection services. Configure these through the lab's normal management process. This keeps telemetry settings available throughout Apply and Restore.

The current console has no uninstall action. Earlier Server All/Antivirus profiles remove the Defender Antivirus feature, so subsequent antivirus detections and associated protection are unavailable. An XDR agent is not explicitly uninstalled, but engine-dependent capabilities can be lost. Recheck agent health, events, and collector delivery after reboot. Microsoft's [compatibility guidance](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility#how-microsoft-defender-antivirus-affects-defender-for-endpoint-functionality) describes these dependencies. Console option 2 uses real-time-only changes and produces different telemetry from full feature removal.

Console option **5** preserves logging and forwarding configuration, but disabling PUA and phishing protection can stop related detection events. In particular, the phishing service policy controls that detector's events, telemetry, and notifications, as documented in Microsoft's [Enhanced phishing protection policies](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-webthreatdefense). Verify the remaining sources and required detection coverage after configuration and after restart. A successful ingestion marker does not prove that a disabled detector still generates telemetry. See the [App & browser control guide](APP-BROWSER-CONTROLS.md).

## Winlogbeat

Use [examples/winlogbeat.example.yml](../examples/winlogbeat.example.yml) as a starting point for a dedicated lab agent. It collects the channels above and sends them to Elasticsearch over HTTPS using an API key from the Winlogbeat keystore. Set `ELASTICSEARCH_HOST` to a collector URL, such as `https://siem.lab.example:9200`, and `ELASTICSEARCH_API_KEY` to the `id:api_key` value using `winlogbeat keystore add`.

Keep certificate verification enabled and install your lab CA in the trusted certificate store when needed. Use credentials with the required publishing privileges. Initial index/template setup may require separate setup privileges.

From the installed Winlogbeat directory, after adapting a local copy:

```powershell
.\winlogbeat.exe test config -c C:\Lab\winlogbeat.local.yml
.\winlogbeat.exe test output -c C:\Lab\winlogbeat.local.yml
```

Install or update the service using Elastic's supported process and ensure its configuration path points to the adapted file. Avoid running a second agent against the same data directory. Elastic documents [installation](https://www.elastic.co/docs/reference/beats/winlogbeat/winlogbeat-installation-configuration), [channel options](https://www.elastic.co/docs/reference/beats/winlogbeat/configuration-winlogbeat-options), and [HTTPS authentication](https://www.elastic.co/docs/reference/beats/winlogbeat/securing-communication-elasticsearch).

## Wazuh

Merge the `<localfile>` blocks in [examples/wazuh-agent-fragment.xml](../examples/wazuh-agent-fragment.xml) into the existing agent `<ossec_config>`. The example is a fragment wrapped in `<ossec_config>` for XML validation; do not replace the existing enrollment or transport configuration. Avoid duplicating channels already collected. Omit Sysmon when it is not installed.

Apply changes through your normal agent configuration workflow and check the agent's own logs. Wazuh's [localfile reference](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html) describes Windows event-channel collection and XPath filters. A collected informational marker may not generate an alert. Configure raw-event indexing or a matching local rule if you need it visible in the dashboard, then confirm the MarkerId in the appropriate dataset.

## Microsoft Sentinel and Defender XDR

Configure your selected Windows-event connector or data collection rule for the required channels. [detections/sentinel.kql](../detections/sentinel.kql) targets the `WindowsEvent` table. If your connector writes to `Event` or `SecurityEvent`, adapt the query to that table's schema. The [WindowsEvent reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/windowsevent) documents the fields used here.

Defender XDR requires an onboarded, reporting endpoint. [detections/defender-xdr.kql](../detections/defender-xdr.kql) supplies process and registry investigation queries. A `.ps1` launch may record the script path rather than the internal PowerShell cmdlets in the process command line. Registry collection and event types depend on sensor coverage; these examples are hunting starting points, not validated production detections. See the [DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table).

Custom Application markers are not automatically forwarded by every XDR product. Validate them through your Windows-event connector and validate XDR health separately.

## Prove delivery

Use an elevated session with script execution permitted. With the standalone file, dot-source `. .\Windows-Cyber-Drill.ps1 -NoRun`, then run `Test-DrillTelemetry -EmitMarker`. The earlier wrapper `.\scripts\Test-LabTelemetry.ps1 -EmitMarker` remains available through its prepared session.

1. Run the marker command and retain the returned MarkerId.
2. Confirm Application event 1001 from provider WindowsCyberDrill on the VM.
3. Search your collector for that exact MarkerId and hostname within the expected ingestion window.
4. Record the arrival timestamp, dataset/table, and latency.
5. After Apply, correlate the RunId in event 1000 with native configuration events and the relevant analytic result.
6. Repeat the marker check after reboot/checkpoint verification and after recovery.

`IngestionVerified` deliberately returns `false`: the local script has no collector connection and cannot prove remote ingestion. Complete [ACCEPTANCE.md](ACCEPTANCE.md) with observed results. Configuration changes, policy-blocked attempts, and detection alerts are separate outcomes.
