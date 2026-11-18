# Detections

## Custom Wazuh rules

| Rule | Level | Fires on | Source |
| --- | --- | --- | --- |
| 100200 | 3 | Any UniFi CEF event | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100201 | 10 | UniFi IDS/IPS detection (event 200 detected, 201 blocked) | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100202 | 5 | UniFi firewall event | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100203 | 3 | Wi-Fi client connected / disconnected | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100204 | 12 | IDS/IPS detection marked high risk | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |

## Built-in rules I rely on

| Rule | What it shows |
| --- | --- |
| 67027 | Windows process creation (event 4688) with the full command line |
| 533 | Listening ports changed on a host |
| 5402 | Successful sudo to root on the Ubuntu server |

## Alert routing

| Level | Goes to |
| --- | --- |
| Under 7 | Wazuh only |
| 7–9 | Wazuh, IRIS, Shuffle |
| 10 and above | Wazuh, IRIS, Shuffle and Telegram |

## Endpoint logging

[`windows-logging/`](windows-logging/) has what makes Windows telemetry work: the Sysmon startup script, the Wazuh `agent.conf`, and the GPO settings.

## Next

Each new detection gets a row here, its MITRE ATT&CK technique, and the [attack scenario](../attack-scenarios/) that proves it fires.
