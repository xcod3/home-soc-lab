# Detections

## Custom Wazuh rules

| Rule | Level | Fires on | Source |
| --- | --- | --- | --- |
| 100200 | 3 | Any UniFi CEF event | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100201 | 10 | UniFi IDS/IPS detection (event 200 detected, 201 blocked) | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100202 | 5 | UniFi firewall event. **Never fires:** UniFi doesn't send firewall connection logs to the SIEM (found 2026-12-28, [scenario 004](../attack-scenarios/004-metasploitable-modcopy-shell.md)) | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100203 | 3 | Wi-Fi client connected / disconnected | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100204 | 12 | IDS/IPS detection marked high risk | [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) |
| 100300 | 12 | Password spray: failed logons for 4+ different accounts from one IP in 5 min (T1110.003) | [windows_ad_rules.xml](windows_ad_rules.xml), [scenario 002](../attack-scenarios/002-password-spray.md) |
| 100301 | 13 | Successful logon from an IP that was just spraying (T1110.003, T1078.002) | [windows_ad_rules.xml](windows_ad_rules.xml), [scenario 002](../attack-scenarios/002-password-spray.md) |
| 100310 | 10 | PowerShell started with an encoded command (Sysmon event 1) (T1059.001, T1027) | [soc-agents](https://github.com/xcod3/soc-agents/blob/main/detections/wazuh/soc-agents-powershell.xml), [scenario 003](../attack-scenarios/003-shortcut-encoded-powershell.md) |
| 100311 | 12 | …and the parent is Explorer, Office, a script host or a PDF reader: a user opened a file that ran it (T1204.002) | [soc-agents](https://github.com/xcod3/soc-agents/blob/main/detections/wazuh/soc-agents-powershell.xml), [scenario 003](../attack-scenarios/003-shortcut-encoded-powershell.md) |
| 100320 | 8 | UniFi change to firewall policies, zones, IDS/IPS or traffic logging (event 546) (T1562.004) | [soc-agents](https://github.com/xcod3/soc-agents/blob/main/detections/wazuh/soc-agents-unifi.xml), [scenario 004](../attack-scenarios/004-metasploitable-modcopy-shell.md) |
| 100400 | 6 | Cloud VM: web scan or attack attempt from the internet | [cloud_vm_rules.xml](cloud_vm_rules.xml) |
| 100401 | 6 | Cloud VM: SSH password guessing | [cloud_vm_rules.xml](cloud_vm_rules.xml) |
| 100402 | 5 | Cloud VM: failed hardening (SCA) check | [cloud_vm_rules.xml](cloud_vm_rules.xml) |
| 100403 | 13 | Cloud VM: successful login from an IP that was guessing passwords in the last hour (T1110, T1078) | [cloud_vm_rules.xml](cloud_vm_rules.xml) |

## Built-in rules I rely on

| Rule | What it shows |
| --- | --- |
| 67027 | Windows process creation (event 4688) with the full command line |
| 533 | Listening ports changed on a host |
| 60122 | Windows logon failure (4625); base for rule 100300 |
| 60204 | Multiple Windows logon failures (Wazuh's built-in correlation) |
| 92652 | Successful NTLM network logon (4624); base for rule 100301 |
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
