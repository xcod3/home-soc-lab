# Phase 2: UniFi IDS/IPS → Wazuh

**Working since 3 Nov 2026.** Full guide and files: [unifi-wazuh](https://github.com/xcod3/unifi-wazuh).

## Goal

Get the gateway's IDS/IPS, firewall and Wi-Fi events into the SIEM, so network and endpoint alerts sit on one dashboard.

## What I did

1. Did a fresh Ubuntu Server 24.04 install with a **native Wazuh all-in-one**.
2. Pointed UniFi's **Activity Logging (Syslog) → SIEM Server** at Wazuh on UDP 514.
3. Added a syslog `<remote>` block to `ossec.conf`, allowed only from the gateway's Lab IP.
4. Wrote a **custom decoder** for UniFi's CEF format. Wazuh has none built in.
5. Wrote **rules 100200–100204**: any UniFi event, IDS/IPS detections, firewall events, Wi-Fi clients, and high-risk IDS hits at level 12.
6. Tested with `curl -A "BlackSun" http://www.example.com`. The fake user agent trips an Emerging Threats signature, and Wazuh raises rule 100204.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| tcpdump showed nothing | No packets were being sent yet | Checked the UniFi SIEM settings and applied them; IDS must cover the network I test from |
| Packets arrived, but no alerts | My decoder never matched | Turned on `logall` and read `archives.log`. `wazuh-logtest` showed `program_name: 'CEF'`: Wazuh strips the syslog header before decoding, so the parent decoder has to match on `<program_name>CEF</program_name>` |
| IDS alerts only at level 3 | Detect-only mode sends event **200**, not 201, and has no `subCategory` field | Rule 100201 matches both event IDs |
| Empty source IP in alert titles | Known clients have no `src=` field, only `UNIFIsrcClient*` | Descriptions use UniFi's own `msg` field |
| My own `grep` showed up as an alert | Rule 5402, "sudo to ROOT" | Search on the rule group `"unifi"`, not on keywords |
| Rule 100202 (firewall) never fires (found 2026-12-28) | UniFi sends IDS/IPS and audit events to the SIEM, but **no firewall connection logs**, even with Syslog Logging on for a policy. tcpdump on UDP 514 showed nothing during a blocked connection. "Firewall Default Policy" stays greyed out in the Activity Logging contents | Open. Firewall *changes* do arrive (event 546) and now alert as rule 100320 |
| Some IDS alerts name the wrong hosts (found 2026-12-28) | For some routed lab traffic UniFi reports the gateway as the source, and the device names are guesses. Reply signatures (the MySQL "non-allowed host") swap source and destination | Check the target's own logs; the AI triage is told about both |

## Lessons

- Work through the pipeline layer by layer: packets (tcpdump) → accepted by Wazuh (`ossec.log`) → archived (`logall`) → decoded (`wazuh-logtest`) → alerted.
- Base decoders on real log lines from your own device, not on documentation.
