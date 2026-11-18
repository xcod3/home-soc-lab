# 001: Malicious user agent (pipeline test)

| | |
| --- | --- |
| Date | 2026-11-18 |
| Attacker | Ubuntu server (Lab VLAN) |
| Target | `www.example.com` (outbound) |
| MITRE ATT&CK | None; this tests the detection pipeline, not a technique |
| Result | Detected and blocked |

## What I did

```bash
curl -A "BlackSun" http://www.example.com
```

"BlackSun" is a user agent associated with malware, and it trips the Emerging Threats signature **ET USER_AGENTS Suspicious User Agent (BlackSun)** (SID 2008983).

## What the SOC saw

| Step | Source | Rule / event | What it shows |
| --- | --- | --- | --- |
| 1 | UCG Fiber | Event 201, "Threat Detected and Blocked" | The IPS matched the signature and dropped the flow |
| 2 | Wazuh | Rule 100204, level 12 | "UniFi IDS/IPS HIGH RISK: ET USER_AGENTS Suspicious User Agent (BlackSun)" |
| 3 | DFIR-IRIS | New alert, severity High | Created by `custom-iris.py` |
| 4 | Shuffle | Run finished: show_alert → notify_telegram | Passed the `rule.level > 9` condition |
| 5 | Telegram | Message on my phone | Level, rule, agent, time |

The first two requests returned the page. After that the IPS dropped the traffic, and later requests hung until they timed out.

## Gaps

- In block mode, the IPS will also block my own attack tests. I need to decide on an IPS mode for the Lab VLAN or Kali before the next scenario.
- The Wazuh agent name is the manager, not the host that ran the request. The real source is only in UniFi's `msg` field and the source client alias.

## What I changed

Nothing yet. This scenario is the baseline for the whole pipeline.
