# Attack scenarios

Each scenario is an attack I ran against my own lab, and what the SOC saw. Start a new one by copying [`TEMPLATE.md`](TEMPLATE.md).

| # | Scenario | Technique | Detected by | Result |
| --- | --- | --- | --- | --- |
| 001 | [Malicious user agent](001-malicious-user-agent.md) | Network IDS test | UniFi IPS → Wazuh 100204 → IRIS → Telegram | Detected and blocked |
| 002 | [Password spray against AD](002-password-spray.md) | T1110.003, T1078.002 | Custom Wazuh rules 100300/100301 → IRIS → Telegram | Compromise missed, then detected after tuning |
