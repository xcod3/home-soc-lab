# Attack scenarios

Each scenario is an attack I ran against my own lab, and what the SOC saw. Start a new one by copying [`TEMPLATE.md`](TEMPLATE.md).

| # | Scenario | Technique | Detected by | Result |
| --- | --- | --- | --- | --- |
| 001 | [Malicious user agent](001-malicious-user-agent.md) | Network IDS test | UniFi IPS → Wazuh 100204 → IRIS → Telegram | Detected and blocked |
| 002 | [Password spray against AD](002-password-spray.md) | T1110.003, T1078.002 | Custom Wazuh rules 100300/100301 → IRIS → Telegram | Compromise missed, then detected after tuning |
| 003 | [Shortcut running encoded PowerShell](003-shortcut-encoded-powershell.md) | T1204.002, T1059.001, T1027 | Custom Wazuh rules 100310/100311 (Sysmon) → IRIS → Telegram | Missed, then detected after tuning |
| 004 | [Metasploitable3: ProFTPD mod_copy → reverse shell](004-metasploitable-modcopy-shell.md) | T1046, T1190, T1505.003, T1059.004 | UniFi IPS (scan only) → Wazuh 100201/100204 | Scan detected and blocked; exploit and shell missed |
