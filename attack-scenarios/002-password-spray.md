# 002: Password spray against Active Directory

| | |
| --- | --- |
| Date | 2026-12-01 |
| Attacker | Kali, 192.168.2.84 (Trusted VLAN) |
| Target | DC01, 192.168.4.10 (`homelab.internal`) |
| MITRE ATT&CK | T1110.003: Brute Force: Password Spraying · T1078.002: Valid Accounts: Domain Accounts |
| Result | First run: spray detected, **compromise missed**. After tuning: spray and compromise both detected |

## Setup

- 10 domain users in `OU=LabUsers`. Nine have long random passwords; one (`rgarcia`) has a guessable password, `Winter2026!`. That's the misconfiguration being exploited.
- **Account lockout was disabled** (`LockoutThreshold 0`, the domain default here). I set it to 5 attempts in 15 minutes before the exercise, so the spray had to stay under a realistic limit.
- UniFi IPS switched to detect-only for the exercise; DC01 snapshotted.
- Assumption: the attacker already has the user list (e.g. from OSINT). Enumeration is out of scope for this scenario.

## What I did

```bash
nxc smb 192.168.4.10                    # reachability: shows WIN-A9PHK03E59A, homelab.internal, Null Auth:True
nxc smb 192.168.4.10 -d homelab.internal -u users.txt -p 'Winter2026!' --continue-on-success
```

One password, ten accounts, one attempt each. Result: `[+] homelab.internal\rgarcia:Winter2026!`. The other attempts showed NetBIOS timeouts in `nxc`, but the DC still processed and logged them.

## Run 1: what the SOC saw (built-in rules only)

| Time (PST) | Rule | Level | What happened |
| --- | --- | --- | --- |
| 22:14:02.870 | 92652 Successful remote logon, ANONYMOUS LOGON | 6 | `nxc` probe: a **null session** to the DC |
| 22:14:02.922 → 22:14:18.952 | 60122 Logon failure, ×8 | 5 | The spray, about 2 seconds apart |
| 22:14:12.817 | 92652 Successful remote logon, `rgarcia` | 6 | **The compromise** |
| 22:14:16.934 | 60204 Multiple Windows logon failures | 10 | Wazuh correlation. Reached IRIS (#616, High) and Telegram |

### Gaps

1. **The compromise was a level 6 event**, below the IRIS (7) and Telegram (10) thresholds. Nobody would have been told that the spray worked.
2. **The order was wrong for "success after failures".** The successful logon came 4 seconds *before* rule 60204 fired, so a rule chained on 60204 could never catch it.
3. **Misleading MITRE tags.** Failed logons were tagged T1531 (Account Access Removal, "Impact"). The password logon was tagged T1550.002 (pass-the-hash), which would send an analyst the wrong way.
4. **No source IP or usernames** in the IRIS alert for rule 60204: "Full log: (none)".

## What I changed

New rules in [`detections/windows_ad_rules.xml`](../detections/windows_ad_rules.xml):

- **100300, level 12, T1110.003:** 4 failed logons for **different** accounts from the **same** source IP within 5 minutes. That's a spray, not one user mistyping a password. Fires at most once per 5 minutes.
- **100301, level 13, T1110.003 + T1078.002:** a successful network logon from an IP that 100300 just flagged. That means the spray worked.

## Run 2: after tuning

| Time (PST) | Rule | Level | Reached |
| --- | --- | --- | --- |
| 22:39:38.678 | **100300** Password spray from 192.168.2.84 | 12 | Wazuh, IRIS (High), Telegram |
| 22:39:42.728 | **100301** Password spray succeeded: rgarcia logged on from 192.168.2.84 | 13 | Wazuh, IRIS (**Critical**), Telegram |
| 22:39:46.817 | 100300 again | 12 | Before `ignore="300"` was added |

Both IRIS alerts carry the full Windows event: source IP, port, target account, logon type 3, NTLM.

## Findings

| Finding | Risk | Status |
| --- | --- | --- |
| Account lockout disabled by default | Unlimited password guessing | Fixed: 5 attempts / 15 minutes |
| Guessable password on a domain account | Initial access | Lab-only by design; in production, a banned-password list |
| DC accepts anonymous (null) SMB sessions | User enumeration without credentials | Open: next hardening item |
| Compromise only visible at level 6 | Successful attack goes unnoticed | Fixed: rule 100301 at level 13 |
| Vendor rules carry misleading MITRE tags | Analyst wastes time on the wrong technique | Worked around in custom rules |

## Known limitations

- 100301 needs 100300 to fire first. If the sprayed password works on one of the first 3 accounts, the compromise isn't flagged as one. 100300 still fires on the failures after it. A lower threshold catches more and adds noise.
- An attacker spraying slower than 4 accounts per 5 minutes stays under 100300. A longer window (an hour, for example) is the next tuning step.
- Kerberos-based spraying (event 4771 instead of 4625) isn't covered yet.

## Investigation

The defender's side of this scenario, from the alert to the incident report: [INV-002](../investigations/INV-002-password-spray.md).

## Next

- Turn off anonymous SMB access on DC01 and re-test.
- Approval step: Telegram "Disable `rgarcia`? Approve / Deny", then Shuffle disables the account.
- A later scenario: Kerberoasting.
