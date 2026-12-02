# INV-002: Successful password spray against a domain account

| | |
| --- | --- |
| Case | INV-002 (IRIS case #5) |
| Status | **Closed**: true positive with impact |
| Severity | Critical |
| Classification | Unauthorized access: valid domain credentials obtained by password spraying |
| Trigger | IRIS alert #621, Wazuh rule 100301 (level 13), 2026-12-02 06:39:42 UTC |
| Analyst | xc0d3 |
| Triage decision | True positive |
| Opened / Closed | 2026-12-02 ~07:40 UTC / 2026-12-02 ~10:17 UTC |
| Related scenario | [002](../attack-scenarios/002-password-spray.md) (read only after the case is closed) |

## Executive summary

On 1 December 2026 a domain user account, `rgarcia`, was taken over by **password spraying**: a host trying one common password against many accounts. The source was an unmanaged Kali Linux virtual machine on the Trusted VLAN. It first logged on as `rgarcia` at 06:14 UTC, and again at 06:39 UTC. The second logon raised a critical alert and this case.

The investigation found **no activity after logon**: no privilege use, file share access, new accounts or persistence. The account was disabled 3 hours after the first compromise, the source was blocked on the network, and the account was restored with a new password. **Impact: one standard user's password exposed; no data or systems affected.**

The main lesson is detection, not damage: the first successful logon raised only a low-severity event, so **the compromise went unnoticed for 25 minutes**, and the alert then waited an hour for triage.

_This is a simulated incident in my home lab: I ran the attack ([scenario 002](../attack-scenarios/002-password-spray.md)) and then worked the case from the alert onward._

## 1. Preparation

- **Log sources:** Windows Security log on DC01 (logon success and failure, 4624/4625) through the Wazuh agent; advanced audit policy and Sysmon pushed by GPO; UniFi IDS/IPS and firewall logs.
- **Detections:** custom rules 100300 (password spray) and 100301 (successful logon after a spray), plus the built-in 60122, 60204 and 92652.
- **Tooling:** Wazuh (search), DFIR-IRIS (case management), Shuffle → Telegram (notification).
- **Gaps found during the case:**
  - No detection for a successful logon after a spray during the first burst. Rule 100301 was deployed at 06:33 UTC, between the two bursts.
  - Wazuh's built-in frequency rules (60204) reach IRIS with no source IP or usernames ("Full log: (none)").
  - Built-in rules carry misleading MITRE tags: failed logons as T1531 (Impact), a password logon as T1550.002 (pass-the-hash).
  - No playbook for a compromised account; the steps were worked out during the case.
  - No out-of-hours response: Telegram notifies, but nobody is paged.
  - Share access is only visible if that audit subcategory is enabled; "no 5140 events" can't fully rule out file access.

## 2. Detection & Analysis

### 2.1 Trigger

![Wazuh: rule 100301, the triggering alert](INV-002-password-spray/2.1-wazuh-rule-100301.png)

| Field | Value |
| --- | --- |
| Alert | IRIS #621, "Password spray succeeded: rgarcia logged on from 192.168.2.84 after a spray" |
| Rule | 100301, level 13, MITRE T1110.003 / T1078.002 |
| Host | DC01 (`WIN-A9PHK03E59A`, 192.168.4.10) |
| Event | 4624, logon type 3 (network), NTLM V2 |
| Account | `HOMELAB\rgarcia` |
| Source | 192.168.2.84, port 40416, no workstation name |
| Related alerts | #620 and #622: rule 100300, password spray from 192.168.2.84 |

### 2.2 Triage: true or false positive?

The case was opened about one hour after the alert (alert 06:39 UTC, case 07:40 UTC). Alerts arrive on Telegram, but nobody watches the lab around the clock.

**Q1: The triggering event.** Event 4624 on DC01 (`WIN-A9PHK03E59A`), record 99631:

| Field | Value | Meaning |
| --- | --- | --- |
| `targetUserName` / `targetDomainName` | `rgarcia` / `HOMELAB` | Domain user account |
| `logonType` | 3 | Network logon: remote, not at the keyboard |
| `ipAddress` / `ipPort` | 192.168.2.84 / 40416 | Source host |
| `authenticationPackageName` / `lmPackageName` | NTLM / NTLM V2 | Not Kerberos, which a domain-joined Windows client would normally use |
| `logonProcessName` | NtLmSsp | NTLM over the network, typical of SMB tooling |
| `targetLogonId` | 0xc5c92a | Session ID, used to follow what this session did |

![Wazuh: event 4624 for rgarcia](INV-002-password-spray/2.2-wazuh-4624-rgarcia.png)

**Q2: What is 192.168.2.84?** UniFi client details:

| Attribute | Value |
| --- | --- |
| Name / hostname | Kali Linux / `kali` |
| Vendor / model | VMware / VMware ESXi (virtual machine), MAC `00:50:56:20:dd:af` (VMware range) |
| Network | **Trusted** VLAN (2), wired through the UCG Fiber, 2.5 GbE |
| Uptime | about 8 hours 48 minutes |

![UniFi: client details for 192.168.2.84](INV-002-password-spray/2.2-unifi-client-192.168.2.84.png)

It's a virtual machine named `kali`, which is a penetration-testing distribution. It isn't a domain member, and it sits on the Trusted VLAN, not the Lab VLAN where the domain lives. Its 2.5 GbE link matches the Mac mini (192.168.2.240), which suggests the VM runs on the Mac mini and is bridged onto the network. **That puts the Mac mini in scope as the host of the attacking VM.**

![UniFi: clients on the Trusted and Lab VLANs](INV-002-password-spray/2.2-unifi-clients.png)

**Q3: Is this normal for `rgarcia`?** No. `rgarcia` is a new account with no logon history before this alert, and the user is expected to sign in only from their workstation, WS01 (192.168.4.23, Lab VLAN). 192.168.2.84 isn't that workstation, isn't on the Lab VLAN, and isn't a domain member.

**Decision: TRUE POSITIVE.** A domain account logged on over the network from an unmanaged virtual machine running a penetration-testing distribution, on a different VLAN. It used NTLM rather than Kerberos, seconds after the same host failed logons for several other accounts. The account's password must be treated as known to the attacker.

### 2.3 Scoping

**First finding: the attack didn't start with this alert.** All events from 192.168.2.84 over the last 24 hours (`data.win.eventdata.ipAddress:192.168.2.84`) return **22 events in two separate bursts**:

- **22:14 PST (06:14 UTC):** failed logons and Wazuh's built-in "Multiple Windows Logon Failures" (60204, level 10), **about 25 minutes before** the alert that opened this case.
- **22:39 PST (06:39 UTC):** an anonymous (null) session, then failed logons, then the two spray alerts (100300) and the successful `rgarcia` logon (100301).

![Wazuh: every event from 192.168.2.84](INV-002-password-spray/2.3-events-from-192.168.2.84.png)

**Second finding: `rgarcia` was compromised in the first burst, not the second.** Successful logons (4624) from 192.168.2.84:

| Time (PST) | Time (UTC) | Account | Rule |
| --- | --- | --- | --- |
| 22:14:02.870 | 06:14:02 | ANONYMOUS LOGON (null session) | 92652, level 6 |
| **22:14:12.817** | **06:14:12** | **`rgarcia`**: first compromise | 92652, level 6 |
| 22:39:32.598 | 06:39:32 | ANONYMOUS LOGON (null session) | 92652, level 6 |
| 22:39:42.728 | 06:39:42 | `rgarcia`: credentials reused | 100301, level 13 (the alert that opened this case) |

![Wazuh: successful logons from 192.168.2.84](INV-002-password-spray/2.3-successful-logons-from-kali.png)

The account was first used by the attacker at **06:14:12 UTC**, about **25 minutes** before the alert that opened this case. At 06:14 the SOC received only "Multiple Windows Logon Failures" (rule 60204, level 10, IRIS #616, Telegram); the successful logon itself was a level 6 event that reached no one. The compromise rule 100301 was deployed at 06:33 UTC, after the first burst, so it caught only the second. Each burst starts with an anonymous null session, which matches SMB tooling probing the DC before trying passwords.

**Third finding: no attacker activity is visible after the logons.** Every event for `rgarcia` in the last 24 hours (`data.win.eventdata.targetUserName:rgarcia or data.win.eventdata.subjectUserName:rgarcia`) returns 7 events:

| Time (PST) | Rule | What it is |
| --- | --- | --- |
| 21:25:31–21:25:32 | 60109 / 60110, level 8 (×5) | Account created, enabled and changed on DC01: the account being provisioned by `Administrator` (`subjectUserName`), a legitimate admin action, about 50 minutes before the first spray |
| 22:14:12.817 | 92652, level 6 | First logon from 192.168.2.84 |
| 22:39:42.728 | 100301, level 13 | Second logon from 192.168.2.84 |

![Wazuh: all events for rgarcia](INV-002-password-spray/2.3-rgarcia-activity.png)

No special-privilege logon (4672), share access (5140/5145), Kerberos service tickets (4769) or process creation (4688) by `rgarcia`. The attacker validated the password twice and did nothing else that the logs show.

Caveat: "not in the alerts" isn't proof of "didn't happen". Wazuh only indexes events that match a rule, and share access is only logged if that audit subcategory is enabled. See 4.2.

| Question | Query / source | Finding |
| --- | --- | --- |
| Where did it come from? | UniFi client list for 192.168.2.84 | |
| Which accounts were targeted? | `data.win.system.eventID:4625 and data.win.eventdata.ipAddress:192.168.2.84` → list of `targetUserName` | |
| Which accounts were compromised? | `data.win.system.eventID:4624 and data.win.eventdata.ipAddress:192.168.2.84` | |
| What did the attacker do with access? | `data.win.eventdata.targetUserName:rgarcia or data.win.eventdata.subjectUserName:rgarcia`; DC01 events right after the logon (4672, 4688, 4769, 5140) | |
| Were other hosts involved? | `data.win.eventdata.ipAddress:192.168.2.84` across all agents; `rule.groups:unifi and data.srcip:192.168.2.84` | |
| When did it start? | The same queries over 7 days: was there activity **before** this alert? | |
| Is the account privileged? | `Get-ADUser rgarcia -Properties MemberOf, LastLogonDate, PasswordLastSet` on DC01 | |
| Any account locked out? | `data.win.system.eventID:4740` | |

### 2.4 Timeline

| Time (UTC) | Source | Event |
| --- | --- | --- |
| 2026-12-02 06:14:02 | DC01 4624 (92652) | Anonymous (null) session from 192.168.2.84 |
| 2026-12-02 06:14:02–06:14:18 | DC01 4625 (60122) | Failed logons for several accounts from 192.168.2.84 |
| 2026-12-02 06:14:12 | DC01 4624 (92652) | **`rgarcia` logs on from 192.168.2.84: first compromise** |
| 2026-12-02 06:14:16 | Wazuh 60204 | Multiple Windows logon failures (IRIS #616, Telegram) |
| 2026-12-02 06:33:50 | Wazuh manager | Custom rules 100300/100301 deployed |
| 2026-12-02 06:39:32 | DC01 4624 (92652) | Anonymous (null) session from 192.168.2.84 |
| 2026-12-02 06:39:38 | Wazuh 100300 | Password spray from 192.168.2.84 |
| 2026-12-02 06:39:42 | Wazuh 100301 | `rgarcia` logged on from 192.168.2.84 |
| 2026-12-02 ~07:40 | IRIS | Case #5 opened |

The same timeline in IRIS case #5, with the manually added compromise event (red) ahead of the alerts:

![IRIS case #5 timeline](INV-002-password-spray/2.4-iris-timeline.png)
| | | _Add every event you find, including anything earlier_ |

### 2.5 Indicators of compromise

| Type | Value | Context |
| --- | --- | --- |
| IPv4 | 192.168.2.84 | Source of the spray and of the successful logon |
| Account | `HOMELAB\rgarcia` | Compromised credentials |
| MAC | `00:50:56:20:dd:af` | Source VM's network card (VMware range) |
| Hostname | `kali` | Source VM's hostname (UniFi) |

### 2.6 Affected assets

| Asset | Type | Impact |
| --- | --- | --- |
| `rgarcia` | Domain user account | Password known to the attacker |
| DC01 | Domain controller | Target of the authentications; not compromised (no activity beyond the logons) |
| Mac mini (192.168.2.240) | Workstation | Likely host of the source VM; outside the domain, not examined in this case |

## 3. Containment, Eradication & Recovery

### 3.1 Containment

| Time (UTC) | Action | Approved by | Verified by |
| --- | --- | --- | --- |
| 2026-12-02 09:17:30 | **Account disabled:** `Disable-ADAccount -Identity rgarcia` on DC01 | Analyst (manual) | `Get-ADUser rgarcia` → `Enabled: False`; event 4725 (Wazuh rule 60111) at 09:17:30.445 UTC |
| 2026-12-02 09:21 | **Source blocked:** client `kali` (192.168.2.84, MAC `00:50:56:20:dd:af`) blocked in UniFi. This cuts it off from the whole network, not only the Lab VLAN | Analyst (manual) | UniFi client list: status *Blocked*, offline since 09:21 UTC |

The account was disabled first, then the source blocked about 4 minutes later. The times come from the logs (event 4725), not memory: during the case I had noted the disable as "~09:25", and the audit trail corrected it to 09:17:30.

![UniFi: Kali client blocked](INV-002-password-spray/3.1-unifi-block-kali.png)

![DC01: rgarcia disabled](INV-002-password-spray/3.1-disable-rgarcia.png)

Limits of the containment:

- The UniFi block is by MAC address. A changed MAC would get the VM back on the network. In a real incident the host running the VM (the Mac mini, 192.168.2.240) would also be isolated and examined.
- The block also prevents future lab exercises from Kali. It is left in place after the case and lifted only for the next exercise.

### 3.2 Eradication

Goal: confirm the attacker left nothing on the domain between the first compromise (06:14:12 UTC) and containment.

**Persistence events (Wazuh, all of Dec 1 onward).** `data.win.system.eventID:(4720 or 4722 or 4724 or 4728 or 4732 or 4756 or 4698 or 7045)` returns 20 events, all between 05:25:31 and 05:25:32 UTC: the 10 lab users being created and enabled by `Administrator`, about 50 minutes **before** the first compromise. Nothing after it: no new accounts, group additions, scheduled tasks or services.

![Wazuh: persistence check](INV-002-password-spray/3.2-wazuh-persistence-check.png)

**Accounts and privileged groups (DC01).**

| Check | Result |
| --- | --- |
| Accounts changed since the compromise | Only `rgarcia` (`Enabled: False`) |
| Domain Admins | `Administrator` only |
| Administrators | Domain Admins, Enterprise Admins, Administrator (defaults) |
| `rgarcia` group membership | None beyond the default Domain Users |

![DC01: account and group checks](INV-002-password-spray/3.2-dc01-account-check.png)

**One unexplained change, then explained.** `rgarcia`'s `whenChanged` was 09:43:34 UTC, 26 minutes after the account was disabled. Every audited change to the account (`data.win.eventdata.targetUserName:rgarcia and data.win.system.eventID:(4725 or 4738 or 4722 or 4724)`) was reviewed:

| Time (UTC) | Event | By | What |
| --- | --- | --- | --- |
| 05:25:32 | 4720 / 4722 / 4738 | Administrator | Provisioning |
| 09:17:30 | 4725 + 4738 | Administrator | Containment: account disabled |
| 09:42:25–09:43:37 | 4738 ×3 | Administrator | `passwordLastSet` = 09:43:34 UTC: the password was reset by the analyst (start of recovery) |

![Wazuh: every change to rgarcia](INV-002-password-spray/3.2-wazuh-rgarcia-changes.png)

![Wazuh: 4738 at 09:43, password reset by Administrator](INV-002-password-spray/3.2-wazuh-4738-password-reset.png)

**Result: nothing to remove.** No persistence, no privilege change, and every change to the compromised account traces back to `Administrator`.

### 3.3 Recovery

| Time (UTC) | Action | Verified by |
| --- | --- | --- |
| 2026-12-02 09:43:34 | First password reset of `rgarcia` by Administrator | Event 4738, `passwordLastSet` |
| 2026-12-02 10:01:11 | Final password reset to a strong password | `Get-ADUser rgarcia` → `PasswordLastSet 12/2/2026 2:01:11 AM` (PST) |
| 2026-12-02 ~10:02 | Account re-enabled: `Enable-ADAccount -Identity rgarcia` | `Enabled: True` |
| — | Kali client **left blocked** until the next exercise (deliberate: the source stays contained) | UniFi client list: *Blocked* |

![DC01: rgarcia re-enabled with a new password](INV-002-password-spray/3.3-rgarcia-recovered.png)

The sprayed password (`Winter2026!`) no longer works, so the attacker's copy of the credentials is useless. Monitoring continues with rules 100300/100301: any new spray or logon for `rgarcia` from an unexpected IP alerts at level 12–13.

## 4. Post-Incident Activity

All seven phase tasks closed in IRIS case #5, and the case closed with its four related alerts:

![IRIS case #5: all tasks done](INV-002-password-spray/4-iris-case-tasks.png)

![IRIS case #5: closed](INV-002-password-spray/4-iris-case-closed.png)

### 4.1 Root cause

The attacker got in because of several weaknesses together:

1. **A guessable password** on a domain account (`Winter2026!`: season + year + symbol).
2. **Network reach:** the Trusted VLAN can reach the domain controller over SMB, and the DC accepts NTLM logons from hosts that aren't domain members.
3. **Anonymous (null) SMB sessions** are allowed on DC01, letting tools probe the DC without credentials.
4. **Account lockout was off by default** (`LockoutThreshold 0`). It was set to 5 attempts in 15 minutes before this exercise; a one-password spray stays under any lockout threshold anyway.

### 4.2 What worked / what didn't

| Worked | Didn't |
| --- | --- |
| Failed logons and the successful logons were all logged on DC01 and reached Wazuh | The first compromise (06:14:12) was a **level 6** event: below the IRIS (7) and Telegram (10) thresholds |
| A built-in correlation rule (60204) flagged the first burst within 4 seconds | Rule 60204's IRIS alert had no source IP or usernames |
| Custom rules 100300/100301 caught the second burst and named the account and source in the alert | **25 minutes** between the first compromise and an alert that said "compromised" |
| UniFi identified the source device in seconds (name, MAC, VLAN, vendor) | **About 1 hour** from that alert to the case being opened: no one watching overnight |
| Containment was quick and verified by logs (4725) and the UniFi client list | The disable time was first noted from memory (~09:25) and had to be corrected from the logs (09:17:30) |
| Every change to the compromised account was traced to a known admin | Share access (5140) depends on an audit setting not yet confirmed as enabled |

### 4.3 Actions

| Action | Type | Status |
| --- | --- | --- |
| Rules 100300 (spray) and 100301 (spray succeeded) in production | Detection | ✅ Done during the case |
| Account lockout: 5 attempts / 15 minutes | Hardening | ✅ Done |
| Disable anonymous (null) SMB sessions on DC01 (`RestrictAnonymous`, "Network access" GPO settings) and re-test | Hardening | Open |
| Restrict SMB and LDAP from the Trusted VLAN to the DC to admin hosts only | Hardening | Open |
| Banned-password list or a password filter that rejects season + year patterns | Hardening | Open |
| Make `custom-iris.py` put the source IP and usernames in alerts that have no full log | Detection | Open |
| Lower the level of, or add a lookback to, a "successful logon after failures" rule that doesn't depend on rule order | Detection | Open |
| Enable and confirm "Audit File Share" / "Audit Detailed File Share" | Logging | Open |
| Detect Kerberos-based spraying (event 4771), not only NTLM (4625) | Detection | Open |
| Write a compromised-account playbook from this case: triage → scope → disable → block → eradicate → reset | Process | Open |
| Shuffle approval step: Telegram "Disable `<account>`? Approve / Deny" on rule 100301 | Automation | Open |
| Page on level 13+ instead of only notifying | Process | Open |

### 4.4 Metrics

| Metric | Time (UTC) | Value |
| --- | --- | --- |
| First malicious activity (null session) | 2026-12-02 06:14:02 | |
| First compromise (`rgarcia` logon) | 06:14:12 | |
| First alert of any kind (60204, failed logons) | 06:14:16 | 14 s after first activity |
| First alert that showed the compromise (100301) | 06:39:42 | **Time to detect the compromise: 25 min 30 s** |
| Case opened | ~07:40 | **Time to triage: ~1 h** after the 100301 alert |
| Contained (account disabled) | 09:17:30 | **Time to contain: ~1 h 37 min** after the case opened; 3 h 03 min after the first compromise |
| Source blocked | 09:21 | |
| Recovered (new password, account re-enabled) | ~10:02 | |
| Case closed | ~10:17 | 4 h 03 min after the first compromise |

### 4.5 Lessons learned

- **The alert isn't the start of the incident.** Scoping the source IP found a first compromise 25 minutes before the alert that opened the case.
- **"Successful logon after failures" is the signal that matters**, more than the failures. It needs its own rule, at a level that reaches a person.
- **Time zones:** Wazuh shows local time and IRIS stores UTC. Everything in the report is UTC, and mixing the two moved the first compromise to the "wrong" day during the case.
- **Trust the logs over memory:** two action times were corrected from the audit trail during the case.
- **"Not found" isn't "didn't happen"** unless the logging for it is confirmed.

## Appendix: queries used

Wazuh (DQL):

```
rule.id:100301
data.win.eventdata.ipAddress:192.168.2.84
data.win.eventdata.ipAddress:192.168.2.84 and data.win.system.eventID:4624
data.win.eventdata.targetUserName:rgarcia or data.win.eventdata.subjectUserName:rgarcia
data.win.system.eventID:(4720 or 4722 or 4724 or 4728 or 4732 or 4756 or 4698 or 7045)
data.win.eventdata.targetUserName:rgarcia and data.win.system.eventID:(4725 or 4738 or 4722 or 4724)
```

DC01 (PowerShell):

```powershell
Get-ADUser -Filter * -Properties whenCreated, whenChanged |
  Where-Object { $_.whenChanged -gt (Get-Date "2026-12-01 22:10") } |
  Select SamAccountName, Enabled, whenCreated, whenChanged
Get-ADGroupMember "Domain Admins" | Select SamAccountName
Get-ADGroupMember "Administrators" | Select SamAccountName
Get-ADUser rgarcia -Properties MemberOf | Select -ExpandProperty MemberOf
Disable-ADAccount -Identity rgarcia
Enable-ADAccount -Identity rgarcia
Get-ADUser rgarcia -Properties PasswordLastSet | Select SamAccountName, Enabled, PasswordLastSet
```
