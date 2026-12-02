# INV-NNN: Incident title

| | |
| --- | --- |
| Case | INV-NNN (IRIS case #) |
| Status | Open / Contained / Closed |
| Severity | Low / Medium / High / Critical |
| Classification | e.g. Unauthorized access, Malware, Reconnaissance |
| Trigger | Alert, rule ID, time |
| Analyst | |
| Opened / Closed | YYYY-MM-DD HH:MM / YYYY-MM-DD HH:MM (timezone) |
| Related scenario | `attack-scenarios/NNN-name.md` (read only after the case is closed) |

## Executive summary

Three or four sentences for a non-technical reader: what happened, the impact, and what was done.

## 1. Preparation

What was in place before the incident that made detection and response possible, and what was missing.

- Log sources:
- Detections:
- Tooling:
- Gaps:

## 2. Detection & Analysis

### 2.1 Trigger

The alert as it arrived: rule, level, host, time, and key fields.

### 2.2 Triage: true or false positive?

Evidence for and against, and the decision.

### 2.3 Scoping

| Question | Query / source | Finding |
| --- | --- | --- |
| Where did it come from? | | |
| Which accounts were targeted? | | |
| Which accounts were compromised? | | |
| What did the attacker do with access? | | |
| Were other hosts involved? | | |
| When did it start? (earlier activity?) | | |

### 2.4 Timeline

| Time (UTC) | Source | Event |
| --- | --- | --- |
| | | |

### 2.5 Indicators of compromise

| Type | Value | Context |
| --- | --- | --- |
| | | |

### 2.6 Affected assets

| Asset | Type | Impact |
| --- | --- | --- |
| | | |

## 3. Containment, Eradication & Recovery

### 3.1 Containment

| Time | Action | Approved by | Verified by |
| --- | --- | --- | --- |
| | | | |

### 3.2 Eradication

What was checked and removed (persistence, new accounts, group changes, scheduled tasks, services).

### 3.3 Recovery

How service was restored, and what is being monitored.

## 4. Post-Incident Activity

### 4.1 Root cause

### 4.2 What worked / what didn't

### 4.3 Actions

| Action | Type (detection / hardening / process) | Owner | Status |
| --- | --- | --- | --- |
| | | | |

### 4.4 Metrics

| Metric | Value |
| --- | --- |
| First malicious activity | |
| First alert | |
| Time to detect | |
| Case opened | |
| Contained | |
| Time to contain | |

## Appendix: queries used

```
```
