# Investigations

Each attack scenario ends with an investigation: a case worked **from the alert onward**, as a SOC analyst who doesn't know what the attacker did. Each case ends with an incident report.

| Folder | Perspective | Question it answers |
| --- | --- | --- |
| [`attack-scenarios/`](../attack-scenarios/) | Red team | What did the attacker do? |
| [`detections/`](../detections/) | Detection engineering | How do we catch it? |
| `investigations/` | SOC analyst / incident responder | An alert fired: what happened, how far did it go, how did we respond, what do we change? |

## Method

Cases follow the four phases of the NIST SP 800-61 incident response lifecycle:

| Phase | In this lab |
| --- | --- |
| **1. Preparation** | Logging, detections and tooling in place before the incident: Wazuh, Sysmon and audit policy, IRIS, Shuffle, playbooks |
| **2. Detection & Analysis** | Triage the alert in IRIS, confirm it's a true positive, then scope it in Wazuh: who, what, when, from where, and how far |
| **3. Containment, Eradication & Recovery** | Stop the attacker (disable the account, block the source), remove any foothold, restore service and monitor |
| **4. Post-Incident Activity** | Lessons learned, detection and hardening changes, metrics (time to detect, time to contain) |

## How a case is worked

1. **Open the case in IRIS.** Escalate the highest-severity alert to a case and merge the related alerts into it.
2. **Record everything in IRIS as you go:** assets (hosts, accounts), IOCs (IPs, hashes), timeline events, notes, and one task per phase.
3. **Keep the queries you run.** Each Wazuh search goes in the case file, so the investigation can be repeated.
4. **Act only with approval.** Containment actions go through the approval step (Telegram Approve / Deny), never automatically.
5. **Finish with the report:** a filled-in [`TEMPLATE.md`](TEMPLATE.md), saved as `INV-NNN-<name>.md`. Screenshots go in `INV-NNN-<name>/` next to it, cropped of tokens and IDs.

Case numbers match the scenario numbers, so INV-002 investigates scenario 002.

## Cases

| Case | Trigger | Severity | Status | Report |
| --- | --- | --- | --- | --- |
| INV-002 | Rule 100301: password spray succeeded (`rgarcia`) | Critical | Closed: true positive with impact | [INV-002-password-spray.md](INV-002-password-spray.md) |

All incidents in this repo are **simulated**: I'm the attacker and the defender, in my own lab.
