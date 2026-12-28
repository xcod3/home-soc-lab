# Phase 8: Cloud VM → Wazuh

**27 Dec 2026.** Setup steps and files: [`cloud-vm/`](../cloud-vm/).

## Goal

Get the logs of my public web server, a cloud VM with two websites, into the same SIEM as the lab. The VM is on the internet, so it must not become a way into my home.

## What I did

1. **Updated Wazuh to 4.14.12 first.** Version 4.14.10 fixed two bugs that let any connected agent crash or overload the manager, which matters once an agent sits on the internet. I backed up the configuration before the update, and the packages are now held so a normal upgrade can't change them.
2. **A WireGuard tunnel, opened from the inside.** WireGuard listens on the VM, and the lab server connects out to it. Nothing is open at home, and there's no dynamic DNS to maintain.
3. **A guard on the server's end.** An nftables table lets the VM reach TCP 1514 and drops everything else, including traffic routed on to other machines.
4. **The Wazuh agent**, pinned to the manager's version, with a key made by hand on the manager and tied to the VM's tunnel address.
5. **Alert rules for an internet-facing host** ([cloud_vm_rules.xml](../detections/cloud_vm_rules.xml)). Scans and password guessing never stop there, so they stay in Wazuh. A login that succeeds after guessing goes to IRIS and Telegram.
6. **SSH with keys only** on the VM.

## Checking it

- From the VM, 1514 on the server is open, and 22, 443 and 9200 are blocked.
- `agent_control -l` shows the VM as `Active`.
- A key login works, and a login without a key gets `Permission denied (publickey)`.

## End-to-end test

Twenty requests for pages that don't exist raised **rule 100400** at level 6: visible in Wazuh, and below the levels that open an IRIS alert (7) or send a Telegram message (10).

I tested the rules first on a throwaway Wazuh in Docker, with made-up web scans and SSH guessing. What the VM sees from the real internet stays private.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| Wazuh's current install guide sets up version 5 | The "current" documentation moved on, and an agent can't be newer than its manager | Use the 4.14 guide and pin the version |
| My rules loaded but never matched | `<location>` isn't a regular expression by default, so `\(` was read literally | `type="pcre2"` |
| With the guessing alerts lowered, "failures followed by a success" (40112) went silent | Built-in correlation rules don't see custom rules that load after them | My own correlation rule, 100403 |
| Every failed hardening check would have become an IRIS alert | The first scan reports each one at level 7 | Rule 100402 lowers them to 5, in place before the agent connected |

I caught the last three before the VM was connected.

## Lessons

- Decide which side opens the connection. If the server at home does, home stays closed.
- Give an exposed host one port, then test from that host that the others are blocked.
- After lowering an alert, test that the alerts built on top of it still fire.
