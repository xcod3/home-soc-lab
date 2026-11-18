# Phase 5: SOC stack (IRIS, Shuffle, Telegram and Caddy)

**18 Nov 2026.** Full guide and files: [wazuh-iris-shuffle](https://github.com/xcod3/wazuh-iris-shuffle).

## Goal

Turn alerts into something a SOC works with: tickets for investigation, phone notifications for what's urgent, and easy access to every tool, without automation that would block my own attack tests.

## What I did

1. **DFIR-IRIS** v2.4.29 in Docker on port 8443, since the Wazuh dashboard held 443.
2. A **custom Wazuh integration** (`custom-iris.py`) that sends every alert at level 7 and above to IRIS's alerts API. It maps the Wazuh level to an IRIS severity and attaches the rule, agent, MITRE IDs and the full log.
3. **Shuffle** in Docker. Its OpenSearch moved to `127.0.0.1:9201`, because the Wazuh indexer has 9200.
4. A **Shuffle workflow**: the Wazuh webhook leads to *Show alert*, then a condition (`rule.level > 9`), then an HTTP POST to Telegram's `sendMessage`.
5. A **Telegram bot** for notifications instead of email.
6. **`.lab` names** in UniFi DNS, with **Caddy** as a reverse proxy and its own certificate authority. The Wazuh dashboard moved to 5601 so Caddy could take 443.

## End-to-end test

```bash
curl -A "BlackSun" http://www.example.com
```

1. The UCG detected and **blocked** the request (event 201).
2. Wazuh raised **rule 100204** at level 12.
3. An **IRIS alert** was created.
4. Shuffle ran and a **Telegram message** arrived within about a minute.

Repeating the request then hung: the IPS was dropping the traffic. That's a reminder to decide on an IPS mode before attacking from Kali.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| IRIS: `port 443 already in use` | Wazuh dashboard | `INTERFACE_HTTPS_PORT=8443` |
| IRIS: nginx 502 | I'd also changed `IRIS_UPSTREAM_PORT` | Back to 8000; it's the internal app port |
| Shuffle runs stuck at EXECUTING | Orborus in swarm mode on a single host, a missing executions network, and a looping Tenzir container | Disabled swarm mode, created the network, removed Tenzir, restarted the backend |
| *Show alert* returned "Hello world" | Default call value | Set Call to `$exec` |
| `$wazuh_alert` "not accessible" | Shuffle triggers can't be referenced by name | Use `$exec` |
| Node SKIPPED: "not under the startnode" | Duplicate branches confused the start node | Deleted the duplicates; the trigger must lead to the first action |
| Telegram returned my own messages | The URL ended in `/getUpdates` | `/sendMessage` |
| Telegram `400 chat not found` | Placeholder chat ID | Real chat ID from `getUpdates` |
| Cockpit refused logins via `vm.lab` | Cockpit checks the origin | `Origins` and `ProtocolHeader` in `cockpit.conf` |

## Security notes

- My bot token was visible in screenshots while debugging, so I revoked it in BotFather.
- Exported workflows go through a sanitize script before they're committed.
