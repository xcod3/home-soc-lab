# Lessons learned

The general lessons. Details are in each [build-log](../build-log/) entry.

## Troubleshooting method

- **Go layer by layer.** For a log pipeline: is the packet there (tcpdump), accepted (`ossec.log`), stored (`logall`), decoded (`wazuh-logtest`), alerted (`alerts.json`), and forwarded (`integrations.log`)? Each check rules out one layer.
- **Read the real error, not the summary.** Shuffle's generic "an error occurred" hid a plain Telegram `400 chat not found` one click deeper.
- **Test with known-bad input.** One `curl -A "BlackSun"` exercises the IDS, the decoder, the rules, both integrations and Telegram in a single shot.

## Networking

- Apply bridge or netplan changes from a console, not over SSH.
- Give servers a DHCP reservation in the gateway before binding services to an IP.
- DNS can't carry ports. For port-free URLs, use a reverse proxy.
- Bridged VMs talk to each other without passing the gateway, so the gateway's IDS can't see that traffic.
- Let the inside open the connection. A tunnel from the lab server out to a cloud VM needs no open port at home.

## Running many services on one host

- Check what owns a port before choosing one: `sudo ss -tlnp`. Wazuh already holds 443, 9200, 1514, 1515 and 514.
- Change only the externally published port, not the container's internal one (IRIS's 502).
- Cap memory for anything Java-based (OpenSearch at 1 GB).

## Windows

- KVM Windows guests need the virtio drivers (`viostor`, `NetKVM`) during setup.
- Old images, like Windows Server 2008 R2, need hardware that matches what they were installed on (IDE, the `pc` chipset).
- GPO startup scripts on Windows 11 need "Always wait for the network".

## Local LLM

- Check the prompt's real token count against the context size. Ollama cuts a prompt that's too long without an error.
- An 8B model reads an alert well but applies rules badly. Put the rules in code.
- Test with fixed cases and expected answers before trusting it with real alerts.
- Text from outside, such as an email, can try to instruct the model. Let code decide what matters, and let the model only explain.

## Malware and phishing

- Test a VM's isolation from inside it before the first sample goes in.
- Move samples on read-only media, so the analysis VM never needs a network.
- Passing SPF, DKIM and DMARC only shows that the domain wasn't forged.
- Invent test emails from scratch. A leak check finds addresses and names, not a subject line copied from a real one.

## Detection tuning

- After lowering an alert, test that the correlation rules built on it still fire.
- An internet-facing host needs its own levels. Constant scans and password guessing hide the login that matters.
- Try new rules on a throwaway Wazuh in Docker before they reach the real one.

## Security hygiene

- Secrets end up in screenshots, browser tabs and exported workflows. Sanitize before sharing, and revoke anything that leaked.
- A service with no login (Ollama) stays on localhost, with an IP allowlist in front of it.
- Give an internet-facing host the one port it needs, then test from that host that the rest is blocked.
- Automate notifications first; automate actions only behind an approval step.
- Write down accepted risks, with the reason and what covers them.
