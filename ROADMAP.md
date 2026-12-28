# Roadmap

I built this from the network inward, confirming that logs arrive before adding anything that attacks.

## Done

- [x] UCG Fiber installed; AT&T gateway in IP Passthrough, so the UCG holds the public IP
- [x] Trusted, Lab and IoT / guest VLANs with zone-based firewall rules
- [x] Wi-Fi on the U7 Pro, with SSIDs mapped to VLANs
- [x] IDS/IPS on the UCG Fiber
- [x] Fresh Ubuntu Server with Wazuh (native)
- [x] UCG Fiber logs into Wazuh: CEF syslog, custom decoder and rules
- [x] KVM/libvirt and Cockpit
- [x] `br0` bridge and the `lab-bridge` libvirt network
- [x] DC01 and the `homelab.internal` domain
- [x] WS01 and WS02 joined to the domain
- [x] Wazuh agents on DC01, WS01 and WS02
- [x] Metasploitable3 (Ubuntu 14.04, Windows Server 2008 R2) on KVM
- [x] Kali VM on the Mac mini
- [x] Sysmon, advanced audit policy and PowerShell logging pushed by GPO
- [x] Case management: DFIR-IRIS fed by Wazuh alerts at level 7 and above
- [x] SOAR: Shuffle workflow, Telegram notifications for level 10 and above
- [x] `.lab` DNS names in UniFi and a Caddy reverse proxy
- [x] IPS mode for attack tests: switch to detect-only during exercises
- [x] Sysmon and PowerShell events confirmed in Wazuh; "monitored" snapshots taken
- [x] First attack exercise from Kali: [scenario 002, password spray](attack-scenarios/002-password-spray.md), with custom detections 100300/100301
- [x] First incident worked end to end in IRIS: [INV-002](investigations/INV-002-password-spray.md)
- [x] Local LLM: RTX 3070 (8GB) and 32GB RAM in the server, Ollama running `qwen3:8b`, `llm.lab` open to the Mac mini only
- [x] Private chat: Open WebUI in Docker at `chat.lab`
- [x] Tier 1 AI triage: the `soc-agents` service reads new IRIS alerts every minute, triages them on the local LLM and comments on the alert; it never closes or blocks anything
- [x] AI triage notices in Telegram through a second Shuffle workflow, with sanitized values only; tested end to end with an SSH brute force
- [x] REMnux VM on an isolated network, updated and with a clean snapshot
- [x] Phishing reports: one command turns an email from Apple Mail into an IRIS alert and a read-only sample disc ([scripts](phishing/))
- [x] Tier 1 triage of reported emails, with fixed rules setting the lowest verdict
- [x] Wazuh updated to 4.14.12, with its packages held so a normal upgrade can't change them
- [x] Cloud VM reports to Wazuh through a [WireGuard tunnel](cloud-vm/) that reaches only the agent port, with its own alert rules (100400–100403)
- [x] SSH on the cloud VM accepts keys only

## Next

### AI SOC

- [ ] Tune Tier 1 triage on real, sanitized alerts; it passes 3 of the 5 synthetic test cases
- [ ] Log exercise windows, so triage labels my own attacks as exercises
- [ ] Shuffle approval step: Approve / Deny in Telegram before any automated action
- [ ] Shuffle enrichment: VirusTotal and AbuseIPDB lookups on alert IPs and hashes
- [ ] Compare `qwen3.5:9b` with `qwen3:8b` on the triage test cases
- [ ] Write the other six agents: Tier 2, Tier 3 (hunts on request), CTI, Detection Engineer, DFIR and SOC Manager

### Lab and detections

- [ ] Disable anonymous (null) SMB sessions on DC01, then close the other [open actions from INV-002](investigations/INV-002-password-spray.md#43-actions)
- [ ] Kali → Lab firewall policy in UniFi
- [ ] Investigate and tune rule 92058 (Application Compatibility Database) noise
- [ ] Rename the domain controller from its default hostname
- [ ] Re-arm or rebuild DC01 before the Windows Server evaluation expires
- [ ] Scenario 003: Kerberoasting
- [ ] Suricata on `br0` to see traffic between VMs
- [ ] Conditional forwarder for `lab` on DC01, so domain machines resolve `.lab` names

## Later

- [ ] SOC Manager routes cases between agents and stops at the approval gates
- [ ] Scheduled threat hunts
- [ ] FLARE-VM on Windows, next to REMnux, for Windows malware
- [ ] AI vs. AI: run AI pentesting agents such as ARTEX from Kali and measure how well the AI SOC detects, triages and responds
- [ ] WireGuard VPN on the UCG Fiber, with dynamic DNS, to reach the lab when I'm away
- [ ] Raspberry Pi honeypot (OpenCanary) on the IoT VLAN with a Wazuh agent
- [ ] Wazuh agents on the Macs
- [ ] Wireless monitoring: Kismet sensor on a Pi, alerts to Wazuh
- [ ] Wireless attacks against my own SSIDs with a WiFi Pineapple, detected by Kismet
- [ ] Splunk as a second SIEM
