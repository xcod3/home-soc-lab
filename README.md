# Home SOC Lab

A home lab built from scratch to practise security operations end to end:

- **Network:** a segmented home network with a UniFi gateway doing IDS/IPS.
- **Enterprise targets:** an Active Directory domain with Windows workstations and vulnerable targets on KVM.
- **SOC stack:** Wazuh (SIEM), DFIR-IRIS (case management) and Shuffle (SOAR), with alerts sent to my phone.
- **Local AI:** a language model on the server's own GPU triages every new alert before I open it. No alert goes to a hosted AI service.
- **Phishing and malware analysis:** emails I report become IRIS alerts, and are taken apart in a REMnux VM with no network.
- **A public server:** a cloud VM with two websites reports to the same SIEM, through a tunnel that reaches one port.
- **Attacker:** Kali, attacking all of it, with every step traced in the SIEM.

![Network diagram](architecture/network-diagram.png)

## What's running

| Layer | Built with | Status |
| --- | --- | --- |
| Gateway and segmentation | UniFi Cloud Gateway Fiber, 3 VLANs, zone-based firewall, U7 Pro Wi-Fi | ✅ |
| Network detection | UniFi IDS/IPS (Emerging Threats signatures) → Wazuh via CEF syslog | ✅ |
| SIEM | Wazuh 4.14, native on Ubuntu Server 24.04 | ✅ |
| Virtualization | KVM/libvirt with a `br0` bridge onto the Lab VLAN, managed with Cockpit | ✅ |
| Enterprise network | `homelab.internal` AD domain: DC01 + two Windows 11 workstations | ✅ |
| Vulnerable targets | Metasploitable3 (Ubuntu 14.04, Windows Server 2008 R2) | ✅ |
| Endpoint telemetry | Wazuh agents, Sysmon and advanced audit policy pushed by GPO | ✅ |
| Case management | DFIR-IRIS: every alert at level 7 and above becomes an IRIS alert | ✅ |
| SOAR | Shuffle: level 10 and above go to Telegram, plus the AI triage notices | ✅ |
| Local LLM | Ollama with `qwen3:8b` on an RTX 3070; Open WebUI as a private chat | ✅ |
| AI triage | Tier 1 agent: comments on each new IRIS alert and each reported email with a verdict, a severity and next steps | ✅ Running, tuning is next |
| Phishing triage | One command sends an email from Apple Mail to the lab: fixed rules score it, IRIS records it, Tier 1 explains it | ✅ |
| Malware analysis | REMnux VM on an isolated network, samples on a read-only disc, clean snapshot to roll back to | ✅ |
| Cloud VM | Public web server with a Wazuh agent, over a WireGuard tunnel opened by the lab server; only the agent port is reachable | ✅ |
| Access | `.lab` DNS names in UniFi + Caddy reverse proxy with its own certificate authority | ✅ |
| Attacker | Kali in VMware on the Mac mini | ✅ |

What's next is in the [roadmap](ROADMAP.md).

## Alert pipeline

```mermaid
flowchart LR
    UCG[UniFi IDS/IPS] -- CEF syslog --> W[Wazuh]
    EP[DC01 / WS01 / WS02<br/>Sysmon, Security, PowerShell] -- agents --> W
    CVM[Cloud VM<br/>nginx, SSH] -- "agent over WireGuard" --> W
    W -- "level ≥ 7" --> IRIS[DFIR-IRIS<br/>alerts / cases]
    W -- "level ≥ 7" --> SH[Shuffle]
    SH -- "level ≥ 10" --> TG[Telegram]
    IRIS -- "new alerts" --> T1[Tier 1 triage agent]
    T1 <--> LLM[Ollama<br/>qwen3:8b]
    T1 -- "comment" --> IRIS
    T1 -- "sanitized notice" --> SH
    MAIL[Reported email<br/>Apple Mail] -- "phish-send" --> PI[phish-iris<br/>fixed rules]
    PI -- "phishing alert" --> IRIS
    PI -. "read-only disc" .-> RX[REMnux<br/>isolated VM]
```

Automation is **notify-only** by design. I run attacks from Kali and my Macs, so nothing gets blocked or closed automatically. Any future automated action will wait for my approval in Telegram first.

## In this repo

| Folder | What's in it |
| --- | --- |
| [`architecture/`](architecture/) | Network, VLANs, firewall rules, IP plan, server stack, `.lab` names |
| [`build-log/`](build-log/) | How it was built, phase by phase: what broke and how I fixed it |
| [`detections/`](detections/) | Custom Wazuh rules and the Windows logging setup (GPO, Sysmon, agent config) |
| [`cloud-vm/`](cloud-vm/) | WireGuard tunnel and firewall guard that connect a public server to Wazuh, with setup steps |
| [`phishing/`](phishing/) | Scripts that turn a suspicious email into an IRIS alert and a REMnux sample, with setup steps |
| [`attack-scenarios/`](attack-scenarios/) | Attacks run against the lab, and what the SOC saw |
| [`investigations/`](investigations/) | Each alert worked as an incident case, ending in a report that follows the NIST SP 800-61 incident response lifecycle |
| [`docs/lessons-learned.md`](docs/lessons-learned.md) | Every problem I hit, with cause and fix |

## Component repos

| Repo | What it is |
| --- | --- |
| [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) | Decoder and rules that turn UniFi CEF logs into Wazuh alerts |
| [wazuh-iris-shuffle](https://github.com/xcod3/wazuh-iris-shuffle) | Wazuh → DFIR-IRIS integration and the Shuffle → Telegram workflows |
| [soc-agents](https://github.com/xcod3/soc-agents) | The AI SOC: seven agents, a log sanitizer and the Tier 1 triage service for alerts and reported emails (Tier 1 is running, the other six are stubs) |

Only attacks I run myself are written up in these repos. If the lab is ever attacked for real, that investigation stays private, and so does every email I report.

## Design decisions

- **Wazuh runs natively, not in Docker.** It's the core of the lab and the heaviest service, and a native install is easier to tune and upgrade.
- **The VMs are bridged onto the Lab VLAN rather than an isolated network.** That way Kali, running on the Mac mini in the Trusted VLAN, can reach them. This is an **accepted risk**, covered by the UCG's IDS/IPS and the Wazuh agents. The exception is REMnux, which sits alone on an isolated libvirt network with no route to anything.
- **Suspicious emails are hostile input, for the model too.** Fixed rules set the lowest verdict and code writes the advice. The model can add suspicion, never remove it.
- **The cloud VM is treated as hostile.** It's on the internet, so the lab server opens the tunnel, and a firewall guard lets the VM reach Wazuh's agent port and nothing else.
- **Traffic between VMs never passes the gateway's IDS.** It's switched inside the server on `br0`. That's a known blind spot: Wazuh agents cover part of it today, and Suricata on `br0` is next on the roadmap.
- **Automation needs a human.** Shuffle notifies me but never acts by itself, so my own attack tests don't lock me out.
- **The LLM runs locally.** Alerts hold real usernames, hosts and IPs, so they're triaged on my own GPU. An 8B model is weaker than a hosted one, so it advises and I decide.
- **Caddy owns port 443.** The Wazuh dashboard moved to 5601, so every service gets a `https://<name>.lab` address with no port and a trusted certificate.

## Hardware

| Device | Role |
| --- | --- |
| UniFi Cloud Gateway Fiber | Gateway, firewall, IDS/IPS, VPN, local DNS |
| UniFi U7 Pro | Wi-Fi, one SSID per VLAN |
| Ubuntu Server (32 GB RAM, RTX 3070 8 GB) | Hypervisor, SIEM, SOC tools, local LLM |
| Cloud VM (Ubuntu 24.04, 1 GB RAM) | Public web server |
| Mac mini (M6) | Desk workstation, Kali VM |
| MacBook Air (M2) | Portable workstation |

## License

MIT. Configs and scripts are free to reuse.
