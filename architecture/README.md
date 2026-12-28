# Architecture

![Network diagram](network-diagram.png)

## Network

All traffic enters through the UniFi Cloud Gateway Fiber. The AT&T gateway is in IP Passthrough, so the UCG holds the public IP and sees all traffic. The UCG splits the network into three VLANs.

| Zone | Subnet | Members | Can reach |
| --- | --- | --- | --- |
| Trusted VLAN | 192.168.2.0/24 | Mac mini, MacBook Air, Kali VM | Everything (admin) |
| IoT / guest VLAN | 192.168.3.0/24 | Smart devices, guest Wi-Fi, later the Pi honeypot | Internet only |
| Lab VLAN | 192.168.4.0/24 | Ubuntu server and every KVM VM except REMnux | Internet; not the Trusted VLAN |
| Isolated network (`isolated`) | Inside the server, no IP or DHCP | REMnux | Nothing, not even the server |

### Firewall rules, in order

1. **Trusted → Lab:** allow (SSH, web UIs, attack traffic from Kali).
2. **Lab → Trusted:** block new connections.
3. **IoT / guest → Trusted and Lab:** block.
4. **WAN → anything:** block. Remote access will go through the UCG's WireGuard VPN.

### Cloud VM tunnel

A public web server outside my home reports to Wazuh over WireGuard. The lab server opens the tunnel, so rule 4 stays as it is.

| End | Address | Can reach |
| --- | --- | --- |
| Cloud VM | 10.77.0.1, listens on UDP 51820 | TCP 1514 on the lab server, nothing else |
| Lab server | 10.77.0.2, connects out | The cloud VM |

The limit is an nftables guard on the lab server, because the gateway can't see inside the tunnel. Files and setup: [`cloud-vm/`](../cloud-vm/).

Planned rules for the Pi honeypot: Trusted → Pi SSH on an admin port only; IoT → Pi allowed, so the decoy catches scanners; Pi → Lab only to Wazuh's log ports; Pi → Internet blocked except OS updates.

### Fixed addresses

| Host | IP | Notes |
| --- | --- | --- |
| UCG Fiber (Lab VLAN) | 192.168.4.1 | Source of the CEF syslog |
| Ubuntu server (`br0`) | 192.168.4.181 | UniFi fixed-IP reservation on the bridge's MAC |
| DC01 | 192.168.4.10 | DNS for `homelab.internal` |

## Ubuntu server

| Service | Runs as | Port | Name |
| --- | --- | --- | --- |
| Caddy | Native | 80, 443 | Routes the `*.lab` names |
| Wazuh manager, indexer, dashboard | Native | 1514/1515 (agents), 514/udp (UniFi syslog), 5601 (dashboard) | `https://wazuh.lab` |
| Cockpit | Native | 9090 | `https://vm.lab` |
| DFIR-IRIS | Docker | 8443 | `https://iris.lab` |
| Shuffle | Docker | 3001 (OpenSearch on 127.0.0.1:9201) | `https://shuffle.lab` |
| Ollama (`qwen3:8b` on the GPU) | Native | 11434, localhost only | `https://llm.lab`, Mac mini only |
| Open WebUI | Docker | 3100, localhost only | `https://chat.lab` |
| Tier 1 triage agent (`soc-agents`) | Native, systemd | none | Polls IRIS every minute for Wazuh alerts and reported emails; notifies through Shuffle |
| [`phish-iris` and `phish-disc`](../phishing/) | Scripts, started from the Mac | none | Turn a reported email into an IRIS alert and a REMnux disc |
| WireGuard (`wg0`) | Native | none, connects out | Tunnel to the cloud VM |
| KVM/libvirt | Native | none | Five VMs on `br0`, REMnux on `isolated` |

### Virtual machines

| VM | Role | OS | Virtual hardware | Monitoring |
| --- | --- | --- | --- | --- |
| DC01 | Domain controller and DNS for `homelab.internal` | Windows Server 2025 | BIOS, virtio disk and NIC | Wazuh agent, Sysmon |
| WS01, WS02 | Domain-joined workstations | Windows 11 Enterprise | UEFI, TPM 2.0 (swtpm), virtio | Wazuh agent, Sysmon |
| ms3-ub1404 | Vulnerable target (Metasploitable3) | Ubuntu 14.04 | SATA disk, e1000 NIC | Network only |
| ms3-win2k8 | Vulnerable target (Metasploitable3) | Windows Server 2008 R2 | `pc` chipset, IDE disk, e1000 NIC | Network only |
| remnux | Malware and phishing analysis | REMnux (Ubuntu 24.04) | BIOS, `pc` chipset, virtio SCSI disk and NIC, CD drive for samples | None: isolated, rolled back to a clean snapshot |
| Kali | Attacker | Kali Linux | VMware Fusion on the Mac mini | n/a |

## `.lab` names and reverse proxy

UniFi has a Host (A) record for each name, and Caddy sends each name to its service. Caddy is its own certificate authority (`local_certs`), and its root certificate is trusted on my Macs, so every service opens with a padlock and no port number.

```
{
	local_certs
}

(selfsigned_upstream) {
	transport http {
		tls_insecure_skip_verify
	}
}

wazuh.lab   { reverse_proxy https://127.0.0.1:5601 { import selfsigned_upstream } }
iris.lab    { reverse_proxy https://127.0.0.1:8443 { import selfsigned_upstream } }
shuffle.lab { reverse_proxy 127.0.0.1:3001 }
vm.lab      { reverse_proxy https://127.0.0.1:9090 { import selfsigned_upstream } }

llm.lab {
	@notmac not remote_ip <MAC_MINI_IP>
	respond @notmac 403
	reverse_proxy 127.0.0.1:11434 {
		header_up Host localhost:11434
	}
}

chat.lab {
	@notmac not remote_ip <MAC_MINI_IP>
	respond @notmac 403
	reverse_proxy 127.0.0.1:3100
}
```

Other changes this needed:

- **Wazuh dashboard:** `server.port: 5601` in `/etc/wazuh-dashboard/opensearch_dashboards.yml`.
- **Cockpit:** `/etc/cockpit/cockpit.conf` needs `Origins = https://vm.lab wss://vm.lab` and `ProtocolHeader = X-Forwarded-Proto`, or it refuses logins through the proxy.
- **Ollama:** it has no login, and Kali shares the Trusted VLAN with my Macs, so Caddy answers `403` to every address except the Mac mini's. The Mac mini needs a fixed IP in UniFi for this rule to keep working. The `Host` header is rewritten because Ollama expects `localhost`.

Agents, the UniFi syslog and the Wazuh → IRIS and Wazuh → Shuffle integrations bypass Caddy. So does the triage agent, which reaches IRIS, Ollama and Shuffle on localhost.
