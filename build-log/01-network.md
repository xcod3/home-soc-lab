# Phase 1: Gateway, VLANs and Wi-Fi

## Goal

Put a real firewall with IDS/IPS in front of everything, and split the network so that lab and IoT traffic can't reach my workstations.

## What I did

- Installed a **UniFi Cloud Gateway Fiber** behind the AT&T fiber gateway.
- Put the AT&T gateway in **IP Passthrough**, so the UCG gets the public IP directly instead of being double-NATed. The UCG's MAC address is the device that gets passed through.
- Created three VLANs (Trusted, IoT / guest, Lab). In UniFi's zone-based firewall they all sit in the **Internal** zone; what keeps them apart is **network isolation** (the built-in "Isolated Networks" block) plus a few custom allow rules, such as Trusted → Lab and, for exercises, WS01 and Metasploitable → Kali (see [architecture](../architecture/README.md)).
- Set up a **U7 Pro** access point with one SSID per VLAN.
- Turned on **IDS/IPS** (Emerging Threats signatures). I started in detect-only mode, so I could see what it flags before letting it block anything.

## Lessons

- With IP Passthrough, the UCG's own WAN view is what matters. The AT&T gateway becomes a pass-through, and the IDS sees the real external traffic.
- Allowing SSH from Trusted to Lab, while blocking new connections from Lab to Trusted, keeps admin access easy and still contains the lab.
- That isolation stopped a real reverse shell from Metasploitable to Kali ([scenario 004](../attack-scenarios/004-metasploitable-modcopy-shell.md)). Every allow rule out of the Lab VLAN is a path an attacker can use too, so the exercise rules stay paused when not in use.
