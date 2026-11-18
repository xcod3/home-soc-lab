# Phase 3: KVM, the AD domain and vulnerable targets

## Goal

Simulate a small enterprise (a domain controller with Windows workstations), plus intentionally vulnerable machines to attack.

## What I did

- Installed **KVM/libvirt** on the Ubuntu server, managed with **Cockpit** on port 9090.
- Created a **`br0` netplan bridge** on the server's NIC, with a fixed MAC so the UniFi IP reservation still applies. Added a libvirt network, `lab-bridge`, so every VM gets a real Lab VLAN IP from the UCG.
- Built **DC01** (Windows Server 2025) and promoted it to a domain controller for `homelab.internal`.
- Built **WS01 and WS02** (Windows 11 Enterprise) with UEFI, Secure Boot and an emulated TPM 2.0 (swtpm), using a reusable `virt-install` script, then joined them to the domain.
- Imported **Metasploitable3**: Ubuntu 14.04 and Windows Server 2008 R2.
- Installed **Wazuh agents** on DC01, WS01 and WS02, and snapshotted every VM.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| Lost SSH; the server stopped answering ping | `netplan apply` for the bridge changed the network out from under the session, and the bridge got a new DHCP address | Fixed IP reservation in UniFi for the bridge MAC, then a reboot. Next time, apply bridge changes from the console |
| Wazuh not receiving syslog after the IP change | `wazuh-remoted` was still bound to the old IP (`<local_ip>`) | Restart after the address is stable |
| Windows setup: "no drives found" | No virtio storage driver | Load `viostor` from the virtio-win ISO during setup |
| Windows: no network | No virtio NIC driver | Install `NetKVM` / the virtio guest tools |
| Windows 11 VMs didn't boot from the ISO | Missed the "press any key" prompt | Force off, start, and press a key at the CD prompt |
| `vagrant-libvirt` not in Ubuntu's repos | Package missing | HashiCorp's apt repo plus the Vagrant plugin |
| Metasploitable3 has no libvirt boxes | Only VirtualBox boxes are published | Downloaded the VirtualBox boxes, converted the disks with `qemu-img`, imported them with `virt-install` |
| ms3-win2k8 blue-screened at boot | Disk controller mismatch (the image expects IDE) | Recreated it with `--machine pc`, an IDE disk and an e1000 NIC |

## Snapshots

- BIOS VMs (DC01, Metasploitable3): `virsh snapshot-create-as`.
- UEFI VMs (WS01, WS02): `virsh` internal snapshots don't support UEFI, so I use `qemu-img snapshot` with the VM shut down.

## Accepted risk

All VMs are bridged on the Lab VLAN rather than isolated, so Kali on the Mac mini can reach them. Lab → Trusted is blocked, and the IDS and Wazuh watch the lab.
