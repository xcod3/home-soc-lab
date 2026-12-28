# Cloud VM → Wazuh

How a public web server reports to a Wazuh manager at home, without opening a port at home or trusting the server with the lab.

```mermaid
flowchart LR
    NET[Internet] -- "web, SSH" --> VM[Cloud VM<br/>nginx, Wazuh agent]
    S[Lab server<br/>Wazuh manager] == "opens the WireGuard tunnel" ==> VM
    VM -- "agent events, TCP 1514 only" --> S
```

- **The lab server connects out to the VM.** The VM has the fixed address, so home needs no open port and no dynamic DNS.
- **The VM is treated as hostile.** An nftables guard on the server lets it reach the agent port and drops the rest, including anything routed on to other machines. The guard loads before the tunnel comes up.
- **No remote enrollment.** The agent's key is made on the manager and tied to the VM's tunnel address, so the enrollment port (1515) stays closed to the VM.

## Files

| File | Goes to |
| --- | --- |
| [`wg0-vm.conf`](wg0-vm.conf) | `/etc/wireguard/wg0.conf` on the VM |
| [`wg0-server.conf`](wg0-server.conf) | `/etc/wireguard/wg0.conf` on the lab server |
| [`wg0-guard.nft`](wg0-guard.nft) | `/etc/wireguard/wg0-guard.nft` on the lab server |
| [`cloud_vm_rules.xml`](../detections/cloud_vm_rules.xml) | `/var/ossec/etc/rules/` on the lab server |

Replace the `<…>` placeholders. `cloud-web` is an example agent name.

## Setup

**1. Keys, on both machines.** The private key stays in `wg0.key`, and only the public key it prints goes into the other side's config.

```bash
sudo apt install wireguard
sudo sh -c 'umask 077; cd /etc/wireguard; [ -f wg0.key ] || wg genkey > wg0.key; wg pubkey < wg0.key'
```

**2. The tunnel.** On the VM, allow the port with `sudo ufw allow 51820/udp`. Then, with the files in place on both machines, the VM first:

```bash
sudo chmod 600 /etc/wireguard/wg0.conf
sudo systemctl enable --now wg-quick@wg0
```

**3. Check the guard, from the VM.** Only 1514 should be open.

```bash
for p in 1514 22 443 9200; do
  timeout 3 bash -c "</dev/tcp/10.77.0.2/$p" 2>/dev/null && echo "$p open" || echo "$p blocked"
done
```

**4. The rules, on the lab server, before the agent connects.** Otherwise its first hardening scan sends every failed check to IRIS.

```bash
sudo chown wazuh:wazuh /var/ossec/etc/rules/cloud_vm_rules.xml
sudo chmod 660 /var/ossec/etc/rules/cloud_vm_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

**5. The agent's key, on the lab server.** The second command prints the key, which is a secret.

```bash
sudo /var/ossec/bin/manage_agents -a 10.77.0.1 -n cloud-web
sudo /var/ossec/bin/manage_agents -e <AGENT_ID>
```

**6. The agent, on the VM.** Follow the [4.14 guide](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-linux.html) with `WAZUH_MANAGER="10.77.0.2"`, and pin a version no newer than the manager's. In `/var/ossec/etc/ossec.conf`, add this inside `<client>`:

```xml
<enrollment>
  <enabled>no</enabled>
</enrollment>
```

Then import the key and start the agent. `read -s` keeps the key off the screen and out of the shell history.

```bash
read -rsp 'Agent key: ' K; echo; echo y | sudo /var/ossec/bin/manage_agents -i "$K"; unset K
sudo systemctl enable --now wazuh-agent
```

**7. Test it.** From the VM, load 20 pages that don't exist. Wazuh should raise rule 100400 at level 6, with no IRIS alert and no Telegram message.

```bash
for i in $(seq 1 20); do curl -s -o /dev/null https://<YOUR_SITE>/wazuh-test-$i; done
```

## SSH with keys only

A public server gets password guesses all day. After checking that a key login works, and with a second session open:

```bash
sudo tee /etc/ssh/sshd_config.d/00-keys-only.conf >/dev/null <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
sudo sshd -t && sudo systemctl reload ssh
```

The `00-` prefix matters: `sshd` keeps the first value it reads, and other files in that folder can turn passwords back on.
