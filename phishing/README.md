# Phishing analysis

Report an email I don't trust with one command: it's scored by fixed rules, becomes an IRIS alert, gets triaged by the local model, and is loaded into an isolated REMnux VM for a closer look.

```mermaid
flowchart LR
    M[Selected email<br/>Apple Mail] -- "phish-send" --> S[Server<br/>~/phish/samples]
    S -- "phish-iris: fixed rules" --> I[DFIR-IRIS alert]
    I --> T[Tier 1 agent<br/>local LLM]
    T -- comment --> I
    S -- "phish-disc: read-only disc" --> R[REMnux VM<br/>isolated network]
```

| Script | Runs on | What it does |
| --- | --- | --- |
| [`phish-send`](phish-send) | Mac | Copies the raw source of the emails selected in Apple Mail, lists them, asks, sends them to the server and starts the other two |
| [`phish-iris`](phish-iris) | Server | Scores each email with fixed rules and opens one IRIS alert, with links defanged and my own address hidden |
| [`phish-disc`](phish-disc) | Server | Puts the emails on a read-only disc and loads it into REMnux |
| [`remnux-reset`](remnux-reset) | Server | Rolls REMnux back to its clean snapshot, and won't start it off the isolated network |

The triage itself is in [soc-agents](https://github.com/xcod3/soc-agents/tree/main/orchestrator#reported-emails). The story of how this was built is in [phase 7 of the build log](../build-log/07-phishing-lab.md).

**`phish-send` points at my own lab server**, from the [IP plan](../architecture/README.md#fixed-addresses). Set `PHISH_SERVER` to use yours. No API key and no email I receive is ever published here.

## How an email is scored

Points add up from signs such as a brand name on the wrong domain, a free address posing as a company, a reply address that differs from the sender, failed SPF, DKIM or DMARC, links that show one address and open another, and risky attachments.

| Verdict | When | IRIS severity |
| --- | --- | --- |
| Likely malicious | An attachment can run code | High |
| Likely phishing | 6 points or more | Medium |
| Suspicious | 3 to 5 points | Low |
| Likely spam | Fewer than 3 points, and it offers a loan or credit | Informational |
| No strong signs | Fewer than 3 points | Informational |

Fixed rules decide, so the text of an email can't talk its way out of a verdict. A low score doesn't mean an email is safe.

## Safety

- No script opens an attachment, renders an email or follows a link.
- `phish-iris` talks only to IRIS, on the same server.
- REMnux has no route to the internet, the lab or the server. Emails go in on a read-only disc, and nothing comes out.
- The start of each email's text is stored in the IRIS alert, so the agent can read it. It stays on the server.

## Setup

**1. The isolated network and REMnux**, on the server. Get the QCOW2 image and its SHA-256 from the [REMnux docs](https://docs.remnux.org/install-distro/get-virtual-appliance), and check the hash before importing.

```bash
sudo virsh net-define isolated.xml && sudo virsh net-start isolated && sudo virsh net-autostart isolated

IMG=/var/lib/libvirt/images/remnux.qcow2
echo "<SHA256 from the REMnux docs>  $IMG" | sudo sha256sum -c && \
sudo virt-install --name remnux --memory 4096 --vcpus 2 --machine pc --import --osinfo ubuntu24.04 \
  --controller type=scsi,model=virtio-scsi \
  --disk path=$IMG,format=qcow2,bus=scsi,discard=unmap \
  --network network=default,model=virtio \
  --graphics vnc,listen=127.0.0.1 --video vga --noautoconsole
```

**2. Update it, then cut it off.** Run `remnux install` inside the VM while it still has internet, and shut it down. Then:

```bash
sudo virt-xml remnux --edit --network network=isolated
sudo virt-xml remnux --add-device --disk device=cdrom,bus=ide
sudo virsh snapshot-create-as remnux clean "Updated, isolated, no samples"
sudo virsh start remnux
```

Before loading any sample, ping the internet and the server from inside REMnux. Both must fail. Check the CD drive's name with `sudo virsh domblklist remnux`; `phish-disc` expects `hda`.

**3. The server scripts:**

```bash
sudo apt install xorriso
mkdir -p -m 700 ~/phish
cp phish-iris phish-disc remnux-reset ~/phish/ && chmod 700 ~/phish/phish-iris ~/phish/phish-disc ~/phish/remnux-reset
cp iris.env.example ~/phish/iris.env && chmod 600 ~/phish/iris.env    # then add the API key
```

The IRIS key needs only the alerts read and write rights.

**4. The Mac script.** Copy `phish-send` to a folder of your own and point it at your server, for example in `~/.zshrc`:

```bash
export PHISH_SERVER=<user>@<server>
```

## Use

```bash
phish-send                          # on the Mac, with one or more emails selected in Apple Mail
~/phish/phish-iris --dry-run        # on the server: show the alerts without sending them
~/phish/remnux-reset                # on the server: back to the clean snapshot
```

In REMnux, mount the disc with `sudo mount /dev/sr0 /mnt` and start with `emldump.py /mnt/<sample>.eml`. Unmount it before loading a new one.
