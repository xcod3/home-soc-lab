# Phase 7: REMnux and phishing triage

**27 Dec 2026.**

## Goal

A safe place to take suspicious emails apart, and the same workflow for them as for any other alert: scored, recorded in IRIS and triaged before I open them.

## What I did

1. **An isolated libvirt network**, `isolated`: a bridge with no IP, no DHCP and no way out. It had been written as a file earlier, but never created.
2. **REMnux**, a Linux distribution for malware analysis, as a KVM VM (4 GB of RAM, 2 vCPUs). I checked the image's SHA-256, gave it internet once to update, then moved it to `isolated` and took a `clean` snapshot.
3. **A one-way door for samples.** Emails go into the VM on a read-only CD image, so REMnux never needs a connection to anything.
4. **Four scripts**, in [`phishing/`](../phishing/). On the Mac, `phish-send` copies the emails selected in Apple Mail to the server. There, `phish-iris` scores each one with fixed rules and opens an IRIS alert, and `phish-disc` loads them into REMnux. `remnux-reset` rolls the VM back.
5. **Tier 1 for reported emails**, in [soc-agents](https://github.com/xcod3/soc-agents). The agent now also picks up alerts with source `Phishing`. An email is text written by a possible attacker, so the work is split:
   - the model names the type (phishing, malware, scam, spam or unclear) and explains it
   - code sets the severity, the route and the advice
   - the model can rate an email worse than the rules did, never better, and no answer ever says that an email is safe

It's **notify-only**, like the rest: it comments on the alert and changes nothing.

## Checking it

- From REMnux, pings to the internet and to the server both fail with `Network is unreachable`.
- `virsh domiflist remnux` shows only the `isolated` network, and `virsh snapshot-list remnux` shows `clean`.
- `phish-iris --dry-run` prints each alert without sending it.
- `iris_triage.py --alert <id> --dry-run` prints the agent's comment without posting it.

## End-to-end test

With junk mail from my own inbox, one command on the Mac created the IRIS alert and loaded the emails into REMnux, and the agent's comment followed by itself. The model took about 3 seconds on the email I timed. Those emails stay private, so there are no samples or screenshots here.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| `Network not found: isolated` | The network was only saved as a file | `virsh net-define`, `net-start` and `net-autostart` |
| A separate Proton mailbox for reports bounced the emails with `554 5.7.1` | Its spam filter rejects forwarded spam, even from an allowed sender | Skip the mailbox: copy the raw email from Apple Mail to the server |
| An email taken out of a forward wasn't byte for byte the same | Python rewrites the spacing in headers, which matters for DKIM | An email policy that keeps every header as received |
| The first alert was created, but I couldn't see it | IRIS lists alerts by event time, and I had used the email's own date | Use the time of the report, and keep the email's date in the text |
| "Medium" alerts showed as Low | Severity numbers differ between IRIS installs | Look the severity up by name |
| Some sender check results were missing | A mail provider can write one `Authentication-Results` header per check | Read all of them, but only those from my own provider |
| The sender was hidden as if it were my address | Mass mailings often put the sender's own address in `To` | Only hide the addresses the email was delivered to |
| The model commented on wording it hadn't seen | The first alerts didn't include the email's text | Include the start of the text, and tell the model what it can't judge |
| The model said DMARC had passed when there was no result | Small models are weak at bookkeeping | Code drops its claims about sender checks |
| My "made-up" test email resembled a real one | It was modelled on a sample, and the leak check only knows addresses and names | Rewrote it from scratch before the push; read test data by eye every time |

## Lessons

- Treat an email as hostile input to the model too, not only to the person reading it.
- Let fixed rules set the floor. A model can add suspicion, but it shouldn't be able to remove it.
- SPF, DKIM and DMARC show that a domain wasn't forged. They say nothing about whether the sender is honest.
- Test the isolation from inside the VM before the first sample goes in.
