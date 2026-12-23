# Phase 6: Local LLM and Tier 1 AI triage

**22 Dec 2026.**

## Goal

Have every new alert in IRIS read and triaged before I open it, by a model that runs on my own server, so no alert goes to a hosted AI service.

## What I did

1. **GPU:** an RTX 3070 (8 GB) and 32 GB of RAM in the Ubuntu server, with NVIDIA driver 595 from Ubuntu's repo.
2. **Ollama**, native on the host, running `qwen3:8b`. It listens on localhost only, with its cloud features off and a 16k context.
3. **`llm.lab`** through Caddy, open to the Mac mini only. Ollama has no login, and Kali is on the Trusted VLAN too.
4. **Open WebUI** in Docker on `127.0.0.1:3100`, served at `chat.lab`, as a private chat for the same model.
5. **The Tier 1 triage agent**, a systemd service called `soc-agents`. Every minute it:
   - reads new Wazuh alerts from IRIS, through an IRIS user that only has alert read and write rights
   - swaps real names and IPs for placeholders, and asks the model for a verdict, a severity and next steps
   - lets code, not the model, set the route and the approval flag from that verdict and severity
   - puts the real values back and posts the report as a comment on the alert
6. **A second Shuffle workflow** that sends the triage notices to Telegram. Notices leave the lab, so they only carry placeholders and a link to the IRIS alert. Setup: [wazuh-iris-shuffle](https://github.com/xcod3/wazuh-iris-shuffle).

It's **notify-only**, like the rest of the automation: it never closes, blocks or changes the status of anything.

## Checking it

- `ollama ps` shows `100% GPU`, and `ollama run qwen3:8b --verbose "…"` shows about 73 tokens per second.
- `curl` to `llm.lab` from any machine other than the Mac mini returns `403`.
- `journalctl -u soc-agents-iris-triage -f` shows each alert being triaged, commented and notified.

## End-to-end test

An SSH brute force against the server, with a user that doesn't exist:

1. Wazuh raised **rule 5712** at level 10.
2. An **IRIS alert** was created.
3. The local model triaged it as a **true positive, High**, and the report was posted as a comment.
4. The **Telegram notice** arrived about a minute later, with next steps and the IRIS link.

## How good is it?

It passes **3 of my 5 synthetic test cases**, at 10 to 20 seconds per alert. It reads alerts well: what happened, the indicators, what to search next. It's weaker on judgment: it rated a blocked IDS hit High, and missed one ATT&CK technique on a Word macro case. The prompt was tuned on those same cases, so real alerts are the honest test, and that's the next step.

## What broke

| Symptom | Cause | Fix |
| --- | --- | --- |
| `nvidia-smi` not found after the driver install | The tools are in a separate package | Install the `nvidia-utils-<version>-server` package that matches the driver |
| The first model run managed only 5 tokens per second | Not proven; probably a cold start soon after the reboot | None needed: the next run reached 73 |
| Nothing listening on 3100 after starting Open WebUI | It downloads a model on first start, before opening the port | Wait a few minutes; `docker ps` shows it as healthy |
| The triage prompt (about 9,000 tokens) didn't fit | Ollama was set to an 8k context, and cuts longer prompts silently | `OLLAMA_CONTEXT_LENGTH=16384`; the model then uses 6.3 GB of the 8 GB |
| `sudo chmod 600 /etc/soc-agents/*`: no such file | My shell expands the `*` before `sudo` runs, and can't read that folder | `sudo sh -c 'chmod 600 /etc/soc-agents/*'` |
| The model's route contradicted its own verdict | Small models are weak at bookkeeping | Code sets the route and the approval flag |
| Search queries for hosts that weren't in the alert | The model copied example values from its notes | Turned the examples into `<…>` templates |
| Telegram `400 message text is empty` | The body had no `"text":` key | Fixed the body, and checked that the node was saved |

## Lessons

- Let the model do the reading and the writing, and let code apply the rules.
- Give the service its own account with only the rights it needs.
- Keep a set of test cases with expected answers. Without them, "it looks good" is all you know.
