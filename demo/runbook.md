# SENTINEL live demo — run sheet

A ~8-minute walkthrough: install, get attacked, watch SENTINEL kill the lineage.

## Pre-flight (the night before)

On the host where SENTINEL is installed (repo checked out alongside; this runbook
assumes `~/sentinel`):

```bash
systemctl status sentinel-hub sentinel-agent

# The installer prints the dashboard URL and the admin password once.
xdg-open http://127.0.0.1:5000
```

**Use enforce mode for the demo.** Pick **Enforce** in the install wizard, or
flip the header pill from **Learn** to **Enforce** before Act 2. In learn mode
the events still appear — and the agent logs `WOULD KILL` — but nothing is
actually killed.

**Sanity test (quiet room):** run `sudo ./demo/attack.sh` once. Every stage
should land in the dashboard. If a stage does not appear, see *Recovery* below.

**Zero the room:** the demo is better from an empty feed. Restart the hub and
clear `/var/lib/sentinel/sentinel.db` if you want a clean slate (stop the hub
first; it recreates the DB on start).

---

## The 8 minutes

### Act 1 — Install live (2:00)

> "Brand-new server. One shell script, one host."

```bash
git clone https://github.com/SWITCHER-X/sentinel.git
cd sentinel
sudo ./install.sh
```

Point at the installer output: it creates a dedicated service user, a Python
venv, systemd units for the hub and the eBPF agent, checks kernel features
(BTF, tracefs, BPF LSM), and prints the dashboard URL and admin password once.

Open the dashboard. It starts empty.

> "No alerts. That is what a clean server looks like."

### Act 2 — The breach (2:30)

Split screen: dashboard left, root shell right. Run:

```bash
sudo ./demo/attack.sh
```

Each stage pauses for ENTER. Narrate:

- **Stage 1 (curl | bash):** rule `2001`, KILL. The download pipeline dies.
- **Stage 2 (reverse shell):** rules `1002` / `1003`, KILL. A shell trying to
  open a raw TCP connection.
- **Stage 3 (`cat /etc/shadow`):** rule `3001`, KILL.
- **Stage 4 (base64 decode → shell):** rule `2004`, KILL. Obfuscation is
  decoration; lineage doesn't care.
- **Stage 5 (cloud metadata probe):** rule `6004`, **ALERT** — not everything
  is killed. Analysts triage; low-confidence signals don't shoot first.

### Act 3 — The kill switch (2:00)

On the dashboard, click the reverse-shell lineage in the left rail. The
inspector opens: process tree, events, MITRE chips, rule ID.

> "Here is the family: every process, every event, every technique — one tree."

Run Stage 2 again from the shell. It dies immediately.

> "That block lives in the kernel. Every current and future member of this
> lineage dies at exec — the attacker would have to abandon the entire
> ancestry chain."

Optionally press `I` to show the lineage graph and rule/pid/lineage columns.

### Act 4 — Close (1:30)

Show the event feed and the **Reports** button (auto-generated Markdown
incident report for the threat lineage), then the **Admin** panel for roles,
2FA, and sessions.

Land the line:

> "Antivirus asks what a program looks like. SENTINEL asks who its parents
> are — and can kill the whole family from inside the kernel."

---

## Optional: phone-as-attacker (Termux)

See [attacker-phone.md](attacker-phone.md). Phone and sensor host must share
the same Wi-Fi network.

---

## Recovery

| Symptom | Fix |
| --- | --- |
| Stage produces no dashboard event | `journalctl -u sentinel-agent -n 40` — agent running? BPF loaded? tracefs mounted? |
| Events appear but nothing is killed | Console is in **Learn** mode — flip the header pill to **Enforce**. |
| Agent loops on start | Check kernel BTF/tracefs and the agent journal; `make verify` tests the object build. |
| Rules not matching | `python3 tools/validate_rules.py config/rules.yaml --strict`; check the rule ID in the feed. |
| Everything dead | `sudo systemctl restart sentinel-hub sentinel-agent` |

**Golden rule:** never apologize mid-demo. If a stage stalls, open the journal
and debug live — operational debugging is itself a good demo.
