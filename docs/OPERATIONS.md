<div align="center">

# Operations guide

**Run SENTINEL without guessing.** Triage, decide on a lineage, keep the sensor healthy.

[README](../README.md) · [Security](SECURITY.md) · [Console design](../DESIGN.md)

## First 10 minutes

1. **Open the console** at `http://127.0.0.1:5000` and log in as admin. The password was printed once by `install.sh` and saved to `/etc/sentinel/sentinel.env`.
2. **Scan the feed.** Rows are one event each — time, severity, process, context. Filter by severity or host if it's busy.
3. **Click a suspicious row, press `I`.** You get the forensic view: rule, pid, lineage, graph, argv, MITRE technique.
4. **Decide.** Block the lineage (kills the tree, remembered across restarts), trust it (silences alerts), or ignore it.
5. **Verify.** `sudo python3 tools/verify_enforcement.py` proves enforcement actually kills in enforce mode and survives in learn mode.

<figure>
  <img src="../sentinel-redesign-dark.png" width="700" alt="SENTINEL console in dark mode" />
  <figcaption>Dark mode (default): event feed, lineage rail, inspector closed.</figcaption>
</figure>

<figure>
  <img src="../sentinel-redesign-investigation.png" width="700" alt="SENTINEL investigation mode" />
  <figcaption>Investigation mode (`I`): rule/pid/lineage columns, lineage graph, inspector actions.</figcaption>
</figure>

</div>

---

## The console in one loop

```mermaid
flowchart LR
    T["Triage<br/>scan the feed"] --> I["Investigate<br/>open the lineage"]
    I --> R["Respond<br/>block · trust · export"]
    R --> V["Verify<br/>counters + audit"]
    V --> T
```

| Task | Frequency | Question answered |
| :--- | :--- | :--- |
| **Triage** | constant | *Is anything wrong right now?* |
| **Investigate** | per alert | *What ran, from where, under which ancestry?* |
| **Respond** | per incident | *Do I stop it, allow it, or keep evidence?* |

> [!TIP]
> Everything is keyed on the **lineage id**, which is printed on every event and
> stable for the life of the process tree. Learn to read it and the console
> becomes one screen instead of five.

## Lineage lifecycle

```mermaid
stateDiagram-v2
    [*] --> monitoring : root process starts
    monitoring --> stable : clean for 10 min
    monitoring --> threat : rule matches
    stable --> threat : rule matches
    threat --> trusted : operator trusts
    threat --> blocked : KILL or operator block
    trusted --> [*] : tree exits
    blocked --> [*] : tree killed
    stable --> [*] : tree exits
```

| State | Shown as | What it means |
| :--- | :--- | :--- |
| monitoring | `monitoring` | seen, no threat, younger than 10 minutes |
| stable | `stable` | seen, no threat, alive longer than 10 minutes |
| threat | `N threats` | at least one rule matched in this tree |
| trusted | `trusted` | allowlisted; alerts suppressed |
| blocked | `blocked` | killed and refused in the kernel; survives restarts |

States are derived, not stored: `threat > blocked > trusted > stable/monitoring`.
Stability exists so a healthy host doesn't look suspicious merely because it has
long-lived processes.

## Operations

| Action | Where | Effect |
| :--- | :--- | :--- |
| **Block** | inspector, right-click, palette | intent to hub → command to agent → SIGKILL whole tree; persisted |
| **Trust** | same | suppress alerts for the lineage/binary; never kills |
| **Inspect** | click row / `Enter` | process tree, events, MITRE, facts |
| **Export** | `E` or palette | JSON of currently filtered events |
| **Mode** | header pill / palette | learn (log only) ⇄ enforce (kill) |
| **Diagnostics** | empty state, palette | why is the pipeline not delivering |
| **Update** | palette | staged build, health gate, zero-downtime swap |
| **Kill history** | `sudo sentinel-kills` | readable log of every real kill (`-f`, `-n`, `--json`) |

Every admin action lands in the audit table with operator and time.

## Playbooks

### Empty or frozen feed

The console diagnoses it automatically: unit state, telemetry age, kernel
BTF/tracefs/LSM, agent key, DB writability. Follow the first failing check and
copy its command.

```bash
sudo journalctl -u sentinel-agent -n 80 --no-pager
```

### Agent restart loop

`Loader ready … programs=14` followed by `not all programs attached` means the
object loaded but tracepoints could not attach — almost always tracefs:

```bash
sudo mount -t tracefs tracefs /sys/kernel/tracing
sudo systemctl restart sentinel-agent
```

> [!NOTE]
> The loader now prints the exact programs that failed to attach, so the log
> names the cause instead of a generic error.

### Sudden mass of alerts

1. Switch to **learn** (stops kills while you investigate).
2. Group by rule id in the feed; one rule usually dominates.
3. Benign → **trust the lineage** (fast) or fix the rule pattern (better).
4. Real → **block the root lineage**, then **export** the evidence.

### Enforcement verification

```bash
sudo python3 tools/verify_enforcement.py
```

> [!IMPORTANT]
> Do this after kernel upgrades, rule-pack changes and updates. Expect
> `5 passed, 0 failed` with the SIGKILL check returning `rc=-9`.

### Updating and rollback

The updater stages into `/opt/sentinel.staging`, boots on `PORT+1`, must pass
`/health`, then swaps and reloads. The old release serves until the new one
answers, so a failed update is a no-op.

Rollback: `git checkout <previous-tag> && sudo ./install.sh`.

### Backup

```bash
sqlite3 /var/lib/sentinel/sentinel.db ".backup /backup/sentinel.db"   # safe live
sudo tar -C /etc -czf /backup/sentinel-etc.tgz sentinel/
```

That is the whole state: **env file** (keys; the admin password only until the
first verified install) and **the DB** (users — the admin password lives here as
a scrypt hash — audit, lineages).

## Accounts, 2FA and session recovery

- Create/disable users, change roles, reset passwords or reset another user's
  2FA from **Admin** in the console (or the `/api/v1/users` API). Roles:
  `admin` (users, policy, updates), `operator` (triage, block/trust, incidents),
  `viewer` (read-only). The last enabled admin cannot be removed.
- Users manage their own password, TOTP enrollment and sessions from
  **Account**. TOTP setup shows the secret/URI and one-time recovery codes once;
  store them offline. Password changes revoke all other sessions.
- If the only admin is locked out or lost the authenticator, run on the hub host:

```bash
sudo /opt/sentinel/.venv/bin/python /opt/sentinel/tools/admin_recovery.py --list
sudo /opt/sentinel/.venv/bin/python /opt/sentinel/tools/admin_recovery.py --user admin --reset-2fa
sudo /opt/sentinel/.venv/bin/python /opt/sentinel/tools/admin_recovery.py --user admin --reset-password
```

  For the bootstrap admin, `sudo ./install.sh --reset-credentials` also resets
  the env password. CLI tools accept a second factor via `SENTINEL_TOTP`.

## Incident reports

- HIGH/CRITICAL detections and kill/block actions automatically create/update
  one incident per lineage within `SENTINEL_INCIDENT_WINDOW_HOURS` (24h).
- Reports are Markdown snapshots (timeline, MITRE, redacted indicators, process
  tree, recommended actions), listed under **Reports** in the console, stored in
  `/var/lib/sentinel/reports/`, retained `SENTINEL_INCIDENT_RETENTION_DAYS`
  (default 90). Operators can regenerate a report from the current telemetry or
  move it through `open → acknowledged → closed`.

## CVE definitions

The global CVE intelligence (CISA KEV) is refreshed by
`sentinel-cve-update.timer` (`update_cve_definitions.py --if-due`, 12h window).
Check or refresh manually:

```bash
systemctl status sentinel-cve-update.timer
sudo -u sentinel /opt/sentinel/.venv/bin/python /opt/sentinel/tools/update_cve_definitions.py --status
sudo -u sentinel /opt/sentinel/.venv/bin/python /opt/sentinel/tools/update_cve_definitions.py --query "apache"
```

A failed download keeps the previous definitions and is logged in the journal.
Use `SENTINEL_CVE_FEED_URL` for a mirror and `SENTINEL_CVE_UPDATE_HOURS` to
change the freshness window. These definitions are advisory: they do not change
or enforce detection rules.

## Metrics to watch

| Signal | Healthy | Act when |
| :--- | :--- | :--- |
| agent `Stats: exec=` | climbs with host activity | flat for hours on a busy host |
| `killed_processes` | only on real detections | rises without alerts → rule too broad |
| telemetry age | < 5 min | > 5 min → run diagnostics |
| restart counter | stable | climbing → loader/attach problem |
| disk free on `/var/lib` | > 200 MB | below → prune or rotate the DB |
| open incidents | triaged to 0 | growing → tune rules or investigate |
| CVE definitions age | < 24 h | older → check `sentinel-cve-update.timer` |

## Scaling and retention

Single-node is the default (in-memory + SQLite). Set `SENTINEL_REDIS_URL` to
share state across gunicorn workers or a second hub. Telemetry is capped in
memory and rotated on disk. SQLite retention is automatic: events/audit are
pruned after `SENTINEL_EVENT_RETENTION_DAYS` (default 14), incident reports
after `SENTINEL_INCIDENT_RETENTION_DAYS` (default 90), and the maintenance loop
checkpoints the WAL every `SENTINEL_MAINTENANCE_INTERVAL` seconds.
