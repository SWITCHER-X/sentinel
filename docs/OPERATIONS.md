# Operations guide

How to run SENTINEL day to day: read the console, decide on a lineage, keep the
sensor healthy. For installation see [README](../README.md); for secrets and
trust boundaries see [SECURITY.md](SECURITY.md).

## What the console is for

Three tasks, in order of frequency:

1. **Triage** — scan the feed and notice the event that matters (seconds).
2. **Investigate** — open that event's lineage and understand the chain.
3. **Respond** — block/unblock, trust/untrust, export, and know what happened
   afterwards.

Everything is designed around the lineage id, which is stable and printed on
every event. The console shows the active mode (learning/enforcing), feed
freshness and a `last event … ago` warning when telemetry is stale.

## Lineage model

A lineage is the process subtree that descends from a process. The hub keeps
`nodes`, `root_pid`, `first_seen`, `last_seen`, `threat_count`, `host`,
`blocked`, `trusted`.

| State | Shown as | What it means |
|---|---|---|
| monitoring | `monitoring` | seen, no threat, younger than 10 minutes |
| stable | `stable` | seen, no threat, older than 10 minutes |
| threat | `N threats` | at least one rule matched in this subtree |
| trusted | `trusted` | operator allowlisted it; alerts suppressed; reversible with Untrust |
| blocked | `blocked` | stopped; kernel refuses its execs; reversible with Unblock |

States are derived: blocked > trusted > threat > stable/monitoring. Stability
exists so a healthy box does not look suspicious just because it has lineages
open.

## Modes

- **Learning (default):** rules are evaluated and logged; nothing is killed or
  blocked. Operator blocks are recorded and take effect when enforce is enabled.
- **Enforcing:** KILL/BLOCK actions run; operator blocks are pushed to the agent.
  Switching to enforce asks for confirmation in the console.

When an enforcing agent switches back to learning, it clears the kernel blocked
map on the next directive poll (default 5 s) and keeps the userspace intent for
the next enforce period. A restarted agent starts in learn and does not restore
persisted blocks into the kernel until a verified enforce directive arrives.

The mode is persisted in SQLite `meta.mode`; `SENTINEL_DEFAULT_MODE` only sets
the default for a fresh database. The agent starts in learn until it receives a
verified hub directive.

## Operations

| Action | Where | Effect |
|---|---|---|
| Block | inspector, context menu, palette | intent to hub; in enforce, SIGKILL the lineage subtree and block future execs; persisted |
| Unblock | same (shown when blocked) | lift the block (and subtree) |
| Trust | same | suppress alerts for the lineage subtree (also clears a block) |
| Untrust | same (shown when trusted) | remove trust |
| Inspect | click a row / `Enter` | process tree, events, MITRE, facts |
| Export | `E`, footer or palette | JSON of the currently filtered events (refuses an empty view) |
| Clear view | footer or palette | clears the local browser view only; hub data is kept |
| Mode | header pill / palette | learn ⇄ enforce (enforce asks for confirmation) |
| Diagnostics | empty state, palette | why is the pipeline not delivering |
| Update | footer / palette | staged build + health gate + snapshot/rollback + swap |

Every admin action is written to the audit table with the operator and time.

## Playbooks

### Empty or frozen feed

The console diagnoses it: unit state, telemetry age, kernel BTF/tracefs/LSM,
agent key, DB writability. Follow the first failing check; copy the command.
Manually: `sudo journalctl -u sentinel-agent -n 80 --no-pager`.

Note: with no `bpf` in the LSM list, the LSM hooks are disabled, but the
tracepoint kill-switch still works. BTF and tracefs are required for the sensor.

### Agent restart loop

`Loader ready … programs=14` followed by `not all programs attached` means the
object loaded but tracepoints could not attach — almost always tracefs:

```bash
sudo mount -t tracefs tracefs /sys/kernel/tracing
sudo systemctl restart sentinel-agent
```

A restart counter climbing in `systemctl status` confirms it. The loader now
names the exact programs that failed.

### Sudden mass of alerts

1. Switch to **learn** (stops kills while you investigate).
2. Check the rule ids in the feed; one rule usually dominates.
3. If benign: trust the lineage (fast) or fix the rule pattern (better).
4. If real: block the root lineage that is actually offending, then export the
   evidence. Blocking a worker stops the worker subtree, not the parent service.

### Enforcement verification

```bash
sudo python3 tools/verify_enforcement.py
```

Runs the kill-switch test in both modes and restores your mode. Do it after
kernel upgrades, rule-pack changes, or updates.

### Updating and rollback

Updates stage into `/opt/sentinel.staging`, boot on `PORT+1`, must pass
`/health`, snapshot the current tree + systemd units, then swap and reload. A
failed cutover restores the snapshot and restarts the old release. The old
release keeps serving until the new one answers, so a failed update is a no-op.
Rollback = reinstall the previous tag with `git checkout <tag> && sudo ./install.sh`.

### Backup

Only two things matter:
- `/etc/sentinel/` (env file: keys + password)
- `/var/lib/sentinel/sentinel.db` (users, audit, lineages)

`sqlite3 /var/lib/sentinel/sentinel.db ".backup /backup/sentinel.db"` is safe
while the hub runs.

### Retention

The hub prunes in the background while telemetry is flowing (`SENTINEL_MAINTENANCE_INTERVAL`):

| Setting | Default | Meaning |
|---|---|---|
| `SENTINEL_LINEAGE_RETENTION_HOURS` | 24 | drop idle in-memory/Redis trees |
| `SENTINEL_LINEAGE_MEMORY_MAX` | 5000 | hard cap on retained trees (blocked/trusted kept) |
| `SENTINEL_EVENT_RETENTION_DAYS` | 14 | delete persisted events and audit rows |

After pruning, the WAL is checkpointed. Watch disk free on `/var/lib` and adjust
retention for your audit requirements.

## Metrics to watch

| Signal | Healthy | Act when |
|---|---|---|
| agent `Stats: exec=` | climbs with host activity | flat for hours on a busy host |
| `killed_processes` | only rises on real detections | rises without alerts (rule too broad) |
| telemetry age | < 5 min | > 5 min → diagnostics |
| restart counter | stable | climbing → loader/attach problem |
| disk free on `/var/lib` | > 200 MB | below → prune/rotate DB or lower retention |
| SSE client count | below `SENTINEL_STREAM_MAX_CLIENTS` | 503 on `/api/v1/stream` → raise cap/threads |

## CVE definitions

The global CVE intelligence (CISA KEV) is refreshed by
`sentinel-cve-update.timer` (`update_cve_definitions.py --if-due`, 12h window).
Check or refresh manually:

```bash
systemctl status sentinel-cve-update.timer
sudo -u sentinel python3 /opt/sentinel/tools/update_cve_definitions.py --status
sudo -u sentinel python3 /opt/sentinel/tools/update_cve_definitions.py --query "apache"
```

A failed download keeps the previous definitions and is logged in the journal.
Use `SENTINEL_CVE_FEED_URL` for a mirror, `SENTINEL_CVE_UPDATE_HOURS` to change
the freshness window. These definitions are advisory: they do not change or
enforce detection rules.

## Accounts, 2FA and session recovery

- Create/disable users, change roles, reset passwords or reset another user’s
  2FA from **Admin** in the dashboard (or the `/api/v1/users` API). The last
  enabled admin is protected from removal.
- If the only admin is locked out or lost their authenticator, run on the hub
  host:

```bash
sudo /opt/sentinel/.venv/bin/python /opt/sentinel/tools/admin_recovery.py --list
sudo /opt/sentinel/.venv/bin/python /opt/sentinel/tools/admin_recovery.py --user admin --reset-2fa
sudo /opt/sentinel/.venv/bin/python /opt/sentinel/tools/admin_recovery.py --user admin --reset-password
```

  `--reset-password` revokes that user’s sessions; `--reset-2fa` clears TOTP and
  recovery codes so a fresh setup can be enrolled. For the bootstrap admin,
  `sudo ./install.sh --reset-credentials` also resets the env password.
- Users can change their own password, enroll/disable TOTP and revoke other
  sessions from **Account**. TOTP setup shows the secret/URI and one-time
  recovery codes once; store them offline.

## Incident reports

- HIGH/CRITICAL detections and kill/block actions automatically create/update
  one incident per lineage within `SENTINEL_INCIDENT_WINDOW_HOURS` (24h).
- Reports are listed under **Reports** in the footer, viewable/downloadable as
  Markdown, and stored in `/var/lib/sentinel/reports/`.
- Retention: `SENTINEL_INCIDENT_RETENTION_DAYS` (default 90). `operator` and
  `admin` can generate/regenerate reports and change status; viewers can read.
- Each report is a snapshot; use **Regenerate** in the report view to rebuild
  from the current telemetry window after new evidence arrives.

## Scaling

Single-node is the default (in-memory + SQLite). Set `SENTINEL_REDIS_URL` to
share state across multiple gunicorn workers or a second hub; set
`SENTINEL_WORKERS` > 1 only with Redis. `SENTINEL_THREADS` controls gthread
workers (SSE holds a thread). Telemetry is capped in memory (10k) and persisted
to SQLite, which is pruned by the retention setting.
