# SENTINEL

**Self-hosted eBPF endpoint detection and response for Linux servers.** It watches
process executions, outbound connections and sensitive file access, follows each
one back through its process lineage, and can stop an offending subtree when a
rule fires.

No cloud account. No agent binary to trust. One install, one host, one console.

```
status: alpha · platform: Linux (x86_64/arm64) · license: see LICENSE
```

---

## What it does, in one screen

| It watches | It shows | You can |
|---|---|---|
| process executions and their ancestry | a live event feed with a lineage id on every event | stay in **learn** mode, or opt into **enforce** |
| outbound connections (excluding localhost) | the process tree behind any alert | block or trust a lineage subtree from the console |
| sensitive file access (`/etc/shadow`, SSH keys, FIM paths) | MITRE technique, rule, pid, argv on demand | unblock/untrust, export evidence, audit actions |
| loader/kernel tampering | whether the sensor is healthy (and why not) | update in place without downtime |

The console is designed for **triage**: scan the feed, spot the one event that
matters, open it, act. It is not a dashboard of gauges.

**Server-safe defaults.** SENTINEL starts in **learn** mode: rules are evaluated
and logged, but nothing is killed or blocked until an operator switches to
enforce. Even in enforce, `KILL` matches stop the offending process's lineage
subtree — not the web server master that launched it. The agent and PID 1 are
protected, and a block can always be lifted with Unblock.

```mermaid
flowchart LR
    K[kernel events<br/>exec · connect · open] -->|eBPF + CO-RE| A[agent]
    A -->|lineage + rule match| H[hub]
    H -->|SQLite| D[(state)]
    H -->|SSE| U[console]
    U -->|block / unblock / trust / mode| H
    H -->|signed commands| A
    A -->|SIGKILL subtree| K
```

## Quick start

```bash
git clone https://github.com/SWITCHER-X/sentinel.git
cd sentinel
sudo ./install.sh
```

The installer checks the host, builds the CO-RE object and libbpf loader,
installs `/opt/sentinel`, `/etc/sentinel` and `/var/lib/sentinel`, starts and
enables the hub and agent services, generates the secrets **once**, and verifies
the stack.

```bash
# when it is done
xdg-open http://127.0.0.1:5000     # log in as admin
```

> Requires Linux with BTF (`/sys/kernel/btf/vmlinux`, any mainline/distro kernel
> since 5.4) and a mounted tracefs. The installer checks both and mounts tracefs
> when it is missing. BPF LSM is optional; without it the tracepoint kill-switch
> still works, but the LSM defense-in-depth hooks do not attach.

---

## A 60-second tour

1. **Feed.** Each row is one event: time · severity · process · summary · host.
   Click a row to select it; press `I` for the investigation view (rule, pid,
   lineage, graph). The feed header shows the current columns.
2. **Lineages.** Every event belongs to a lineage (one process subtree). The rail
   lists them with a state: `stable`, `monitoring`, `N threats`, `trusted`,
   `blocked`. Right-click one for operations.
3. **Inspector.** Open a lineage to see its process tree, its events, the MITRE
   techniques involved, and the actions you can take.
4. **Learn / enforce.** The header pill shows the active mode. In *learn* mode
   everything is logged and nothing is killed; switch to *enforce* only when you
   trust the rules and learn-mode results. Switching to enforce asks for
   confirmation.
5. **Troubleshooter.** If the feed is empty, the console diagnoses the ingest
   path itself (agent unit, telemetry age, BTF, tracefs, LSM, key, DB) and gives
   you the fix. No `journalctl` archaeology required.

<details>
<summary><b>Keyboard shortcuts</b></summary>

| Keys | Action |
|---|---|
| `Ctrl+K` | command palette (search lineages, hosts, actions) |
| `J` / `K` | next / previous event |
| `Enter` | open the selected lineage in the inspector |
| `I` | toggle normal ⇄ investigation view |
| `G` | focus the graph (investigation view) |
| `R` | refresh all data |
| `E` | export visible events as JSON |
| `Ctrl+B` | collapse the lineage rail |
| `Ctrl+T` | light / dark theme |
| `Esc` | close palette / inspector / menu / mobile rail |

</details>

## Lineages, states and operations

A **lineage** is the ancestry of a process: the parent chain, every child it
spawns, and everything that happens under it. SENTINEL keys detections on the
lineage, not just the pid, so enforcement stops the offending subtree — including
children spawned after the decision.

| State | Meaning |
|---|---|
| `monitoring` | seen, no threat, younger than the stability window |
| `stable` | seen, no threat, older than the stability window (10 min) |
| `N threats` | at least one rule matched inside this subtree |
| `trusted` | operator allowlisted it; alerts are suppressed, nothing is killed |
| `blocked` | operator (or a rule in enforce mode) stopped it; the kernel keeps refusing its execs |

Operations on a lineage, from the inspector, context menu or command palette:

- **Block** — record the intent in the hub, push it to the agent, and in
  **enforce** mode SIGKILL the subtree and block future execs. In learn mode the
  block is recorded and takes effect when enforce mode is enabled. Blocked
  lineages stay blocked across restarts.
- **Unblock** — lift an operator block (and its subtree). Always available.
- **Trust** — suppress alerts for this lineage subtree; it also clears an
  existing block. **Untrust** removes the trust.
- **Focus / open** — inspect without changing state.
- **Export** — JSON evidence of everything currently filtered.

All admin actions are audited (`audit` table) with the operator and time.

<details>
<summary><b>Why a subtree and not just a pid?</b></summary>

A single suspicious pid is easy to miss and easy to fake. The lineage ties the
event to the process subtree that started it, so a rule match can be answered by
stopping that subtree without taking down the parent service. An operator can
also see *why* something ran. Blocking is reversible, and the agent protects
PID 1, its own PID and configured comms.
</details>

## Install

<details>
<summary><b>What the installer does</b></summary>

1. Checks the host (Python ≥3.10, disk, port, kernel features) and prints progress.
2. Builds the CO-RE object and libbpf loader (clang/lld, libbpf headers).
3. Installs `/opt/sentinel`, config in `/etc/sentinel`, state in `/var/lib/sentinel`.
4. Creates and starts `sentinel-hub` and `sentinel-agent`, enabled at boot, and
   verifies both are up.
5. Generates secrets and the admin password (printed once, mode `600`).
6. Runs install checks including the dashboard, API and update path.
7. Installs the `sentinelctl` administration command.

Re-running is safe: it preserves credentials, config and data.
</details>

<details>
<summary><b>Install without systemd / from source</b></summary>

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

export SENTINEL_DB_PATH=/var/lib/sentinel/sentinel.db
export SENTINEL_AGENT_KEY=... SENTINEL_SESSION_SECRET=... SENTINEL_ALLOWLIST_KEY=...
export SENTINEL_ADMIN_PASSWORD=... SENTINEL_CONFIG=./config/rules.yaml
python3 collector/sentinel_hub_lineage.py        # hub (dev server)
sudo python3 agent/sentinel_lineage_agent.py     # agent (needs root + tracefs)
```

The hub binds `127.0.0.1:5000` by default. Uninstall with
`sudo ./uninstall.sh` (`--purge` also removes config, state and the service user).
</details>

## Detection

<details>
<summary><b>Rules, learn/enforce, allowlist</b></summary>

Rules live in `config/rules.yaml` (69 built-in rules; 10 KILL, 59 ALERT). Each has
`id`, `name`, `pattern` and/or `binary_pattern` (binary-only rules omit
`pattern`), `action`, `severity`, `mitre`, `tags`, `flags`.

- `KILL` rules stop the offending subtree; `ALERT` rules only record. `BLOCK` and
  `QUARANTINE` exist in the engine but the shipped pack uses only KILL/ALERT.
- **Learn mode** downgrades every action to logging (tagged `learn-mode`).
- Switching an enforcing agent back to learn clears the kernel block map
  immediately on its next directive poll (5 s default); the persisted block
  intent remains and is re-applied only when enforce is enabled again.
- **Allowlist**: signed list distributed to agents; trusted binaries are exempt
  from identity (binary-name) rules only — command-line behaviour rules still
  apply (attackers abuse trusted tools too).
- **Trusted lineages** suppress alerts entirely for that subtree (reversible
  with Untrust).
- FIM rules (16001–16008) trigger on writes to sensitive paths and are
  ALERT-only; `/etc/shadow` modification no longer kills a legitimate
  `passwd`/`chpasswd` process.
- The default geo `BLOCK` list is empty. Geo policy is a tagging/alerting aid,
  not an enforced network block.
- Add a rule, validate it with `python3 tools/validate_rules.py config/rules.yaml`,
  then restart the agent. The hub rejects invalid rule documents without writing.

Detection is only half the loop: the console tells you which rule fired, on
which lineage, with which arguments, so the rule can be tuned instead of
silenced.
</details>

<details>
<summary><b>What SENTINEL does not do</b></summary>

- No Windows/macOS agent, no network-wide correlation, no managed cloud.
- No kernel-module signature scanning; it observes behavior, not files at rest.
- No network payload/DNS inspection: network rules are not shipped; the wire
  events (connect + geo tagging) are for triage.
- Sensitive-file monitoring is an absolute-path prefix filter on `openat`/
  `openat2`; relative paths and files renamed after open can be missed.
- Rules are heuristic; tune them for your host with learn mode, trust and the
  rule pack.
- The agent runs as root with `CAP_SYS_ADMIN`/`CAP_BPF` because eBPF requires
  it; see [docs/SECURITY.md](docs/SECURITY.md).
</details>

## Global CVE definitions (CISA KEV)

SENTINEL keeps a local, searchable copy of the global **CISA Known Exploited
Vulnerabilities (KEV)** catalog so operators can see which exploited CVEs are
known while triaging an alert. `sentinel-cve-update.timer` refreshes it every
12 hours (with a randomized delay); the first run happens ~3 minutes after boot.

```bash
# CLI (manual or timer)
python3 tools/update_cve_definitions.py --if-due
python3 tools/update_cve_definitions.py --query "citrix"
python3 tools/update_cve_definitions.py --status
```

The dashboard palette has **Update CVE definitions (CISA KEV)** and the footer
shows the local definition count. API:

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/cve?q=&limit=&offset=` | search local CVE definitions (session/agent) |
| POST | `/api/v1/cve/update` | force a validated refresh (session + CSRF) |

The update is fail-safe: the feed is size-capped, validated, normalized and
written atomically; a failed fetch leaves the previous definitions untouched.
CVE data is **advisory metadata only** — detection rules are never auto-generated
from an external feed, because that would create false positives. Configure with
`SENTINEL_CVE_FEED_URL`, `SENTINEL_CVE_DEFINITIONS`, `SENTINEL_CVE_UPDATE_HOURS`
and `SENTINEL_CVE_TIMEOUT`.

## Accounts, roles and two-factor login

Authentication is local to the hub and managed from the dashboard:

- **Roles**: `admin` (everything), `operator` (triage, block/trust, incident
  reports), `viewer` (read-only). The last enabled admin cannot be removed.
- **Sign-in**: username + password (scrypt), then a second step when TOTP 2FA is
  enabled. Both authenticator codes and one-time recovery codes are accepted.
  The login page keeps the password step separate and supports show/hide.
- **Admin control**: the **Admin** button (or `Ctrl+K` → “Manage users & roles”)
  lets an admin create/disable/delete users, change roles, reset passwords and
  2FA, and list/revoke active sessions across accounts.
- **Self service**: every signed-in user can change their password, set up or
  disable 2FA, view recovery codes once, and revoke their own other sessions.
- **Recovery**: an admin can reset another user’s password or 2FA. If the only
  admin is locked out, run `sudo ./install.sh --reset-credentials` (resets the
  env password and revokes sessions) or
  `sudo python3 /opt/sentinel/tools/admin_recovery.py --user admin --reset-2fa`
  (also supports `--reset-password`, `--set-role`, `--disable/--enable`).

CLI tools that log in as an admin (`sentinelctl`, `verify_enforcement.py`) use
`SENTINEL_TOTP` (a 6-digit code or a recovery code) when 2FA is enabled; if
unset they prompt on an interactive terminal.

Account changes are written to the audit log; password changes revoke all
existing sessions. Roles and disabled flags are checked on every request, so
changes take effect immediately.

## Automated incident reports

HIGH/CRITICAL detections and kill/block actions automatically create or update
one incident per lineage (24h window by default). Each report is a Markdown
snapshot with the timeline, MITRE techniques, indicators, process tree and
recommended actions. Reports are stored in `/var/lib/sentinel/reports/` and are
available from the **Reports** footer button:

- list, view, download or regenerate reports;
- mark an incident `open` / `acknowledged` / `closed`;
- generate a manual report for any lineage (`operator` or `admin`).

Reports are regenerated from current telemetry when you press **Regenerate**;
automatic updates are throttled per incident by the ingest path. Retention is
90 days by default (`SENTINEL_INCIDENT_RETENTION_DAYS`).

## Troubleshooting

<details>
<summary><b>The feed is empty</b></summary>

Open the console: the empty state runs a diagnosis and shows the failing check
with a copyable fix. It covers:

| Check | Typical fix |
|---|---|
| agent unit missing/inactive | `sudo systemctl start sentinel-agent` |
| no telemetry ever | compare hub/agent key, then `journalctl -u sentinel-agent -n 80` |
| telemetry stopped | look at the last agent lines (crash loop, key, network) |
| missing BTF | boot a kernel with `CONFIG_DEBUG_INFO_BTF=y` |
| **tracefs not mounted** | `sudo mount -t tracefs tracefs /sys/kernel/tracing` |
| BPF LSM not active | boot with `lsm=...,bpf` (LSM hooks disabled; tracepoint kill-switch still works) |
| state DB not writable | `sudo chown -R sentinel:sentinel /var/lib/sentinel` |

The same diagnosis is available from the palette (*Run troubleshooting
diagnostics*) and as `GET /api/v1/diagnostics`.
</details>

<details>
<summary><b>Prove enforcement actually works</b></summary>

```bash
sudo python3 tools/verify_enforcement.py
```

It switches to enforce, runs a process matching a KILL rule, asserts it dies by
**SIGKILL**, asserts the hub recorded the kill, then confirms the same process
**survives in learn mode**. The original mode is restored.
</details>

<details>
<summary><b>Update in place</b></summary>

From the console: the **Update** footer button or `Ctrl+K` → *Install updates
from git*. The updater fetches, builds into a staging copy, boots it on a spare
port, gates on `/health`, snapshots the previous release, then swaps and reloads
gunicorn. A failed cutover rolls back to the previous release. The old version
keeps serving until the new one answers.

```bash
cat /var/lib/sentinel/update.json        # state + step
sudo journalctl -u sentinel-update -f    # live log
```

Manual: `git pull && sudo ./install.sh`. The updater ref is
`SENTINEL_UPDATE_REF`; pin it to a signed tag in production and set
`SENTINEL_UPDATE_VERIFY=1` (see [docs/SECURITY.md](docs/SECURITY.md)).
</details>

## Security model

<details>
<summary><b>Details</b></summary>

- Agent authenticates with `X-Sentinel-Key` (constant-time compare); the key
  alone cannot change policy.
- Browser sessions are HMAC-signed (absolute + idle expiry, sliding refresh that
  preserves the absolute cap), tracked server-side, revoked on logout, password
  change, disable/delete or admin action; all writes need a CSRF token that stays
  valid across a sliding refresh.
- RBAC is enforced server-side on every request: viewer (read-only), operator
  (triage/block/incidents) and admin (users, policy, updates). Admin roles are
  re-read from the database, so role changes take effect immediately.
- Passwords: scrypt (N=2^15, r=8, p=1) with parameters stored per hash and an
  upgrade path for legacy hashes.
- Two-factor authentication: RFC 6238 TOTP (SHA1, 30s) with replay protection via
  a persisted last-used step, plus one-time hashed recovery codes. The password
  step issues a short-lived signed MFA challenge; no session exists until the
  second factor succeeds.
- Login: exponential lockout per IP and username, constant-cost unknown-user path.
- TLS: the hub speaks HTTP and binds localhost by default. Put it behind a
  reverse proxy with TLS before exposing it to a network; see
  [docs/SECURITY.md](docs/SECURITY.md). The console sends CSP, frame, nosniff and
  referrer security headers.
- Agent kernel protection: a dedicated `protected_pids` map shields the agent
  process from signals (PID 1/systemd may still stop the service). Trusting a
  common binary (bash, python3) does **not** make its processes unkillable.
- The self-updater runs as root and fetches git. Pin to a release tag and verify
  tags/commits with `SENTINEL_UPDATE_VERIFY=1` before enabling it in production.
- Telemetry ingest is batched and rate-limited; persisted events and in-memory
  trees are pruned by retention settings.
</details>

## Configuration

<details>
<summary><b>Environment variables</b></summary>

`/etc/sentinel/sentinel.env` (root, mode 600). New installs get safe defaults.

| Variable | Purpose |
|---|---|
| `SENTINEL_PORT` | hub port (default 5000) |
| `SENTINEL_BIND` | bind address (default 127.0.0.1) |
| `SENTINEL_DEFAULT_MODE` | initial mode for a fresh DB: `learn` (default) or `enforce` |
| `SENTINEL_DB_PATH` | SQLite state (default `/var/lib/sentinel/sentinel.db`) |
| `SENTINEL_CONFIG` | rules file |
| `SENTINEL_COLLECTOR_URL` | agent → hub telemetry URL |
| `SENTINEL_AGENT_KEY` | shared agent key |
| `SENTINEL_SESSION_SECRET` | session/CSRF signing key |
| `SENTINEL_ALLOWLIST_KEY` | signed allowlist key |
| `SENTINEL_ADMIN_USER` / `SENTINEL_ADMIN_PASSWORD` | dashboard credentials |
| `SENTINEL_UPDATE_REF` | git ref the updater tracks (pin to a tag) |
| `SENTINEL_UPDATE_REPO` | git remote for updates |
| `SENTINEL_UPDATE_PORT` | spare port used to verify staged builds |
| `SENTINEL_UPDATE_VERIFY` | `1` = require a valid git tag/commit signature before the staged build runs |
| `SENTINEL_TRUST_PROXY` | set `1` behind a reverse proxy so lockout keys on `X-Forwarded-For` |
| `SENTINEL_SESSION_COOKIE_SECURE` | `1` when served over HTTPS |
| `SENTINEL_WORKERS` | gunicorn workers (keep 1 unless `SENTINEL_REDIS_URL` is set) |
| `SENTINEL_THREADS` | gunicorn threads (default 8) |
| `SENTINEL_REDIS_URL` | shared state across workers / hosts |
| `SENTINEL_TELEMETRY_RATE` | max telemetry events per minute (default 60000) |
| `SENTINEL_STREAM_BACKLOG` | max SSE replay per client (default 1000) |
| `SENTINEL_STREAM_KEEPALIVE` | SSE keepalive seconds (default 15) |
| `SENTINEL_STREAM_MAX_CLIENTS` | concurrent SSE clients per process (default 4) |
| `SENTINEL_LINEAGE_SAVE_INTERVAL` | seconds between lineage snapshot saves (default 5) |
| `SENTINEL_LINEAGE_RETENTION_HOURS` | drop idle in-memory trees after N hours (default 24) |
| `SENTINEL_LINEAGE_MEMORY_MAX` | max in-memory lineage trees (default 5000) |
| `SENTINEL_EVENT_RETENTION_DAYS` | delete persisted events/audit older than N days (default 14) |
| `SENTINEL_INCIDENT_WINDOW_HOURS` | group detections into one incident per lineage within N hours (default 24) |
| `SENTINEL_INCIDENT_RETENTION_DAYS` | delete incident reports older than N days (default 90) |
| `SENTINEL_REPORTS_DIR` | incident Markdown directory (default `/var/lib/sentinel/reports`) |
| `SENTINEL_MAINTENANCE_INTERVAL` | seconds between prune/checkpoint runs (default 300) |
| `SENTINEL_NODE_ID` | host label shown in the console (defaults to hostname) |
| `SENTINEL_SYNC_INTERVAL` | agent poll interval for hub directives/mode changes, seconds (default 5) |
| `SENTINEL_CVE_FEED_URL` | CVE definitions feed (default CISA KEV JSON) |
| `SENTINEL_CVE_DEFINITIONS` | local definitions file (default `/var/lib/sentinel/cve_definitions.json`) |
| `SENTINEL_CVE_UPDATE_HOURS` | refresh window in hours (default 12) |
| `SENTINEL_CVE_TIMEOUT` | CVE feed fetch timeout seconds (default 20) |
| `SENTINEL_DRY_RUN` | agent logs what it would kill/block, never signals or touches maps |
| `SENTINEL_PROTECTED_COMMS` | comma-separated comms never killed (PID 1, agent, parent always protected) |
</details>

## API

<details>
<summary><b>Endpoints</b></summary>

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/login` | password step; session cookie + CSRF, or a short-lived MFA challenge |
| POST | `/api/v1/login/totp` | verify TOTP or recovery code and complete login |
| POST | `/api/v1/logout` | revoke session |
| GET | `/api/v1/me` | signed-in user + session identity |
| GET/POST | `/api/v1/me/sessions` `/api/v1/me/sessions/<jti>/revoke` | list/revoke own sessions |
| POST | `/api/v1/me/password` | change own password (revokes other sessions) |
| POST | `/api/v1/me/totp/setup` `/enable` `/disable` | set up / enable / disable 2FA |
| GET/POST | `/api/v1/users` `/api/v1/users/<username>/…` | admin user, role, password, 2FA and session control |
| GET/POST | `/api/v1/sessions` `/api/v1/sessions/<jti>/revoke` | admin active-session view |
| GET/POST | `/api/v1/incidents` `/api/v1/incidents/<id>` `/status` `/regenerate` `/download` | automated incident reports |
| GET | `/api/v1/stats` | aggregate counters (open read-only monitoring) |
| GET | `/api/v1/lineage` | lineage trees |
| GET | `/api/v1/telemetry` | recent events |
| POST | `/api/v1/telemetry` | agent ingest (`X-Sentinel-Key`); one object or a JSON list (max 500) |
| GET | `/api/v1/diagnostics` | ingest-path diagnosis (session) |
| POST | `/api/v1/lineage/<id>/block` | block lineage subtree (session + CSRF) |
| POST | `/api/v1/lineage/<id>/unblock` | lift a block (reversible) |
| POST | `/api/v1/lineage/<id>/trust` | trust lineage subtree (also clears a block) |
| POST | `/api/v1/lineage/<id>/untrust` | remove trust |
| GET/POST | `/api/v1/mode` | learn/enforce mode (POST needs session + CSRF) |
| GET/POST | `/api/v1/system/update` | update status / start staged update |
| GET | `/api/v1/stream` | SSE live feed (session) |
| POST | `/api/v1/agent/ack` | agent acknowledges one-shot unblock commands (agent key) |
| GET/POST | `/api/v1/cve` `/api/v1/cve/update` | search / refresh CVE definitions |
| GET | `/health` | liveness for the staged cutover |
| GET | `/metrics` | Prometheus metrics (session or agent key) |
</details>

## Development

```bash
python3 -m pytest tests -q                    # full test suite
python3 tools/validate_rules.py config/rules.yaml --strict
node --check collector/dashboard.js
bash -n install.sh
make build-core build-loader                  # eBPF object + loader
make kernel-test                              # root + BTF + tracefs
```

Design decisions for the console live in [DESIGN.md](DESIGN.md); product context
in [PRODUCT.md](PRODUCT.md); architecture, operations and security notes in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/OPERATIONS.md](docs/OPERATIONS.md) and
[docs/SECURITY.md](docs/SECURITY.md).

## Status

Alpha, and honest about it: enforcement depends on your kernel's BTF/tracefs
(and LSM for the defense-in-depth hooks), rules need tuning per host, and the
updater's trust model assumes you pin a signed release tag. The pieces that make
it usable — learn-by-default, trust/untrust, diagnostics, staged updates,
graceful rollback, a calm console — are there so alpha is not another word for
"sharp edges everywhere".

## License

See [LICENSE](LICENSE).
