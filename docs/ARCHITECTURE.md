# SENTINEL architecture

SENTINEL is a single-host, self-hosted Linux lineage EDR. It has two processes:

- **agent** (`agent/sentinel_lineage_agent.py`, root) runs the libbpf loader,
  receives kernel events, applies rules and owner directives, and can signal
  offending process subtrees.
- **hub** (`collector/sentinel_hub_lineage.py`, unprivileged) ingests telemetry,
  keeps lineage state, serves the web console and API, and distributes signed
  directives and the allowlist.

```
kernel (eBPF CO-RE) ──ringbuf JSON lines──▶ agent ──HTTP batch──▶ hub (SQLite) ──SSE/HTTP──▶ console
       ▲                                     │                       │
       └──── block/trust maps ◀── loader ◀────┴── signed commands ◀───┘
```

## Kernel layer (`ebpf/sentinel_lineage_core.bpf.c`)

Compiled CO-RE (`vmlinux.h`) and loaded by `ebpf/sentinel_loader.c`. The
`ebpf/sentinel_lineage.bpf.c` legacy source is kept for reference and is not
built by `make build-core`.

### Programs

| Program | Purpose |
|---|---|
| `sys_enter_execve`, `sys_enter_execveat` | stage a lineage entry for an exec (published only on success) |
| `sys_exit_execve`, `sys_exit_execveat` | commit the pending entry, emit `exec` event |
| `lsm/bprm_check_security` | deny an exec under a blocked lineage (defense in depth) |
| `lsm/task_kill` | protect the agent PID (`protected_pids` map) from other signals |
| `sys_enter_connect` | emit `conn` for non-localhost IPv4/IPv6 connects |
| `sys_enter_openat`, `sys_enter_openat2` | emit `file` only for sensitive-path opens |
| `tp_btf/sched_process_fork` | inherit the parent's lineage entry for a new process |
| `tracepoint/sched/sched_process_exit` | drop per-pid state when the last thread exits |
| `lsm/bpf`, `lsm/kernel_module_request`, `lsm/kernel_read_file` | kernel/BPF tamper alerts |

LSM programs are autoload-disabled when the kernel does not report `bpf` in
`/sys/kernel/security/lsm`; tracepoints still attach.

### Maps

| Map | Type | Key → value |
|---|---|---|
| `lineage_map` | LRU hash 65536 | pid → `lineage_entry_t` |
| `lineage_by_id` | LRU hash 65536 | lineage id → entry |
| `pending_exec` | LRU hash 8192 | pid → staged entry (until successful exec) |
| `blocked_lineages` | hash 4096 | lineage id → 1 |
| `trusted_binaries` | hash 4096 | FNV-style path hash → 1 |
| `protected_pids` | hash 64 | pid → 1 (agent kill protection) |
| `scratch` | percpu array 1 | per-CPU event scratch |
| `ringbuf_drops` | percpu array | drop counters per ring buffer |

Ring buffers: `exec_events` 1 MiB, `conn_events` 256 KiB, `file_events` 256 KiB,
`alert_events` 64 KiB. `sendmsg` counting and `data_volume` were removed; they
had no consumer and added per-syscall overhead.

### Lineage id

```
lineage_id = hash(parent_lineage_id || binary_path || uid || timestamp_ns)
```

(SplitMix64-style, seed `0x9e3779b97f4a7c15`.) A child inherits the parent's
entry at fork; on successful exec it gets its own id derived from the parent's.
`sys_enter_execve` stages the entry in `pending_exec` and `sys_exit_execve` /
`sys_exit_execveat` commit it only when the syscall succeeded.

### Sensitive file filter

`openat`/`openat2` read the user path once; only paths matching a bounded prefix
list (shadow/gshadow/sudoers/ssh host keys/`/root/.ssh/`/FIM write targets,
`/boot/`, `/home/*/.ssh/` via a bounded `/.ssh/` scan) are emitted. The old
`lsm/file_open` program and the per-open
`open_inflight` map were removed: they emitted every open (a severe flood on web
servers) and the LSM hook only had the basename. Relative paths are therefore
not resolved by the kernel filter; command-line rules still cover the common
cases. FIM rules (flags `RF_FILE_WRITE`) match writes in the agent against the
reported path.

### Blocking semantics

`handle_exec` checks the launcher's lineage id and sends `SIGKILL` if it is
blocked; the LSM `bprm_check_security` hook returns `-EPERM` as defense in
depth. The kernel no longer adds each newly derived child id to
`blocked_lineages`: descendants inherit the blocked lineage at fork, so
unblocking the userspace-known subtree is complete and the map stays bounded.

## Agent

- **Loader bridge**: starts `build/sentinel-loader <core.o>`, reads JSON lines
  (`exec`, `conn`, `file`, `alert`, `info`, `error`, `ack`), writes commands
  (`block`, `unblock`, `trust`, `untrust`, `protect`, `quit`).
- **Rule engine**: YAML rules with `pattern`/`binary_pattern`, flags
  (`REGEX|CMDLINE|BINARY|LINEAGE|UID_RANGE|NETWORK|FILE_WRITE`), `action`
  (`LOG/ALERT/KILL/BLOCK/QUARANTINE`) and `severity`. Invalid/dangerous regexes
  disable the rule rather than falling back to substring matching. Missing
  action defaults to `ALERT`. First matching rule wins.
- **Enforcement**: starts in **learn** (`SENTINEL_DEFAULT_MODE` only affects the
  hub; a fresh agent is always learn until a verified hub directive changes
  it). Learn mode forces `LOG` and never signals or blocks. Enforce mode applies
  the rule action. A `KILL` stops the offending process's lineage subtree and
  blocks that subtree; `QUARANTINE` currently uses the same block primitive.
- **Mode transitions**: entering enforce pushes every persisted blocked lineage
  into the kernel map; entering learn clears the kernel blocked map (userspace
  intent is kept for the next enforce period). `SENTINEL_DRY_RUN=1` additionally
  skips all kernel map writes (blocks, trusted paths, protected PID).
- **Trust propagation**: trust is resolved by walking the lineage ancestry, so a
  descendant discovered after the trust directive is still trusted. Unblock
  directives are one-shot: the agent POSTs `/api/v1/agent/ack` and the hub stops
  replaying them.
- **Trust**: the hub sends the complete trusted-lineage set and each allowlist.
  Trusted lineages produce logs, not alerts or kills; trusted binaries are
  exempt from identity (non-cmdline) rules only.
- **Safety rails**: `SENTINEL_DRY_RUN`, PID 1/agent/parent/`SENTINEL_PROTECTED_COMMS`
  protection, PID start-time verification before `os.kill` (PID reuse), and
  `protected_pids` for the agent's own PID. There is no arbitrary command
  execution channel from the hub: block/unblock/trust/mode are the whole surface.
- **Telemetry**: a queue + worker batches up to 200 events per HTTP POST (list
  JSON) to the hub; queue drops are counted and logged. Alerts are dispatched
  only after enforcement runs, so `killed` and `action` are truthful.
- **State**: blocked/trusted lineage ids are persisted to
  `/var/lib/sentinel/agent_state.json` (atomic replace); the process tree itself
  is rebuilt from events and swept periodically (max entries, exited grace).

## Hub

Flask app served by gunicorn (`tools/serve.py`, `gthread` workers). Single worker
by default; `SENTINEL_REDIS_URL` enables shared state and `SENTINEL_WORKERS > 1`.

- **State backends** (`collector/state.py`): `InMemoryState` (deque cap 10k
  events, per-process) and `RedisState` (indexed lineage set, polling wait for
  SSE). Mode default is `learn`; the persisted SQLite `meta.mode` is restored at
  boot (also under gunicorn), and `SENTINEL_DEFAULT_MODE` applies to a fresh DB.
- **Ingest**: `POST /api/v1/telemetry` accepts one event object or a JSON list
  (max 500); events are appended to state, lineage trees updated, SQLite rows
  inserted in one `executemany` transaction, and Telegram alerted only for real
  detection types (async, plain text).
- **Lineage trees**: nodes keyed by pid, `parent_lineage_id`, root pid,
  timestamps, threat count; block/trust flags; `root_pid` is discovered from
  `ppid` links. Trees are persisted to a JSON snapshot at a throttled interval
  (`SENTINEL_LINEAGE_SAVE_INTERVAL`) and mirrored to SQLite. Maintenance prunes
  stale in-memory trees (`SENTINEL_LINEAGE_RETENTION_HOURS`,
  `SENTINEL_LINEAGE_MEMORY_MAX`) and old events/audit rows
  (`SENTINEL_EVENT_RETENTION_DAYS`), then checkpoints the WAL.
- **Auth** (`collector/sentinel_auth.py`): scrypt passwords, HMAC session tokens
  with absolute + idle expiry and server-side revocation, CSRF derived from the
  stable session id (survives sliding refresh), per-IP and per-username
  exponential lockout, SQLite WAL, atomic Python process-local config caches
  with mtime invalidation, atomic config writes with structural validation.
- **Agent commands**: `GET /api/v1/agent/commands` (agent key) returns a signed
  directive (schema 1) with mode, operator block/unblock/trust commands and the
  full allowlist plus revision and server time; the agent rejects invalid
  signatures, unknown schema and replayed timestamps.
- **Console**: served from `collector/` by an explicit static allowlist;
  security headers (CSP, X-Frame-Options DENY, nosniff, Referrer-Policy,
  Permissions-Policy); SSE `/api/v1/stream` with keepalive, a bounded backlog
  and a concurrent-client semaphore; `get_telemetry_since` avoids rescanning on
  wakeups.
- **Diagnostics** (`collector/sentinel_diagnostics.py`): reads BTF/tracefs/LSM,
  units, key equality, DB writability and telemetry age; read-only.
- **CVE definitions** (`collector/sentinel_cve.py`): fetches and validates the
  CISA KEV JSON feed into a local atomic file
  (`/var/lib/sentinel/cve_definitions.json`), searchable via `/api/v1/cve`.
  `sentinel-cve-update.timer` runs `tools/update_cve_definitions.py --if-due`
  every 12 hours; a manual refresh is available from the API/CLI. The data is
  advisory metadata only and never mutates detection rules.
- **Accounts & RBAC** (`collector/sentinel_auth.py`): users have a role
  (`admin`/`operator`/`viewer`), disabled flag, TOTP secret/last-used step, and
  hashed one-time recovery codes. Passwords are scrypt; sessions are
  HMAC-signed and tracked in the `sessions` table so admins can list/revoke
  them. Every `/api/v1/` mutating session request requires a CSRF token;
  `_role_allowed()` enforces the role matrix server-side. Password changes and
  disable/delete revoke sessions; roles are re-read from SQLite each request.
- **Incident reports** (`collector/sentinel_incidents.py`): HIGH/CRITICAL
  detections and kill/block actions create/update one incident per lineage
  (24h window). Reports are deterministic Markdown snapshots (timeline, MITRE,
  indicators, process tree, recommended actions) stored in SQLite and under
  `/var/lib/sentinel/reports/`; generated from events on ingest and available
  through `/api/v1/incidents`.

## API summary

`/health` (public minimal; authenticated detail), `/metrics` (session/key),
`/api/v1/login`, `/login/totp`, `/logout`, `/csrf`, `/me`, `/me/sessions`,
`/me/password`, `/me/totp/*`, `/users*`, `/sessions*`, `/incidents*`,
`/stats` (session or agent key), `/telemetry`
(GET session/key, POST agent key), `/lineage`, `/lineage/<id>` +
`/block|/unblock|/trust|/untrust`, `/mode`, `/rules`, `/geo`, `/allowlist`,
`/diagnostics`, `/agent/commands`, `/agent/ack`, `/cve`, `/cve/update`,
`/stream`, `/system/update`.

## Scaling and limits

- Default: one gunicorn worker, in-memory state, SQLite for history.
- Redis (`SENTINEL_REDIS_URL`) shares telemetry, lineages, blocked/trusted sets,
  connected nodes and login throttling; raise `SENTINEL_WORKERS`.
- Rate limit: `SENTINEL_TELEMETRY_RATE` events/minute per agent key.
- SSE: `SENTINEL_STREAM_MAX_CLIENTS` (default 4) and gthread threads limit
  concurrent console streams.
- Disk: events/audit pruned after `SENTINEL_EVENT_RETENTION_DAYS`; run SQLite
  backups with `sqlite3 ... ".backup ..."`.

## Known limitations

- File events cover sensitive absolute paths only; no `lsm/file_open` fallback.
- No network payload/DNS inspection; connection events are triage data and geo
  policy only tags events.
- Rules are regex/binary heuristics; tune with learn mode and trust.
- eBPF LSM hooks are optional (kernel must boot with `lsm=...,bpf` and BTF).
- Redis lineage updates use a per-process lock, not a distributed transaction;
  single-writer or rare-update races are possible under multiple workers.
