# Security model

What SENTINEL trusts, what it does not, and how to run it without becoming the
incident. This is a single-node, self-hosted tool: you own the host, the keys
and the updates.

## Assets

| Asset | Where | Sensitivity |
|---|---|---|
| Agent key | `/etc/sentinel/sentinel.env` | can submit telemetry; cannot change policy |
| Admin password | same file (plaintext) + scrypt hash in SQLite | full console access |
| Session/CSRF secret | same file | can forge sessions/CSRF if leaked |
| Allowlist signing key | same file | can sign trusted-binary lists and agent directives |
| Telemetry / lineage DB | `/var/lib/sentinel/sentinel.db` | process trees, commands, hosts |
| Root updater | `sentinel-update.service` + sudoers rule | runs git as root |

The env file is `root:sentinel` mode `600` (systemd reads it as root). The state
directory is `sentinel:sentinel` mode `750`. `/etc/sentinel` is sticky and only
`rules.yaml`/`geo_rules.json` are owned by the hub user; `sentinel.env` and
`trusted_binaries.json` stay root-owned, so a compromised hub can edit policy
files but cannot replace the secrets or the trust list.

Back up `/etc/sentinel/` and `/var/lib/sentinel/sentinel.db`; losing the env file
loses the plaintext password (the DB hash still works).

## Trust boundaries

1. **Kernel → agent.** The agent runs as **root** with `CAP_BPF`,
   `CAP_PERFMON`, `CAP_SYS_ADMIN`, `NoNewPrivileges=no` because eBPF LSM hooks
   require it. This is a deliberate, documented trade: the sensor is as
   privileged as the thing it protects. Harden the host (secure boot, lockdown,
   signed kernel) around it.
2. **Agent → hub.** `X-Sentinel-Key` over HTTP. On localhost this is fine. For
   any other network path, wrap the hub in TLS — the key is a bearer credential
   and telemetry contains command lines.
3. **Browser → hub.** HMAC-signed session cookie (`HttpOnly`, `SameSite=Strict`,
   `Secure` when TLS), absolute (12 h) + idle (45 min) expiry, sliding refresh
   that keeps the original absolute cap, server-side revocation on logout, CSRF
   on every admin write (token derived from the stable session id, so a sliding
   refresh does not break an open page). Passwords are scrypt (N=2^15, r=8, p=1)
   with per-hash parameters and rehash-on-login; login has exponential lockout per
   IP and username and a constant-cost unknown-user path.
4. **Updater.** `sentinel-update.service` runs as root and fetches a git ref.
   That is the highest-value target in the system: treat the update ref as
   production code. With `SENTINEL_UPDATE_VERIFY=1`, the updater runs
   `git verify-tag`/`git verify-commit` on the resolved commit (including
   fetching a tag ref when the ref names one) and aborts before building on a
   missing/invalid signature. Cutover snapshots the previous tree and units and
   rolls back on failure.

## Fail-safe defaults

- **Learn mode is the default** for a fresh database and until the hub sends a
  verified directive selecting enforce. In learn mode every action is downgraded
  to logging. Mode transitions reconcile the kernel blocked map: learn clears it
  (persisted intent kept for a later enforce), enforce re-applies it. A restarted
  agent starts in learn and never restores persisted kernel blocks until a
  verified enforce directive arrives. `SENTINEL_DRY_RUN=1` skips all kernel map
  writes as well as signals.
- Blocked lineages are enforced at exec in the kernel; operator unblock lifts
  the userspace-known subtree and is always available. Block state persists.
- Kernel `KILL` scope is the offending process's lineage **subtree**, not its
  ancestors — a compromised web worker does not take down the server master.
- PID 1, the agent PID, its parent and `SENTINEL_PROTECTED_COMMS` are never
  killed; PID reuse is guarded by comparing `/proc/<pid>/stat` start time.
- Only the agent PID is shielded by the `protected_pids` kernel map. Trusting
  common binaries (bash, python3, …) must not make their processes unkillable by
  an administrator.
- FIM rules are ALERT-only; editing `/etc/passwd`/`/etc/shadow` by `useradd` or
  `chpasswd` is not a killable event.

## TLS in front of the hub

The hub binds `127.0.0.1` and speaks plain HTTP. Put a reverse proxy in front and
keep `SENTINEL_BIND=127.0.0.1` (never `0.0.0.0` on an untrusted network).

```nginx
server {
    listen 443 ssl;
    server_name sentinel.example.internal;
    ssl_certificate     /etc/ssl/sentinel.crt;
    ssl_certificate_key /etc/ssl/sentinel.key;

    location / {
        proxy_pass http://127.0.0.1:5000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;          # keep SSE live
        proxy_read_timeout 1h;
    }
}
```

Behind a proxy, set `SENTINEL_TRUST_PROXY=1` and
`SENTINEL_SESSION_COOKIE_SECURE=1`. Do **not** set `SENTINEL_TRUST_PROXY` when the hub is
directly exposed: a client could then spoof its address.

## Self-update trust

By default the updater fetches `SENTINEL_UPDATE_REF` (the checked-out branch or
exact tag at install time). That means push access to the branch equals root on
every sibling install.

Recommended production posture:

1. Pin the ref to a release tag:
   `SENTINEL_UPDATE_REF=v1.0.0-alpha`
2. Enable verification: `SENTINEL_UPDATE_VERIFY=1` — the updater verifies the
   resolved commit/tag before building anything.
3. Keep the signing key off the host; use the same key the tag was signed with
   (`git tag -v` locally before pushing).
4. If you cannot sign tags yet, remove `/etc/sudoers.d/sentinel-update` so only a
   human with root can update.

## Login hardening

- Change the generated password after install; use a password manager.
- Lockout is exponential per IP and username (30 s at the fifth failure, doubling
  to 15 min). Ensure the hub hears the real client IP behind a proxy
  (`SENTINEL_TRUST_PROXY=1`).
- Sessions expire absolutely (12 h), on idle (45 min) and are revoked on logout.
  Rotate `SENTINEL_SESSION_SECRET` to invalidate every session.

## What the agent can and cannot do

- Can: read kernel events, send telemetry, receive block/unblock/trust/mode
  directives and the signed allowlist, SIGKILL a pid (verified by `start_time` to
  avoid PID-reuse kills), block a lineage subtree in the kernel, and shield its
  own PID via the `protected_pids` LSM hook.
- Cannot: read files, exfiltrate data, execute arbitrary commands from the hub —
  the command surface is a fixed verb list with fixed effects.
- Safety rails: PID 1 and the agent itself are never killed; a missing recorded
  start time means no kill; learn mode downgrades every action to logging;
  `SENTINEL_DRY_RUN=1` prevents all signals and map changes.

## Hub hardening

- Console responses carry CSP (`default-src 'self'`, inline scripts/styles
  allowed), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Permissions-Policy`.
- Admin writes require a session and CSRF; the agent key cannot change policy.
  Rule/geo documents are validated structurally and written atomically.
- Telemetry ingest is batched (max 500 events/request) and rate-limited
  (`SENTINEL_TELEMETRY_RATE` events/minute); request body cap is 1 MiB.
- SSE streams are capped per process (`SENTINEL_STREAM_MAX_CLIENTS`).
- SQLite uses WAL + busy timeout; connections are closed on every path; events
  and audit rows are pruned by retention.
- CVE definitions are fetched from a configured HTTPS feed with size/time limits,
  validated and written atomically; old definitions survive a failed update.
  Feed content is treated as untrusted data and never generates or modifies
  detection rules.
- Roles are enforced on every request: viewer is read-only, operator can
  block/trust lineages and work incidents, admin controls users, policy, updates
  and session revocation. The last enabled admin cannot be demoted, disabled or
  deleted.
- Optional TOTP 2FA uses RFC 6238 (SHA1/30s) with a persisted last-used step to
  reject replays. Recovery codes are random, stored only as SHA-256 tokens and
  consumed on use. The password step creates no session; a short-lived signed
  MFA challenge is required before the second-factor endpoint.
- Sessions are tracked server-side and revoked on logout, password change,
  disable/delete, or explicit admin action. Password changes also invalidate
  older tokens by issue time.
- Incident reports contain telemetry and command lines; files are mode 0640
  under `/var/lib/sentinel/reports` (sentinel-owned). Report API endpoints
  require a session; generation/status changes require operator/admin.

## Reporting

This is an alpha project. If you find a vulnerability, open a private security
advisory on the GitHub repository rather than a public issue. Include the commit,
kernel version and a reproduction. There is no bug bounty.
