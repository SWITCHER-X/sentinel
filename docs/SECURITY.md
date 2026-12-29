<div align="center">

# Security model

**What SENTINEL trusts, what it doesn't, and how to run it without becoming the incident.**

[README](../README.md) · [Operations](OPERATIONS.md) · [Report a vulnerability](#reporting)

</div>

---

> [!WARNING]
> SENTINEL is a **root-level security sensor**. It runs as root, loads eBPF into
> your kernel, and kills processes by design. Run it on hosts you own, with the
> same care you'd give any root daemon.

## Quick secure start

1. **Install with defaults** — `sudo ./install.sh` binds the hub to `127.0.0.1` only, starts in **learn** mode (logs, never kills), and prints the admin password once.
2. **Log in**, then immediately **change the generated password** from the Account panel. The password lives in `/etc/sentinel/sentinel.env` (mode `600`) only until you change it.
3. **Terminate TLS** in front of the hub — see [TLS in front of the hub](#tls-in-front-of-the-hub) — and set `SENTINEL_TRUST_PROXY=1`.
4. **Pin updates to a signed tag** — `SENTINEL_UPDATE_REF` and `SENTINEL_UPDATE_VERIFY=1` (default). Never run unverified branch installs in production.
5. **Prove enforcement** — `sudo python3 tools/verify_enforcement.py` confirms the sensor kills in enforce mode and survives in learn mode before you trust it on a live host.

## Trust boundaries

```mermaid
flowchart TB
    subgraph host["monitored host"]
        K["kernel<br/>eBPF + LSM"]
        A["agent<br/>root"]
        H["hub<br/>user sentinel"]
        DB[("SQLite<br/>/var/lib/sentinel")]
    end
    B["browser"] -->|"HTTPS via proxy<br/>session + CSRF"| H
    H -->|"X-Sentinel-Key<br/>commands"| A
    A -->|"events"| H
    H --> DB
    K -->|"exec · connect · open"| A
    A -->|"SIGKILL"| K
    U["updater<br/>systemd, root"] -->|"git fetch + verify"| H

    classDef root fill:#b23b3222,stroke:#b23b32,color:#e7edf3
    class A,U root
```

## Assets

| Asset | Where | Sensitivity |
| :--- | :--- | :--- |
| Agent key | `/etc/sentinel/sentinel.env` | submit telemetry; cannot change policy |
| Admin password | scrypt hash in SQLite; plaintext scrubbed from the env file after the first verified install | full console access |
| Session/CSRF secret | env file | forge sessions if leaked |
| Allowlist signing key | env file | sign trusted-binary lists |
| Telemetry / lineage DB | `/var/lib/sentinel/sentinel.db` | process trees, commands, hosts |
| Release signing key | offline (public half in `docs/signing-key.pub`) | signs tags the updater trusts |

> [!TIP]
> Protect the env file (`root:sentinel`, `600`) and the state dir
> (`sentinel:sentinel`, `750`). Back both up — losing the env file loses the
> keys and secrets (the admin password survives as a SQLite hash).

## Trust boundaries in detail

1. **Kernel → agent.** The agent runs as **root** with `CAP_BPF`,
   `CAP_PERFMON`, `CAP_SYS_ADMIN`, `NoNewPrivileges=no` — eBPF LSM hooks require
   it. The sensor is as privileged as the thing it protects; harden the host
   (secure boot, lockdown, signed kernel) around it.
2. **Agent → hub.** `X-Sentinel-Key` over HTTP. Localhost is fine. For anything
   else, terminate TLS in front of the hub — the key is a bearer credential and
   telemetry contains command lines.
3. **Browser → hub.** HMAC-signed session cookie (`HttpOnly`,
   `SameSite=Strict`, `Secure` with TLS), absolute + idle expiry, sliding refresh,
   server-side revocation, CSRF on every admin write, exponential login lockout.
4. **Updater.** `sentinel-update.service` runs git as root. Treat the update ref
   as production code.

## TLS in front of the hub

The hub binds `127.0.0.1` and speaks plain HTTP. Terminate TLS in a reverse proxy:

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

> [!CAUTION]
> Set `SENTINEL_TRUST_PROXY=1` **only** behind a proxy. When the hub is directly
> exposed, honouring `X-Forwarded-For` would let clients spoof their address and
> bypass the login lockout.

## Self-update trust

The updater fetches `SENTINEL_UPDATE_REF`. `SENTINEL_UPDATE_VERIFY` defaults to
`1`: the fetched ref must carry a valid signature (`git verify-tag` /
`git verify-commit`) or the update **aborts before building**.

| Setting | Effect |
| :--- | :--- |
| `SENTINEL_UPDATE_REF=v1.0.0-beta` | pinned release tag |
| `SENTINEL_UPDATE_VERIFY=1` | signature required (default in fresh installs) |
| branch install | verification off + explicit warning |
| remove `/etc/sudoers.d/sentinel-update` | disable dashboard-triggered updates entirely |

The installer writes `/etc/sentinel/allowed_signers` from
`docs/signing-key.pub` and points git at it:

```
SHA256:wbe0D2t/fjGFydjrGHpVACuuGIhKFRCz0trTjrXihVA
```

> [!WARNING]
> Compare that fingerprint out of band before trusting a release. The beta key
> was generated on the maintainer's build host — rotate to an offline key before
> 1.0 GA. A key shipped by the same repo it protects only proves integrity against
> channel compromise, not against a compromised repository.
>
> The beta release rotates the alpha signing key. Re-run `sudo ./install.sh`
> (or refresh `/etc/sentinel/allowed_signers`) before updating an alpha install
> to a beta tag.

## Login hardening

- Change the generated password after install; use a password manager.
- Lockout is exponential per IP (30 s doubling to 15 min) — ensure the hub sees
  the real client IP behind a proxy.
- Sessions expire absolutely (12 h), on idle (45 min), and are revoked on logout.
  Rotate `SENTINEL_SESSION_SECRET` to invalidate every session.
- Accounts carry roles — `admin` (users, policy, updates), `operator` (triage,
  block/trust, incidents) and `viewer` (read-only) — checked server-side on
  every request, so changes take effect immediately. The last enabled admin
  cannot be demoted, disabled or deleted.
- Optional TOTP two-factor (RFC 6238, SHA1/30 s) with a persisted last-used
  step that rejects replays. Recovery codes are random, stored only as SHA-256
  tokens and consumed on use. The password step issues a short-lived signed MFA
  challenge; no session exists until the second factor succeeds.
- Sessions are tracked server-side: password change, disable, delete or an
  admin's explicit revoke ends them, and password changes also invalidate older
  tokens by issue time. Users can list and revoke their own sessions.
- Locked out? `tools/admin_recovery.py` (root, offline) resets passwords/2FA and
  roles; `install.sh --reset-credentials` re-seeds the bootstrap admin.
- Incident reports embed telemetry and command lines (secrets redacted); files
  are mode 0640 under `/var/lib/sentinel/reports`, and report endpoints require
  a session (generation/status changes require operator or admin).
- CVE definitions are fetched from a configured HTTPS feed with size/time
  limits, validated and written atomically; a failed update keeps the previous
  definitions. Feed content is untrusted data and never generates or modifies
  detection rules.

## What the agent can and cannot do

| It can | It cannot |
| :--- | :--- |
| read kernel events | read arbitrary files |
| send telemetry | exfiltrate data |
| receive block/trust/mode commands | execute arbitrary shell commands from the hub |
| SIGKILL a pid (start-time verified) | kill PID 1, itself, or its parent shell |
| protect its own pid via `task_kill` | change its own policy rules |

Safety rails: PID 1 and the agent are never killed; a missing recorded start time
means no kill (PID-reuse guard); learn mode downgrades every action to logging.
Package-manager trees (`SENTINEL_PROTECTED_TREES`: pacman, apt, dnf, yum, zypper
and descendants) are never killed or blocked — enforcement is downgraded to a
tagged alert, so a system update can't be bricked mid-transaction. Command lines
in telemetry and reports pass through `redact_cmdline` (passwords, tokens, keys,
`user:pass@` URLs become `[REDACTED]`).

## Known limits

Beta trade-offs, accepted on purpose and scheduled to change:

| Limit | What it means | Mitigation / status |
| :--- | :--- | :--- |
| One shared `X-Sentinel-Key` for all agents | any holder can inject events and spoof `node_id` | rotate the key; per-agent keys are planned |
| Plain HTTP between agent and hub | the key and command lines are readable on the wire unless you add TLS | terminate TLS in front of the hub (see above) or keep it on localhost |
| Release signing key is generated on the maintainer's build host | a compromised build host can sign a release the updater trusts | verify the fingerprint out of band; rotate to an offline key before 1.0 GA |
| Single-node design | no cross-host correlation | multi-host needs per-agent keys; planned |

> [!NOTE]
> These are known design limits, not hidden bugs. Rotating the agent key and
> terminating TLS covers most of the exposure until per-agent keys land.

## Reporting

> [!IMPORTANT]
> Open a **private security advisory** on the GitHub repository — not a public
> issue. Include the commit, kernel version and a reproduction. There is no bug
> bounty; this is a beta project.
