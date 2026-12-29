# SENTINEL

**Self-hosted eBPF endpoint detection and response for Linux.**

Every process, connection, and sensitive file access — traced back through its process **lineage**, and killable as a tree. One install, one host, one console. No cloud account, no managed control plane.

[![Release](https://img.shields.io/github/v/release/SWITCHER-X/sentinel?include_prereleases&style=flat-square&label=release&color=2ea043)](https://github.com/SWITCHER-X/sentinel/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/SWITCHER-X/sentinel/kernel-test.yml?branch=master&style=flat-square&label=CI)](https://github.com/SWITCHER-X/sentinel/actions/workflows/kernel-test.yml?query=branch%3Amaster)
[![Platform](https://img.shields.io/badge/platform-linux%20x86_64-1f6feb?style=flat-square)](#requirements)
[![Status](https://img.shields.io/badge/status-alpha-d29922?style=flat-square)](#status)
[![License](https://img.shields.io/badge/license-source--available-6e7781?style=flat-square)](LICENSE)

**Quick start** · **[60-second tour](#a-60-second-tour)** · **[Key concepts](#key-concepts)** · **[Installation](#installation)** · **[Configuration](#configuration)** · **[Troubleshooting](#troubleshooting)** · **[Security](docs/SECURITY.md)** · **[Operations](docs/OPERATIONS.md)

---

## Why SENTINEL

Most EDR tools are cloud-managed, agent-heavy, and opaque. SENTINEL is the opposite:

- **Self-hosted by design.** Everything runs on your host. No SaaS, no external telemetry, no phone-home.
- **Lineage-first, not pid-first.** Detections follow the full process tree. Blocking kills the root and every child it spawned — not just a single, spoofable pid.
- **Learn before you kill.** Default learn mode logs everything without touching a process. Tune rules safely, then flip to enforce.
- **Calm by design.** No neon dashboards, no gauge grids, no hero metrics. The event feed is the page. Everything else is progressive disclosure.
- **Audited everywhere.** Every admin action — block, trust, mode switch, user change — is recorded with operator and time.

<details>
<summary><b>SENTINEL vs typical cloud EDR</b></summary>

| | Typical cloud EDR | SENTINEL |
| :--- | :--- | :--- |
| Telemetry | shipped off-host | stays on your host |
| Control plane | managed SaaS | you own it |
| Detection unit | process / pid | process lineage tree |
| Default posture | enforce | learn (safe to tune) |
| UI | cockpit of gauges | event feed, progressive disclosure |
| Install | MSI / agent fleet | one shell script, one host |

</details>

---

## What it does, in one screen

---

## What it does, in one screen

| It watches | It shows | You can |
| :--- | :--- | :--- |
| Process executions and full ancestry | A live feed with a lineage id on every event | Keep it observing (**learn**) or enforcing (**kill**) |
| Outbound connections | The process tree behind any alert | Block or trust a lineage from the console |
| Sensitive file access | Rule, pid, argv, and MITRE technique on demand | Export evidence, audit every action |
| Loader / kernel tampering | Whether the sensor is healthy — and why not | Update in place without downtime |

```mermaid
flowchart LR
    K["kernel events<br/>exec · connect · open"] -->|"eBPF + CO-RE"| A["agent"]
    A -->|"lineage + rule match"| H["hub"]
    H -->|"SQLite"| D[("state")]
    H -->|"SSE"| U["console"]
    U -->|"block / trust / mode"| H
    H -->|"commands"| A
    A -->|"SIGKILL"| K

    classDef k fill:#1f6feb22,stroke:#1f6feb,color:#e7edf3
    classDef a fill:#2ea04322,stroke:#2ea043,color:#e7edf3
    classDef h fill:#8fb0d922,stroke:#8fb0d9,color:#e7edf3
    class K,A,H k
```

## A 60-second tour

| Step | What you do | What you learn |
| :---: | :--- | :--- |
| **1** | Open the console at `http://127.0.0.1:5000`. | The event feed is the page — there is no dashboard of gauges. |
| **2** | Click a row, press `I`. | Rule, pid, lineage, graph, and argv — the forensic view. |
| **3** | Look at the left rail. | Every event belongs to a **lineage** with a state: `stable`, `monitoring`, `N threats`, `trusted`, `blocked`. |
| **4** | Right-click a lineage, or open the inspector. | **Block** kills the tree and remembers it; **Trust** silences a noisy-but-benign tree. |
| **5** | Toggle the header pill: **learn** ⇄ **enforce**. | Learn logs everything, kills nothing. Enforce acts on `KILL` rules. |
| **6** | Empty feed? | The console diagnoses the ingest path and hands you the fix. |

<details>
<summary><b>Keyboard shortcuts</b></summary>

| Keys | Action |
| :--- | :--- |
| `Ctrl` `K` | command palette (lineages, hosts, actions) |
| `J` / `K` | next / previous event |
| `Enter` | open the selected lineage |
| `I` | normal ⇄ investigation view |
| `G` | focus the graph |
| `R` | refresh data |
| `E` | export visible events (JSON) |
| `Ctrl` `B` | collapse the lineage rail |
| `Ctrl` `T` | light / dark theme |
| `Esc` | close palette / inspector |

</details>

## Key concepts

### Lineage (the core idea)

A **lineage** is the ancestry tree of one process — the parent chain, every child it spawns, and everything that happens under it. Detections key on the lineage, not the pid, so **blocking stops the whole tree**, including children spawned later.

| State | Meaning |
| :--- | :--- |
| `monitoring` | seen, no threat, younger than the stability window |
| `stable` | seen, no threat, alive longer than 10 minutes |
| `N threats` | at least one rule matched inside this tree |
| `trusted` | allowlisted; alerts suppressed, nothing killed |
| `blocked` | killed and refused in the kernel; survives restarts |

> [!TIP]
> A single suspicious pid is easy to miss and easy to fake. The lineage ties the event to the process that started it (web server → shell → downloader → payload), so a rule match anywhere in the tree can be answered by killing the root — and an operator can see *why* something ran.

### Learn vs enforce

- **Learn mode (default):** logs everything, kills nothing. Use it to tune rules without breaking the server.
- **Enforce mode:** applies `KILL` rules — SIGKILLs the offending process's lineage subtree and blocks it at the kernel level.

You switch between them with the header pill or `Ctrl` `K` → *Set mode*. Mode changes are audited.

### Rules

Rules live in `config/rules.yaml`: **70 built-in rules** (15 `KILL`, 55 `ALERT`) across exec, network, file-integrity, and anomaly scopes. Each rule has an `id`, `name`, `pattern`, `action`, `severity`, `mitre`, `tags`, and `flags`. Every rule passes `tools/validate_rules.py --strict`, and server-safety invariants are pinned: package managers, backups, DNS lookups, docs, and plain admin commands never trigger a kill.

```mermaid
sequenceDiagram
    autonumber
    participant K as kernel
    participant A as agent
    participant H as hub
    participant O as operator
    K->>A: execve event (lineage id)
    A->>A: match rules (70)
    alt KILL rule and enforce mode
        A->>K: SIGKILL tree
    end
    A->>H: telemetry (killed flag)
    O->>H: block lineage
    H->>A: signed command
    A->>K: SIGKILL remaining tree
```

<details>
<summary><b>Rule authoring</b></summary>

- `KILL` rules stop the tree; `ALERT` rules only record.
- Add a rule to `config/rules.yaml`, then run `python3 tools/validate_rules.py` and restart the agent.
- First matching rule wins. Invalid or dangerous regexes disable the rule rather than falling back to substring matching.

</details>

## Screenshots

<figure>
  <img src="sentinel-redesign-dark.png" width="700" alt="SENTINEL console in dark mode" />
  <figcaption>Dark mode (default): event feed, lineage rail, inspector closed.</figcaption>
</figure>

<figure>
  <img src="sentinel-redesign-light.png" width="700" alt="SENTINEL console in light mode" />
  <figcaption>Light mode for daytime handoff — same layout, paper surface.</figcaption>
</figure>

<figure>
  <img src="sentinel-redesign-investigation.png" width="700" alt="SENTINEL investigation mode" />
  <figcaption>Investigation mode (`I`): rule/pid/lineage columns, lineage graph, process tree, and inspector actions.</figcaption>
</figure>

<figure>
  <img src="sentinel-incident-reports.png" width="700" alt="SENTINEL incident reports panel" />
  <figcaption>Incident reports: auto-generated Markdown snapshots per lineage, triageable open → acknowledged → closed.</figcaption>
</figure>

<figure>
  <img src="sentinel-login.png" width="400" alt="SENTINEL login page" />
  <figcaption>Login: TOTP two-factor with one-time recovery codes, shown once.</figcaption>
</figure>

<figure>
  <img src="sentinel-redesign-mobile-dark.png" width="400" alt="SENTINEL mobile dark" />
  <img src="sentinel-redesign-mobile-light.png" width="400" alt="SENTINEL mobile light" />
  <figcaption>Mobile: the rail collapses to an overlay, columns drop instead of shrinking type.</figcaption>
</figure>

## Installation

```bash
git clone https://github.com/SWITCHER-X/sentinel.git
cd sentinel
sudo ./install.sh           # interactive: ~7 questions, each with a default
```

Non-interactive: `sudo ./install.sh --yes` (safe defaults: learn mode, `127.0.0.1` only).

Flags skip questions:

| Flag | Meaning |
| :--- | :--- |
| `--learn` / `--enforce` | observe-only vs active kill mode |
| `--notify` / `--no-notify` | desktop pop-up when a process is stopped |
| `--lan` | listen on all interfaces (default: localhost only) |
| `--port N` | dashboard port (default 5000) |
| `--retention DAYS` | event retention (default 30, `0` = forever) |
| `--hub-only` | hub only, no eBPF agent |
| `--reset-credentials` | rotate the dashboard password |
| `--plan` | show the install plan without changing anything |

> [!IMPORTANT]
> The installer prints the dashboard URL and generates the **admin password once** (stored in `/etc/sentinel/sentinel.env`, mode `600`). It enables both services at boot, checks kernel features, and tells you exactly what is broken if anything is.

```bash
xdg-open http://127.0.0.1:5000   # log in as admin
```

<details>
<summary><b>Requirements</b></summary>

| Requirement | Why |
| :--- | :--- |
| x86_64 host (**arm64: planned**) | the shipped `ebpf/vmlinux.h` is an x86_64 BTF dump; the build passes `-D__TARGET_ARCH_x86` |
| Linux 5.4+ with BTF (`/sys/kernel/btf/vmlinux`) | CO-RE object loading |
| tracefs (`/sys/kernel/tracing` or debugfs fallback) | tracepoint attachment |
| BPF LSM in the active LSM list | enforcement hooks (`task_kill`, `file_open`) |
| Python 3.10+ and systemd | hub and services |
| root for the agent | eBPF needs `CAP_BPF`/`CAP_SYS_ADMIN` |

The installer checks all of these, mounts tracefs when missing, and warns when enforcement will be degraded.

</details>

## Configuration

Environment variables live in `/etc/sentinel/sentinel.env` (root, mode 600), installed by `install.sh`. See `.env.example` for the full, annotated list.

| Variable | Purpose |
| :--- | :--- |
| `SENTINEL_PORT` | hub port (default 5000) |
| `SENTINEL_BIND` | bind address (default `127.0.0.1`) |
| `SENTINEL_DB_PATH` | SQLite state |
| `SENTINEL_CONFIG` | rules file |
| `SENTINEL_AGENT_KEY` | shared agent key |
| `SENTINEL_SESSION_SECRET` | session/CSRF signing key |
| `SENTINEL_ALLOWLIST_KEY` | signed allowlist key |
| `SENTINEL_ADMIN_USER` / `SENTINEL_ADMIN_PASSWORD` | dashboard credentials |
| `SENTINEL_DEFAULT_MODE` | `learn` or `enforce` (default `learn`) |
| `SENTINEL_TRUST_PROXY` | `1` behind a reverse proxy |
| `SENTINEL_UPDATE_REF` | git ref the updater tracks |
| `SENTINEL_UPDATE_VERIFY` | `1` = require valid signature on updates |

## API

<details>
<summary><b>Endpoints</b></summary>

| Method | Path | Purpose |
| :--- | :--- | :--- |
| POST | `/api/v1/login` | session cookie + CSRF |
| POST | `/api/v1/login/totp` | complete login with TOTP/recovery code |
| POST | `/api/v1/logout` | revoke session |
| GET | `/api/v1/me` | signed-in user + session identity |
| POST | `/api/v1/me/password` | change own password (revokes other sessions) |
| POST | `/api/v1/me/totp/setup` | manage own two-factor |
| GET/POST | `/api/v1/users` | admin user management |
| GET/POST | `/api/v1/sessions` | admin active-session view |
| GET/POST | `/api/v1/incidents` | automated incident reports |
| GET/POST | `/api/v1/cve` | search / refresh CVE definitions |
| GET | `/api/v1/stats` | aggregate counters |
| GET | `/api/v1/lineage` | lineage trees |
| GET | `/api/v1/telemetry` | recent events |
| POST | `/api/v1/telemetry` | agent ingest (`X-Sentinel-Key`) |
| GET | `/api/v1/diagnostics` | ingest-path diagnosis |
| POST | `/api/v1/lineage/<id>/block` | block lineage |
| POST | `/api/v1/lineage/<id>/trust` | trust lineage |
| GET/POST | `/api/v1/mode` | read / set learn ⇄ enforce |
| GET | `/api/v1/agent/commands` | signed directives for agents |
| POST | `/api/v1/agent/ack` | agent acknowledges one-shot unblocks |
| GET | `/api/v1/stream` | SSE live feed |
| GET/POST | `/api/v1/system/update` | status / staged update |
| GET | `/health` | liveness for the cutover |

</details>

## Troubleshooting

> [!NOTE]
> The console's empty state runs the diagnosis for you. This section is the manual fallback.

<details>
<summary><b>The feed is empty</b></summary>

| Check | Typical fix |
| :--- | :--- |
| agent unit missing / inactive | `sudo systemctl start sentinel-agent` |
| no telemetry ever | compare hub/agent key, then `journalctl -u sentinel-agent -n 80` |
| telemetry stopped | read the last agent lines (crash loop, key, network) |
| missing BTF | boot a kernel with `CONFIG_DEBUG_INFO_BTF=y` |
| tracefs not mounted | `sudo mount -t tracefs tracefs /sys/kernel/tracing` |
| BPF LSM not active | boot with `lsm=...,bpf` (enforcement degraded otherwise) |
| state DB not writable | `sudo chown -R sentinel:sentinel /var/lib/sentinel` |

Same diagnosis from the palette (*Run troubleshooting diagnostics*) or `GET /api/v1/diagnostics`.

</details>

<details>
<summary><b>Prove enforcement actually works</b></summary>

```bash
sudo python3 tools/verify_enforcement.py
```

Switches to enforce, runs a process matching a KILL rule, asserts **SIGKILL**, asserts the hub recorded the kill, then confirms the same process **survives in learn mode**. The original mode is restored.

</details>

<details>
<summary><b>See what was killed</b></summary>

Every real kill is reported three ways:

- agent log: `[!] KILLED lineage 0x…: PID n + k children | rule 1002 'Reverse Shell' | <cmdline>` (learn mode prints `WOULD KILL`, an exited pid prints `NOT KILLED`)
- desktop: critical pop-up with rule, binary, pid, and command, rate-limited
- history:

```bash
sudo sentinel-kills            # last 20
sudo sentinel-kills -n 100     # more
sudo sentinel-kills -f         # follow live
sudo sentinel-kills --json     # raw
cat /var/lib/sentinel/kills.log
```

</details>

<details>
<summary><b>Update in place</b></summary>

`Ctrl` `K` → *Install updates from git*. The updater fetches, builds into a staging copy, boots it on a spare port, gates on `/health`, then swaps and reloads gunicorn — the old version serves until the new one answers.

```bash
cat /var/lib/sentinel/update.json        # state + step
sudo journalctl -u sentinel-update -f    # live log
```

Updates verify tag/commit signatures by default (see [Verified releases](#verified-releases)). Manual: `git pull && sudo ./install.sh`.

</details>

## Verified releases

`v1.0.0-alpha` is signed with SSH. The public key ships in [docs/signing-key.pub](docs/signing-key.pub):

```
SHA256:5wCBDa/K3kXd1qsYl6CT/YXcmw6jorMjwOgOOZUO5YU
```

- `install.sh` writes `/etc/sentinel/allowed_signers` and points git at it.
- With `SENTINEL_UPDATE_VERIFY=1` (default) the updater runs `git verify-tag` / `git verify-commit` and **aborts before building** an unsigned ref.
- Branch installs print an explicit warning and run unverified — install from the tag for production.
- Compare the fingerprint out of band before trusting a download.

> [!WARNING]
> The alpha signing key was generated on the maintainer's build host. Rotate it to an offline key before a GA release.

## Security model

- Agent authenticates with `X-Sentinel-Key` (constant-time compare); the key alone cannot change policy.
- Dashboard accounts have roles — `admin` (users, policy, updates), `operator` (triage, block/trust, incidents), `viewer` (read-only) — enforced server-side on every request. The last enabled admin cannot be removed.
- Optional TOTP two-factor (RFC 6238) with replay protection and one-time hashed recovery codes.
- Sessions are tracked server-side and revoked on logout, password change, disable/delete, or admin action; users can see and revoke their own sessions. Offline recovery: `tools/admin_recovery.py` (root) resets password/2FA/roles.
- Browser sessions are HMAC-signed (absolute + idle expiry, sliding refresh), revoked server-side on logout; admin writes need a CSRF token.
- Passwords: scrypt (N=2^15, r=8, p=1), parameters stored per hash, legacy upgrade path.
- Login: exponential lockout per IP, constant-cost unknown-user path.
- TLS: hub speaks HTTP and binds localhost. Terminate TLS in front of it and set `SENTINEL_TRUST_PROXY=1`; see [docs/SECURITY.md](docs/SECURITY.md).
- The updater runs as root and fetches git: keep it pinned to a signed tag.

See [docs/SECURITY.md](docs/SECURITY.md) for the full security model.

## Tested on

| Platform | Kernel | Sensor | Enforcement |
| :--- | :--- | :--- | :--- |
| Ubuntu 24.04.5 (QEMU, TCG) | 6.8.0-147, BTF | verifier loads all programs | not exercised there |
| Arch Linux x86_64 | rolling, BTF, BPF LSM | attaches once tracefs is mounted | run `tools/verify_enforcement.py` |

Enforcement is verified per kernel with `tools/verify_enforcement.py`. A failure on one distro is expected alpha behavior — better listed than discovered.

## Development

```bash
python3 -m pytest tests -q          # full suite
python3 tools/validate_rules.py     # rules schema + regex safety
node --check collector/dashboard.js # console module
bash -n install.sh                    # installer syntax
```

Design decisions: [DESIGN.md](DESIGN.md) · product context: [PRODUCT.md](PRODUCT.md) · operations: [docs/OPERATIONS.md](docs/OPERATIONS.md) · security: [docs/SECURITY.md](docs/SECURITY.md).

## Status

> [!CAUTION]
> **Alpha.** Enforcement depends on your kernel's BTF/LSM/tracefs, rules need tuning per host, and the update trust chain assumes you install from a signed tag. The pieces that make it usable — learn mode, trust lists, diagnostics, staged updates, a calm console — exist so alpha is not another word for sharp edges everywhere.

Want to pilot SENTINEL in a company? Pilot and commercial terms are available on request — see [LICENSE](LICENSE) for the contact line.

## Getting help

- **Bugs or feature requests:** open an issue on GitHub
- **Security reports:** see [docs/SECURITY.md](docs/SECURITY.md) — please do not disclose vulnerabilities in public issues
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md) for the commit convention, PR checklist, and review expectations
- **Design and product context:** [DESIGN.md](DESIGN.md), [PRODUCT.md](PRODUCT.md)

## License

See [LICENSE](LICENSE).