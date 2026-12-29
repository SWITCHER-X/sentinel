# Contributing to SENTINEL

Thanks for wanting to contribute. SENTINEL is an early-stage, self-hosted eBPF endpoint detection and response project. Because it touches the kernel and runs as root, contributions go through a bit more scrutiny than a typical web app.

---

## Before you start

- Read [PRODUCT.md](PRODUCT.md) (what we build and why) and [DESIGN.md](DESIGN.md) (console design system).
- The console is vanilla JS with no build step; the agent is Python + eBPF CO-RE.
- All changes must keep the full test suite green: `python3 -m pytest tests -q`.

---

## Ways to contribute

| Area | What to work on | Where |
| :--- | :--- | :--- |
| Detection rules | New patterns, MITRE tags, false-positive fixes | `config/rules.yaml`, `tools/validate_rules.py` |
| Console UI | New panels, shortcuts, theme tweaks | `collector/dashboard.js`, `collector/index.html`, `DESIGN.md` |
| Agent / sensor | eBPF programs, loader, event shaping | `agent/`, `ebpf/` |
| Hub API | New endpoints, auth, RBAC | `collector/sentinel_hub_lineage.py` |
| Docs | Install, ops, security, product context | `*.md`, `docs/` |
| Tests | Unit, integration, kernel selftests | `tests/` |

---

## Pull request checklist

- [ ] Tests pass: `python3 -m pytest tests -q`
- [ ] Console lints: `node --check collector/dashboard.js`
- [ ] Installer syntax: `bash -n install.sh`
- [ ] Rules validated: `python3 tools/validate_rules.py`
- [ ] Docs updated if user-facing behavior changes (`README.md`, `PRODUCT.md`, `DESIGN.md`, `docs/`)
- [ ] No secrets committed (`.env`, `sentinel.env`, keys)
- [ ] Commit message follows the convention below

---

## Commit convention

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short summary>

<body>
```

Types: `feat`, `fix`, `docs`, `refactor`, `test`, `build`, `ci`, `perf`, `security`.

Examples:

```
feat(console): add audit log panel to incident reports

fix(agent): guard nil lineage id in handle_exec_event

docs(readme): document verify_enforcement smoke test
```

---

## Code review expectations

Because SENTINEL can kill processes and runs as root, reviewers will pay extra attention to:

- Any code path that calls `os.kill`, `SIGKILL`, or `kill_process`
- eBPF map writes (`blocked_lineages`, `trusted_binaries`, `protected_pids`)
- AuthZ: every admin endpoint enforces roles server-side
- Secret handling: nothing in `.env`, `sentinel.env`, or keys ever committed
- Test coverage for the changed behavior

---

## Running the full check suite

```bash
python3 -m pytest tests -q
python3 tools/validate_rules.py
node --check collector/dashboard.js
bash -n install.sh
bash -n uninstall.sh
```

For eBPF work you need root, clang, llvm, libbpf-dev, and kernel headers:

```bash
make build-core          # compile CO-RE object
make verify              # syntax-check eBPF source
sudo ./kernel_selftest   # load on this kernel (root, real hardware/VM)
```

---

## Questions?

Open an issue or start a discussion on GitHub. For security-sensitive reports, see [docs/SECURITY.md](docs/SECURITY.md).
