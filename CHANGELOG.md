# Changelog

All notable changes to SENTINEL are documented here.

## [v1.0.0-beta] — 2026-12-29

### Added
- Audit log panel in the console (footer button, command palette entry, Escape/Tab handling) backed by `GET /api/v1/audit` (admin-only, paginated)
- Wired up overview metrics: uptime, lineages, blocked, exfil, kernel, nodes; footer status line visible
- Open-source MIT license

### Changed
- Status: stable beta
- Release signing key rotated for beta; `v1.0.0-beta` is signed with SSH (see `docs/signing-key.pub`)
- README and docs rewritten for clarity, beta status, and open-source positioning
- Repo cleanup: removed stale design notes, enterprise config, tracked sample report, and temporary deploy scripts; trimmed unused dependencies
- CI and installer tests are isolated from host state (`SENTINEL_ETC_DIR`), so the full suite passes on hosts with an existing install
- Shell CI runs on release tags as well as branches

### Fixed
- `data-stat-*` elements missing from the overview strip — stats computed but never rendered
- `#status-text` hidden by `display: none` — footer status never visible

## [v1.0.0-alpha] — 2026-12-24

### Added
- Console redesign: archive/signal design system, metrics strip, dual-theme (dark/light) polish
- Auth rework: RBAC (admin/operator/viewer), TOTP 2FA, session admin, automated incident reports
- CVE definitions updater (CISA KEV)
- eBPF CO-RE loader fixes (NULL attach counted as failure on libbpf >= 1.0)
- Fix duplicate live events: expose sequence id and dedupe initial/SSE logs
- Fail safe: reconcile kernel blocks with learn/enforce and guard dry-run map writes
- Harden server safety, overhaul console and docs, make install production-ready

### Changed
- Kernel loader counts NULL attach as failure
- Final review: staging, trust/ack, Redis/RBAC, FIM paths, responsive UI

### Fixed
- NULL attach handling on libbpf >= 1.0
- Duplicate live events in SSE/initial logs

## Older

Earlier work (pre-alpha) is in the git history. See `git log --oneline` for the full list.
