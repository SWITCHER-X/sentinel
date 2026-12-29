# Changelog

All notable changes to SENTINEL are documented here.

## [Unreleased]

### Added
- Audit log panel in the console (footer button, command palette entry, Escape/Tab handling) backed by `GET /api/v1/audit` (admin-only, paginated)
- Wired up previously dead overview metrics: uptime, lineages, blocked, exfil, kernel, nodes
- Revealed the footer status line (was hidden by CSS)
- Added mini-metrics sparkline containers referenced by `updateMiniMetrics()`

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
