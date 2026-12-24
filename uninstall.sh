#!/usr/bin/env bash
# Project SENTINEL — Uninstaller
# Removes services, app dir, CLI and update trigger; with --purge also removes
# config + state and the service user.
set -Eeuo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root: sudo ./uninstall.sh [--purge]" >&2; exit 1; }

PURGE=0
case "${1:-}" in
  --purge) PURGE=1 ;;
  -h|--help) sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  "") ;;
  *) echo "unknown option: $1 (valid: --purge, --help)" >&2; exit 1 ;;
esac

SYSTEMD=0
command -v systemctl >/dev/null 2>&1 && SYSTEMD=1

echo "[*] Stopping services…"
if [[ $SYSTEMD -eq 1 ]]; then
  systemctl disable --now sentinel-agent 2>/dev/null || true
  systemctl disable --now sentinel-hub 2>/dev/null || true
  systemctl disable --now sentinel-cve-update.timer 2>/dev/null || true
  systemctl stop sentinel-update 2>/dev/null || true
fi
rm -f /etc/systemd/system/sentinel-hub.service \
      /etc/systemd/system/sentinel-agent.service \
      /etc/systemd/system/sentinel-update.service \
      /etc/systemd/system/sentinel-cve-update.service \
      /etc/systemd/system/sentinel-cve-update.timer
if [[ $SYSTEMD -eq 1 ]]; then
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed sentinel-hub sentinel-agent sentinel-update 2>/dev/null || true
fi

echo "[*] Removing update trigger and CLI…"
rm -f /etc/sudoers.d/sentinel-update
rm -f /usr/local/bin/sentinelctl

echo "[*] Removing application…"
rm -rf /opt/sentinel /opt/sentinel.staging

if [[ $PURGE -eq 1 ]]; then
  echo "[*] Purging config and state…"
  rm -rf /etc/sentinel /var/lib/sentinel
else
  echo "[=] Config and state kept: /etc/sentinel /var/lib/sentinel"
  echo "    Remove with: sudo rm -rf /etc/sentinel /var/lib/sentinel"
fi

if [[ $PURGE -eq 1 ]] && id sentinel >/dev/null 2>&1; then
  userdel sentinel 2>/dev/null || true
  echo "[✓] Removed system user: sentinel"
elif id sentinel >/dev/null 2>&1; then
  echo "[=] Service user sentinel kept (state/config still reference it)"
fi

echo "[✓] Project SENTINEL uninstalled."
