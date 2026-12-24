#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Project SENTINEL — Linux Installer
#
#   sudo ./install.sh                        interactive setup (asks a few questions)
#   sudo ./install.sh --yes                  no questions: safe defaults (learn mode)
#   sudo ./install.sh --plan                 ask, show the plan, change nothing
#   sudo ./install.sh --hub-only             hub only (no eBPF agent)
#   sudo ./install.sh --reset-credentials    rotate the dashboard password
#
# Options (skip the matching question):
#   --learn | --enforce     learn = log only, never kill (default); enforce = kill
#   --notify | --no-notify  desktop pop-up when Sentinel stops a process
#   --port N                dashboard port (default 5000)
#   --lan                   listen on all interfaces (default: this machine only)
#   --retention DAYS        keep events this long (default 30, 0 = forever)
#
# Re-running an install keeps existing credentials and state. The script shows
# numbered progress steps and is idempotent: it reuses the virtualenv, only
# installs missing packages, and rebuilds the eBPF objects incrementally.
#
# Installs to /opt/sentinel, state in /var/lib/sentinel, config in /etc/sentinel.
# Creates systemd services: sentinel-hub (+ sentinel-agent unless --hub-only).
# ─────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

trap 'echo "[-] install.sh failed at line $LINENO: $BASH_COMMAND" >&2' ERR

# ─── Progress helpers ───
STEP=0
TOTAL=8
INSTALL_START=$(date +%s)
STEP_T0=$INSTALL_START

step() {
  STEP=$((STEP + 1))
  STEP_T0=$(date +%s)
  local pct=$(( STEP * 100 / TOTAL ))
  local filled=$(( STEP * 20 / TOTAL ))
  local bar empty
  bar=$(printf '%*s' "$filled" '' | tr ' ' '#')
  empty=$(printf '%*s' "$(( 20 - filled ))" '')
  printf '\n[%s%s] %2d/%d (%3d%%) %s\n' "$bar" "$empty" "$STEP" "$TOTAL" "$pct" "$*"
}
note() { printf '       ..  %s\n' "$*"; }
step_ok() { printf '       ok  %s (%ss)\n' "${1:-done}" "$(( $(date +%s) - STEP_T0 ))"; }
die() { printf '       !!  %s\n' "$*" >&2; exit 1; }

# Live elapsed ticker for silent steps (build, venv creation).
SPIN_PID=""
SPIN_T0=0
spinner_start() {
  [[ ${PROGRESS:-0} -eq 1 ]] || return 0
  SPIN_T0=$(date +%s)
  ( while :; do
      printf '\r       ..  %s (%ss)' "${1:-working}" "$(( $(date +%s) - SPIN_T0 ))"
      sleep 1
    done ) &
  SPIN_PID=$!
}
spinner_stop() {
  if [[ -n "${SPIN_PID:-}" ]]; then
    kill "$SPIN_PID" 2>/dev/null || true
    wait "$SPIN_PID" 2>/dev/null || true
    SPIN_PID=""
    printf '\r\033[K'
  fi
}
trap 'spinner_stop' EXIT

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

# ─── Arguments ───
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HUB_ONLY=0
RESET_CREDS=0
ASSUME_YES=0
PLAN_ONLY=0
# Wizard answers. Empty = "not decided yet": ask when interactive, else default.
W_MODE=""        # learn | enforce
W_NOTIFY=""      # 1 | 0
W_PORT=""
W_BIND=""        # 127.0.0.1 | 0.0.0.0
W_RETENTION=""
W_PASSWORD=""    # empty = auto-generate
ARGV=("$@")
i=0
while [[ $i -lt ${#ARGV[@]} ]]; do
  arg="${ARGV[$i]}"
  case "$arg" in
    --hub-only) HUB_ONLY=1 ;;
    --reset-credentials) RESET_CREDS=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    --plan) PLAN_ONLY=1 ;;
    --learn) W_MODE=learn ;;
    --enforce) W_MODE=enforce ;;
    --notify) W_NOTIFY=1 ;;
    --no-notify) W_NOTIFY=0 ;;
    --lan) W_BIND=0.0.0.0 ;;
    --port|--retention)
      i=$((i + 1))
      [[ $i -lt ${#ARGV[@]} ]] || die "$arg needs a value"
      [[ "${ARGV[$i]}" =~ ^[0-9]+$ ]] || die "$arg needs a number (got: ${ARGV[$i]})"
      if [[ "$arg" == "--port" ]]; then W_PORT="${ARGV[$i]}"; else W_RETENTION="${ARGV[$i]}"; fi ;;
    -h|--help) usage ;;
    *) die "unknown option: $arg (see --help)" ;;
  esac
  i=$((i + 1))
done
if [[ -n "$W_PORT" ]] && (( W_PORT < 1 || W_PORT > 65535 )); then die "--port must be 1-65535"; fi

[[ $EUID -eq 0 || $PLAN_ONLY -eq 1 ]] || die "run as root: sudo ./install.sh"

OPT=/opt/sentinel
VARLIB=/var/lib/sentinel
ETC=/etc/sentinel
PORT="${SENTINEL_PORT:-5000}"

# ─── Interactive setup ───
# Questions only appear on a real terminal and only for things not already given
# as flags. --yes (or no TTY, e.g. CI) takes the defaults without asking.
INTERACTIVE=0
if [[ -t 0 && -t 1 && $ASSUME_YES -eq 0 ]]; then INTERACTIVE=1; fi

env_get() { grep -m1 "^$1=" "$ETC/sentinel.env" 2>/dev/null | cut -d= -f2- || true; }
# A re-run starts from what is already configured, so defaults never undo it.
_old_port=$(env_get SENTINEL_PORT);       [[ "$_old_port" =~ ^[0-9]+$ && -z "${SENTINEL_PORT:-}" ]] && PORT="$_old_port"
_old_dry=$(env_get SENTINEL_DRY_RUN)
_old_bind=$(env_get SENTINEL_BIND)
_old_ret=$(env_get SENTINEL_RETENTION_DAYS)
_old_notify=$(env_get SENTINEL_NOTIFY)
# Remember what was given explicitly (flags or answers): only those are written
# over an existing installation. Everything else keeps its current value.

ask_choice() {  # var "question" default_index "label1" "label2" ...
  local var=$1 q=$2 def=$3; shift 3
  local opts=("$@") n=${#opts[@]} ans idx
  printf '\n  %s\n' "$q"
  for idx in "${!opts[@]}"; do
    printf '    %d) %s%s\n' "$((idx + 1))" "${opts[$idx]}" "$([[ $((idx + 1)) -eq $def ]] && printf '  [default]')"
  done
  while :; do
    read -r -p "  > " ans || ans=""
    ans="${ans:-$def}"
    if [[ "$ans" =~ ^[0-9]+$ ]] && (( ans >= 1 && ans <= n )); then
      printf -v "$var" '%s' "$ans"; return 0
    fi
    printf '    please enter a number from 1 to %d\n' "$n"
  done
}

ask_number() {  # var "question" default min max
  local var=$1 q=$2 def=$3 min=$4 max=$5 ans
  while :; do
    read -r -p "  $q [$def]: " ans || ans=""
    ans="${ans:-$def}"
    if [[ "$ans" =~ ^[0-9]+$ ]] && (( ans >= min && ans <= max )); then
      printf -v "$var" '%s' "$ans"; return 0
    fi
    printf '    enter a number from %d to %d\n' "$min" "$max"
  done
}

ask_password() {  # sets W_PASSWORD (empty = generate)
  local p1 p2
  while :; do
    read -r -s -p "  password (min 12 chars, letters/digits/._@%+=:,-): " p1 || p1=""; echo
    if [[ ! "$p1" =~ ^[A-Za-z0-9._@%+=:,-]{12,}$ ]]; then
      printf '    too short or has unsupported characters, try again\n'; continue
    fi
    read -r -s -p "  repeat it: " p2 || p2=""; echo
    [[ "$p1" == "$p2" ]] && { W_PASSWORD="$p1"; return 0; }
    printf '    those did not match\n'
  done
}

desktop_present() {  # true when someone is logged in with a session bus
  compgen -G "/run/user/[1-9]*/bus" >/dev/null 2>&1
}

if [[ $INTERACTIVE -eq 1 ]]; then
  printf '\n[*] Project SENTINEL setup  (press Enter to accept the [default])\n'
  if [[ $HUB_ONLY -eq 0 ]]; then
    ask_choice _c "What should be installed?" 1 \
      "Hub + agent: dashboard and live protection (recommended)" \
      "Hub only: dashboard, no eBPF agent"
    [[ $_c -eq 2 ]] && HUB_ONLY=1
  fi
  if [[ $HUB_ONLY -eq 0 && -z "$W_MODE" ]]; then
    _dm=1; [[ "$_old_dry" == "0" ]] && _dm=2
    ask_choice _c "What should Sentinel do when a rule fires?" "$_dm" \
      "Learn: only log and alert, never kill (start here for a week)" \
      "Enforce: kill the process and block its lineage"
    [[ $_c -eq 2 ]] && W_MODE=enforce || W_MODE=learn
  fi
  if [[ $HUB_ONLY -eq 0 && -z "$W_NOTIFY" ]]; then
    _d=1; desktop_present || _d=2
    [[ "$_old_notify" == "0" ]] && _d=2; [[ "$_old_notify" == "1" ]] && _d=1
    ask_choice _c "Show a desktop pop-up whenever Sentinel stops a process?$([[ $_d -eq 1 ]] && printf ' (desktop detected)' || printf ' (no desktop session found)')" "$_d" \
      "Yes" "No (kills are still logged: sentinel-kills)"
    [[ $_c -eq 1 ]] && W_NOTIFY=1 || W_NOTIFY=0
  fi
  if [[ -z "$W_BIND" ]]; then
    _db=1; [[ "$_old_bind" == "0.0.0.0" ]] && _db=2
    ask_choice _c "Who may open the dashboard?" "$_db" \
      "Only this machine (127.0.0.1)  [safest]" \
      "Anyone on my network (0.0.0.0, plain HTTP: put TLS in front)"
    [[ $_c -eq 2 ]] && W_BIND=0.0.0.0 || W_BIND=127.0.0.1
  fi
  if [[ -z "$W_PORT" ]]; then ask_number W_PORT "Dashboard port" "$PORT" 1 65535; fi
  if [[ -z "$W_RETENTION" ]]; then ask_number W_RETENTION "Days to keep events (0 = forever)" "${_old_ret:-30}" 0 3650; fi
  if [[ $RESET_CREDS -eq 1 || ! -f /etc/sentinel/sentinel.env ]]; then
    ask_choice _c "Dashboard admin password?" 1 \
      "Generate a strong one for me (shown once at the end)" \
      "I will type my own"
    [[ $_c -eq 2 ]] && ask_password
  fi
fi

# What was decided explicitly (written over an existing install), then defaults
# for everything else (written only when the setting does not exist yet).
X_MODE=$([[ -n "$W_MODE" ]] && echo 1 || echo 0)
X_NOTIFY=$([[ -n "$W_NOTIFY" ]] && echo 1 || echo 0)
X_BIND=$([[ -n "$W_BIND" ]] && echo 1 || echo 0)
X_PORT=$([[ -n "$W_PORT" ]] && echo 1 || echo 0)
X_RET=$([[ -n "$W_RETENTION" ]] && echo 1 || echo 0)
if [[ -z "$W_MODE" ]]; then
  if [[ "$_old_dry" == "0" ]]; then W_MODE=enforce; else W_MODE=learn; fi
fi
if [[ -z "$W_NOTIFY" ]]; then
  if [[ -n "$_old_notify" ]]; then W_NOTIFY="$_old_notify"
  elif desktop_present; then W_NOTIFY=1; else W_NOTIFY=0; fi
fi
[[ -n "$W_BIND" ]] || W_BIND="${_old_bind:-127.0.0.1}"
[[ -n "$W_PORT" ]] && PORT="$W_PORT"
[[ -n "$W_RETENTION" ]] || W_RETENTION="${_old_ret:-30}"

if [[ $INTERACTIVE -eq 1 || $PLAN_ONLY -eq 1 ]]; then
  printf '\n  ── Plan ─────────────────────────────────────────\n'
  printf '   install     : %s\n' "$([[ $HUB_ONLY -eq 1 ]] && echo 'hub only' || echo 'hub + eBPF agent')"
  [[ $HUB_ONLY -eq 0 ]] && printf '   mode        : %s\n' "$([[ $W_MODE == enforce ]] && echo 'ENFORCE (kills processes)' || echo 'learn (log only, never kills)')"
  [[ $HUB_ONLY -eq 0 ]] && printf '   pop-ups     : %s\n' "$([[ $W_NOTIFY -eq 1 ]] && echo yes || echo no)"
  printf '   dashboard   : %s:%s\n' "$W_BIND" "$PORT"
  printf '   keep events : %s\n' "$([[ $W_RETENTION -eq 0 ]] && echo forever || echo "$W_RETENTION days")"
  printf '   admin pass  : %s\n' "$([[ -n $W_PASSWORD ]] && echo 'the one you typed' || echo 'generated')"
  printf '  ─────────────────────────────────────────────────\n'
  if [[ $PLAN_ONLY -eq 1 ]]; then printf '  --plan: nothing was changed.\n'; exit 0; fi
  read -r -p "  Continue? [Y/n] " _go || _go=n
  [[ "${_go:-y}" =~ ^[Yy] ]] || { printf '  cancelled, nothing was changed.\n'; exit 0; }
fi

printf '[*] Project SENTINEL installer\n'
printf '    source : %s\n' "$SRC_DIR"
printf '    target : %s  (state: %s, config: %s)\n' "$OPT" "$VARLIB" "$ETC"
[[ $HUB_ONLY -eq 1 ]] && printf '    mode   : hub only (no eBPF agent)\n'

# Live download progress (pacman/apt/pip/rsync bars + speeds) when we have a TTY.
# In CI/logs it stays quiet so the output remains readable.
PROGRESS=0
[[ -t 1 ]] && PROGRESS=1
[[ $PROGRESS -eq 1 ]] && printf '    progress: live download bars enabled\n'


# ─── Source preflight (fail before touching the system) ───
REQUIRED_SRC=(Makefile requirements.txt tools/serve.py tools/self_update.py
  collector/sentinel_hub_lineage.py collector/sentinel_auth.py
  collector/sentinel_diagnostics.py collector/state.py
  collector/sentinel_cve.py collector/sentinel_incidents.py
  tools/update_cve_definitions.py tools/admin_recovery.py
  config/rules.yaml config/geo_rules.json config/trusted_binaries.json
  deploy/sentinel-hub.service deploy/sentinel-update.service
  deploy/sentinel-cve-update.service deploy/sentinel-cve-update.timer)
if [[ $HUB_ONLY -eq 0 ]]; then
  REQUIRED_SRC+=(agent/sentinel_lineage_agent.py ebpf/sentinel_lineage_core.bpf.c
    ebpf/vmlinux.h ebpf/sentinel_loader.c deploy/sentinel-agent.service)
fi
for f in "${REQUIRED_SRC[@]}"; do
  [[ -e "$SRC_DIR/$f" ]] || die "source tree is incomplete: missing $f"
done

# ─── Distro detection ───
PKG=""
for pm in apt-get dnf yum pacman zypper; do
  if command -v "$pm" >/dev/null 2>&1; then PKG="$pm"; break; fi
done
[[ -n "$PKG" ]] || die "unknown package manager — install python3, python3-venv, pip, rsync, curl manually"

# Run a command with output suppressed unless the terminal is showing progress.
_run_pkg() {
  if [[ $PROGRESS -eq 1 ]]; then "$@"; else "$@" >/dev/null 2>&1; fi
}

apt_install() {
  export DEBIAN_FRONTEND=noninteractive
  _run_pkg apt-get install -y --no-install-recommends "$@"
}
pacman_install() {
  local pkgs=("$@") i
  _run_pkg pacman -S --needed --noconfirm "${pkgs[@]}" && return 0
  for i in 1 2 3; do
    note "pacman mirror timeout (attempt $i/3) — refreshing package db"
    pacman -Sy --noconfirm >/dev/null 2>&1 || true
    sleep 3
    _run_pkg pacman -S --needed --noconfirm "${pkgs[@]}" && return 0
  done
  return 1
}
dnf_install() { _run_pkg "$PKG" install -y "$@"; }
zypper_install() { _run_pkg zypper --non-interactive install --no-recommends "$@"; }

pkg_install() {
  case "$PKG" in
    apt-get) apt_install "$@" ;;
    pacman)  pacman_install "$@" ;;
    dnf|yum) dnf_install "$@" ;;
    zypper)  zypper_install "$@" ;;
  esac
}

# ─── Preflight: fail before changing anything ───
printf '\n[*] Preflight checks\n'
if command -v python3 >/dev/null 2>&1; then
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    printf '    ok   Python %s\n' "$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  else
    die "Python 3.10+ is required (found: $(python3 -V 2>&1)) — install a newer python3 or use a newer distribution"
  fi
else
  note "python3 is not installed yet — it will be installed in step 1"
fi

KERNEL_RELEASE=$(uname -r 2>/dev/null || echo unknown)
printf '    ok   kernel %s (%s)\n' "$KERNEL_RELEASE" "$(uname -m 2>/dev/null || echo '?')"

free_kb() { df -Pk "$1" 2>/dev/null | awk 'NR==2 {print $4}'; }
for d in /opt /var/lib; do
  avail=$(free_kb "$d" || echo 0)
  [[ ${avail:-0} -ge 300000 ]] || die "not enough free space in $d ($(( ${avail:-0} / 1024 )) MB free, need ~300 MB)"
  printf '    ok   free space on %s: %s MB\n' "$d" "$(( avail / 1024 ))"
done

port_busy() {
  # Prefer the filter form; fall back to grepping plain ss where netlink filters
  # are restricted (containers) or ss is missing entirely.
  if command -v ss >/dev/null 2>&1; then
    if ss -ltn "sport = :$PORT" >/dev/null 2>&1; then
      ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN && return 0
    else
      ss -ltn 2>/dev/null | grep -q ":$PORT " && return 0
    fi
    return 1
  fi
  return 1
}

port_pid() {
  if ss -ltnp "sport = :$PORT" >/dev/null 2>&1; then
    ss -ltnp "sport = :$PORT" 2>/dev/null | sed -nE 's/.*pid=([0-9]+).*/\1/p' | head -1
  else
    ss -ltnp 2>/dev/null | grep ":$PORT " | sed -nE 's/.*pid=([0-9]+).*/\1/p' | head -1
  fi
}

if port_busy; then
  # ss only prints the short process name ("python"); read /proc/<pid>/cmdline
  # to tell our hub apart from an unrelated service on the same port.
  PORT_PID=$(port_pid || true)
  PORT_CMD=""
  if [[ -n "$PORT_PID" ]]; then
    PORT_CMD=$(tr '\0' ' ' < "/proc/$PORT_PID/cmdline" 2>/dev/null || true)
  fi
  if [[ "$PORT_CMD" == *sentinel_hub_lineage* ]]; then
    note "the hub is already running on :$PORT (pid $PORT_PID) — stopping it for the upgrade"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop sentinel-hub 2>/dev/null || kill "$PORT_PID" 2>/dev/null || true
    else
      kill "$PORT_PID" 2>/dev/null || true
    fi
    sleep 1
    if port_busy; then
      die "port $PORT is still held after stopping the hub — stop it manually or set SENTINEL_PORT"
    fi
  else
    die "port $PORT is in use by pid ${PORT_PID:-?} (${PORT_CMD:-unknown process}) — stop it or set SENTINEL_PORT"
  fi
fi
printf '    ok   port %s is free\n' "$PORT"

command -v systemctl >/dev/null 2>&1 || note "WARN: no systemd — services will be skipped"
if [[ $HUB_ONLY -eq 0 ]]; then
  if [[ ! -f /sys/kernel/btf/vmlinux ]]; then
    note "WARN: no /sys/kernel/btf/vmlinux — CO-RE needs CONFIG_DEBUG_INFO_BTF=y; the hub still works"
    note "      install the kernel's BTF package (e.g. linux-image-$(uname -r)) or run with --hub-only"
  fi
  if ! grep -qw bpf /sys/kernel/security/lsm 2>/dev/null; then
    note "WARN: 'bpf' is not in /sys/kernel/security/lsm — LSM hooks will not attach (boot with lsm=...,bpf)"
  fi
  case "$(uname -m)" in
    x86_64|aarch64|arm64) ;;
    *) note "WARN: untested architecture $(uname -m) — the eBPF build may fail" ;;
  esac
fi
printf '    ok   preflight complete\n'

# ─── [1/8] System dependencies ───
step "Installing system dependencies ($PKG)"
BASE_DEPS=()
case "$PKG" in
  apt-get)
    if [[ $PROGRESS -eq 1 ]]; then apt-get update -q; else apt-get update -qq; fi
    BASE_DEPS=(python3 python3-venv python3-pip rsync curl openssl git sudo) ;;
  pacman)  BASE_DEPS=(python python-pip rsync curl openssl git sudo) ;;
  dnf|yum) BASE_DEPS=(python3 python3-pip rsync curl openssl git sudo) ;;
  zypper)  BASE_DEPS=(python3 python3-pip python3-venv rsync curl openssl git sudo) ;;
esac
pkg_install "${BASE_DEPS[@]}" || die "failed to install base dependencies"
step_ok "base packages installed"

find_python() {
  local c
  for c in ${SENTINEL_PYTHON:-} python3 python3.13 python3.12 python3.11 python3.10; do
    [[ -n "$c" ]] || continue
    command -v "$c" >/dev/null 2>&1 || continue
    if "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
      command -v "$c"
      return 0
    fi
  done
  return 1
}
PYTHON_BIN=$(find_python || true)
[[ -n "$PYTHON_BIN" ]] || die "Python 3.10+ is required (found: $(python3 -V 2>&1)) — install a newer python3 or use a newer distribution"
printf '       ok  using %s (%s)\n' "$PYTHON_BIN" "$("$PYTHON_BIN" -V 2>&1)"

if [[ $HUB_ONLY -eq 0 ]]; then
  TOOLCHAIN=()
  case "$PKG" in
    apt-get) TOOLCHAIN=(clang llvm libbpf-dev libelf-dev gcc make) ;;
    pacman)  TOOLCHAIN=(clang llvm libbpf gcc make) ;;
    dnf|yum) TOOLCHAIN=(clang llvm libbpf-devel libelf-devel gcc make) ;;
    zypper)  TOOLCHAIN=(clang llvm libbpf-devel libelf-devel gcc make) ;;
  esac
  note "installing eBPF toolchain: ${TOOLCHAIN[*]}"
  pkg_install "${TOOLCHAIN[@]}" || note "package install had errors — verifying toolchain below"

  MISSING=""
  for bin in clang gcc make; do
    command -v "$bin" >/dev/null 2>&1 || MISSING="$MISSING $bin"
  done
  BPF_HDR=""
  for d in /usr/include/bpf /usr/local/include/bpf /usr/include/"$(uname -m)"-linux-gnu/bpf; do
    [[ -f "$d/bpf_helpers.h" ]] && BPF_HDR="$d" && break
  done
  if [[ -n "$MISSING" || -z "$BPF_HDR" ]]; then
    echo "       missing:${MISSING:-}" >&2
    if [[ -z "$BPF_HDR" ]]; then echo "       libbpf headers not found (need <include>/bpf/bpf_helpers.h)" >&2; fi
    echo "       Debian/Ubuntu: sudo apt install clang llvm libbpf-dev libelf-dev gcc make" >&2
    echo "       Fedora/RHEL:   sudo dnf install clang llvm libbpf-devel libelf-devel gcc make" >&2
    echo "       Arch:          sudo pacman -S clang llvm libbpf gcc make" >&2
    echo "       Or install the hub only: sudo ./install.sh --hub-only" >&2
    exit 1
  fi
fi

if [[ $HUB_ONLY -eq 0 && $W_NOTIFY -eq 1 ]] && ! command -v notify-send >/dev/null 2>&1; then
  case "$PKG" in
    apt-get) NOTIFY_PKG=libnotify-bin ;;
    zypper)  NOTIFY_PKG=libnotify-tools ;;
    *)       NOTIFY_PKG=libnotify ;;
  esac
  note "installing $NOTIFY_PKG for desktop pop-ups"
  pkg_install "$NOTIFY_PKG" || note "WARN: could not install $NOTIFY_PKG: pop-ups disabled, kills are still logged"
fi

# ─── [2/8] Service user + directories ───
step "Creating service user and directories"
if ! id sentinel >/dev/null 2>&1; then
  NOLOGIN_BIN=$(command -v nologin || echo /usr/sbin/nologin)
  useradd --system --home-dir "$VARLIB" --shell "$NOLOGIN_BIN" sentinel
  note "created system user sentinel"
else
  note "system user sentinel already exists"
fi
install -d -m 755 "$OPT"
install -d -m 750 -o sentinel -g sentinel "$VARLIB"
install -d -m 750 -o sentinel -g sentinel "$VARLIB/reports"
# Sticky + group-writable: the unprivileged hub can create/replace only the
# config files it owns (rules.yaml / geo_rules.json), never sentinel.env or
# trusted_binaries.json (which stay root-owned).
install -d -m 1770 -o root -g sentinel "$ETC"
# Older installs (or a root-run credential sync) can leave state owned by root;
# the hub runs as 'sentinel' and SQLite needs write access to the file AND dir.
chown -R sentinel:sentinel "$VARLIB" 2>/dev/null || true
step_ok "directories ready"

# ─── [3/8] Application files ───
step "Copying application to $OPT"
RSYNC_OPTS=(-a --delete
  --exclude '.venv' --exclude 'build' --exclude 'dist' --exclude '__pycache__'
  --exclude '*.pyc' --exclude 'lineage_db.json' --exclude '.git')
if [[ $PROGRESS -eq 1 ]]; then RSYNC_OPTS+=(--info=progress2 --human-readable); fi
rsync "${RSYNC_OPTS[@]}" "$SRC_DIR"/ "$OPT"/
chown -R sentinel:sentinel "$OPT"
chmod 750 "$OPT"
INSTALL_COMMIT=$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || echo unknown)
{
  echo "commit=$INSTALL_COMMIT"
  echo "installed_at=$(date -Is)"
} > "$OPT/.install-meta"
chmod 644 "$OPT/.install-meta"
chown sentinel:sentinel "$OPT/.install-meta"
step_ok "source copied (${INSTALL_COMMIT:0:12})"

# ─── [4/8] Python environment ───
step "Preparing Python environment"
export PIP_DISABLE_PIP_VERSION_CHECK=1
if [[ -x "$OPT/.venv/bin/python" ]]; then
  note "reusing existing virtualenv"
  if ! "$OPT/.venv/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
    note "existing virtualenv has Python < 3.10 — recreating it"
    rm -rf "$OPT/.venv"
  fi
fi
if [[ -x "$OPT/.venv/bin/python" ]]; then
  :
else
  note "creating virtualenv"
  spinner_start "creating virtualenv"
  "$PYTHON_BIN" -m venv "$OPT/.venv"
  spinner_stop
fi
[[ -x "$OPT/.venv/bin/pip" ]] || "$OPT/.venv/bin/python" -m ensurepip --upgrade >/dev/null 2>&1 || true
note "installing requirements (this is the slowest step; cached wheels make re-runs fast)"
PIP_FLAGS=(--no-input)
if [[ $PROGRESS -eq 1 ]]; then PIP_FLAGS+=(--progress-bar on); else PIP_FLAGS+=(--quiet); fi
if ! "$OPT/.venv/bin/pip" install "${PIP_FLAGS[@]}" -r "$OPT/requirements.txt"; then
  note "requirements.txt failed — falling back to explicit package list"
  "$OPT/.venv/bin/pip" install "${PIP_FLAGS[@]}" \
    "flask>=3.0.0" "pyyaml>=6.0" "requests>=2.31.0" "psutil>=5.9.0" \
    "geoip2>=4.7.0" "gunicorn>=21.2.0"
fi
chown -R sentinel:sentinel "$OPT/.venv"
step_ok "Python deps installed"

# ─── [5/8] eBPF build ───
step "Building CO-RE eBPF object and libbpf loader"
if [[ $HUB_ONLY -eq 1 ]]; then
  note "skipped (hub only)"
  step_ok "skipped"
else
  MAKE=(make)
  if command -v ccache >/dev/null 2>&1; then MAKE=(make CLANG="ccache clang"); fi
  ARCH=$(uname -m)
  BPF_ARGS=()
  case "$ARCH" in
    x86_64) : ;;
    aarch64|arm64)
      # The checked-in Makefile defaults to __TARGET_ARCH_x86; override the
      # CO-RE flags on ARM so struct layouts (pt_regs) match the running kernel.
      BPF_INC_ROOT=""
      for d in /usr/include/bpf /usr/local/include/bpf "/usr/include/${ARCH}-linux-gnu/bpf"; do
        if [[ -f "$d/bpf_helpers.h" ]]; then BPF_INC_ROOT=$(dirname "$d"); break; fi
      done
      BPF_FLAGS="-target bpf -D__TARGET_ARCH_arm64 -I./ebpf"
      [[ -n "$BPF_INC_ROOT" ]] && BPF_FLAGS+=" -I$BPF_INC_ROOT"
      BPF_FLAGS+=" -Wall -O2 -g"
      BPF_ARGS=(BPF_CFLAGS_CORE="$BPF_FLAGS")
      ;;
    *)
      note "WARN: untested architecture $ARCH — trying default eBPF flags"
      ;;
  esac
  spinner_start "compiling eBPF (clang) and loader (gcc)"
  if ( cd "$OPT" && "${MAKE[@]}" build-core build-loader "${BPF_ARGS[@]}" >/tmp/sentinel-build.log 2>&1 ); then
    spinner_stop
    for f in "$OPT/build/sentinel_lineage_core.o" "$OPT/build/sentinel-loader"; do
      [[ -s "$f" ]] || { cat /tmp/sentinel-build.log >&2; die "build did not produce $f"; }
    done
    chown -R sentinel:sentinel "$OPT/build"
    step_ok "built sentinel_lineage_core.o + sentinel-loader"
  else
    spinner_stop
    cat /tmp/sentinel-build.log >&2
    die "eBPF build failed — re-run with --hub-only to install just the dashboard"
  fi
fi

# ─── [6/8] Config + secrets ───
step "Writing configuration and secrets"
for f in rules.yaml geo_rules.json trusted_binaries.json; do
  if [[ -f "$OPT/config/$f" && ! -f "$ETC/$f" ]]; then cp "$OPT/config/$f" "$ETC/$f"; fi
done
# The hub's admin API saves rules/geo with an atomic rename, so the files AND
# directory must be writable by the service account. trusted_binaries.json and
# sentinel.env stay root-owned; the sticky directory prevents replacing them.
for f in rules.yaml geo_rules.json; do
  if [[ -f "$ETC/$f" ]]; then
    chown sentinel:sentinel "$ETC/$f"
    chmod 640 "$ETC/$f"
  fi
done
[[ -f "$ETC/trusted_binaries.json" ]] && chmod 644 "$ETC/trusted_binaries.json"

GEN_CAT=$ETC/sentinel.env
EXISTING_INSTALL=0
[[ -f "$GEN_CAT" ]] && EXISTING_INSTALL=1

if [[ $EXISTING_INSTALL -eq 0 ]]; then
  sed -e "s#/opt/sentinel/config#$ETC#g" \
      -e "s#^SENTINEL_DB=.*#SENTINEL_DB=$VARLIB/lineage_db.json#" \
      -e "s#^SENTINEL_AGENT_DB=.*#SENTINEL_AGENT_DB=$VARLIB/agent_state.json#" \
      "$OPT/.env.example" > "$GEN_CAT"
else
  note "keeping existing $GEN_CAT"
fi

# Merge newly introduced non-secret defaults into an existing env file without
# touching any operator-set value (and never appending CHANGE_ME placeholders).
merge_env_defaults() {
  local key val line
  while IFS= read -r line; do
    [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || continue
    key="${BASH_REMATCH[1]}"
    val="${BASH_REMATCH[2]}"
    [[ -n "$val" ]] || continue
    [[ "$val" == CHANGE_ME* ]] && continue
    grep -q "^${key}=" "$GEN_CAT" 2>/dev/null && continue
    printf '%s=%s\n' "$key" "$val" >> "$GEN_CAT"
    note "env: added default $key"
  done < "$OPT/.env.example"
}
merge_env_defaults

set_secret() {  # key value — replace the line, whatever it currently holds
  local key=$1 val=$2 tmp
  tmp=$(mktemp)
  grep -v "^${key}=" "$GEN_CAT" > "$tmp" 2>/dev/null || true
  printf '%s=%s\n' "$key" "$val" >> "$tmp"
  cat "$tmp" > "$GEN_CAT"
  rm -f "$tmp"
}

gen_password() {
  # 32 hex chars: auto-generated, no quoting hazards, comfortably > the 12-char floor
  openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

admin_db_user() {  # username — true when the SQLite users table already has it
  "$OPT/.venv/bin/python" - "$VARLIB/sentinel.db" "$1" <<'PY'
import os, sqlite3, sys
row = None
if os.path.exists(sys.argv[1]):
    try:
        row = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True).execute(
            "SELECT 1 FROM users WHERE username=?", (sys.argv[2],)).fetchone()
    except sqlite3.Error:
        row = None
raise SystemExit(0 if row else 1)
PY
}

add_secret() {  # key value — set when missing OR still a CHANGE_ME placeholder
  local key=$1 val=$2 cur=""
  cur=$(grep -m1 "^${key}=" "$GEN_CAT" 2>/dev/null | cut -d= -f2- || true)
  if [[ -z "$cur" || "$cur" == CHANGE_ME* ]]; then
    set_secret "$key" "$val"
  fi
}

ADMIN_PW=""
ADMIN_USER_EXISTING=$(grep -m1 '^SENTINEL_ADMIN_USER=' "$GEN_CAT" 2>/dev/null | cut -d= -f2- || true)
ADMIN_USER_EXISTING=${ADMIN_USER_EXISTING:-admin}
if [[ $EXISTING_INSTALL -eq 1 && $RESET_CREDS -eq 0 ]]; then
  CUR_PW=$(grep -m1 '^SENTINEL_ADMIN_PASSWORD=' "$GEN_CAT" 2>/dev/null | cut -d= -f2- || true)
  if [[ -z "$CUR_PW" ]] && admin_db_user "$ADMIN_USER_EXISTING"; then
    # A previous run scrubbed the plaintext after hashing it into SQLite. The
    # DB hash is authoritative — never rotate the password implicitly.
    note "dashboard password already set — plaintext no longer in the env file"
  elif [[ -z "$CUR_PW" || "$CUR_PW" == CHANGE_ME* || ${#CUR_PW} -lt 12 ]]; then
    # Older installs copied the placeholder, or a legacy password is below the
    # 12-char floor — either way the hub would refuse to boot, so regenerate.
    ADMIN_PW=$(gen_password)
    set_secret "SENTINEL_ADMIN_PASSWORD" "$ADMIN_PW"
    note "dashboard password auto-generated — printed below"
  else
    note "existing installation detected — credentials preserved"
  fi
  add_secret "SENTINEL_ADMIN_USER" "admin"
else
  ADMIN_PW=$(gen_password)
  add_secret "SENTINEL_ADMIN_USER" "admin"
  if [[ $RESET_CREDS -eq 1 && $EXISTING_INSTALL -eq 1 ]]; then
    set_secret "SENTINEL_ADMIN_PASSWORD" "$ADMIN_PW"
  else
    add_secret "SENTINEL_ADMIN_PASSWORD" "$ADMIN_PW"
  fi
fi

add_secret "SENTINEL_AGENT_KEY"      "$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | xxd -p -c 64)"
add_secret "SENTINEL_SESSION_SECRET" "$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | xxd -p -c 64)"
add_secret "SENTINEL_ALLOWLIST_KEY"  "$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | xxd -p -c 64)"
add_secret "SENTINEL_DB_PATH"        "$VARLIB/sentinel.db"
# Pin updates to a tag when installing from one; otherwise say out loud that
# branch installs are unverified so production never gets a silent trust gap.
# add_secret only fills gaps, so an operator's existing SENTINEL_UPDATE_REF is
# never overwritten on re-runs.
UPDATE_TAG=$(git -C "$SRC_DIR" describe --tags --exact-match 2>/dev/null || true)
if [[ -n "$UPDATE_TAG" ]]; then
  add_secret "SENTINEL_UPDATE_REF"    "$UPDATE_TAG"
  add_secret "SENTINEL_UPDATE_VERIFY" "1"
  note "updates pinned to signed tag $UPDATE_TAG (signature required)"
else
  UPDATE_BRANCH=$(git -C "$SRC_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo master)
  [[ "$UPDATE_BRANCH" == "HEAD" ]] && UPDATE_BRANCH=master
  add_secret "SENTINEL_UPDATE_REF"    "$UPDATE_BRANCH"
  add_secret "SENTINEL_UPDATE_VERIFY" "0"
  note "WARN: installed from branch '$UPDATE_BRANCH' — updates are UNVERIFIED."
  note "      Install from a signed tag for a production trust chain."
fi

# Release-signing trust anchor: verify-tag/verify-commit needs the public key.
SIGNING_PUB="$SRC_DIR/docs/signing-key.pub"
if [[ -f "$SIGNING_PUB" ]] && command -v ssh-keygen >/dev/null 2>&1; then
  install -d -m 755 /etc/sentinel
  { printf '* '; tr -d '\n' < "$SIGNING_PUB"; printf '\n'; } > /etc/sentinel/allowed_signers
  chmod 644 /etc/sentinel/allowed_signers
  if command -v git >/dev/null 2>&1; then
    git config --system gpg.ssh.allowedSignersFile /etc/sentinel/allowed_signers 2>/dev/null || true
    git config --system gpg.format ssh 2>/dev/null || true
  fi
  note "release signing key installed (allowed_signers)"
fi

# Choices from the setup questions / flags. Written every run so a re-install
# with new answers takes effect; untouched when the wizard did not run.
put() {  # key value explicit(1|0): explicit answers win; otherwise only fill gaps
  if [[ "$3" == 1 ]]; then set_secret "$1" "$2"; else add_secret "$1" "$2"; fi
}
put "SENTINEL_PORT" "$PORT" "$X_PORT"
put "SENTINEL_BIND" "$W_BIND" "$X_BIND"
[[ "$X_PORT" == 1 ]] && set_secret "SENTINEL_COLLECTOR_URL" "http://127.0.0.1:$PORT/api/v1/telemetry"
put "SENTINEL_RETENTION_DAYS" "$W_RETENTION" "$X_RET"
if [[ $HUB_ONLY -eq 0 ]]; then
  put "SENTINEL_DRY_RUN" "$([[ $W_MODE == enforce ]] && echo 0 || echo 1)" "$X_MODE"
  put "SENTINEL_NOTIFY" "$W_NOTIFY" "$X_NOTIFY"
  add_secret "SENTINEL_KILL_LOG" "$VARLIB/kills.log"
fi
if [[ -n "$W_PASSWORD" ]]; then
  ADMIN_PW=""
  set_secret "SENTINEL_ADMIN_PASSWORD" "$W_PASSWORD"
fi

# Never leave a placeholder behind: the hub refuses to boot on one.
if grep -q '=CHANGE_ME' "$GEN_CAT"; then
  die "$GEN_CAT still contains CHANGE_ME placeholders — edit it and re-run"
fi
chmod 600 "$GEN_CAT"
chown root:sentinel "$GEN_CAT" 2>/dev/null || chown root:root "$GEN_CAT"
if [[ $HUB_ONLY -eq 0 ]]; then
  ln -sf "$OPT/tools/sentinel-kills" /usr/local/bin/sentinel-kills 2>/dev/null || true
  touch "$VARLIB/kills.log" && chown sentinel:sentinel "$VARLIB/kills.log" && chmod 640 "$VARLIB/kills.log"
fi
step_ok "config in $ETC"

# ─── [7/8] systemd services ───
step "Installing and starting services"
# Management CLI: a symlink so `sentinelctl` resolves the repo root correctly.
chmod 755 "$OPT/tools/sentinelctl.py" 2>/dev/null || true
chmod 755 "$OPT/tools/update_cve_definitions.py" 2>/dev/null || true
chmod 755 "$OPT/tools/admin_recovery.py" 2>/dev/null || true
ln -sfn "$OPT/tools/sentinelctl.py" /usr/local/bin/sentinelctl
note "installed command: sentinelctl"

SYSTEMD=0
if command -v systemctl >/dev/null 2>&1; then
  SYSTEMD=1
  install -m 644 "$SRC_DIR/deploy/sentinel-hub.service" /etc/systemd/system/
  install -m 644 "$SRC_DIR/deploy/sentinel-update.service" /etc/systemd/system/
  install -m 644 "$SRC_DIR/deploy/sentinel-cve-update.service" /etc/systemd/system/
  install -m 644 "$SRC_DIR/deploy/sentinel-cve-update.timer" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now sentinel-cve-update.timer >/dev/null 2>&1 \
    || note "WARN: could not enable sentinel-cve-update.timer (CVE definitions will not auto-refresh)"
  systemctl enable --now sentinel-hub
  # wait for the hub to actually answer: the agent's first POST should land
  HUB_UP=0
  for _ in $(seq 1 40); do
    if curl -sf --max-time 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then HUB_UP=1; break; fi
    sleep 0.5
  done
  [[ $HUB_UP -eq 1 ]] && note "sentinel-hub enabled + running at boot" \
                      || note "WARN: hub did not answer /health within 20s"


  # Let the unprivileged hub trigger exactly one root action: the updater.
  SUDOERS_FILE=/etc/sudoers.d/sentinel-update
  SYSTEMCTL_BIN=$(command -v systemctl || echo /usr/bin/systemctl)
  if ! command -v sudo >/dev/null 2>&1; then
    rm -f "$SUDOERS_FILE"
    note "WARN: sudo is not installed — dashboard updates disabled (install sudo or run install.sh again)"
  else
    printf 'sentinel ALL=(root) NOPASSWD: %s start --no-block sentinel-update.service\n' "$SYSTEMCTL_BIN" > "$SUDOERS_FILE"
    chmod 440 "$SUDOERS_FILE"
    if command -v visudo >/dev/null 2>&1 && ! visudo -cf "$SUDOERS_FILE" >/dev/null 2>&1; then
      rm -f "$SUDOERS_FILE"
      note "WARN: sudoers drop-in failed validation — dashboard updates disabled"
    else
      note "dashboard update trigger installed"
    fi
  fi

  if [[ $HUB_ONLY -eq 0 ]]; then
    [[ -f /sys/kernel/btf/vmlinux ]] \
      || note "WARN: no /sys/kernel/btf/vmlinux — CO-RE needs CONFIG_DEBUG_INFO_BTF=y"
    grep -qw bpf /sys/kernel/security/lsm 2>/dev/null \
      || note "WARN: 'bpf' not in the LSM list — LSM hooks will not attach (boot with lsm=...,bpf)"

    # eBPF tracepoints attach through tracefs; minimal installs often skip it.
    TRACE_READY=0
    for t in /sys/kernel/tracing /sys/kernel/debug/tracing; do
      [ -d "$t/events" ] && TRACE_READY=1
    done
    if [[ $TRACE_READY -eq 0 ]]; then
      mkdir -p /sys/kernel/tracing 2>/dev/null || true
      mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null \
        || mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null \
        || true
      for t in /sys/kernel/tracing /sys/kernel/debug/tracing; do
        [ -d "$t/events" ] && TRACE_READY=1
      done
    fi
    if [[ $TRACE_READY -eq 1 ]]; then
      note "tracefs available (eBPF tracepoints can attach)"
    else
      note "WARN: tracefs is not mounted — the loader will report 'not all programs attached'"
      note "      mount it with: sudo mount -t tracefs tracefs /sys/kernel/tracing"
    fi

    install -m 644 "$SRC_DIR/deploy/sentinel-agent.service" /etc/systemd/system/
    systemctl daemon-reload
    # enabled = it comes back after every reboot without an operator
    systemctl enable sentinel-agent >/dev/null 2>&1 || true
    systemctl reset-failed sentinel-agent >/dev/null 2>&1 || true

    if [[ $HUB_UP -eq 1 ]]; then
      : # hub already healthy; start straight away
    else
      for _ in $(seq 1 20); do
        curl -sf --max-time 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break
        sleep 0.5
      done
    fi

    systemctl start sentinel-agent >/dev/null 2>&1 || true
    AGENT_UP=0
    for _ in $(seq 1 20); do
      if systemctl is-active --quiet sentinel-agent; then AGENT_UP=1; break; fi
      sleep 0.5
    done
    # one retry: a boot-time BPF load failure can be transient (module/bpf fs)
    if [[ $AGENT_UP -eq 0 ]]; then
      systemctl reset-failed sentinel-agent >/dev/null 2>&1 || true
      systemctl start sentinel-agent >/dev/null 2>&1 || true
      for _ in $(seq 1 20); do
        if systemctl is-active --quiet sentinel-agent; then AGENT_UP=1; break; fi
        sleep 0.5
      done
    fi

    if [[ $AGENT_UP -eq 1 ]]; then
      note "sentinel-agent enabled + running at boot"
    else
      note "WARN: sentinel-agent is not active — it will keep retrying every 5s"
      note "      hub still works; last agent lines:"
      command -v journalctl >/dev/null 2>&1 \
        && journalctl -u sentinel-agent -n 10 --no-pager 2>/dev/null | sed 's/^/       /' \
        || true
    fi
  fi
  step_ok "services installed"
else
  note "systemd not available — services skipped"
  note "start manually: $OPT/.venv/bin/python $OPT/collector/sentinel_hub_lineage.py"
  step_ok "skipped"
fi

# ─── [8/8] Credentials sync + health check ───
step "Syncing credentials and verifying the installation"
ADMIN_PW_SYNCED=$(grep "^SENTINEL_ADMIN_PASSWORD=" "$GEN_CAT" | head -1 | cut -d= -f2-)
ADMIN_USER_SYNCED=$(grep "^SENTINEL_ADMIN_USER=" "$GEN_CAT" | head -1 | cut -d= -f2-)
AGENT_KEY_SYNCED=$(grep "^SENTINEL_AGENT_KEY=" "$GEN_CAT" | head -1 | cut -d= -f2-)
if [[ -n "$ADMIN_PW_SYNCED" ]]; then
  "$OPT/.venv/bin/python" - <<PYEOF
import sys
sys.path.insert(0, "$OPT/collector")
import os
os.environ.setdefault("SENTINEL_DB_PATH", "$VARLIB/sentinel.db")
import sentinel_auth as sa
sa.ensure_user("$ADMIN_USER_SYNCED", """$ADMIN_PW_SYNCED""", reset=True)
PYEOF
elif admin_db_user "$ADMIN_USER_SYNCED"; then
  note "admin password stays as a SQLite hash only (env value already scrubbed)"
else
  die "no dashboard credential: SENTINEL_ADMIN_PASSWORD is unset and '$ADMIN_USER_SYNCED' has no DB user"
fi

# This heredoc ran as root: give the DB (and any -wal/-shm) back to the service user.
chown -R sentinel:sentinel "$VARLIB"
if [[ $SYSTEMD -eq 1 ]]; then
  systemctl restart sentinel-hub
fi

CHECKS_PASS=0; CHECKS_FAIL=0; CHECKS_WARN=0
pass_chk() { printf '       PASS  %s\n' "$1"; CHECKS_PASS=$((CHECKS_PASS + 1)); }
fail_chk() { printf '       FAIL  %s\n' "$1"; CHECKS_FAIL=$((CHECKS_FAIL + 1)); }
warn_chk() { printf '       WARN  %s\n' "$1"; CHECKS_WARN=$((CHECKS_WARN + 1)); }
run_chk()  { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass_chk "$label"; else fail_chk "$label"; fi; }
run_warn() { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass_chk "$label"; else warn_chk "$label"; fi; }

have_file()       { [[ -s "$1" ]]; }
have_exe()        { [[ -x "$1" ]]; }
no_placeholders() { ! grep -q '=CHANGE_ME' "$1"; }
admin_pw_ok() {
  local pw
  pw=$(grep -m1 '^SENTINEL_ADMIN_PASSWORD=' "$GEN_CAT" 2>/dev/null | cut -d= -f2- || true)
  if [[ -z "$pw" ]]; then
    # Plaintext scrubbed after the first verified install: the DB hash is the credential.
    admin_db_user "$ADMIN_USER_SYNCED"
    return
  fi
  [[ "$pw" != CHANGE_ME* && ${#pw} -ge 12 ]]
}
env_perms()       { [[ "$(stat -c %a "$1" 2>/dev/null)" == "600" ]]; }
py_import()       { "$OPT/.venv/bin/python" -c "import $1"; }
health_ok()       { curl -sf --max-time 3 -H "X-Sentinel-Key: ${AGENT_KEY_SYNCED:-}" "http://127.0.0.1:$PORT/health" 2>/dev/null | grep -qE '"status":"(ok|healthy)"'; }
page_ok()         { curl -sf --max-time 3 -o /dev/null "http://127.0.0.1:$PORT/login"; }
agent_active()    { systemctl is-active --quiet sentinel-agent 2>/dev/null; }
hub_enabled()     { systemctl is-enabled --quiet sentinel-hub 2>/dev/null; }
agent_enabled()   { systemctl is-enabled --quiet sentinel-agent 2>/dev/null; }
update_ready()    { [[ -f /etc/sudoers.d/sentinel-update ]] && [[ -f /etc/systemd/system/sentinel-update.service ]]; }
state_owned()     { [[ "$(stat -c %U "$VARLIB" 2>/dev/null)" == "sentinel" ]] && \
                    { [[ ! -e "$VARLIB/sentinel.db" ]] || [[ "$(stat -c %U "$VARLIB/sentinel.db")" == "sentinel" ]]; }; }
hub_config_owned(){ local f; for f in rules.yaml geo_rules.json; do
                      [[ "$(stat -c %U "$ETC/$f" 2>/dev/null)" == "sentinel" ]] || return 1
                    done; }
rules_ok()        { "$OPT/.venv/bin/python" "$OPT/tools/validate_rules.py" "$ETC/rules.yaml" 2>&1 | grep -q "All rules passed"; }
login_ok() {
  if [[ -z "$ADMIN_PW_SYNCED" ]]; then
    # Plaintext is gone; the installer already hashed this password and a
    # previous run verified it. Check the DB credential instead of a login.
    admin_db_user "$ADMIN_USER_SYNCED"
    return
  fi
  PORT="$PORT" CHECK_PW="$ADMIN_PW_SYNCED" CHECK_USER="$ADMIN_USER_SYNCED" "$OPT/.venv/bin/python" - <<'PYLOGIN'
import json, os, urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:%s/api/v1/login" % os.environ["PORT"],
    data=json.dumps({"username": os.environ.get("CHECK_USER", "admin"),
                     "password": os.environ["CHECK_PW"]}).encode(),
    headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        ok = json.load(r).get("ok") is True
except Exception:
    ok = False
raise SystemExit(0 if ok else 1)
PYLOGIN
}

# Wait for the hub once (systemd path only); the checks below reuse the result.
if [[ $SYSTEMD -eq 1 ]]; then
  for _ in $(seq 1 20); do health_ok && break; sleep 1; done
fi

printf '       -- verification --\n'
run_chk  "secrets have no CHANGE_ME placeholders" no_placeholders "$GEN_CAT"
run_chk  "dashboard credential present (env password or DB hash)" admin_pw_ok
run_chk  "secret file permissions are 600" env_perms "$GEN_CAT"
run_chk  "state dir and auth DB owned by sentinel" state_owned
run_chk  "rules/geo config writable by the hub service" hub_config_owned
run_warn "dashboard self-update wired" update_ready
run_chk  "Python env imports flask" py_import flask
run_chk  "Python env imports yaml" py_import yaml
run_chk  "Python env imports requests" py_import requests
run_chk  "Python env imports psutil" py_import psutil
run_chk  "Python env imports geoip2" py_import geoip2
run_chk  "Python env imports gunicorn" py_import gunicorn
run_warn "sentinelctl command installed" have_exe /usr/local/bin/sentinelctl
run_chk  "rules file validates" rules_ok
if [[ $SYSTEMD -eq 1 ]]; then
  run_chk  "hub /health is healthy" health_ok
  run_chk  "dashboard login page reachable" page_ok
  run_chk  "admin login verified (or DB credential present)" login_ok
else
  # No service manager: the operator starts the hub by hand, so don't fail the install.
  run_warn "hub /health is healthy (start it manually)" health_ok
  run_warn "dashboard login page reachable (start it manually)" page_ok
  run_warn "admin login verified (start it manually)" login_ok
fi
run_chk  "sentinel-hub enabled at boot" hub_enabled
if [[ $HUB_ONLY -eq 0 ]]; then
  run_chk  "CO-RE object built" have_file "$OPT/build/sentinel_lineage_core.o"
  run_chk  "libbpf loader built" have_exe "$OPT/build/sentinel-loader"
  run_chk  "sentinel-agent enabled at boot" agent_enabled
  run_warn "sentinel-agent is active" agent_active
fi

if [[ $CHECKS_FAIL -eq 0 ]]; then
  step_ok "verification passed (${CHECKS_PASS} passed, ${CHECKS_WARN} warning(s))"
else
  note "WARN: ${CHECKS_FAIL} check(s) failed — collecting diagnostics"
  if command -v ss >/dev/null 2>&1; then
    HOLDER=$(ss -ltnp 2>/dev/null | awk -v p=":$PORT" '$4 ~ p {print $0; exit}')
    [[ -n "$HOLDER" ]] && note "port $PORT held by: $HOLDER"
  fi
  if [[ $SYSTEMD -eq 1 ]]; then
    note "unit state: $(systemctl is-active sentinel-hub 2>/dev/null || true) / $(systemctl is-enabled sentinel-hub 2>/dev/null || true)"
    if command -v journalctl >/dev/null 2>&1; then
      printf '       -- last sentinel-hub log lines --\n'
      journalctl -u sentinel-hub -n 30 --no-pager 2>/dev/null | sed 's/^/       /'
    fi
  fi
  step_ok "verification failed (${CHECKS_FAIL} failed, ${CHECKS_PASS} passed)"
fi

# ─── Summary ───
TOTAL_TIME=$(( $(date +%s) - INSTALL_START ))
printf '\n─────────────────────────────────────────────────────────────\n'
printf '  Project SENTINEL installed in %ss\n\n' "$TOTAL_TIME"
printf '  Dashboard : http://127.0.0.1:%s/\n' "$PORT"
printf '              (set SENTINEL_BIND=0.0.0.0 in %s to expose it; put TLS in front)\n' "$GEN_CAT"
printf '  Config    : %s\n' "$GEN_CAT"
printf '  State     : %s\n' "$VARLIB"
printf '  Logs      : journalctl -u sentinel-hub -f\n'
if [[ $HUB_ONLY -eq 0 ]]; then
  printf '  Agent log : journalctl -u sentinel-agent -f\n'
  printf '  Kills     : sudo sentinel-kills   (-f to follow live)\n'
  if [[ $W_MODE == learn ]]; then
    printf '  Mode      : LEARN (log only). When the alerts look right, switch on enforcement:\n'
    printf '              sudo sed -i "s/^SENTINEL_DRY_RUN=.*/SENTINEL_DRY_RUN=0/" %s && sudo systemctl restart sentinel-agent\n' "$GEN_CAT"
  else
    printf '  Mode      : ENFORCE (kills matching processes)\n'
  fi
fi
if [[ $SYSTEMD -eq 1 ]]; then
  printf '  Boot      : hub %s, agent %s (auto-start on reboot)\n' \
    "$(systemctl is-enabled sentinel-hub 2>/dev/null || echo unknown)" \
    "$([[ $HUB_ONLY -eq 0 ]] && systemctl is-enabled sentinel-agent 2>/dev/null || echo n/a)"
fi
printf '  Checks    : %s passed, %s failed, %s warning(s)\n' "$CHECKS_PASS" "$CHECKS_FAIL" "$CHECKS_WARN"
printf '  Uninstall : sudo %s/uninstall.sh\n' "$OPT"

if [[ -n "$ADMIN_PW" ]]; then
  printf '\n┌──────────────────────────────────────────────────────┐\n'
  printf '│  DASHBOARD LOGIN (save this — shown once)            │\n'
  printf '│    user: %-45s│\n' "admin"
  printf '│    pass: %-45s│\n' "$ADMIN_PW"
  printf '└──────────────────────────────────────────────────────┘\n'
else
  printf '\n  Dashboard password: set (scrypt hash in the state DB, not in %s)\n' "$GEN_CAT"
  printf '  Rotate it with   : sudo %s/install.sh --reset-credentials\n' "$OPT"
fi
printf '─────────────────────────────────────────────────────────────\n'

# The hub owns the scrypt hash in SQLite; the plaintext is only needed until it
# has been applied, verified and printed once. Scrub it on a clean run so the
# env file stops revealing the password and the hub starts from the DB hash.
if [[ -n "$ADMIN_PW_SYNCED" && ${CHECKS_FAIL:-0} -eq 0 ]]; then
  set_secret "SENTINEL_ADMIN_PASSWORD" ""
  chmod 600 "$GEN_CAT"
  note "plaintext admin password removed from $GEN_CAT (hash stays in SQLite)"
fi

if [[ ${CHECKS_FAIL:-0} -gt 0 ]]; then
  printf '\n  !! %s verification check(s) failed — see the output above.\n' "$CHECKS_FAIL"
  exit 1
fi
