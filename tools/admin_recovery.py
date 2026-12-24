#!/usr/bin/env python3
"""Offline account recovery for SENTINEL (run as root on the hub host).

Use when the only admin is locked out, lost their TOTP device, or needs an
out-of-band password reset. Changes the local SQLite database directly and
records an audit entry; all existing sessions are revoked for password/2FA
changes.

Examples:
  sudo python3 tools/admin_recovery.py --user admin --reset-2fa
  sudo python3 tools/admin_recovery.py --user admin --reset-password
  sudo python3 tools/admin_recovery.py --list
"""
import argparse
import getpass
import os
import sys
from pathlib import Path


def _load_env(path: str) -> None:
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="SENTINEL offline admin recovery")
    parser.add_argument("--user", default=os.getenv("SENTINEL_ADMIN_USER", "admin"))
    parser.add_argument("--reset-2fa", action="store_true", help="disable TOTP/recovery codes for the user")
    parser.add_argument("--reset-password", action="store_true", help="prompt for a new password")
    parser.add_argument("--set-role", choices=("admin", "operator", "viewer"))
    parser.add_argument("--disable", action="store_true")
    parser.add_argument("--enable", action="store_true")
    parser.add_argument("--list", action="store_true", help="list local users")
    parser.add_argument("--env-file", default="/etc/sentinel/sentinel.env")
    args = parser.parse_args(argv)

    _load_env(args.env_file)
    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root / "collector"))
    try:
        import sentinel_auth as sa
    except Exception as exc:
        print(f"Cannot load SENTINEL auth: {exc}", file=sys.stderr)
        return 2

    try:
        sa.db_init()
    except Exception as exc:
        print(f"Cannot open the SENTINEL database: {exc}", file=sys.stderr)
        return 2

    if args.list:
        for user in sa.list_users():
            print(f"{user['username']}: role={user['role']} disabled={user['disabled']} "
                  f"2fa={user['totp_enabled']} last_login={user['last_login']}")
        return 0

    username = args.user
    if not sa.get_user(username):
        print(f"User not found: {username}", file=sys.stderr)
        return 1
    changed = False
    try:
        if args.reset_2fa:
            sa.totp_disable(username, actor="admin-recovery")
            print(f"2FA disabled for {username}")
            changed = True
        if args.reset_password:
            first = getpass.getpass(f"New password for {username}: ")
            second = getpass.getpass("Repeat new password: ")
            if first != second:
                print("Passwords do not match", file=sys.stderr)
                return 1
            sa.set_password(username, first, actor="admin-recovery", revoke_sessions=True)
            print(f"Password reset for {username}; existing sessions revoked")
            changed = True
        if args.set_role:
            sa.set_role(username, args.set_role, actor="admin-recovery")
            print(f"{username} is now {args.set_role}")
            changed = True
        if args.disable:
            sa.set_disabled(username, True, actor="admin-recovery")
            print(f"{username} disabled")
            changed = True
        if args.enable:
            sa.set_disabled(username, False, actor="admin-recovery")
            print(f"{username} enabled")
            changed = True
    except (ValueError, OSError) as exc:
        print(f"Recovery failed: {exc}", file=sys.stderr)
        return 1
    if not changed:
        print("No action selected. Use --help.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
