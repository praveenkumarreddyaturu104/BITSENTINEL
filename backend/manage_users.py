"""
Admin CLI to disable/enable accounts or reset passwords (FIX 7).

Usage:
    python -m backend.manage_users disable <username>
    python -m backend.manage_users enable <username>
    python -m backend.manage_users reset-password <username>

Security notes:
- Never accepts passwords on CLI arguments (reads getpass or NEW_USER_PASSWORD env var).
- Never prints passwords, hashes, or DATABASE_URL.
- Disabling or resetting immediately sets session_invalid_before so all active sessions end.
"""
from __future__ import annotations

import getpass
import os
import sys

from backend.services.auth_service import auth_service, validate_password_policy
from backend.services.auth_store import auth_store


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2 or args[0] not in ("disable", "enable", "reset-password"):
        print("Usage: python -m backend.manage_users {disable|enable|reset-password} <username>", file=sys.stderr)
        return 2

    cmd, username = args[0], args[1].strip().lower()
    if not username:
        print("Username must not be empty.", file=sys.stderr)
        return 2

    if cmd == "disable":
        ok = auth_service.disable_user(username)
        if not ok:
            print(f"Account '{username}' not found.", file=sys.stderr)
            return 1
        print(f"Account '{username}' disabled and active sessions invalidated.")
        return 0

    if cmd == "enable":
        ok = auth_store.set_user_active(username, True)
        if not ok:
            print(f"Account '{username}' not found.", file=sys.stderr)
            return 1
        print(f"Account '{username}' enabled.")
        return 0

    if cmd == "reset-password":
        pw = os.getenv("NEW_USER_PASSWORD") or getpass.getpass(f"New password for '{username}': ")
        ok_pol, reason = validate_password_policy(username, pw)
        if not ok_pol:
            print(f"Password rejected: {reason}.", file=sys.stderr)
            return 1
        ok = auth_service.reset_user_password(username, pw)
        if not ok:
            print(f"Account '{username}' not found.", file=sys.stderr)
            return 1
        print(f"Password updated for '{username}' and active sessions invalidated.")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
