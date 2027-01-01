"""Replace one direct SSH enrollment without changing identities or peer access."""

import json
import os
import pwd
import subprocess
import sys
import time
from pathlib import Path

from domain_system import claims, contact_ssh, online
from domain_system.account_registry import Publication
from domain_system.accounts import CONTACT_LOGIN, HOMES, Directory, User, read_directory
from domain_system.authority import locked
from domain_system.contact_setup import key
from domain_system.initialize import (
    CONFIG,
    authorize,
    enrollment,
    visible_users,
)

PUBLIC = Path("/etc/domain-identities.json")
AUTHORIZED = Path("/etc/ssh/domain-users")


def rotation_target(previous: Directory, desired: Directory, identity: str) -> User:
    """Account and group changes require a reviewed directory and a drained deployment."""
    if previous != desired:
        raise ValueError("Directory changed")
    return active_user(previous, identity)


def active_user(directory: Directory, identity: str) -> User:
    for user in directory.active_users():
        if user.identity == identity:
            return user
    raise ValueError("Inactive account")


def verify_peers(state: Publication, identity: str) -> None:
    previous = state.admitted
    if json.loads(PUBLIC.read_bytes()) != visible_users(previous):
        raise ValueError("Inconsistent active directory")
    active = {u.name for u in previous.active_users()}
    if {p.name for p in AUTHORIZED.iterdir()} - {CONTACT_LOGIN} != active:
        raise ValueError("Unexpected active enrollment")
    for user in previous.active_users():
        if user.identity == identity:
            continue
        expected = enrollment(user, state.threads.get(key(user.identity)))
        if (AUTHORIZED / user.name).read_bytes() != expected:
            raise ValueError("Unrelated enrollment changed")


def account_present(user: User) -> bool:
    try:
        entry = pwd.getpwnam(user.name)
    except KeyError:
        return False
    if (entry.pw_uid, entry.pw_gid, entry.pw_dir) != (user.uid, user.uid, str(user.home)):
        raise ValueError("Unexpected Linux user")
    return True


def run(*args: str) -> str:
    return subprocess.run(
        args, capture_output=True, check=True, text=True, timeout=20
    ).stdout.strip()


def logged_in(uid: int) -> bool:
    return any(
        line.split()[0] == str(uid)
        for line in run(
            "/usr/bin/loginctl", "list-users", "--no-legend", "--no-pager"
        ).splitlines()
        if line.strip()
    )


def busy(uid: int) -> bool:
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if proc.stat().st_uid == uid:
                return True
        except FileNotFoundError:
            continue
    return False


def fence(user: User) -> None:
    # Close public-key admission first. Account expiry also denies PAM account checks.
    (AUTHORIZED / user.name).unlink(missing_ok=True)
    run("/usr/bin/chage", "-E", "1", user.name)
    run("/usr/bin/loginctl", "disable-linger", user.name)
    if logged_in(user.uid):
        run("/usr/bin/loginctl", "terminate-user", str(user.uid))


def wait_drained(uid: int) -> None:
    # logind can retain a user after the last session and process have exited.
    for _ in range(200):
        if not logged_in(uid) and not busy(uid):
            return
        time.sleep(0.1)
    raise RuntimeError("Account did not drain")


def deactivate(user: User) -> None:
    fence(user)
    wait_drained(user.uid)


def rotate(state: Publication, user: User) -> None:
    """Close the selected user's sessions before accepting the replacement key."""
    directory = state.admitted
    if (
        user.name in claims.published()
        or not account_present(user)
        or key(user.identity) in state.threads
    ):
        raise ValueError("Direct enrollment required")
    verify_peers(state, user.identity)
    groups = {user.uid, *(g.gid for g in directory.groups if user.name in directory.membership(g))}
    if groups != set(os.getgrouplist(user.name, user.uid)):
        raise ValueError("Unexpected membership")
    keys = enrollment(user)
    if not keys.strip() or keys == (AUTHORIZED / user.name).read_bytes():
        raise ValueError("Expected a changed key enrollment")
    deactivate(user)
    run("/usr/bin/chage", "-E", "-1", user.name)
    if user.linger:
        run("/usr/bin/loginctl", "enable-linger", user.name)
    authorize(user, keys)
    verify_peers(state, "")


def apply(identity: str) -> None:
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        raise RuntimeError("Running System required")
    os.umask(0o022)
    with locked():
        previous = read_directory((HOMES / ".identities").read_bytes())
        desired = read_directory((CONFIG / "directory.json").read_bytes())
        rotation_target(previous, desired, identity)
        state = online.running(CONFIG, HOMES).publication()
        user = active_user(state.requested, identity)
        current = state.admitted
        if user not in current.active_users() or contact_ssh.hold(key(identity)).exists():
            raise ValueError
        rotate(state, user)


if __name__ == "__main__":
    try:
        apply(sys.argv[1])
    except Exception:
        raise SystemExit("Account change incomplete") from None
