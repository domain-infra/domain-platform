"""Publish one verified account under the System owner's lock. Never trust setup input."""

import json
import os
import sys
from pathlib import Path
from uuid import UUID

from domain_system import (
    account_changes,
    administration,
    contact_ssh,
    enrollment,
    online,
    passkeys,
    wakes,
)
from domain_system.account_registry import Publication
from domain_system.accounts import HOMES, Directory, User, unique_fields
from domain_system.authority import locked
from domain_system.contact_setup import answer, key
from domain_system.contacts import require
from domain_system.initialize import (
    CONFIG,
    add_user,
    authorize,
    configure_user,
    limits_config,
    visible_users,
)
from domain_system.initialize import enrollment as enrollment_keys
from domain_system.interface import IDENTITIES, Identity


def publish(users: dict[str, Identity]) -> None:
    stage = IDENTITIES.with_suffix(".new")
    stage.write_text(json.dumps(users))
    stage.chmod(0o644)
    stage.replace(IDENTITIES)


def members(user: User, directory: Directory) -> tuple[int, ...]:
    return tuple(g.gid for g in directory.groups if user.name in directory.membership(g))


def set_members(user: User, groups: tuple[int, ...]) -> None:
    enrollment.run("/usr/sbin/usermod", "-G", ",".join(map(str, groups)), user.name)
    require(set(os.getgrouplist(user.name, user.uid)) == {user.uid, *groups})


def published() -> dict[str, Identity]:
    data: dict[str, Identity] = json.loads(
        IDENTITIES.read_bytes(), object_pairs_hook=unique_fields
    )
    require(type(data) is dict)
    return data


def pending(user: User) -> Path:
    return Path("/run") / f"domain-admission-{user.uid}.pending"


def effective(admitted: Directory) -> Directory:
    """Called under the publication lock. A pending login confers no membership."""
    live = published()
    expected = visible_users(admitted)
    allowed: set[str] = set()
    for user in admitted.active_users():
        uid = str(user.uid)
        if (
            contact_ssh.hold(key(user.identity)).exists()
            or pending(user).exists()
            or live.get(uid) != expected[uid]
            or not enrollment.account_present(user)
        ):
            continue
        if set(os.getgrouplist(user.name, user.uid)) != {user.uid, *members(user, admitted)}:
            continue
        allowed.add(user.identity)
    return admitted.restrict(allowed)


def current() -> tuple[Directory, Directory]:
    """Read the current owner plan and Linux publication together while holding locked()."""
    state = online.running(CONFIG, HOMES).publication()
    return state.requested, effective(state.admitted)


def admit(user: User, state: Publication) -> None:
    """Retry after a lost response without changing an already active peer."""
    current = state.admitted
    require(user in current.active_users())
    uid = str(user.uid)
    expected = visible_users(current)
    require(uid in expected)
    live = published()
    groups = members(user, current)
    if uid in live and not pending(user).exists():
        require(live[uid] == expected[uid] and enrollment.account_present(user))
        require(set(os.getgrouplist(user.name, user.uid)) == {user.uid, *groups})
        require((enrollment.AUTHORIZED / user.name).is_file())
        return
    keys = enrollment_keys(user, state.threads.get(UUID(user.identity)))
    pending(user).touch(mode=0o600)
    if uid in live:
        live.pop(uid)
        publish(live)
    if not enrollment.account_present(user):
        add_user(user, held=True)
    else:
        enrollment.deactivate(user)
    configure_user(user, limits_config())
    set_members(user, groups)
    grants = wakes.declared(CONFIG / "wakes.json", current)
    require(grants.keys().isdisjoint(state.wakes))
    grants.update(state.wakes)
    if user.identity in grants:
        wakes.enroll(user.identity, grants[user.identity], user.uid)
    # Keep the PAM account expired until its files, groups and admission record agree.
    authorize(user, keys)
    publish(live | {uid: expected[uid]})
    try:
        enrollment.run("/usr/bin/chage", "-E", "-1", user.name)
        if user.linger or user.identity in state.wakes:
            enrollment.run("/usr/bin/loginctl", "enable-linger", user.name)
        pending(user).unlink()
    except Exception:
        publish(live)
        enrollment.deactivate(user)
        raise


def suspend(user: User) -> None:
    """Deny both SSH entry paths before draining sessions and removing membership."""
    (enrollment.AUTHORIZED / user.name).unlink(missing_ok=True)
    live = published()
    live.pop(str(user.uid), None)
    publish(live)
    try:
        if enrollment.account_present(user):
            enrollment.deactivate(user)
            set_members(user, ())
    finally:
        wakes.withdraw(user.identity)


def reconcile(action: str, who: UUID) -> None:
    require(os.getuid() == os.geteuid() == 0 and Path("/run/systemd/system").is_dir())
    os.umask(0o022)
    with locked():
        owner = online.running(CONFIG, HOMES)
        state = owner.publication()
        (user,) = (u for u in state.requested.active_users() if u.identity == str(who))
        changing = next(
            (c for c in account_changes.pending(owner.registry) if c.current == user), None
        )
        if action == "withdraw":
            # Withdrawal must reach the actual Linux name even before a pending move.
            if changing and enrollment.account_present(changing.previous):
                user = changing.previous
            hold = contact_ssh.hold(who)
            hold.touch(mode=0o600, exist_ok=True)
            try:
                book = owner.registry.book
                book.revoke(book.current(owner.setup(state)[who].scope))
            finally:
                suspend(user)
            hold.unlink()
            return
        require(action == "admit" and changing is None and not contact_ssh.hold(who).exists())
        admit(user, state)


def coverage() -> dict[str, object]:
    """Inspect Linux admission and the protected registry without contacting grantors."""
    require(os.getuid() == os.geteuid() == 0)
    with locked():
        owner = online.running(CONFIG, HOMES)
        state = owner.publication()
        live = effective(state.admitted)
        with owner.registry.book.write() as (db, _):
            return administration.coverage(db, owner.designation, state.requested, live)


def main(args: list[str]) -> None:
    if len(args) == 2 and args[0] == "authorize-repair":
        require(os.getuid() == os.geteuid() == 0 and Path("/run/systemd/system").is_dir())
        subject = key(args[1])
        pairing = answer(sys.stdin.buffer.read(66).decode("ascii").removesuffix("\n"))
        with locked(), contact_ssh.setup_lock(subject, exclusive=True):
            owner = online.running(CONFIG, HOMES)
            policy = owner.contact_plan()[subject]
            require(not contact_ssh.hold(subject).exists())
            passkeys.authorize_repair(owner.registry.book, subject, policy.generation, pairing)
        return
    if args != ["coverage"]:
        operation, subject = args
        reconcile(operation, key(subject))
        if operation != "withdraw":
            return
    try:
        print(json.dumps(coverage(), sort_keys=True))
    except Exception:
        raise SystemExit("Local coverage unavailable. Verify admission independently.") from None


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        raise SystemExit("Account publication incomplete") from None
