"""Root-only, one-shot membership responder for a fixed grantor group or target."""

import grp
import os
import pwd
import sys
from uuid import UUID

from domain_approvals.eligibility import Scope

from domain_system import admission, contact_ssh, coverage, review_adapters
from domain_system.accounts import Directory, Review, canonical
from domain_system.authority import locked


def members(active: Directory, scope: Scope) -> dict[UUID, int]:
    target = str(scope.group)
    (group,) = (g for g in active.groups if g.identity == target and g.state == "active")
    if (grp.getgrgid(group.gid).gr_name, grp.getgrnam(group.name).gr_gid) != (
        group.name,
        group.gid,
    ):
        raise ValueError
    result: dict[UUID, int] = {}
    eligible = set(active.recipients(target))
    for user in active.active_users():
        if user.identity in eligible:
            if pwd.getpwuid(user.uid).pw_name != user.name:
                raise ValueError
            result[UUID(user.identity)] = user.uid
    return result


def roster(active: Directory, duty: Review, challenge: bytes) -> bytes:
    """Resolve only this publisher's named and group duties in the locked publication."""
    route = review_adapters.routes()[duty.target]
    subjects = coverage.assignments(active)[duty]
    users = {u.identity: u.name for u in active.users}
    result = coverage.observation(
        duty, route, subjects, users, contact_ssh.registry(), proposed=False
    )
    if review_adapters.routes().get(duty.target) != route:
        raise ValueError
    return result.encode(challenge)


def main() -> None:
    if os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError
    owner, *selection = sys.argv[1:]
    canonical(owner)
    challenge = sys.stdin.buffer.read(17)
    if len(challenge) != 16 or not any(challenge):
        raise ValueError
    with locked():
        _, active = admission.current()
        match selection:
            case ["--target", target]:
                packet = roster(active, Review(target, owner), challenge)
            case [group]:
                scope = Scope(UUID(owner), UUID(canonical(group)))
                packet = scope.encode(challenge, members(active, scope))
            case _:
                raise ValueError
    sys.stdout.buffer.write(packet)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Membership unavailable") from None
