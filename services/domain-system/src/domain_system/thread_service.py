"""Local System service for hosting requests. No caller supplies an account identity."""

import os
import socket
import subprocess
import sys
from contextlib import suppress
from functools import partial
from pathlib import Path
from uuid import UUID

from domain_delegation.schema import Message
from domain_delegation.transport import credentials

from domain_system import (
    account_changes,
    account_service,
    admission,
    contact_ssh,
    coverage,
    enrollment,
    online,
    thread_changes,
)
from domain_system.accounts import HOMES, Directory
from domain_system.authority import locked
from domain_system.contacts import require
from domain_system.hosting import Policy
from domain_system.initialize import CONFIG, ensure_home
from domain_system.interface import VERSION
from domain_system.thread_accounts import Reservation, ThreadAccounts
from domain_system.thread_enrollment import Endpoint

PROGRAM = "/usr/bin/python3 -IB -m domain_system.thread_service"
UNITS = Path("/run/systemd/system")
ROOT = Path("/run/domain")


def path(uid: int) -> Path:
    return ROOT / f"hosting-{uid}.sock"


def install(directory: Directory, policy: Policy) -> None:
    """Each active hosting publisher can reach only its own local socket."""
    if not policy.grants:
        return
    sockets = UNITS / "sockets.target.wants"
    sockets.mkdir(exist_ok=True)
    eligible = assigned(directory, policy)
    for publisher in directory.publishers:
        if publisher.uid not in eligible:
            continue
        name = f"domain-hosting-{publisher.uid}"
        (UNITS / f"{name}.socket").write_text(f"""[Socket]
ListenSequentialPacket={path(publisher.uid)}
SocketUser={publisher.name}
SocketMode=0600
PassCredentials=yes
Backlog=16
""")
        (UNITS / f"{name}.service").write_text(f"""[Service]
ExecStart={PROGRAM} serve {publisher.uid}
{restrictions()}
""")
        (sockets / f"{name}.socket").symlink_to(f"../{name}.socket")
    timers = UNITS / "timers.target.wants"
    timers.mkdir(exist_ok=True)
    (UNITS / "domain-hosting-expiry.timer").write_text("""[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s
""")
    (UNITS / "domain-hosting-expiry.service").write_text(f"""[Service]
Type=oneshot
ExecStart={PROGRAM} reap
{restrictions()}
""")
    (timers / "domain-hosting-expiry.timer").symlink_to("../domain-hosting-expiry.timer")


def assigned(directory: Directory, policy: Policy) -> set[int]:
    return {
        p.uid
        for p in directory.publishers
        if p.state == "active" and UUID(p.identity) in policy.grants
    }


def restrictions() -> str:
    return """NoNewPrivileges=yes
CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE
UMask=0077
LimitCORE=0
TasksMax=4
MemoryMax=96M
MemorySwapMax=0
StandardOutput=null
StandardError=null"""


def publish(owner: online.Owner, result: Reservation) -> None:
    """Finish a committed reservation before reporting success. A retry repairs partial work."""
    state = owner.publication()
    require(state.threads[result.scope.subject].scope == result.scope)
    require(all(c.current != result.user for c in account_changes.pending(owner.registry)))
    ensure_home(result.user)
    contact_ssh.publish(owner.setup(state))


def refresh(owner: online.Owner) -> None:
    if owner.registry.reap():
        contact_ssh.publish(owner.setup(owner.publication()))


def manage(
    owner: online.Owner, accounts: ThreadAccounts, order: thread_changes.Request
) -> Message:
    # Coverage owners may need to look up current System users during a check.
    with locked():
        plan = thread_changes.prepare(accounts, order)
        state = owner.publication()
        require(plan.directory == state.requested)
        active = admission.effective(state.admitted)
    if order.action == "suspend" and not plan.retry:
        require(
            plan.user not in state.admitted.active_users() or plan.user in active.active_users()
        )
        remaining = {u.identity for u in active.active_users() if u != plan.user}
        coverage.check(active, active.restrict(remaining))
    with locked(), contact_ssh.setup_lock(plan.scope.subject, exclusive=True):
        require(not contact_ssh.hold(plan.scope.subject).exists())
        current = online.running(CONFIG, HOMES)
        require(current.policy == owner.policy and current.reserved_keys == owner.reserved_keys)
        effective = admission.effective(current.publication().admitted)
        checked = plan.recheck_admission(active, effective)
        job = thread_changes.commit(accounts, order, effective, checked=checked)
        if job is not None:
            # Close admission immediately. Only the account worker can terminate sessions
            # and change Linux accounts. The sweep retries an interrupted publication.
            with suppress(OSError):
                admission.pending(job.current).touch(mode=0o600)
                (enrollment.AUTHORIZED / job.current.name).unlink(missing_ok=True)
            with suppress(OSError, subprocess.SubprocessError, ValueError):
                account_service.schedule(job)
    return {
        "version": VERSION,
        "request": str(order.request),
        "status": "pending" if job is not None else "applied",
    }


def serve(uid: int) -> None:
    with socket.socket(fileno=3) as listener:
        require(listener.getsockname() == str(path(uid)))
        listener.settimeout(3)
        while True:
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                return
            with peer:
                try:
                    require(credentials(peer)[1] == uid)
                    with locked():
                        owner = online.running(CONFIG, HOMES)
                        require(uid in assigned(owner.seed, owner.policy))
                        refresh(owner)
                    Endpoint(
                        owner.registry,
                        owner.policy,
                        owner.reserved_keys,
                        partial(publish, owner),
                        partial(manage, owner),
                        locked,
                    ).serve(peer)
                except (OSError, ValueError, KeyError):
                    continue


def main() -> None:
    require(os.geteuid() == os.getuid() == 0)
    match sys.argv[1:]:
        case ["serve", number]:
            serve(int(number))
        case ["reap"]:
            with locked():
                refresh(online.running(CONFIG, HOMES))
            account_service.recover()
        case _:
            raise ValueError


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Hosting service unavailable") from None
