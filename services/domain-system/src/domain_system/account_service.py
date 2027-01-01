"""Authenticated account and group operations. Only the System owner may change Linux account records."""

import grp
import os
import pwd
import socket
import sys
import time
from contextlib import suppress
from dataclasses import replace
from pathlib import Path

from domain_delegation import Indeterminate, decode, encode
from domain_delegation.schema import Message, natural
from domain_delegation.schema import key as stable
from domain_delegation.transport import credentials as peer_credentials
from domain_delegation.transport import receive

from domain_system import (
    account_changes,
    administration,
    admission,
    claims,
    contact_ssh,
    coverage,
    enrollment,
    human_changes,
    invitations,
    membership,
    online,
    publisher_changes,
    publisher_service,
)
from domain_system.account_changes import Change
from domain_system.account_registry import Publication, Registry
from domain_system.accounts import HOMES, User, validate_identity
from domain_system.authority import locked
from domain_system.contact_setup import key
from domain_system.contacts import require
from domain_system.initialize import CONFIG, ensure_home
from domain_system.interface import VERSION

SOCKET = Path("/run/domain/account.sock")
UNITS = Path("/run/systemd/system")
LIMIT = 32768


def install(registry: Registry, state: Publication) -> None:
    """Cold boot has already rebuilt Linux users from current, verified owner state."""
    for change in account_changes.pending(registry):
        require(change.current in state.requested.users)
        account_changes.finish(registry, change)
    for revision, publisher in publisher_changes.pending(registry).items():
        require(publisher in state.requested.publishers)
        publisher_changes.finish(registry, revision, publisher)
    (UNITS / "domain-account.socket").write_text(f"""[Socket]
ListenSequentialPacket={SOCKET}
SocketMode=0666
PassCredentials=yes
Backlog=16
""")
    restrictions = """Restart=on-failure
RestartSec=3s
NoNewPrivileges=yes
StandardOutput=null
StandardError=null
LimitCORE=0
UMask=0022
MemoryMax=128M
TasksMax=16
"""
    program = "/usr/bin/python3 -IB -m domain_system.account_service"
    (UNITS / "domain-account.service").write_text(f"""[Service]
ExecStart={program} serve
{restrictions}""")
    (UNITS / "domain-account-change@.service").write_text(f"""[Service]
Type=oneshot
ExecStart={program} publish %i
TimeoutStartSec=60
{restrictions}""")
    (UNITS / "domain-publisher-change@.service").write_text(f"""[Unit]
StartLimitIntervalSec=60
StartLimitBurst=3
[Service]
Type=oneshot
ExecStart={program} publisher %i
TimeoutStartSec=60
{restrictions}""")
    wants = UNITS / "sockets.target.wants"
    wants.mkdir(exist_ok=True)
    (wants / "domain-account.socket").symlink_to("../domain-account.socket")


def rename(previous: str, login: str) -> Message:
    """Never automatically replay an uncertain change against a new login."""
    return exchange({"action": "rename", "version": VERSION, "previous": previous, "login": login})


def exchange(request: Message) -> Message:
    data = encode(request, LIMIT)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(15)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        peer.connect(str(SOCKET))
        require(peer_credentials(peer)[1] == 0)
        try:
            require(peer.send(data) == len(data))
            result = decode(receive(peer, LIMIT, server=False), LIMIT)
            require(type(result.get("version")) is int and result["version"] == VERSION)
            if result != {"version": VERSION, "error": "refused"}:
                if request["action"] == "commission":
                    require(result == {"version": VERSION, "status": "commissioned"})
                elif request["action"] == "publisher":
                    publisher_changes.validate_reply(request, result)
                elif request["action"] == "rename":
                    require(result.get("status") in ("pending", "unchanged"))
                    require(
                        result
                        == {
                            "version": VERSION,
                            "status": result["status"],
                            "login": request["login"],
                        }
                    )
                elif request["action"] == "invite":
                    require(
                        result
                        == {
                            "version": VERSION,
                            "request": request["request"],
                            "status": "issued",
                            "identity": str(stable(result["identity"])),
                        }
                    )
                elif request["action"] == "credentials":
                    require(set(result) == {"version", "subject", "revision", "state", "status"})
                    require(
                        result["state"] in ("active", "suspended", "retired")
                        and result["status"] in ("pending", "applied")
                    )
                    stable(result["subject"])
                    natural(result["revision"])
                    if "subject" in request:
                        require(result["subject"] == request["subject"])
                elif request["action"] in human_changes.ACTIONS:
                    require(
                        set(result) == {"version", "request", "status", "revision"}
                        and result["request"] == request["request"]
                        and result["status"] in ("pending", "applied")
                        and natural(result["revision"]) > natural(request["revision"])
                    )
                elif request["action"] == "show":
                    require(
                        set(result)
                        == {"version", "group", "member", "grant", "revision", "included"}
                    )
                    for field in ("group", "member", "grant"):
                        stable(result[field])
                    require(natural(result["revision"]) > 0 and type(result["included"]) is bool)
                else:
                    require(type(result.get("revision")) is int)
                    require(
                        result
                        == {
                            **request,
                            "revision": natural(request["revision"]) + 1,
                            "status": "pending",
                        }
                    )
                return result
        except (OSError, KeyError, TypeError, ValueError, RecursionError):
            raise Indeterminate from None
    raise ValueError


def available(user: User, login: str) -> None:
    validate_identity(user.identity, login)
    if user.name != login:
        check_name(login)


def check_name(login: str) -> None:
    require(all(account.pw_name != login for account in pwd.getpwall()))
    require(all(group.gr_name != login for group in grp.getgrall()))
    require(not os.path.lexists(enrollment.AUTHORIZED / login))


def unused(user: User) -> None:
    check_name(user.name)
    require(all(account.pw_uid != user.uid for account in pwd.getpwall()))
    require(all(group.gr_gid != user.uid for group in grp.getgrall()))
    require(
        not os.path.lexists(user.home) and not (CONFIG / "authorized" / user.identity).exists()
    )


def publish_invitation(owner: online.Owner, user: User) -> None:
    """Idempotently complete a committed grant without withdrawing a sibling."""
    state = owner.publication()
    require(user in state.requested.active_users())
    require(all(change.current != user for change in account_changes.pending(owner.registry)))
    ensure_home(user)
    offer = state.offers()[user.name]
    claims.issue(user.name, offer)
    contact_ssh.publish(owner.setup(state))


def accept(owner: online.Owner, uid: int, request: Message) -> Change | None:
    require(type(request.get("version")) is int)
    login = request["login"]
    if type(login) is not str:
        raise ValueError
    directory = admission.effective(owner.publication().admitted)
    (user,) = (u for u in directory.active_users() if u.uid == uid)
    require(
        request == {"version": VERSION, "action": "rename", "previous": user.name, "login": login}
    )
    available(user, login)
    if login != user.name:
        with owner.registry.book.write() as (db, _):
            administration.preserve(db, directory, directory, unavailable=user.identity)
    return account_changes.reserve(owner.registry, user, login)


def source_user(change: Change) -> User:
    user = change.current
    actual = pwd.getpwuid(user.uid)
    names = (change.previous.name, user.name)
    require(actual.pw_name in names and grp.getgrgid(user.uid).gr_name in names)
    source = replace(user, name=actual.pw_name)
    require(enrollment.account_present(source))
    return source


def fence(change: Change) -> None:
    user = change.current
    admission.pending(user).touch(mode=0o600)
    live = admission.published()
    live.pop(str(user.uid), None)
    admission.publish(live)
    if change.previous_grant is not None:
        claims.withdraw(user.name, user.identity, change.previous_grant)
    if change.action in (
        "suspend",
        "repair",
        "reactivate",
        "retire",
    ) and not enrollment.account_present(user):
        # A cold restart does not reinstall a suspended or setup-only Linux account.
        require(not enrollment.busy(user.uid) and not enrollment.logged_in(user.uid))
        return
    enrollment.fence(source_user(change))


def project(owner: online.Owner, change: Change) -> None:
    """Recheck the exact change, current credentials and Linux state after the wait."""
    user = change.current
    old = change.previous
    require(change in account_changes.pending(owner.registry))
    state = owner.publication()
    require(user in state.requested.users)
    require(not enrollment.logged_in(user.uid) and not enrollment.busy(user.uid))
    if change.previous_grant is not None and change.action in human_changes.WITH_KEYS:
        # A fresh claim may have succeeded between issue and an interrupted publication.
        require(state.humans[key(user.identity)].revision == change.revision)
        if enrollment.account_present(user):
            admission.set_members(user, ())
        ensure_home(user)
        claims.issue(user.name, state.offers()[user.name])
        contact_ssh.publish(owner.setup(state))
        admission.pending(user).unlink(missing_ok=True)
        account_changes.finish(owner.registry, change)
        return
    if change.action in ("suspend", "repair", "retire"):
        # Repair publishes only the new restricted setup key. Admission still needs proof.
        require(user not in state.admitted.active_users())
        admission.suspend(user)
        if change.action == "retire" and enrollment.account_present(user):
            enrollment.run("/usr/sbin/userdel", user.name)
            require(not enrollment.account_present(user))
        if change.action == "repair":
            contact_ssh.publish(owner.setup(state))
        admission.pending(user).unlink(missing_ok=True)
        account_changes.finish(owner.registry, change)
        return
    require(user in state.requested.active_users())
    source = source_user(change)
    if old != user and source == old:
        enrollment.run("/usr/sbin/usermod", "--login", user.name, old.name)
    if old != user and grp.getgrgid(user.uid).gr_name == old.name:
        enrollment.run("/usr/sbin/groupmod", "--new-name", user.name, old.name)
    require(grp.getgrgid(user.uid).gr_name == user.name and enrollment.account_present(user))
    offers = claims.published()
    if old != user and old.name in offers:
        offer = offers.pop(old.name)
        require(offer.identity == user.identity and user.name not in offers)
        claims.publish(offers | {user.name: offer})
    if user in state.admitted.active_users() and not contact_ssh.hold(key(user.identity)).exists():
        admission.admit(user, state)
    else:
        admission.suspend(user)
        admission.pending(user).unlink(missing_ok=True)
    account_changes.finish(owner.registry, change)


def complete(revision: int) -> None:
    """One systemd job per committed revision. Never wait for logind under the shared lock."""
    with locked():
        owner = online.running(CONFIG, HOMES)
        changes = [
            item for item in account_changes.pending(owner.registry) if item.revision == revision
        ]
        if not changes:
            return
        (change,) = changes
        fence(change)
        if change.action in ("rotate", "suspend", "retire"):
            contact_ssh.publish(owner.setup(owner.publication()))
    enrollment.wait_drained(change.current.uid)
    with locked():
        project(online.running(CONFIG, HOMES), change)


def schedule(change: Change) -> None:
    enrollment.run(
        "/usr/bin/systemctl",
        "--no-block",
        "start",
        f"domain-account-change@{change.revision}.service",
    )


def recover() -> None:
    with locked():
        owner = online.running(CONFIG, HOMES)
        for change in account_changes.pending(owner.registry):
            schedule(change)
        if owner.policy.publishing is not None:
            publisher_service.recover(owner)


def change_human(uid: int, request: Message) -> tuple[Message, Change | None]:
    """Recheck the actor and target after contacting independent coverage owners."""
    with locked():
        owner = online.running(CONFIG, HOMES)
        state = owner.publication()
        active = admission.effective(state.admitted)
        (actor,) = (u for u in active.active_users() if u.uid == uid)
        plan = human_changes.inspect(owner, active, actor, request)
        if plan.action == "credentials":
            return plan.status(
                pending=any(
                    c.current == plan.user for c in account_changes.pending(owner.registry)
                )
            ), None
        if plan.retry:
            job = next(
                (
                    c
                    for c in account_changes.pending(owner.registry)
                    if c.revision == plan.invitation.revision
                ),
                None,
            )
            return {
                "version": VERSION,
                "request": str(plan.request),
                "revision": plan.invitation.revision,
                "status": "pending" if job else "applied",
            }, job
        require(
            plan.user not in state.admitted.active_users() or plan.user in active.active_users()
        )
    retained = {u.identity for u in active.active_users() if u != plan.user}
    coverage.check(active, active.restrict(retained))
    with locked(), contact_ssh.setup_lock(key(plan.user.identity), exclusive=True):
        require(not contact_ssh.hold(key(plan.user.identity)).exists())
        current = online.running(CONFIG, HOMES)
        require(current.policy == owner.policy and current.reserved_keys == owner.reserved_keys)
        require(admission.effective(current.publication().admitted) == active)
        require(human_changes.inspect(current, active, actor, request) == plan)
        with current.registry.book.write() as (db, _):
            administration.preserve(db, active, active.restrict(retained))
        job = human_changes.commit(current, plan)
        try:
            fence(job)
        except Exception as error:
            raise RuntimeError("Human account publication incomplete") from error
        return {
            "version": VERSION,
            "request": str(plan.request),
            "revision": job.revision,
            "status": "pending",
        }, job


def commission(uid: int, request: Message) -> Message:
    """Close the initial key after an independently authenticated ordinary login."""
    require(request == {"version": VERSION, "action": "commission"})
    with locked():
        owner = online.running(CONFIG, HOMES)
        first = owner.designation
        with contact_ssh.setup_lock(first.subject, exclusive=True):
            active = admission.effective(owner.publication().admitted)
            with owner.registry.book.write() as (db, now):
                first.commission(db, active, uid, now)
            # Even a stale forced command now fails the generation check. Retry
            # publication after interruption without repeating the transition.
            contact_ssh.publish(owner.setup(owner.publication()))
    return {"version": VERSION, "status": "commissioned"}


def decide(uid: int, request: Message) -> tuple[Message, Change | None]:
    require(type(request.get("version")) is int and request["version"] == VERSION)
    if request["action"] == "commission":
        return commission(uid, request), None
    if request["action"] == "publisher":
        return publisher_service.request(uid, request), None
    if request["action"] in ("credentials", *human_changes.ACTIONS):
        return change_human(uid, request)
    with locked():
        owner = online.running(CONFIG, HOMES)
        if request["action"] == "rename":
            job = accept(owner, uid, request)
            return {
                "version": VERSION,
                "login": request["login"],
                "status": "pending" if job else "unchanged",
            }, job
        state = owner.publication()
        active = admission.effective(state.admitted)
        (actor,) = (u for u in active.active_users() if u.uid == uid)
        if request["action"] == "invite":
            user = invitations.reserve(owner, active, actor, request, unused)
            try:
                publish_invitation(owner, user)
            except Exception as error:
                raise RuntimeError("Invitation publication incomplete") from error
            return {
                "version": VERSION,
                "request": request["request"],
                "status": "issued",
                "identity": user.identity,
            }, None
        if request["action"] == "show":
            return membership.inspect(active, actor, request), None
        now = owner.registry.book.now()
        change = membership.Change.requested(actor, request, now)
        change.propose(state.requested, actor, now)
        proposed = change.propose(active, actor, now)
    # A grantor may need to query System about existing reviewers.
    coverage.check(active, proposed)
    with locked():
        owner = online.running(CONFIG, HOMES)
        current = owner.publication()
        require(
            current.requested == state.requested
            and admission.effective(current.admitted) == active
        )
        with owner.registry.book.write() as (db, _):
            administration.preserve(db, active, proposed, unavailable=change.member)
        job = account_changes.commit_membership(owner.registry, actor, change, state.requested)
        # Fence under the same lock. A failed fence after durable acceptance is
        # indeterminate, never a rejection. Restart retries the exact revision.
        try:
            fence(job)
        except Exception as error:
            raise RuntimeError("Account publication incomplete") from error
        return {**request, "revision": change.revision + 1, "status": "pending"}, job


def handle(peer: socket.socket) -> None:
    peer.settimeout(4)
    try:
        request = decode(receive(peer, LIMIT, server=True), LIMIT)
        uid = peer_credentials(peer)[1]
        result, job = decide(uid, request)
    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        with suppress(OSError):
            peer.send(encode({"version": VERSION, "error": "refused"}))
        return
    # A failure after commit is indeterminate. Restart recovers the durable job.
    if job is not None:
        schedule(job)
    with suppress(OSError):
        peer.send(encode(result))


def main() -> None:
    require(os.getuid() == os.geteuid() == 0)
    if sys.argv[1:2] == ["publisher"]:
        publisher_service.complete(int(sys.argv[2]))
        return
    if sys.argv[1:2] == ["publish"]:
        # Give the requesting CLI a chance to return its pending receipt before fencing SSH.
        time.sleep(0.5)
        complete(int(sys.argv[2]))
        return
    require(sys.argv[1:] == ["serve"])
    with socket.socket(fileno=3) as listener:
        require(listener.getsockname() == str(SOCKET))
        recover()
        listener.settimeout(3)
        while True:
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                return
            with peer:
                handle(peer)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Account publication incomplete") from None
