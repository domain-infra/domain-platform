"""Reconcile one System publisher without stopping a sibling service."""

import grp
import os
import pwd
import stat
from contextlib import nullcontext
from dataclasses import replace

from domain_delegation.schema import Message, key

from domain_system import admission, enrollment, online, placement, publisher_changes, publishers
from domain_system.accounts import HOMES, PublisherAccount
from domain_system.authority import locked, private_parent
from domain_system.contacts import require
from domain_system.initialize import CONFIG


def schedule(job: int) -> None:
    enrollment.run(
        "/usr/bin/systemctl", "--no-block", "start", f"domain-publisher-change@{job}.service"
    )


def recover(owner: online.Owner) -> None:
    """Reconcile the public record after an interrupted commit under the owner lock."""
    publishers.publish(owner.publication().admitted)
    for job in publisher_changes.pending(owner.registry):
        schedule(job)


def request(uid: int, message: Message) -> Message:
    with locked():
        owner = online.running(CONFIG, HOMES)
        view = owner.publication()
        active = admission.effective(view.admitted)
        (actor,) = (u for u in active.active_users() if u.uid == uid)
        subject = str(key(message["publisher"]))
        old = next((p for p in view.requested.publishers if p.identity == subject), None)
        # Refuse a concurrent code deployment. The placement path rechecks
        # admission after taking the same lock.
        gate = (
            publishers.gate(old.uid) if old and message["operation"] != "show" else nullcontext()
        )
        with gate:
            result, job = publisher_changes.decide(owner, active, actor, message)
    if job is not None:
        schedule(job)
    return result


def remove_account(account: PublisherAccount) -> None:
    try:
        pwd.getpwnam(account.name)
    except KeyError:
        pass
    else:
        publishers.verify_user(account)
        enrollment.run("/usr/sbin/userdel", account.name)
    try:
        group = grp.getgrnam(account.name)
    except KeyError:
        return
    require(group.gr_gid == account.uid and not group.gr_mem)
    enrollment.run("/usr/sbin/groupdel", account.name)


def deactivate(account: PublisherAccount) -> None:
    name = placement.service(account)
    unit = placement.UNITS / name
    link = placement.UNITS / "multi-user.target.wants" / name
    if unit.exists():
        placement.control(account, "stop")
    require(not enrollment.busy(account.uid))
    if os.path.lexists(link):
        require(link.is_symlink() and str(link.readlink()) == "../" + name)
        link.unlink()
    unit.unlink(missing_ok=True)
    folder = publishers.ROOT / account.identity
    if os.path.lexists(folder):
        info = folder.lstat()
        require(
            stat.S_ISDIR(info.st_mode)
            and info.st_uid in (0, account.uid)
            and not folder.is_mount()
        )
        for endpoint in folder.iterdir():
            item = endpoint.lstat()
            require(
                stat.S_ISSOCK(item.st_mode) and item.st_uid == account.uid and item.st_nlink == 1
            )
            endpoint.unlink()
        folder.rmdir()
    remove_account(account)


def reconcile(account: PublisherAccount) -> None:
    # The durable record already excludes this authority from placement.
    # No System publication lock is held while waiting for the old unit.
    deactivate(account)
    if account.state == "active":
        publishers.provision(account)
        private_parent(placement.STORE)
        placement.provision(account)
    enrollment.run("/usr/bin/systemctl", "daemon-reload")


def complete(job: int) -> None:
    with locked():
        owner = online.running(CONFIG, HOMES)
        account = publisher_changes.pending(owner.registry).get(job)
        if account is None:
            return
        pool = owner.policy.publishing
        require(pool is not None and account.uid in pool.uids)
    reconcile(account)
    with locked():
        owner = online.running(CONFIG, HOMES)
        require(publisher_changes.pending(owner.registry).get(job) == account)
        view = owner.publication()
        require(account in view.requested.publishers)
        if account.state == "active":
            publishers.verify(account)
        entries = tuple(
            account if p.identity == account.identity else p for p in view.admitted.publishers
        )
        publishers.publish(replace(view.admitted, publishers=entries))
        publisher_changes.finish(owner.registry, job, account)
