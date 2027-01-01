"""Authenticated, revision-bound changes to online publishing authorities."""

import json
from dataclasses import replace
from uuid import UUID

from domain_delegation.schema import Message, key, mapping, name, natural, sequence

from domain_system import online, publishers
from domain_system.account_registry import Registry, save, unused_uid
from domain_system.accounts import Directory, PublisherAccount, Target, User
from domain_system.contacts import Refused, profile, recovery_cutoff, require, selected
from domain_system.interface import VERSION

ACTIONS = ("enroll", "replace", "suspend", "resume", "retire")


def targets(data: object) -> tuple[Target, ...]:
    result: list[Target] = []
    for entry in sequence(data):
        row = mapping(entry)
        require(row.keys() == {"target", "resource"})
        result.append(Target(name(row["target"]), name(row["resource"])))
    require(bool(result))
    return tuple(result)


def propose(
    message: Message, active: Directory, uid: int, old: PublisherAccount | None
) -> PublisherAccount:
    operation = message["operation"]
    revision = natural(message["revision"])
    identifier = str(key(message["publisher"]))
    require(revision == (old.revision if old else 0))
    if operation in ("enroll", "replace"):
        require(
            old is None if operation == "enroll" else old is not None and old.state == "active"
        )
        item = PublisherAccount(
            identifier,
            uid,
            str(key(message["responsible"])),
            revision + 1,
            "active",
            targets(message["targets"]),
            str(key(message["deployer"])),
        )
    else:
        if old is None:
            raise Refused
        require(old.state == ("active" if operation == "suspend" else "suspended"))
        if operation == "suspend":
            return replace(old, state="suspended", revision=revision + 1)
        if operation == "retire":
            return replace(old, state="retired", revision=revision + 1)
        require(operation == "resume")
        item = replace(old, state="active", revision=revision + 1)
    require(
        item.deployer is not None
        and bool(active.recipients(item.deployer))
        and bool(active.recipients(item.responsible))
    )
    # A suspended authority retains its addresses. A review route may not be
    # claimed by a different authority even when its owner is unavailable.
    names = {t.target for t in item.targets}
    resources = {t.resource for t in item.targets}
    for peer in active.publishers:
        if peer.identity != identifier and peer.state != "retired":
            require(
                all(t.target not in names and t.resource not in resources for t in peer.targets)
            )
    require(
        all(r.owner == identifier or r.target not in names for r in active.review_assignments())
    )
    return item


def result(account: PublisherAccount, job: int | None) -> Message:
    return {
        "version": VERSION,
        "publisher": account.identity,
        "uid": account.uid,
        "generation": str(account.generation),
        "revision": account.revision,
        "state": account.state,
        "status": "pending" if job else "applied",
    }


def validate_reply(message: Message, reply: Message) -> None:
    require(
        set(reply) == {"version", "publisher", "uid", "generation", "revision", "state", "status"}
    )
    require(reply["publisher"] == message["publisher"] and 60000 <= natural(reply["uid"]) < 61000)
    key(reply["generation"])
    require(
        natural(reply["revision"]) > 0 and reply["state"] in ("active", "suspended", "retired")
    )
    require(reply["status"] in ("pending", "applied"))
    if message["operation"] != "show":
        require(reply["revision"] == natural(message["revision"]) + 1)


def decide(
    owner: online.Owner, active: Directory, actor: User, message: Message
) -> tuple[Message, int | None]:
    """Run under the System publication lock after authenticating the Linux peer."""
    grant = owner.policy.publishing
    if grant is None:
        raise Refused
    require(
        actor in active.active_users() and actor.identity in active.recipients(grant.administrator)
    )
    fields = {"version", "action", "operation", "publisher"}
    operation = message["operation"]
    require(
        message["action"] == "publisher"
        and natural(message["version"]) == VERSION
        and operation in ("show", *ACTIONS)
    )
    identifier = str(key(message["publisher"]))
    if operation != "show":
        fields.update(("request", "revision"))
    if operation in ("enroll", "replace"):
        fields.update(("responsible", "deployer", "targets"))
    require(message.keys() == fields)
    with owner.registry.book.write() as (db, now):
        before = owner.registry.current(db)
        require(
            now < grant.until
            and actor in before.active_users()
            and actor.identity in before.recipients(grant.administrator)
        )
        require(bool(selected(db, profile(db, UUID(actor.identity)))))
        old = next((p for p in before.publishers if p.identity == identifier), None)
        if old is not None:
            require(old.uid in grant.uids)
        row = db.execute(
            "SELECT job FROM publisher_changes WHERE publisher=? AND completed IS NULL",
            (identifier,),
        ).fetchone()
        pending: int | None = row[0] if row else None
        if operation == "show":
            if old is None:
                raise Refused
            return result(old, pending), None
        request = str(key(message["request"]))
        proposal = json.dumps(message, sort_keys=True, separators=(",", ":")).encode("ascii")
        prior = db.execute(
            "SELECT actor,proposal,revision,requested FROM publisher_changes WHERE request=?",
            (request,),
        ).fetchone()
        cutoff = recovery_cutoff(db)
        if prior is not None:
            if old is None:
                raise Refused
            require(
                tuple(prior[:3]) == (actor.identity, proposal, old.revision) and prior[3] > cutoff
            )
            return result(old, pending), pending
        require(now > cutoff and pending is None)
        uid = old.uid if old else unused_uid(before, grant.uids)
        account = propose(message, active, uid, old)
        if old is not None:
            require(all(r.owner != identifier for r in before.review_assignments()))
            require(all(str(app) != identifier for app in owner.policy.grants))
        entries = tuple(account if p == old else p for p in before.publishers)
        after = replace(before, publishers=entries if old else (*entries, account))
        publishers.encode(after)
        save(db, before, after)
        job: int = db.execute("SELECT revision FROM directory WHERE slot=1").fetchone()[0]
        db.execute(
            "INSERT INTO publisher_changes VALUES(?,?,?,?,?,?,?,?,NULL)",
            (request, actor.identity, identifier, operation, proposal, account.revision, job, now),
        )
        # Do not acknowledge a transition while the old address is discoverable.
        if old and old.state == "active":
            publishers.publish(
                replace(
                    active,
                    publishers=tuple(p for p in active.publishers if p.identity != identifier),
                )
            )
        return result(account, job), job


def pending(registry: Registry) -> dict[int, PublisherAccount]:
    with registry.book.write() as (db, _):
        entries = {p.identity: p for p in registry.current(db).publishers}
        jobs: dict[int, PublisherAccount] = {}
        for job, subject, revision in db.execute(
            "SELECT job,publisher,revision FROM publisher_changes WHERE completed IS NULL"
        ):
            item = entries[subject]
            require(item.revision == revision)
            jobs[job] = item
        return jobs


def finish(registry: Registry, job: int, account: PublisherAccount) -> None:
    with registry.book.write() as (db, now):
        require(account in registry.current(db).publishers)
        require(
            db.execute(
                "UPDATE publisher_changes SET completed=? WHERE job=? AND publisher=? AND revision=? AND completed IS NULL",
                (now, job, account.identity, account.revision),
            ).rowcount
            == 1
        )
