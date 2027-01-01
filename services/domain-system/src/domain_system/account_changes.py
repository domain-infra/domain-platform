"""Reserve account changes and maintain an owner-only audit trail in the directory transaction."""

from dataclasses import dataclass, replace
from uuid import UUID

from domain_system import membership
from domain_system.account_registry import Registry, save
from domain_system.accounts import Directory, User
from domain_system.contacts import profile, require, selected


@dataclass(frozen=True, slots=True)
class Change:
    revision: int
    previous: User
    current: User
    action: str
    previous_grant: str | None = None


def reserve(registry: Registry, caller: User, login: str) -> Change | None:
    """The caller is resolved from the live peer, never from fields of the request."""
    with registry.book.write() as (db, now):
        before = registry.current(db)
        require(caller in before.active_users())
        require(bool(selected(db, profile(db, UUID(caller.identity)))))
        require(
            not db.execute(
                "SELECT 1 FROM account_changes WHERE completed IS NULL AND (subject=? OR previous=?)",
                (caller.identity, login),
            ).fetchone()
        )
        if caller.name == login:
            return None
        current = replace(caller, name=login)
        after = replace(before, users=tuple(current if u == caller else u for u in before.users))
        save(db, before, after, draining=caller.identity)
        revision: int = db.execute("SELECT revision FROM directory WHERE slot=1").fetchone()[0]
        db.execute(
            "INSERT INTO account_changes VALUES(?,?,?,?,?,?,NULL,?,'rename',NULL,NULL,NULL)",
            (revision, caller.identity, caller.uid, caller.name, login, now, caller.identity),
        )
        return Change(revision, caller, current, "rename")


def commit_membership(
    registry: Registry, actor: User, request: membership.Change, expected: Directory
) -> Change:
    """Commit the grant revision, audit actor and recoverable Linux job together."""
    with registry.book.write() as (db, now):
        before = registry.current(db)
        require(before == expected)
        require(request.administrator == actor.identity)
        for who in (actor.identity, request.member):
            require(bool(selected(db, profile(db, UUID(who)))))
            require(
                not db.execute(
                    "SELECT 1 FROM account_changes WHERE subject=? AND completed IS NULL", (who,)
                ).fetchone()
            )
        (member,) = (u for u in before.active_users() if u.identity == request.member)
        save(db, before, request.propose(before, actor, now), draining=member.identity)
        revision: int = db.execute("SELECT revision FROM directory WHERE slot=1").fetchone()[0]
        db.execute(
            "INSERT INTO account_changes VALUES(?,?,?,?,?,?,NULL,?,?,?,?,?)",
            (
                revision,
                member.identity,
                member.uid,
                member.name,
                member.name,
                now,
                actor.identity,
                request.action,
                request.group,
                request.grant,
                request.revision,
            ),
        )
        return Change(revision, member, member, request.action)


def pending(registry: Registry) -> list[Change]:
    with registry.book.write() as (db, _):
        directory = registry.current(db)
        users = {u.identity: u for u in directory.users}
        result: list[Change] = []
        for revision, subject, uid, previous, login, action, previous_grant in db.execute(
            """SELECT a.revision,a.subject,a.uid,a.previous,a.login,a.action,c.previous_grant
            FROM account_changes a LEFT JOIN human_changes c USING(revision)
            WHERE a.completed IS NULL ORDER BY a.revision"""
        ):
            user = users[subject]
            require(user.uid == uid and user.name == login)
            result.append(
                Change(revision, replace(user, name=previous), user, action, previous_grant)
            )
        return result


def finish(registry: Registry, change: Change) -> None:
    with registry.book.write() as (db, now):
        require(change.current in registry.current(db).users)
        row = db.execute(
            """UPDATE account_changes SET completed=? WHERE revision=? AND subject=?
               AND uid=? AND previous=? AND login=? AND action=? AND completed IS NULL""",
            (
                now,
                change.revision,
                change.current.identity,
                change.current.uid,
                change.previous.name,
                change.current.name,
                change.action,
            ),
        )
        require(row.rowcount == 1)
