"""Owner transactions for thread accounts. Linux publication consumes the admitted view."""

import sqlite3
from base64 import b32encode
from collections.abc import Callable
from dataclasses import dataclass, replace
from uuid import UUID, uuid4

from domain_notifications.event import valid

from domain_system.account_keys import AccountKeys, keys_for
from domain_system.account_registry import AtCapacity, Registry, save, unused_uid
from domain_system.accounts import Directory, User
from domain_system.contacts import (
    Assignment,
    Refused,
    Scope,
    check_scope,
    reissue,
    require,
    selected,
)
from domain_system.hosting import HostingGrant


@dataclass(frozen=True, slots=True, repr=False)
class Creation:
    request: UUID
    thread: UUID
    keys: AccountKeys
    parent: UUID | None = None

    def __post_init__(self) -> None:
        valid(self.request)
        valid(self.thread)
        if self.parent is not None:
            valid(self.parent)
            require(self.parent != self.thread)


@dataclass(frozen=True, slots=True)
class Reservation:
    """The setup interface can use the scope. A reservation alone grants no login."""

    user: User
    scope: Scope
    deadline: int | None

    def __post_init__(self) -> None:
        require(str(self.scope.subject) == self.user.identity)
        require(self.scope.agent is not None and self.scope.agent.thread is not None)


def account(
    db: sqlite3.Connection, directory: Directory, grant: HostingGrant, thread: UUID, now: int
) -> Reservation:
    row = db.execute(
        """SELECT a.subject, a.binding, r.deadline FROM assigned a
        JOIN thread_requests r ON r.binding=a.binding
        WHERE a.app=? AND a.thread=?""",
        (str(grant.app), str(thread)),
    ).fetchone()
    require(row is not None)
    scope = Scope(UUID(row[0]), Assignment(grant.app, thread, UUID(row[1])))
    check_scope(db, scope)
    require(row[2] is None or now < row[2])
    user = next((u for u in directory.active_users() if u.identity == row[0]), None)
    if user is None or user.uid not in grant.uids:
        raise Refused
    return Reservation(user, scope, row[2])


@dataclass(frozen=True, slots=True)
class ThreadAccounts:
    """The adapter obtains the live grant from its authenticated peer on every operation."""

    registry: Registry
    grant: Callable[[Directory], HostingGrant]
    reserved_keys: frozenset[str] = frozenset()

    def reopen(self, thread: UUID) -> Reservation:
        valid(thread)
        with self.registry.book.write() as (db, now):
            before = self.registry.current(db)
            grant = self.grant(before)
            require(now < grant.until)
            return account(db, before, grant, thread, now)

    def retirement(self, thread: UUID, request: UUID) -> tuple[UUID, UUID]:
        """Read the terminal identity and binding under the original publisher's live grant."""
        valid(thread)
        valid(request)
        with self.registry.book.write() as (db, now):
            directory = self.registry.current(db)
            grant = self.grant(directory)
            require(now < grant.until)
            row = db.execute(
                """SELECT a.subject,a.binding FROM assigned a
                   JOIN thread_requests r USING(binding)
                   WHERE a.app=? AND a.thread=? AND r.request=? AND r.deadline IS NULL
                   AND NOT EXISTS (SELECT 1 FROM profiles p WHERE p.subject=a.subject)
                   AND NOT EXISTS (SELECT 1 FROM account_changes c
                                   WHERE c.subject=a.subject AND c.completed IS NULL)""",
                (str(grant.app), str(thread), str(request)),
            ).fetchone()
            if row is None or not any(
                user.identity == row[0] and user.state == "retired" and user.uid in grant.uids
                for user in directory.users
            ):
                raise Refused
            return UUID(row[0]), UUID(row[1])

    def reserve(self, item: Creation) -> Reservation:
        with self.registry.book.write() as (db, now):
            before = self.registry.current(db)
            grant = self.grant(before)
            require(now < grant.until)
            item.keys.check_available(self.reserved_keys)
            parent = str(item.parent) if item.parent else None
            require(
                not db.execute(
                    "SELECT 1 FROM thread_changes WHERE request=?", (str(item.request),)
                ).fetchone()
            )
            prior = db.execute(
                """SELECT a.app,a.thread,r.parent,r.binding FROM thread_requests r
                JOIN assigned a ON a.binding=r.binding WHERE r.request=?""",
                (str(item.request),),
            ).fetchone()
            if prior is not None:
                require(tuple(prior[:3]) == (str(grant.app), str(item.thread), parent))
                require(
                    not db.execute(
                        "SELECT 1 FROM thread_changes WHERE binding=? UNION ALL SELECT 1 FROM reissued WHERE successor=?",
                        (prior[3], prior[3]),
                    ).fetchone()
                )
                require(keys_for(db, UUID(prior[3])) == item.keys)
                return account(db, before, grant, item.thread, now)

            if item.parent:
                origin = account(db, before, grant, item.parent, now)
                require(origin.deadline is None and bool(selected(db, origin.scope)))
            return issue(db, before, grant, item, now)


def issue(
    db: sqlite3.Connection,
    before: Directory,
    grant: HostingGrant,
    item: Creation,
    now: int,
    *,
    previous: UUID | None = None,
) -> Reservation:
    """Allocate within the current grant. Preserve all spent requests and credentials."""
    require(
        not db.execute(
            "SELECT 1 FROM thread_requests WHERE request=?", (str(item.request),)
        ).fetchone()
    )
    used = {
        r[0] for r in db.execute("SELECT subject FROM assigned WHERE app=?", (str(grant.app),))
    }
    if sum(u.identity in used and u.state != "retired" for u in before.users) >= grant.capacity:
        raise AtCapacity
    uid = unused_uid(before, grant.uids)
    who, binding = uuid4(), uuid4()
    login = "user-" + b32encode(who.bytes).decode().rstrip("=").lower()
    user = User(str(who), login, uid, "active", False)
    scope = Scope(who, Assignment(grant.app, item.thread, binding))
    deadline = min(grant.until, now + grant.setup_seconds)
    item.keys.store(db, binding)
    save(db, before, replace(before, users=(*before.users, user)))
    if previous is None:
        require(
            db.execute(
                """INSERT INTO assigned VALUES(?,?,?,?) ON CONFLICT DO NOTHING""",
                (str(binding), str(who), str(grant.app), str(item.thread)),
            ).rowcount
            == 1
        )
    else:
        slot = Scope(who, Assignment(grant.app, None, binding))
        require(reissue(db, before, slot, previous) == scope)
    db.execute("INSERT INTO known_users VALUES(?)", (str(who),))
    db.execute("INSERT INTO profiles VALUES(?,?,?,?)", scope.columns())
    db.execute(
        "INSERT INTO thread_requests VALUES(?,?,?,?)",
        (str(item.request), str(binding), str(item.parent) if item.parent else None, deadline),
    )
    return Reservation(user, scope, deadline)
