"""Shared directory transactions, numeric reservations and account publication."""

import hashlib
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from uuid import UUID, uuid5

from domain_system import administration, claims, invitations
from domain_system.account_keys import keys_for
from domain_system.accounts import Directory
from domain_system.contacts import (
    Assignment,
    Contacts,
    Refused,
    Scope,
    check_enrollments,
    check_scope,
    owner_directory,
    profile,
    require,
    scopes,
    selected,
)


class AtCapacity(Refused):
    """The app budget or the verified host allocation is exhausted."""


def unused_uid(directory: Directory, uids: tuple[int, ...]) -> int:
    reserved = (
        {u.uid for u in directory.users}
        | {p.uid for p in directory.publishers}
        | {g.gid for g in directory.groups}
    )
    for uid in uids:
        if uid not in reserved:
            return uid
    raise AtCapacity


def save(
    db: sqlite3.Connection, before: Directory, after: Directory, *, draining: str | None = None
) -> None:
    """Count an account about to lose its Linux session as unavailable at commit."""
    after.check_successor(before)
    administration.preserve(db, before, after, unavailable=draining)
    changed = db.execute(
        "UPDATE directory SET snapshot=?,revision=revision+1 WHERE slot=1 AND snapshot=?",
        (after.encode(), before.encode()),
    )
    require(changed.rowcount == 1)


@dataclass(frozen=True, slots=True, repr=False)
class ThreadAccess:
    """Only the restricted key is available during setup and contact repair."""

    scope: Scope
    setup: str
    login: str | None


@dataclass(frozen=True, slots=True, repr=False)
class Publication:
    requested: Directory
    admitted: Directory
    threads: dict[UUID, ThreadAccess]
    wakes: dict[str, str]
    humans: dict[UUID, invitations.Invitation] = field(
        default_factory=dict[UUID, invitations.Invitation]
    )

    commissioned: bool = True

    def offers(self) -> dict[str, claims.Offer]:
        return {
            u.name: self.humans[UUID(u.identity)].offer()
            for u in self.requested.active_users()
            if UUID(u.identity) in self.humans
        }


@dataclass(frozen=True, slots=True)
class Registry:
    """Maintain the owner directory and contact assignments under one private write lock."""

    book: Contacts
    seed: Directory | None = None
    designation: administration.Designation | None = None

    def current(self, db: sqlite3.Connection) -> Directory:
        if self.designation is not None:
            self.designation.closed(db)
        return owner_directory(db, self.seed)

    def initialize(
        self, directory: Directory, assignments: Mapping[UUID, Assignment | None]
    ) -> None:
        """Explicit first enrollment of an already reconciled contact registry."""
        with self.book.write() as (db, _):
            require(not db.execute("SELECT 1 FROM directory").fetchone())
            require(db.execute("SELECT count(*) FROM profiles").fetchone()[0] == len(assignments))
            check_enrollments(db, scopes(directory, assignments))
            require(
                {u.identity for u in directory.users}
                == {r[0] for r in db.execute("SELECT subject FROM known_users")}
            )
            source = directory.encode()
            db.execute(
                "INSERT INTO directory VALUES(1,1,?,?)", (hashlib.sha256(source).digest(), source)
            )
            if self.designation is not None:
                self.designation.install(db)
            require(self.current(db) == directory)

    def publication(
        self, reserved_keys: frozenset[str] = frozenset(), enrolled: tuple[Scope, ...] = ()
    ) -> Publication:
        """Read directory, exact profiles, proof and SSH eligibility in one transaction."""
        with self.book.write() as (db, now):
            requested = self.current(db)
            check_enrollments(db, enrolled)
            allowed: set[str] = set()
            threads: dict[UUID, ThreadAccess] = {}
            wakes: dict[str, str] = {}
            users = requested.active_users()
            require(db.execute("SELECT count(*) FROM profiles").fetchone()[0] == len(users))
            for user in users:
                subject = UUID(user.identity)
                scope = profile(db, subject)
                routes = selected(db, scope)
                verified = bool(routes)
                if verified:
                    allowed.add(user.identity)
                agent = scope.agent
                if agent is None:
                    continue
                request = db.execute(
                    """SELECT deadline FROM thread_requests WHERE binding=?""",
                    (str(agent.binding),),
                ).fetchone()
                if request is None:
                    continue
                require(agent.thread is not None)
                check_scope(db, scope)
                original = db.execute(
                    "SELECT subject,app,thread FROM assigned WHERE binding=?",
                    (str(agent.binding),),
                ).fetchone()
                require(original is not None and tuple(original) == scope.columns()[:3])
                if request[0] is not None:
                    require(not verified)
                    if request[0] <= now:
                        continue
                if verified:
                    (route,) = routes
                    wakes[user.identity] = str(uuid5(agent.binding, "wake/" + str(route.version)))
                keys = keys_for(db, agent.binding)
                keys.check_available(reserved_keys)
                threads[subject] = ThreadAccess(
                    scope, keys.setup, keys.login if verified else None
                )
            pending = {
                row[0]
                for row in db.execute(
                    "SELECT publisher FROM publisher_changes WHERE completed IS NULL"
                )
            }
            commissioned = True
            if self.designation is not None and not self.designation.closed(db):
                commissioned = False
                allowed.intersection_update({str(self.designation.subject)})
                require(not threads and not wakes)
            admitted = requested.restrict(allowed)
            if pending:
                admitted = replace(
                    admitted,
                    publishers=tuple(
                        replace(p, state="suspended")
                        if p.state == "active" and p.identity in pending
                        else p
                        for p in admitted.publishers
                    ),
                )
            return Publication(
                requested, admitted, threads, wakes, invitations.issued(db), commissioned
            )

    def view(self) -> tuple[Directory, Directory]:
        """Linux publication is checked separately from contact eligibility."""
        state = self.publication()
        return state.requested, state.admitted

    def reap(self) -> int:
        """Retire only unverified setup. Retain every used request, thread, binding and UID."""
        with self.book.write() as (db, now):
            abandoned = {
                r[0]
                for r in db.execute(
                    """SELECT a.subject FROM assigned a
                JOIN thread_requests r ON r.binding=a.binding WHERE r.deadline<=?""",
                    (now,),
                )
            }
            if not abandoned:
                return 0
            before = self.current(db)
            for who in abandoned:
                require(not db.execute("SELECT 1 FROM routes WHERE subject=?", (who,)).fetchone())
                db.execute("DELETE FROM challenges WHERE subject=?", (who,))
                require(db.execute("DELETE FROM profiles WHERE subject=?", (who,)).rowcount == 1)
            db.execute("UPDATE thread_requests SET deadline=NULL WHERE deadline<=?", (now,))
            users = tuple(
                replace(u, state="retired") if u.identity in abandoned else u for u in before.users
            )
            save(db, before, replace(before, users=users))
            return len(abandoned)
