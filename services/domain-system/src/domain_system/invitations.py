"""Purpose-scoped human invitations issued by currently authorized operators."""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from domain_delegation.schema import Message, key, name

from domain_system import claims, contact_ssh
from domain_system.account_keys import AccountKeys, keys_for
from domain_system.accounts import Directory, User
from domain_system.contacts import Scope, recovery_cutoff, require
from domain_system.interface import VERSION

if TYPE_CHECKING:
    from domain_system.online import Owner


@dataclass(frozen=True, slots=True, repr=False)
class Order:
    request: UUID
    authority: UUID
    login: str
    purpose: str
    keys: AccountKeys

    @classmethod
    def parse(cls, message: Message) -> "Order":
        require(
            message.keys()
            == {
                "version",
                "action",
                "request",
                "authority",
                "login",
                "purpose",
                "setup_key",
                "login_key",
            }
        )
        require(
            type(message["version"]) is int
            and message["version"] == VERSION
            and message["action"] == "invite"
        )
        login, setup, access = message["login"], message["setup_key"], message["login_key"]
        if type(login) is not str or type(setup) is not str or type(access) is not str:
            raise ValueError
        return cls(
            key(message["request"]),
            key(message["authority"]),
            login,
            name(message["purpose"]),
            AccountKeys(setup, access),
        )


@dataclass(frozen=True, slots=True, repr=False)
class Invitation:
    actor: str
    subject: UUID
    grant: UUID
    order: Order
    revision: int = 0

    def offer(self) -> claims.Offer:
        return claims.Offer(
            str(self.subject), str(self.grant), self.order.purpose, self.order.keys.login
        )

    def setup(self) -> contact_ssh.Enrollment:
        return contact_ssh.Enrollment(Scope(self.subject), self.order.keys.setup)


def issued(db: sqlite3.Connection, *, history: bool = False) -> dict[UUID, Invitation]:
    result: dict[UUID, Invitation] = {}
    for row in db.execute(
        """SELECT i.request,i.actor,i.authority,i.subject,i.login,i.purpose,
                  coalesce(c.grant_id,c.previous_grant,i.grant_id),coalesce(c.revision,0)
           FROM invitations i LEFT JOIN human_changes c ON c.revision=(
             SELECT max(revision) FROM human_changes WHERE subject=i.subject)
           LEFT JOIN account_changes a ON a.revision=c.revision
           WHERE ? OR ((c.revision IS NULL OR c.grant_id IS NOT NULL)
               AND coalesce(a.requested,i.issued)>?)""",
        (history, recovery_cutoff(db)),
    ):
        request, actor, authority, subject, login, purpose, grant, revision = row
        order = Order(key(request), key(authority), login, name(purpose), keys_for(db, key(grant)))
        result[key(subject)] = Invitation(actor, key(subject), key(grant), order, revision)
    return result


def reserve(
    owner: "Owner", active: Directory, actor: User, message: Message, check: Callable[[User], None]
) -> User:
    """Under the publication lock, bind a single exact order to one durable identity."""
    from domain_system.account_registry import save, unused_uid

    order = Order.parse(message)
    grant = owner.policy.invitations[order.authority]
    require(
        actor in active.active_users() and actor.identity in active.recipients(grant.administrator)
    )
    require(grant.purpose == order.purpose)
    order.keys.check_available(owner.reserved_keys)
    with owner.registry.book.write() as (db, now):
        cutoff = recovery_cutoff(db)
        require(cutoff < now < grant.until)
        directory = owner.registry.current(db)
        require(
            actor in directory.active_users()
            and actor.identity in directory.recipients(grant.administrator)
        )
        require(
            not db.execute(
                "SELECT 1 FROM human_changes WHERE request=?", (str(order.request),)
            ).fetchone()
        )
        previous = db.execute(
            "SELECT subject,issued FROM invitations WHERE request=?", (str(order.request),)
        ).fetchone()
        if previous is not None:
            require(previous[1] > cutoff)
            prior = issued(db).get(key(previous[0]))
            if prior is None:
                raise ValueError
            require(prior.actor == actor.identity and not prior.revision and prior.order == order)
            (user,) = (u for u in directory.active_users() if u.identity == previous[0])
            require(user.uid in grant.uids)
            return user

        require(
            not db.execute(
                "SELECT 1 FROM account_changes WHERE previous=? AND completed IS NULL",
                (order.login,),
            ).fetchone()
        )
        who, claim = uuid4(), uuid4()
        user = User(str(who), order.login, unused_uid(directory, grant.uids), "active", False)
        check(user)
        after = replace(directory, users=(*directory.users, user))
        save(db, directory, after)
        order.keys.store(db, claim)
        db.execute("INSERT INTO known_users VALUES(?)", (user.identity,))
        db.execute("INSERT INTO profiles VALUES(?,?,?,?)", Scope(who).columns())
        db.execute(
            "INSERT INTO invitations VALUES(?,?,?,?,?,?,?,?)",
            (
                str(order.request),
                actor.identity,
                str(order.authority),
                user.identity,
                user.name,
                order.purpose,
                str(claim),
                now,
            ),
        )
        return user
