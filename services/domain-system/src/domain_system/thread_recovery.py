"""System-owner approval for a new hosted user on an existing stock thread."""

import os
import sqlite3
import sys
from dataclasses import dataclass
from uuid import UUID

from domain_delegation import decode, encode
from domain_delegation.schema import Message, key

from domain_system import online, thread_service
from domain_system.account_keys import AccountKeys, keys_for
from domain_system.accounts import HOMES
from domain_system.authority import locked
from domain_system.contacts import Refused, require
from domain_system.initialize import CONFIG
from domain_system.thread_accounts import Creation, Reservation, ThreadAccounts, account, issue
from domain_system.thread_enrollment import LIMIT, Endpoint


@dataclass(frozen=True, slots=True)
class Recovery:
    app: UUID
    generation: UUID
    lost: UUID
    previous: UUID
    retirement: UUID
    creation: Creation

    @classmethod
    def parse(cls, data: Message) -> "Recovery":
        require(
            data.keys()
            == {
                "version",
                "app",
                "generation",
                "lost",
                "previous",
                "retirement",
                "request",
                "thread",
                "setup_key",
                "login_key",
            }
        )
        require(type(data["version"]) is int and data["version"] == 1)
        setup, login = data["setup_key"], data["login_key"]
        if type(setup) is not str or type(login) is not str:
            raise Refused
        return cls(
            key(data["app"]),
            key(data["generation"]),
            key(data["lost"]),
            key(data["previous"]),
            key(data["retirement"]),
            Creation(key(data["request"]), key(data["thread"]), AccountKeys(setup, login)),
        )

    def predecessor(self, db: sqlite3.Connection) -> UUID | None:
        """Require the exact completed owner retirement, even on a lost reply."""
        row = db.execute(
            """SELECT r.successor FROM thread_changes t
               JOIN account_changes c ON c.revision=t.revision
               LEFT JOIN reissued r ON r.binding=t.binding
               JOIN assigned a ON a.binding=coalesce(r.successor,t.binding)
               WHERE t.request=? AND t.generation=? AND t.binding=?
               AND c.actor=? AND c.subject=? AND c.action='retire' AND c.completed IS NOT NULL
               AND a.app=c.actor AND a.thread=?
               AND coalesce(r.subject,a.subject)=c.subject
               AND NOT EXISTS (SELECT 1 FROM profiles WHERE subject=c.subject)""",
            (
                str(self.retirement),
                str(self.generation),
                str(self.previous),
                str(self.app),
                str(self.lost),
                str(self.creation.thread),
            ),
        ).fetchone()
        if row is None:
            raise Refused
        return UUID(row[0]) if row[0] is not None else None


def recover(accounts: ThreadAccounts, order: Recovery) -> Reservation:
    """Only the System owner can submit this order. The hosting socket has no such verb."""
    item = order.creation
    require(item.parent is None)
    with accounts.registry.book.write() as (db, now):
        directory = accounts.registry.current(db)
        grant = accounts.grant(directory)
        require(
            grant.app == order.app
            and now < grant.until
            and grant.manage_lifecycle
            and grant.rotate_keys
        )
        require(
            any(
                p.identity == str(order.app)
                and p.generation == order.generation
                and p.state == "active"
                for p in directory.publishers
            )
        )
        require(
            any(
                u.identity == str(order.lost) and u.state == "retired" and u.uid in grant.uids
                for u in directory.users
            )
        )
        item.keys.check_available(accounts.reserved_keys)
        successor = order.predecessor(db)
        if successor is not None:
            result = account(db, directory, grant, item.thread, now)
            require(result.deadline is not None and keys_for(db, successor) == item.keys)
            require(
                db.execute(
                    "SELECT 1 FROM thread_requests WHERE request=? AND binding=?",
                    (str(item.request), str(successor)),
                ).fetchone()
                is not None
            )
            return result
        require(
            not db.execute(
                "SELECT 1 FROM thread_changes WHERE request=?", (str(item.request),)
            ).fetchone()
        )
        return issue(db, directory, grant, item, now, previous=order.previous)


def apply(order: Recovery) -> Message:
    with locked():
        owner = online.running(CONFIG, HOMES)
        endpoint = Endpoint(owner.registry, owner.policy, owner.reserved_keys)
        state = owner.publication()
        require(state.commissioned)
        (publisher,) = (p for p in state.requested.publishers if p.identity == str(order.app))
        accounts = ThreadAccounts(
            owner.registry,
            lambda directory: endpoint.issuer(directory, publisher.uid),
            owner.reserved_keys,
        )
        outcome = recover(accounts, order)
        thread_service.publish(owner, outcome)
        agent = outcome.scope.agent
        if agent is None:
            raise Refused
        return {
            "version": 1,
            "request": str(order.creation.request),
            "thread": str(order.creation.thread),
            "identity": outcome.user.identity,
            "binding": str(agent.binding),
            "setup_until": outcome.deadline,
        }


def main() -> None:
    require(os.getuid() == os.geteuid() == 0 and len(sys.argv) == 1)
    raw = sys.stdin.buffer.read(LIMIT + 2)
    require(raw.endswith(b"\n"))
    receipt = apply(Recovery.parse(decode(raw[:-1], LIMIT)))
    sys.stdout.buffer.write(encode(receipt, LIMIT) + b"\n")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Thread recovery refused") from None
