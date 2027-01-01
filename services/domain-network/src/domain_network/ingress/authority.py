"""Keep an approved name reservation distinct from installation and traffic readiness."""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_delegation import Caller, Invocation, Operation
from domain_delegation.fulfillment import Reviewers
from domain_delegation.ledger import Effect, restore, statement
from domain_delegation.schema import check, key
from domain_records.state import transaction

from domain_network.ingress.policy import Assignment

ROLE = 0x494E4701


@dataclass(frozen=True, slots=True)
class Reservation:
    request: Invocation
    effect: Effect

    @property
    def name(self) -> str:
        return str(dict(self.request.terms)["hostname"])


@dataclass(frozen=True, slots=True)
class Registry:
    """One authority's allocation store. Only withdrawal frees a reserved name."""

    path: Path

    def initialize(self) -> None:
        with transaction(self.path, ROLE, create=True) as db:
            db.execute("""CREATE TABLE reservations(
                hostname TEXT PRIMARY KEY, reference TEXT NOT NULL UNIQUE, request BLOB NOT NULL,
                fingerprint TEXT NOT NULL, deadline INTEGER
            ) STRICT""")

    def reserve(self, item: Reservation) -> None:
        with transaction(self.path, ROLE) as db:
            added = db.execute(
                "INSERT INTO reservations VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",
                (
                    item.name,
                    str(item.effect.reference),
                    statement(item.request),
                    item.effect.fingerprint,
                    item.effect.deadline,
                ),
            )
            check(added.rowcount == 1)

    def lookup(self, reference: UUID) -> Reservation | None:
        with transaction(self.path, ROLE) as db:
            row = db.execute(
                "SELECT * FROM reservations WHERE reference=?", (str(reference),)
            ).fetchone()
            if row is None:
                return None
            inv = restore(row["request"])
            item = Reservation(
                inv,
                Effect(
                    key(row["reference"]),
                    row["fingerprint"],
                    inv.consumer,
                    row["deadline"],
                    purpose(inv),
                ),
            )
            check(item.name == row["hostname"])
            return item

    def retire(self, item: Reservation) -> None:
        with transaction(self.path, ROLE) as db:
            removed = db.execute(
                """DELETE FROM reservations WHERE hostname=? AND reference=?
                AND request=? AND fingerprint=? AND deadline IS ?""",
                (
                    item.name,
                    str(item.effect.reference),
                    statement(item.request),
                    item.effect.fingerprint,
                    item.effect.deadline,
                ),
            )
            check(removed.rowcount == 1)


def purpose(inv: Invocation) -> str:
    return "lease" if inv.offer.describe()["lifetime"] == "lease" else "binding"


@dataclass(frozen=True, slots=True)
class Authority:
    """The resolver checks enrollment, caller and both upstream grants on every use."""

    registry: Registry
    resolve: Callable[[Caller], Assignment | None]
    resolve_review: Callable[[Assignment, Invocation], Reviewers]
    administers: Callable[[UUID, Invocation], bool]

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        entry = self.resolve(caller)
        if entry is None or entry.caller != caller or not entry.enabled():
            return ()
        return (entry.offer(),)

    def authorize(self, invocation: Invocation) -> bool:
        caller = invocation.ticket.caller
        entry = self.resolve(caller)
        return entry is not None and entry.permits(invocation)

    def reviewers(self, invocation: Invocation) -> Reviewers:
        entry = self.resolve(invocation.ticket.caller)
        if (
            entry is None
            or entry.caller != invocation.ticket.caller
            or entry.offer() != invocation.offer
        ):
            raise ValueError("Publication authority changed")
        return self.resolve_review(entry, invocation)

    def purpose(self, invocation: Invocation) -> str:
        return purpose(invocation)

    def provision(self, invocation: Invocation, effect: Effect) -> None:
        check(
            self.authorize(invocation)
            and invocation.consumer == effect.consumer
            and effect.purpose == purpose(invocation)
        )
        self.registry.reserve(Reservation(invocation, effect))

    def observe(self, reference: UUID) -> Effect | None:
        item = self.registry.lookup(reference)
        return None if item is None else item.effect

    def administrator(self, actor: UUID, invocation: Invocation) -> bool:
        return self.administers(actor, invocation)
