"""Reconcile one reservation through the independent component owners."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from domain_delegation import Invocation
from domain_delegation.fulfillment import Grantor
from domain_delegation.ledger import Effect
from domain_delegation.schema import Refused, check

from domain_network.ingress.authority import Registry, Reservation


class Component(StrEnum):
    INGRESS = "ingress"
    DNS = "dns"
    NETWORK = "network"


class Participant(Protocol):
    """Read real state. Compare before mutation and independently enforce expiry and scope."""

    def current(self, name: str) -> Reservation | None: ...
    def install(self, item: Reservation) -> None: ...
    def remove(self, item: Reservation) -> None: ...


@dataclass(frozen=True, slots=True)
class Progress:
    completed: tuple[Component, ...]
    pending: Component | None


@dataclass(frozen=True, slots=True)
class Publication:
    grantor: Grantor
    registry: Registry
    participant: Callable[[Component], Participant]

    def reservation(self, reference: UUID) -> Reservation:
        item = self.registry.lookup(reference)
        if item is None:
            raise Refused
        return item

    def publish(self, consumer: UUID, reference: UUID) -> Progress:
        item = self.reservation(reference)
        check(item.effect.consumer == consumer)

        def authorize(install: Participant | None = None) -> None:
            def apply(inv: Invocation, effect: Effect) -> None:
                check(item == Reservation(inv, effect))
                if install is not None:
                    install.install(item)

            self.grantor.use(consumer, reference, apply)

        # An inactive proxy and DNS record precede admission. Network opens last.
        completed: list[Component] = []
        for component in Component:
            try:
                authorize()
                owner = self.participant(component)
                prior = owner.current(item.name)
                if prior is None:
                    for prerequisite in completed:
                        check(self.participant(prerequisite).current(item.name) == item)
                    authorize(owner)
                else:
                    check(prior == item)
                check(owner.current(item.name) == item)
                authorize()
            except OSError:
                return Progress(tuple(completed), component)
            completed.append(component)
        return Progress(tuple(completed), None)

    def withdraw(self, reference: UUID) -> Progress:
        """Owner-only cleanup follows irreversible revocation or expiry. Close access first."""
        item = self.reservation(reference)
        check(self.grantor.status(item.request.ticket)["state"] in ("revoked", "expired"))
        completed: list[Component] = []
        for component in reversed(tuple(Component)):
            try:
                owner = self.participant(component)
                prior = owner.current(item.name)
                if prior is not None:
                    check(prior == item)
                    owner.remove(item)
                check(owner.current(item.name) is None)
            except OSError:
                return Progress(tuple(completed), component)
            completed.append(component)
        self.registry.retire(item)
        return Progress(tuple(completed), None)
