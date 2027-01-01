"""System-owned delivery of an administrative health reference to current duty holders."""

import os
import sys
from dataclasses import dataclass
from uuid import UUID, uuid5

from domain_notifications import delivery
from domain_notifications.event import Event, Kind, Severity, clock, valid

from domain_system import admission, contact_ssh, contacts, notification_delivery
from domain_system.accounts import Directory
from domain_system.authority import locked
from domain_system.contact_setup import key


@dataclass(frozen=True, slots=True)
class Notice:
    authority: UUID
    generation: UUID
    event: UUID
    created: int
    expires: int

    def __post_init__(self) -> None:
        for item in (self.authority, self.generation, self.event):
            valid(item)
        clock(self.created)
        clock(self.expires)
        contacts.require(0 < self.expires - self.created <= 3600)

    def responsible(self, active: Directory) -> UUID:
        """The responsible address is fixed by the current enrollment."""
        (account,) = (
            p
            for p in active.publishers
            if p.identity == str(self.authority)
            and p.state == "active"
            and p.generation == self.generation
        )
        return UUID(account.responsible)

    def recipients(self, active: Directory) -> tuple[UUID, ...]:
        recipients = tuple(
            UUID(person) for person in active.recipients(str(self.responsible(active)))
        )
        contacts.require(bool(recipients))
        return recipients

    def handoff(self, item: delivery.Delivery, route: contacts.Route) -> UUID:
        person = item.recipient
        with notification_delivery.channel(route) as submit, locked():
            _, active = admission.current()
            contacts.require(person in self.recipients(active))
            with contact_ssh.registry().write() as (db, now):
                contacts.require_current_notice(db, self.created)
                contacts.require(self.created <= now < self.expires)
                routes = contacts.selected(db, contacts.profile(db, person))
                contacts.require(route in routes)
                submit(notification_delivery.packet(route, item))
        return item.identifier

    def dispatch(self) -> None:
        book = contact_ssh.registry()
        with locked():
            _, active = admission.current()
            address = self.responsible(active)
            people = self.recipients(active)
            event = Event(
                uuid5(self.generation, str(self.event)),
                self.authority,
                self.event,
                address,
                Kind.UNHEALTHY,
                Severity.WARNING,
                self.created,
                self.expires,
            )
            grant = delivery.Grant(self.authority, self.event, address, frozenset({event.kind}))
            with book.write() as (db, now):
                contacts.require_current_notice(db, self.created)
                selected = {
                    person: contacts.selected(db, contacts.profile(db, person))
                    for person in people
                }
                by_version = {r.version: r for choices in selected.values() for r in choices}
                routes = {
                    person: tuple(r.version for r in choices)
                    for person, choices in selected.items()
                }
                groups = {} if address in routes else {address: frozenset(people)}
                directory = delivery.Directory(frozenset({grant}), routes, groups)
                queue = delivery.Notifications(contact_ssh.health_store(), directory)
                queue.submit(self.authority, event, now)

        # Continue with independent recipients through an outage of one provider.
        def send(item: delivery.Delivery) -> UUID:
            return self.handoff(item, by_version[item.route])

        states = {queue.attempt(event, person, send, book.now) for person in people}
        states.discard(None)
        contacts.require(states == {delivery.State.DELIVERED})

    def notify(self) -> None:
        contacts.require(os.getuid() == os.geteuid() == 0)
        self.dispatch()


if __name__ == "__main__":
    try:
        issuer, generation, reference, start, end = sys.argv[1:]
        Notice(key(issuer), key(generation), key(reference), int(start), int(end)).notify()
    except Exception:
        raise SystemExit("Publisher notification incomplete") from None
