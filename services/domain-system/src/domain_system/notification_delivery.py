"""Send a single typed handoff via the System owner's private transport."""

import socket
from collections.abc import Callable, Generator
from contextlib import contextmanager

from domain_notifications import delivery
from domain_notifications.handoff import Dispatch, Reference

from domain_system import contact_ssh, contacts


def packet(route: contacts.Route, item: delivery.Delivery) -> Dispatch:
    """A hosting app gets only the issuer and subject. No sender can name a thread."""
    event = item.event
    contacts.require(route.version == item.route and item.recipient == route.scope.subject)
    notice = delivery.Notice(
        item.identifier, item.recipient, item.route, event.kind, event.severity, event.expires
    )
    reference = Reference(event.issuer, event.subject) if route.scope.agent else None
    return Dispatch(notice, route.channel, route.destination, event.created, reference)


@contextmanager
def channel(route: contacts.Route) -> Generator[Callable[[Dispatch], None]]:
    """Submit under the caller's locks. Wait for an exact receipt after releasing them."""
    path = contact_ssh.DELIVERY
    if agent := route.scope.agent:
        path = path.with_name(f"notifications.wake-{agent.app}")
    with contact_ssh.owner_socket(path) as client:
        expected = b""

        def submit(request: Dispatch) -> None:
            nonlocal expected
            contacts.require(
                not expected
                and request.provider is route.channel
                and request.binding == route.destination
                and request.notice.recipient == route.scope.subject
                and request.notice.route == route.version
            )
            expected = request.accepted()
            client.sendall(request.encode())
            client.shutdown(socket.SHUT_WR)

        yield submit
        with client.makefile("rb") as stream:
            contacts.require(bool(expected) and stream.read(len(expected) + 1) == expected)
