"""One current individual for an owner-specific, protected host socket."""

import os
import signal
import sys
from uuid import UUID

from domain_delegation import Route
from domain_delegation.accounts import Account, Lookup
from domain_delegation.owner import User
from domain_delegation.schema import key, name
from domain_delegation.transport import Publisher

from domain_system import admission, contacts, online, publishers, review_adapters
from domain_system.accounts import HOMES, Directory
from domain_system.authority import locked
from domain_system.contacts import require
from domain_system.initialize import CONFIG


def active_user(directory: Directory, book: contacts.Contacts, lookup: Lookup) -> Account | None:
    """Distinguish an absent login from a failed observation or an in-flight change."""
    for user in directory.active_users():
        subject = UUID(user.identity)
        if lookup.subject not in (user.uid, subject):
            continue
        with book.write() as (db, _):
            agent = contacts.verified_agent(db, subject, user.name)
            return Account(user.uid, User(subject, agent))
    return None


def observe(
    system: online.Owner, owner: UUID, generation: UUID, target: str, request: bytes
) -> bytes:
    """The installer fixes the service arguments. Call under the publication lock."""
    require(len(request) in (20, 32) and any(request[:16]))
    state = system.publication()
    require(state.commissioned)
    (service,) = (p for p in state.admitted.publishers if p.identity == str(owner))
    require(service.state == "active" and service.generation == generation)
    (address,) = (item for item in service.targets if item.target == target)
    route = Route(owner, generation, address.resource, target)
    lookup = Lookup.parse(Publisher(route, service.uid), request[16:])
    assignment = route.envelope() | {"uid": service.uid}
    require(review_adapters.routes().get(target) == assignment)
    publishers.verify(service)
    active = admission.effective(state.admitted)
    account = active_user(active, system.registry.book, lookup)
    require(review_adapters.routes().get(target) == assignment)
    return lookup.reply(request[:16], account)


def main() -> None:
    require(os.getuid() == os.geteuid() == 0)
    signal.alarm(4)
    owner, generation, target = sys.argv[1:]
    request = sys.stdin.buffer.read(33)
    with locked():
        reply = observe(
            online.running(CONFIG, HOMES), key(owner), key(generation), name(target), request
        )
    sys.stdout.buffer.write(reply)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
