"""Poll the human collector or the grantor directly for a hosted reviewer."""

import json
import os
import socket
import sqlite3
import stat
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from uuid import UUID, uuid4, uuid5

from domain_delegation import schema
from domain_notifications import delivery
from domain_notifications.event import Channel, Event, Kind, Severity
from domain_notifications.handoff import portal

from domain_system import (
    admission,
    approval_watch,
    contact_ssh,
    contacts,
    notification_delivery,
    resources,
    review_adapters,
)
from domain_system.accounts import unique_fields
from domain_system.authority import locked
from domain_system.contact_setup import Message, key, read


@dataclass(frozen=True)
class Schedule:
    name: str
    resource: str
    provider: Channel
    entity: UUID


@dataclass(frozen=True)
class Pending:
    event: Event
    link: str | None = field(repr=False)
    assignment: approval_watch.Assignment | None = None

    def __post_init__(self) -> None:
        contacts.require(self.link is not None or self.assignment is not None)

    def routes(self, db: sqlite3.Connection) -> tuple[contacts.Route, ...]:
        scope = contacts.profile(db, self.event.audience)
        contacts.require((scope.agent is None) == (self.link is not None))
        return contacts.selected(db, scope)


def now() -> int:
    return int(time.time())


def reference(data: Message, owner: UUID, person: UUID) -> Event:
    contacts.require(person != owner)
    request = key(data["id"])
    event = Event(
        uuid5(request, str(person)),
        owner,
        request,
        person,
        Kind.DECISION_REQUESTED,
        Severity.WARNING,
        schema.natural(data["created"]),
        schema.natural(data["expires"]),
    )
    contacts.require(event.created <= now() < event.expires)
    return event


def parse(packet: Message, owner: UUID) -> Pending | None:
    contacts.require(packet.keys() == {"version", "owner", "individual", "pending"})
    person = key(packet["individual"])
    contacts.require(key(packet["owner"]) == owner and person != owner)
    if packet["pending"] is None:
        return None
    data = schema.mapping(packet["pending"])
    contacts.require(data.keys() == {"id", "link", "created", "expires"})
    event = reference(data, owner, person)
    return Pending(event, portal(data["link"]))


def poll(resource: str, owner: UUID, reviewer: UUID) -> Pending | None:
    """The host owns the read-only directory and delegates one socket to System."""
    assignment = approval_watch.adapters()[schema.name(resource)]
    contacts.require(assignment.owner == str(owner))
    path = resources.DIRECTORY / (resource + ".approval")
    info = path.lstat()
    contacts.require(info.st_mode == stat.S_IFSOCK | 0o600 and info.st_uid == 0)
    contacts.require(info.st_nlink == 1 and path.resolve(strict=True) == path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(12)
        client.connect(str(path))
        contacts.require(os.path.samestat(info, path.lstat()))
        result = human_notice(client, owner, reviewer)
    contacts.require(approval_watch.adapters().get(resource) == assignment)
    contacts.require(os.path.samestat(info, path.lstat()))
    return replace(result, assignment=assignment) if result else None


def human_notice(client: socket.socket, owner: UUID, reviewer: UUID) -> Pending | None:
    """One exact reviewer per authenticated connection, including an empty inbox."""
    client.sendall(reviewer.bytes)
    client.shutdown(socket.SHUT_WR)
    with client.makefile("rb") as stream:
        packet = read(stream)
        contacts.require(stream.read(1) == b"")
    contacts.require(key(packet["individual"]) == reviewer)
    return parse(packet, owner)


def poll_agent(resource: str, owner: UUID, reviewer: UUID) -> Pending | None:
    """Bind an empty or pending result to the exact assigned reviewer and fresh challenge."""
    (route,) = (r for r in review_adapters.routes().values() if r["resource"] == resource)
    assignment = approval_watch.adapters()[schema.name(resource)]
    contacts.require(route["owner"] == assignment.owner == str(owner))
    contacts.require(
        route["generation"] == assignment.generation and route["uid"] == assignment.uid
    )
    header: Message = {
        "version": 2,
        "individual": str(reviewer),
        "challenge": str(uuid4()),
        "target": route["target"],
        "resource": resource,
        "owner": str(owner),
    }
    raw = review_adapters.exchange(route, dict(header, command="agent-notice"), limit=1024)
    contacts.require(len(raw) <= 1024)
    reply = schema.mapping(json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields))
    contacts.require("pending" in reply and type(reply.get("version")) is int)
    item = reply.pop("pending")
    contacts.require(reply == header)
    if item is None:
        return None
    data = schema.mapping(item)
    contacts.require(data.keys() == {"id", "created", "expires"})
    return Pending(reference(data, owner, reviewer), None, assignment)


def recipients(
    resource: str, owner: UUID, assignment: approval_watch.Assignment | None = None
) -> set[UUID]:
    """Resolve one owner and its current duties under the publication lock."""
    routes = review_adapters.routes()
    _, active = admission.current()
    return {
        UUID(person)
        for duty in active.review_assignments()
        if duty.owner == str(owner)
        and duty.target in routes
        and routes[duty.target]["owner"] == duty.owner
        and routes[duty.target]["resource"] == resource
        and (
            assignment is None
            or (
                routes[duty.target]["generation"] == assignment.generation
                and routes[duty.target]["uid"] == assignment.uid
                and duty.owner == assignment.owner
            )
        )
        for person in active.review_recipients(duty)
    }


def authorized(
    resource: str, event: Event, assignment: approval_watch.Assignment | None = None
) -> None:
    contacts.require(event.audience in recipients(resource, event.issuer, assignment))


def handoff(
    resource: str, pending: Pending, route: contacts.Route, item: delivery.Delivery
) -> UUID:
    # The owner can call back into System for membership. Poll without the publication lock.
    event = pending.event
    contacts.require(
        item.route == route.version and item.event == event and item.recipient == event.audience
    )
    latest = (
        poll_agent(resource, event.issuer, event.audience)
        if pending.link is None
        else poll(resource, event.issuer, event.audience)
    )
    contacts.require(latest == pending)
    with notification_delivery.channel(route) as submit, locked():
        authorized(resource, event, pending.assignment)
        with contact_ssh.registry().write() as (db, instant):
            contacts.require_current_notice(db, event.created)
            contacts.require(route in pending.routes(db))
            contacts.require(event.created <= instant < event.expires)
            submit(notification_delivery.packet(route, item))
    return item.identifier


def dispatch(resource: str, pending: Pending, path: Path) -> delivery.State:
    event = pending.event
    with locked():
        authorized(resource, event, pending.assignment)
        with contact_ssh.registry().write() as (db, _):
            contacts.require_current_notice(db, event.created)
            routes = pending.routes(db)
    versions = {r.version: r for r in routes}
    grant = delivery.Grant(event.issuer, event.subject, event.audience, frozenset({event.kind}))
    directory = delivery.Directory(frozenset({grant}), {event.audience: tuple(versions)}, {})
    queue = delivery.Notifications(path, directory)
    queue.submit(event.issuer, event, now())
    state = queue.attempt(
        event,
        event.audience,
        lambda item: handoff(resource, pending, versions[item.route], item),
        now,
    )
    if state is None:
        raise contacts.Refused
    return state


def store(resource: str) -> Path:
    return contact_ssh.BOOK.parent / f"notices-{schema.name(resource)}.sqlite3"


def rotation(path: Path, people: tuple[UUID, ...]) -> tuple[UUID, ...]:
    """Resume past a slow reviewer after a bounded worker is interrupted."""
    if len(people) < 2:
        return people
    try:
        last = UUID(bytes=path.read_bytes())
        people = tuple(sorted(people, key=lambda person: (person <= last, person)))
    except FileNotFoundError:
        pass
    # Advance once before any blocking owner call. The private service directory
    # contains at most one cursor and one interrupted write per schedule.
    stage = path.with_suffix(".next")
    stage.unlink(missing_ok=True)
    with stage.open("xb") as stream:
        stage.chmod(0o600)
        stream.write(people[0].bytes)
    stage.replace(path)
    return people


def collect(resource: str, owner: UUID, path: Path, provider: Channel) -> set[delivery.State]:
    """Resolve current duty holders and check each matching inbox independently."""
    contacts.require(provider in (Channel.NTFY, Channel.WAKE))
    agents = provider == Channel.WAKE
    query = poll_agent if agents else poll
    unavailable = False
    people: list[UUID] = []
    with locked():
        assigned = recipients(resource, owner)
        with contact_ssh.registry().write() as (db, _):
            for person in sorted(assigned):
                try:
                    profile = contacts.profile(db, person)
                except ValueError:
                    unavailable = True
                    continue
                if (profile.agent is not None) == agents:
                    people.append(person)
    contacts.require(bool(people))
    states: set[delivery.State] = set()
    for person in rotation(path.with_suffix(".cursor"), tuple(people)):
        try:
            pending = query(resource, owner, person)
            if pending is not None:
                states.add(dispatch(resource, pending, path))
        except (OSError, ValueError, KeyError, sqlite3.Error, resources.Refused):
            unavailable = True
    contacts.require(not unavailable)
    return states


def run(action: str, job: Schedule) -> str:
    contacts.require(os.getuid() == os.geteuid() == 0)
    owner = UUID(approval_watch.adapters()[schema.name(job.resource)].owner)
    path = store(job.name)
    if action == "provision":
        delivery.initialize(path)
        return "provisioned"
    contacts.require(action == "poll")
    states = collect(job.resource, owner, path, job.provider)
    if not states:
        # Retire old deliveries only after every eligible inbox was checked.
        queue = delivery.Notifications(path, delivery.Directory(frozenset(), {}, {}))
        contacts.require(queue.claim(now()) is None)
        return "empty"
    return next(
        state.value
        for state in (
            delivery.State.FAILED,
            delivery.State.REVOKED,
            delivery.State.EXPIRED,
            delivery.State.DELIVERING,
            delivery.State.PENDING,
            delivery.State.DELIVERED,
        )
        if state in states
    )
