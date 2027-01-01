"""Private, single-session enrollment for a recipient or its hosting app."""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, cast
from uuid import UUID

from domain_notifications.enrollment import SETUP_SECONDS, Client
from domain_notifications.event import Channel, valid

from domain_system import passkeys
from domain_system.accounts import unique_fields
from domain_system.contacts import Challenge, Contacts, Scope, require
from domain_system.interface import VERSION

type Message = dict[str, object]
LIMIT = 2048

NOTIFICATION_ORIGIN = Path("/etc/domain-system/notification-origin")


def notification_origin(path: Path) -> str:
    """Use only the protected deployment's canonical HTTPS origin for private ntfy."""
    require(path.resolve(strict=True) == path.absolute() and path.is_file())
    return parse_origin(path.read_bytes())


def parse_origin(data: bytes) -> str:
    """The deployer and the service use the same wire representation."""
    require(len(data) <= 262 and data.endswith(b"\n"))
    origin = data[:-1].decode("ascii")
    require(origin.startswith("https://"))
    labels = origin[8:].split(".")
    require(len(labels) >= 2 and labels[-1].isalpha())
    for label in labels:
        require(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is not None)
    return origin


class Reader(Protocol):
    def readline(self, size: int, /) -> bytes: ...


class Writer(Protocol):
    def write(self, data: bytes, /) -> int: ...
    def flush(self) -> None: ...


def read(stream: Reader) -> Message:
    data = stream.readline(LIMIT + 1)
    require(0 < len(data) <= LIMIT and data.endswith(b"\n"))
    packet: Message = json.loads(data.decode("ascii"), object_pairs_hook=unique_fields)
    require(
        type(packet) is dict
        and type(packet.get("version")) is int
        and packet["version"] == VERSION
    )
    return packet


def send(stream: Writer, data: Message) -> None:
    raw = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"
    require(len(raw) <= LIMIT and stream.write(raw) == len(raw))
    stream.flush()


def key(value: object) -> UUID:
    if type(value) is not str:
        raise ValueError
    parsed = UUID(value)
    valid(parsed)
    require(str(parsed) == value)
    return parsed


def answer(value: object) -> bytes:
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError
    return bytes.fromhex(value)


@dataclass(frozen=True, slots=True)
class Setup:
    """The caller must bind one authenticated setup key to this reservation."""

    book: Contacts
    reservation: Scope
    admit: Callable[[UUID], None]
    origin: Path = NOTIFICATION_ORIGIN

    def agent(self, source: Reader, sink: Writer) -> None:
        app = self.reservation.agent
        if app is None:
            raise ValueError
        base: Message = {
            "version": VERSION,
            "identity": str(self.reservation.subject),
            "binding": str(app.binding),
        }
        incoming = read(source)
        current = self.book.current(self.reservation)
        if incoming == dict(base, action="available"):
            require(app.thread is None and current == self.reservation)
            send(sink, dict(base, action="available"))
            return

        thread = key(incoming.get("thread"))
        base.update(thread=str(thread))
        if incoming.get("action") == "replacement":
            previous = key(incoming.get("previous"))
            require(incoming == dict(base, action="replacement", previous=str(previous)))
            require(current.agent is not None and current.agent.thread == thread)
            self.book.replacement(current, previous)
            send(sink, incoming)
            return
        if incoming == dict(base, action="status"):
            require(current.agent is not None and current.agent.thread == thread)
            routes = self.book.routes(current)
            if routes:
                (route,) = routes
                self.admit(current.subject)
                self.book.resolve(current, route.version)
                send(sink, dict(base, action="verified", challenge=str(route.version)))
            else:
                send(sink, dict(base, action="pending"))
            return

        require(incoming == dict(base, action="register"))
        assigned = self.book.claim(self.reservation, thread)
        require(not self.book.routes(assigned))

        def transmit(challenge: Challenge) -> None:
            require(
                challenge.route.scope == assigned and challenge.route.destination == app.binding
            )
            send(
                sink,
                dict(
                    base,
                    action="verify",
                    challenge=str(challenge.route.version),
                    expires=challenge.expires,
                    proof=challenge.answer.hex(),
                ),
            )

        version = self.book.begin(assigned, Channel.WAKE, app.binding, transmit)
        receipt = read(source)
        turn = key(receipt.pop("turn", None))
        proof = answer(receipt.pop("proof", None))
        base.update(challenge=str(version))
        require(receipt == dict(base, action="ack"))
        require(assigned == self.book.current(self.reservation))
        verified = self.book.confirm(assigned, version, proof, turn=turn)
        self.admit(assigned.subject)
        require(self.book.resolve(assigned, version) == verified)
        send(sink, dict(base, action="verified", turn=str(turn)))

    def human(
        self, source: Reader, sink: Writer, devices: Client, *, generation: str | None = None
    ) -> None:
        """Only this recipient's authenticated setup can receive a new subscription."""
        send(sink, self.manage(read(source), devices, generation=generation))

    def manage(self, data: Message, devices: Client, *, generation: str | None = None) -> Message:
        """The SSH and guided setup channels use the same device transitions."""
        request = data.copy()
        person = self.reservation
        require(person.agent is None)
        action = request.pop("action", None)
        base: Message = {"version": VERSION, "identity": str(person.subject)}
        if action == "pair":
            pairing = answer(request.pop("pairing", None))
            require(request == base)
            if generation is None:
                raise ValueError
            expires = passkeys.pair(self.book, person.subject, generation, pairing)
            return dict(base, action="paired", expires=expires)
        if action == "begin":
            replaces = key(request.pop("replaces")) if "replaces" in request else None
            require(request == base)
            current = self.book.routes(person)
            require(replaces is None or any(route.version == replaces for route in current))
            server = notification_origin(self.origin)
            issued = self.book.now()
            device = devices.issue(person.subject, issued)

            version = self.book.begin(
                person,
                Channel.NTFY,
                device.route,
                None,
                replaces=replaces,
                deadline=issued + SETUP_SECONDS,
            )
            return dict(
                base,
                action="pending",
                challenge=str(version),
                subscription={
                    "server": server,
                    "topic": device.topic,
                    "username": device.username,
                    "password": device.password,
                },
            )
        if action == "challenge":
            version = key(request.pop("challenge", None))
            require(request == base)

            def deliver(notice: Challenge) -> None:
                devices.challenge(
                    person.subject,
                    notice.route.destination,
                    notice.route.version,
                    notice.answer,
                    notice.expires,
                )

            self.book.challenge(person, version, deliver)
            return dict(base, action="sent", challenge=str(version))
        if action == "confirm":
            version = key(request.pop("challenge", None))
            proof = answer(request.pop("proof", None))
            require(request == base)
            self.book.confirm(
                person,
                version,
                proof,
                activate=lambda route: devices.activate(person.subject, route.destination),
            )
        elif action == "prefer":
            order = request.pop("order", None)
            if type(order) is not list:
                raise ValueError
            require(request == base)
            self.book.prefer(person, tuple(key(i) for i in cast(list[object], order)))
        elif action == "withdraw":
            version = key(request.pop("route", None))
            require(request == base)
            self.book.withdraw(person, version)
        else:
            require(action == "status" and request == base)
        if self.book.eligible(person):
            self.admit(person.subject)
        if action in ("withdraw", "confirm"):
            self.book.drain_withdrawals(devices.withdraw, subject=person.subject)
        routes = [
            {"method": r.channel.value, "route": str(r.version)} for r in self.book.routes(person)
        ]
        return dict(base, action="status", verified=routes)
