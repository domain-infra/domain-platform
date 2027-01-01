"""Private handoff rechecks the owner, admission and exact verified contact."""

import json
import os
import socket
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_config.statements import unpack
from domain_notifications import delivery
from domain_notifications.event import Channel
from domain_notifications.handoff import LIMIT, Dispatch, portal

from domain_system import admission, contact_ssh, contacts, notification_delivery, review_adapters
from domain_system import approval_notices as notices
from domain_system.accounts import Directory, Group, Review, User
from domain_system.contact_setup import Message
from system_contracts.credentials import enroll_key

HUMAN_JOB = notices.Schedule("example", "example", Channel.NTFY, UUID(int=52))
AGENT_JOB = notices.Schedule("agent-example", "example", Channel.WAKE, UUID(int=53))
OWNER = UUID(int=2)
PERSON = contacts.Scope(UUID(int=3))
REQUEST = UUID(int=5)
ROUTE: Message = {
    "uid": 60001,
    "generation": str(UUID(int=42)),
    "target": "test",
    "resource": "example",
    "owner": str(OWNER),
}
ACTIVE = Directory(
    (User(str(PERSON.subject), "person", 1404, "active", False),),
    (
        Group(
            str(UUID(int=4)),
            "reviewers",
            1500,
            "active",
            (str(PERSON.subject),),
            reviews=(Review("test", str(OWNER)),),
        ),
    ),
)
EMPTY: Message = {
    "version": 1,
    "owner": str(OWNER),
    "individual": str(PERSON.subject),
    "pending": None,
}
ITEM: Message = {
    "id": str(REQUEST),
    "created": 10,
    "expires": 500,
    "link": "https://approvals.example/",
}


def parse(item: Message = ITEM) -> notices.Pending:
    pending = notices.parse(dict(EMPTY, pending=item), OWNER)
    assert pending is not None
    return pending


def enroll(
    book: contacts.Contacts, channel: Channel, *, replaces: UUID | None = None
) -> contacts.Route:
    out: list[contacts.Challenge] = []
    enroll_key(book, PERSON)
    version = book.begin(PERSON, channel, uuid4(), out.append, replaces=replaces)
    return book.confirm(PERSON, version, out[0].answer)


@pytest.fixture
def book(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> contacts.Contacts:
    tmp_path.chmod(0o700)
    path = tmp_path / "contacts"
    contacts.initialize(path)
    registry = contacts.Contacts(path, lambda: notices.now())
    monkeypatch.setattr(notices, "now", lambda: 12)
    monkeypatch.setattr(notices, "locked", nullcontext)
    monkeypatch.setattr(admission, "current", lambda: (ACTIVE, ACTIVE))
    monkeypatch.setattr(review_adapters, "routes", lambda: {"test": ROUTE})
    monkeypatch.setattr(contact_ssh, "registry", lambda: registry)
    monkeypatch.setattr(contact_ssh, "DELIVERY", tmp_path / "private")
    registry.reconcile(ACTIVE, {PERSON.subject: None})
    delivery.initialize(tmp_path / "queue")
    return registry


@pytest.mark.parametrize(
    "link",
    [
        "http://approvals.example/",
        "https://evil.example@approvals.example/",
        "https://approvals.example/?",
        "https://approvals.example/#token",
        "https://approvals.example/request",
        "https://approvals.example:443/",
        "https://localhost:0/",
        "https://a..b/",
        "https://127.0.0.1/",
        "https://bad.2/",
        "https://bad_host.example/",
        "https://approvals.example/\n",
        None,
    ],
)
def test_only_the_bare_canonical_collector_origin(link: object):
    with pytest.raises(ValueError):
        portal(link)


@pytest.mark.parametrize(
    "change",
    [
        {"id": None},
        {"id": str(UUID(int=0))},
        {"created": 13},
        {"created": True},
        {"expires": 12},
        {"expires": 10000000},
        {"description": "requester text"},
        {"token": "unexpected"},
    ],
)
def test_bad_reference_cannot_create_delivery(book: contacts.Contacts, change: Message):
    with pytest.raises(ValueError):
        parse(ITEM | change)


def test_registered_issuer_and_individual(book: contacts.Contacts):
    assert notices.parse(EMPTY, OWNER) is None
    assert portal("https://localhost:24443/") == "https://localhost:24443/"
    for key, value in (("owner", str(uuid4())), ("individual", str(OWNER)), ("other", "")):
        with pytest.raises(ValueError):
            notices.parse(EMPTY | {key: value}, OWNER)
    pending = parse()
    assert str(ITEM["link"]) not in repr(pending)
    assert (
        pending.event.subject == REQUEST
        and pending.event.issuer == OWNER
        and pending.event.audience == PERSON.subject
    )


def test_same_owner_and_group_do_not_extend_notice_authority_to_another_resource(
    book: contacts.Contacts,
):
    workspace = dict(ROUTE, target="second", resource="workspace")
    (group,) = ACTIVE.groups
    both = replace(group, reviews=(*group.reviews, Review("second", str(OWNER))))
    directory = replace(ACTIVE, groups=(both,))
    event = parse().event
    with patch.object(
        review_adapters, "routes", return_value={"test": ROUTE, "second": workspace}
    ):
        notices.authorized("example", event)
        with pytest.raises(contacts.Refused):
            notices.authorized("workspace", event)
        with patch.object(admission, "current", return_value=(directory, directory)):
            notices.authorized("workspace", event)
            notices.authorized("example", event)


def test_duty_and_live_membership_required(book: contacts.Contacts, tmp_path: Path):
    enroll(book, Channel.NTFY)
    (group,) = ACTIVE.groups
    for changed in (
        replace(group, members=()),
        replace(group, state="suspended"),
        replace(group, reviews=()),
        replace(group, reviews=(Review("test", str(uuid4())),)),
    ):
        with (
            patch.object(
                admission, "current", return_value=(ACTIVE, replace(ACTIVE, groups=(changed,)))
            ),
            pytest.raises(contacts.Refused),
        ):
            notices.dispatch("example", parse(), tmp_path / "queue")


def adapter(server: socket.socket, reply: str) -> Message | None:
    conn, _ = server.accept()
    with conn, conn.makefile("rwb") as stream:
        conn.settimeout(3)
        if reply == "fenced":
            assert stream.read(1) == b""
            return None
        request = Dispatch.decode(stream.read(LIMIT + 1))
        if reply != "lost":
            # A receipt for the same logical ID but a different exact binding is invalid.
            ack = request if reply == "ok" else replace(request, binding=uuid4())
            conn.sendall(ack.accepted())
        return unpack(request.encode())


def attempt(
    queue: Path, reply: str, change: str = "", book: contacts.Contacts | None = None
) -> tuple[delivery.State, Message | None]:
    def again(resource: str, owner: UUID, reviewer: UUID) -> notices.Pending | None:
        assert reviewer == PERSON.subject
        assert owner == OWNER and resource == "example"
        if change == "replace":
            assert book
            enroll(book, Channel.NTFY, replaces=book.routes(PERSON)[0].version)
        return parse()

    def connect(path: Path) -> socket.socket:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(3)
        client.connect(str(path))
        return client

    path = contact_ssh.DELIVERY
    path.unlink(missing_ok=True)
    with (
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server,
        ThreadPoolExecutor(max_workers=1) as executor,
    ):
        server.bind(str(path))
        server.settimeout(3)
        server.listen(1)
        task = executor.submit(adapter, server, reply)
        with (
            patch.object(notices, "poll", side_effect=again),
            patch.object(contact_ssh, "owner_socket", side_effect=connect) as opened,
        ):
            state = notices.dispatch("example", parse(), queue)
        opened.assert_called_once_with(path)
        return state, task.result()


def test_lost_and_wrong_ack_retry_fallback_then_no_duplicate(
    book: contacts.Contacts, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    first = enroll(book, Channel.NTFY)
    other = enroll(book, Channel.NTFY)
    q = tmp_path / "queue"
    state, first_packet = attempt(q, "lost")
    assert state == delivery.State.PENDING and first_packet
    assert first_packet == {
        "version": 1,
        "recipient": str(PERSON.subject),
        "provider": "ntfy",
        "binding": str(first.destination),
        "route": str(first.version),
        "created": 10,
        "severity": "warning",
        "kind": "decision-requested",
        "delivery": first_packet["delivery"],
        "expires": 500,
    }
    assert notices.dispatch("example", parse(), q) == delivery.State.PENDING
    monkeypatch.setattr(notices, "now", lambda: 14)
    assert attempt(q, "wrong") == (delivery.State.PENDING, first_packet)
    monkeypatch.setattr(notices, "now", lambda: 18)
    assert attempt(q, "ok") == (
        delivery.State.DELIVERED,
        dict(first_packet, route=str(other.version), binding=str(other.destination)),
    )
    assert notices.dispatch("example", parse(), q) == delivery.State.DELIVERED
    for value in (first.destination, other.destination, ITEM["link"]):
        assert str(value).encode() not in q.read_bytes()


def test_changed_route_cannot_receive_inflight_delivery(
    book: contacts.Contacts, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    enroll(book, Channel.NTFY)
    assert attempt(tmp_path / "queue", "fenced", "replace", book) == (delivery.State.PENDING, None)
    monkeypatch.setattr(notices, "now", lambda: 14)
    with patch.object(notices, "handoff") as again:
        assert notices.dispatch("example", parse(), tmp_path / "queue") == delivery.State.REVOKED
        again.assert_not_called()


def test_no_handoff_after_owner_change_and_finite_retry(
    book: contacts.Contacts, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    enroll(book, Channel.NTFY)
    q = tmp_path / "queue"
    with (
        patch.object(notices, "poll", return_value=None) as poll,
        patch.object(contact_ssh, "owner_socket") as opened,
    ):
        assert notices.dispatch("example", parse(), q) == delivery.State.PENDING
        monkeypatch.setattr(notices, "now", lambda: 14)
        assert notices.dispatch("example", parse(), q) == delivery.State.FAILED
        assert notices.dispatch("example", parse(), q) == delivery.State.FAILED
        assert poll.call_count == 2
        opened.assert_not_called()


def test_missing_store_never_recreated_by_poll(book: contacts.Contacts, tmp_path: Path):
    enroll(book, Channel.NTFY)
    with pytest.raises(FileNotFoundError):
        notices.dispatch("example", parse(), tmp_path / "missing")
    assert not (tmp_path / "missing").exists()


def test_empty_requires_real_queue_and_provision_is_exclusive(book: contacts.Contacts):
    with (
        patch.object(notices, "os") as identity,
        patch.object(notices, "poll", return_value=None),
        patch.object(contact_ssh, "BOOK", book.path),
    ):
        identity.getuid.return_value = identity.geteuid.return_value = 0
        with pytest.raises(FileNotFoundError):
            notices.run("poll", HUMAN_JOB)
        assert notices.run("provision", HUMAN_JOB) == "provisioned"
        with pytest.raises(FileExistsError):
            notices.run("provision", HUMAN_JOB)
        assert notices.run("poll", HUMAN_JOB) == "empty"


def test_domain_users_cannot_poll_as_system():
    with patch.object(os, "getuid", return_value=1404), pytest.raises(contacts.Refused):
        notices.run("poll", HUMAN_JOB)


@pytest.mark.parametrize("reply", ["ok", "lost"])
def test_restored_notices_require_a_new_owner_event(
    book: contacts.Contacts, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reply: str
):
    enroll(book, Channel.NTFY)
    q = tmp_path / "queue"
    state, packet = attempt(q, reply)
    assert packet
    assert state == (delivery.State.PENDING if reply == "lost" else delivery.State.DELIVERED)
    snapshot = q.read_bytes()
    book.fence_restored()
    enroll_key(book, PERSON, repair=True)
    current = enroll(book, Channel.NTFY)
    monkeypatch.setattr(notices, "now", lambda: 14)
    with patch.object(notices, "handoff") as send_again:
        for old in (parse(), parse(ITEM | {"id": str(uuid4()), "created": 12})):
            with pytest.raises(contacts.Refused):
                notices.dispatch("example", old, q)
        send_again.assert_not_called()
    assert q.read_bytes() == snapshot
    fresh = parse(ITEM | {"id": str(uuid4()), "created": 13})

    def accept(
        resource: str, pending: notices.Pending, route: contacts.Route, item: delivery.Delivery
    ) -> UUID:
        assert resource == "example" and pending == fresh and route == current
        assert str(item.identifier) != packet["delivery"]
        return item.identifier

    with patch.object(notices, "handoff", side_effect=accept) as handoff:
        for _ in range(2):
            assert notices.dispatch("example", fresh, q) == delivery.State.DELIVERED
        handoff.assert_called_once()


def agent(book: contacts.Contacts) -> contacts.Route:
    assignment = contacts.Assignment(uuid4(), uuid4(), uuid4())
    scope = contacts.Scope(PERSON.subject, assignment)
    book.reconcile(ACTIVE, {PERSON.subject: assignment})
    proofs: list[contacts.Challenge] = []
    version = book.begin(scope, Channel.WAKE, assignment.binding, proofs.append)
    return book.confirm(scope, version, proofs[0].answer, turn=uuid4())


def response(packet: Message, change: Message | None = None) -> Message:
    assert packet.keys() == {
        "version",
        "command",
        "resource",
        "owner",
        "target",
        "challenge",
        "individual",
    }
    assert packet["version"] == 2
    assert packet["command"] == "agent-notice" and packet["resource"] == "example"
    reply = packet.copy()
    del reply["command"]
    reply["pending"] = {
        "id": str(REQUEST),
        "created": 10,
        "expires": 500,
    }
    return reply | (change or {})


@pytest.mark.parametrize(
    "change",
    [
        {"owner": str(uuid4())},
        {"target": "other"},
        {"resource": "other"},
        {"version": True},
        {"challenge": str(uuid4())},
        {"version": 1},
        {"individual": str(uuid4())},
        {"individual": str(uuid4()), "pending": None},
        {
            "pending": {
                "id": str(REQUEST),
                "created": 10,
                "expires": 500,
                "individual": str(PERSON.subject),
            }
        },
        {"private": "extra"},
        {"pending": ITEM},
        {
            "pending": {
                "id": str(REQUEST),
                "created": 10,
                "expires": 12,
            }
        },
        {
            "pending": {
                "id": str(REQUEST),
                "created": 10,
                "expires": 500,
                "thread": str(uuid4()),
            }
        },
    ],
)
def test_agent_query_rejects_substitution_or_private_content(
    book: contacts.Contacts, change: Message
):
    def exchange(route: Message, packet: Message, *, limit: int) -> bytes:
        assert route == ROUTE and limit == 1024
        return json.dumps(response(packet, change)).encode()

    with (
        patch.object(review_adapters, "exchange", side_effect=exchange),
        pytest.raises(ValueError),
    ):
        notices.poll_agent("example", OWNER, PERSON.subject)


@pytest.mark.parametrize(
    "change", ["none", "withdraw", "rebind", "revision", "duty", "unavailable", "human"]
)
def test_agent_assignment_rechecked_separately_from_portal(
    book: contacts.Contacts, tmp_path: Path, change: str
):
    from domain_notifications.handoff import Reference

    if change == "human":
        route = enroll(book, Channel.NTFY)
    else:
        route = agent(book)
        with pytest.raises(contacts.Refused):
            notices.dispatch("example", parse(), tmp_path / "queue")
    challenges: set[object] = set()
    packets: list[Dispatch] = []

    def exchange(target: Message, packet: Message, *, limit: int) -> bytes:
        assert target == ROUTE and packet["challenge"] not in challenges
        challenges.add(packet["challenge"])
        if len(challenges) == 2:
            if change == "withdraw":
                return json.dumps(response(packet, {"pending": None})).encode()
            if change == "rebind":
                assert agent(book).scope != route.scope
            if change == "unavailable":
                raise OSError
        return json.dumps(response(packet)).encode()

    def published() -> dict[str, Message]:
        if change == "revision" and len(challenges) == 2:
            return {"test": dict(ROUTE, generation=str(uuid4()))}
        return {"test": dict(ROUTE)}

    def directory() -> tuple[Directory, Directory]:
        if change == "duty" and len(challenges) == 2:
            return ACTIVE, replace(ACTIVE, groups=())
        return ACTIVE, ACTIVE

    with (
        patch.object(notices, "os") as identity,
        patch.object(contact_ssh, "BOOK", book.path),
        patch.object(notices, "poll", side_effect=AssertionError),
        patch.object(admission, "current", side_effect=directory),
        patch.object(review_adapters, "exchange", side_effect=exchange),
        patch.object(review_adapters, "routes", side_effect=published),
        patch.object(
            notification_delivery, "channel", return_value=nullcontext(packets.append)
        ) as opened,
    ):
        identity.getuid.return_value = identity.geteuid.return_value = 0
        assert notices.run("provision", AGENT_JOB) == "provisioned"
        if change == "human":
            with pytest.raises(contacts.Refused):
                notices.run("poll", AGENT_JOB)
            opened.assert_not_called()
            return
        result = notices.run("poll", AGENT_JOB)
        assert len(challenges) == 2
        if change != "none":
            assert result == "pending" and not packets
            return
        assert result == "delivered"
        opened.assert_called_once_with(route)
        assert notices.run("poll", AGENT_JOB) == "delivered"
        (sent,) = packets
        assert sent.provider is Channel.WAKE and sent.reference == Reference(OWNER, REQUEST)
        assert sent.binding == route.destination and sent.notice.route == route.version
        assert route.scope.agent and str(route.scope.agent.thread).encode() not in sent.encode()
        assert b"link" not in sent.encode()


def test_named_reviewer_receives_only_current_assigned_notices(book: contacts.Contacts):
    (person,) = ACTIVE.users
    (team,) = ACTIVE.groups
    direct = replace(ACTIVE, groups=(), users=(replace(person, reviews=team.reviews),))
    event = parse().event
    with patch.object(admission, "current", return_value=(direct, direct)):
        notices.authorized("example", event)
        with pytest.raises(contacts.Refused):
            notices.authorized("other", event)
    with (
        patch.object(admission, "current", return_value=(direct, direct.restrict(set()))),
        pytest.raises(contacts.Refused),
    ):
        notices.authorized("example", event)


def test_rotating_current_people_and_independent_delivery(book: contacts.Contacts, tmp_path: Path):
    (person,) = ACTIVE.users
    (group,) = ACTIVE.groups
    first = replace(person, reviews=group.reviews)
    other = User(str(UUID(int=8)), "second", 1407, "active", False, group.reviews)
    directory = Directory((first, other), (group,))
    book.reconcile(directory, {PERSON.subject: None, UUID(other.identity): None})
    issued: list[UUID] = []

    def owner(resource: str, authority: UUID, who: UUID) -> notices.Pending | None:
        assert resource == "example" and authority == OWNER
        issued.append(who)
        if who == PERSON.subject:
            raise OSError
        return notices.parse(EMPTY | {"individual": str(who), "pending": ITEM}, OWNER)

    with (
        patch.object(admission, "current", return_value=(directory, directory)),
        patch.object(notices, "poll", side_effect=owner),
        patch.object(notices, "dispatch", return_value=delivery.State.DELIVERED) as attempted,
    ):
        for _ in range(2):
            with pytest.raises(contacts.Refused):
                notices.collect("example", OWNER, tmp_path / "queue", Channel.NTFY)
        assert issued == [
            PERSON.subject,
            UUID(other.identity),
            UUID(other.identity),
            PERSON.subject,
        ]
        assert attempted.call_count == 2
        narrowed = directory.restrict({first.identity})
        with patch.object(admission, "current", return_value=(directory, narrowed)):
            issued.clear()
            with pytest.raises(contacts.Refused):
                notices.collect("example", OWNER, tmp_path / "queue", Channel.NTFY)
            assert issued == [PERSON.subject]


@pytest.mark.parametrize("change", ["current", "person", "owner", "empty-substitution", "extra"])
def test_human_notice_checks_the_selected_recipient_on_the_wire(
    book: contacts.Contacts, change: str
):
    client, collector = socket.socketpair()
    with client, collector:
        client.settimeout(2)
        collector.settimeout(2)
        packet = dict(EMPTY, pending=ITEM)
        if change in ("person", "empty-substitution"):
            packet["individual"] = str(uuid4())
        if change == "empty-substitution":
            packet["pending"] = None
        if change == "owner":
            packet["owner"] = str(uuid4())
        collector.sendall(
            json.dumps(packet).encode("ascii") + b"\n" + (b"x" if change == "extra" else b"")
        )
        collector.shutdown(socket.SHUT_WR)
        if change == "current":
            assert notices.human_notice(client, OWNER, PERSON.subject) == parse()
        else:
            with pytest.raises(contacts.Refused):
                notices.human_notice(client, OWNER, PERSON.subject)
        assert collector.recv(17, socket.MSG_WAITALL) == PERSON.subject.bytes


@pytest.mark.parametrize("failure", ["none", "unavailable", "substitution", "missing-profile"])
def test_independent_agent_handoffs(book: contacts.Contacts, tmp_path: Path, failure: str):
    (first,) = ACTIVE.users
    (group,) = ACTIVE.groups
    second = UUID(int=8)
    human = UUID(int=9)
    directory = Directory(
        (
            replace(first, reviews=group.reviews),
            User(str(second), "second", 1407, "active", False, group.reviews),
            User(str(human), "third", 1408, "active", False, group.reviews),
        ),
        (group,),
    )
    enrolled = {
        person: contacts.Assignment(uuid4(), uuid4(), uuid4())
        for person in (PERSON.subject, second)
    }
    book.reconcile(directory, {**enrolled, human: None})
    bindings: dict[UUID, UUID] = {}
    for person, assignment in enrolled.items():
        scope = contacts.Scope(person, assignment)
        proofs: list[contacts.Challenge] = []
        version = book.begin(scope, Channel.WAKE, assignment.binding, proofs.append)
        bindings[person] = book.confirm(scope, version, proofs[0].answer, turn=uuid4()).destination
    observed: list[UUID] = []
    sent: list[Dispatch] = []
    original = contacts.profile

    def profile(db: sqlite3.Connection, subject: UUID) -> contacts.Scope:
        if failure == "missing-profile" and subject == PERSON.subject:
            raise contacts.Refused
        return original(db, subject)

    def exchange(route: Message, packet: Message, *, limit: int) -> bytes:
        assert route == ROUTE and limit == 1024
        reviewer = UUID(str(packet["individual"]))
        assert reviewer in enrolled
        observed.append(reviewer)
        if reviewer == PERSON.subject and failure == "unavailable":
            raise OSError
        if reviewer == PERSON.subject and failure == "substitution":
            return json.dumps(response(packet, {"individual": str(second)})).encode()
        return json.dumps(response(packet)).encode()

    with (
        patch.object(admission, "current", return_value=(directory, directory)),
        patch.object(contacts, "profile", side_effect=profile),
        patch.object(review_adapters, "exchange", side_effect=exchange),
        patch.object(notification_delivery, "channel", return_value=nullcontext(sent.append)),
    ):
        for _ in range(2):
            if failure == "none":
                assert notices.collect("example", OWNER, tmp_path / "queue", Channel.WAKE) == {
                    delivery.State.DELIVERED
                }
            else:
                with pytest.raises(contacts.Refused):
                    notices.collect("example", OWNER, tmp_path / "queue", Channel.WAKE)
    assert observed.count(second) == 3
    assert [packet.binding for packet in sent] == (
        [bindings[PERSON.subject], bindings[second]] if failure == "none" else [bindings[second]]
    )
