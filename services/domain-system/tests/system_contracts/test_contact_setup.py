"""Exercise the two sides of a bounded agent setup stream with synthetic users."""

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_notifications.event import Channel

from domain_system.accounts import Directory, Group, User
from domain_system.contact_setup import Message, Setup, read, send
from domain_system.contacts import Assignment, Challenge, Contacts, Refused, Scope, initialize

APP = uuid4()
SLOT = Assignment(APP, None, uuid4())
FIRST = Scope(uuid4(), SLOT)
SECOND = Scope(uuid4(), Assignment(APP, None, uuid4()))
PEOPLE = (FIRST, SECOND)
INTENT = Directory(
    tuple(
        User(str(item.subject), f"slot{i}", 1410 + i, "active", False)
        for i, item in enumerate(PEOPLE)
    ),
    (),
)
PLAN = {item.subject: item.agent for item in PEOPLE}
THREAD = uuid4()
TURN = uuid4()
BASE: Message = {"version": 1, "identity": str(FIRST.subject), "binding": str(SLOT.binding)}
REGISTER: Message = {**BASE, "action": "register", "thread": str(THREAD)}


@pytest.fixture
def book(tmp_path: Path) -> Contacts:
    tmp_path.chmod(0o700)
    private = tmp_path / "book"
    initialize(private)
    result = Contacts(private, lambda: 1000)
    result.reconcile(INTENT, PLAN)
    return result


def once(book: Contacts, payload: Message, slot: Scope = FIRST) -> Message:
    source = BytesIO()
    sink = BytesIO()
    send(source, payload)
    source.seek(0)
    Setup(book, slot, lambda _: None).agent(source, sink)
    sink.seek(0)
    return read(sink)


def exchange(book: Contacts, *, turn: UUID = TURN, override: Message | None = None) -> Message:
    def run(peer: socket.socket) -> None:
        with peer, peer.makefile("rwb") as stream:
            Setup(book, FIRST, lambda _: None).agent(stream, stream)

    local, remote = socket.socketpair()
    local.settimeout(3)
    remote.settimeout(3)
    with ThreadPoolExecutor(1) as pool, local, local.makefile("rwb") as client:
        worker = pool.submit(run, remote)
        send(client, REGISTER)
        notice = read(client)
        assert set(notice) == set(REGISTER) | {"challenge", "proof", "expires"}
        assert notice["expires"] == 1300 and notice["action"] == "verify"
        assert not book.admitted(INTENT, PLAN).active_users()
        expected: Message = {**REGISTER, "turn": str(turn), "challenge": notice["challenge"]}
        reply = expected | {"action": "ack", "proof": notice.pop("proof")}
        send(client, reply | (override or {}))
        worker.result(timeout=3)
        verified = read(client)
        assert verified == expected | {"action": "verified"}
        return verified


def test_only_after_attested_turn_and_restart(book: Contacts):
    request = BASE | {"action": "available"}
    assert once(book, request) == request
    assert not book.admitted(INTENT, PLAN).active_users()
    receipt = exchange(book)
    restarted = replace(book, now=lambda: 1002)
    restarted.reconcile(INTENT, PLAN)
    active = restarted.current(FIRST)
    assert active.agent == replace(SLOT, thread=THREAD)
    assert restarted.admitted(INTENT, PLAN).active_users() == INTENT.users[:1]
    assert str(restarted.routes(active)[0].version) == receipt["challenge"]
    status = REGISTER | {"action": "status"}
    assert once(restarted, status) == {
        name: value for name, value in receipt.items() if name != "turn"
    }
    for sent in (request, REGISTER, receipt, status | {"thread": str(uuid4())}):
        with pytest.raises(ValueError):
            once(restarted, sent)


def test_interrupted_exchange_binds_only_one_slot_and_no_admission(book: Contacts):
    with pytest.raises(Refused):
        once(book, REGISTER)
    book.reconcile(INTENT, PLAN)
    assert not book.admitted(INTENT, PLAN).active_users()
    with pytest.raises(Refused):
        book.claim(FIRST, uuid4())
    with pytest.raises(Refused):
        book.claim(SECOND, THREAD)
    assert not book.routes(book.current(FIRST))
    assert once(book, REGISTER | {"action": "status"}) == REGISTER | {"action": "pending"}
    exchange(book)


def test_concurrent_thread_claims_and_restart(book: Contacts):
    def bind(thread: UUID) -> Scope | None:
        try:
            return book.claim(FIRST, thread)
        except Refused:
            return None

    with ThreadPoolExecutor(2) as pool:
        (winner,) = (item for item in pool.map(bind, [uuid4(), uuid4()]) if item)
    book.reconcile(INTENT, PLAN)
    assert book.current(FIRST) == winner
    assert not book.admitted(INTENT, PLAN).active_users()


def test_old_turn_cannot_confirm_repair_or_revived_assignment(book: Contacts):
    exchange(book)
    active = book.current(FIRST)
    book.withdraw(active, book.routes(active)[0].version, emergency=True)
    with pytest.raises(Refused):
        exchange(book)
    assert not book.routes(active)
    exchange(book, turn=uuid4())
    changed = PLAN | {FIRST.subject: replace(SLOT, binding=uuid4())}
    book.reconcile(INTENT, changed)
    with pytest.raises(Refused):
        book.current(FIRST)
    with pytest.raises(Refused):
        book.reconcile(INTENT, PLAN)
    with pytest.raises(Refused):
        book.reconcile(INTENT, PLAN | {FIRST.subject: replace(SLOT, thread=uuid4())})
    with pytest.raises(Refused):
        book.reconcile(INTENT, changed | {SECOND.subject: replace(SLOT, thread=THREAD)})
    with pytest.raises(Refused):
        book.claim(FIRST, THREAD)
    with pytest.raises(Refused):
        book.claim(FIRST, uuid4())


@pytest.mark.parametrize(
    "bad",
    [
        {"turn": str(UUID(int=0))},
        {"thread": str(uuid4())},
        {"binding": str(uuid4())},
        {"identity": str(SECOND.subject)},
        {"action": "delivered"},
        {"challenge": str(uuid4())},
        {"version": True},
        {"proof": "0" * 64},
        {"destination": "forbidden"},
        {"turn": "invalid"},
    ],
)
def test_wrong_or_overbroad_receipt_never_admits(book: Contacts, bad: Message):
    with pytest.raises(ValueError):
        exchange(book, override=bad)
    assert not book.admitted(INTENT, PLAN).active_users()


@pytest.mark.parametrize(
    "bad",
    [
        {"binding": str(uuid4())},
        {"identity": str(SECOND.subject)},
        {"thread": "invalid"},
        {"version": True},
        {"group": "forbidden"},
        {"action": "verify"},
    ],
)
def test_failed_request_does_not_spend_slot(book: Contacts, bad: Message):
    with pytest.raises(ValueError):
        once(book, REGISTER | bad)
    assert book.current(FIRST) == FIRST


@pytest.mark.parametrize(
    "packet",
    [
        b'{"version":1,"version":1}\n',
        b'{"version":1}',
        b"[]\n",
        b'{"version":true}\n',
        b" " * 2048 + b"\n",
    ],
)
def test_bounded_closed_frames(packet: bytes):
    with pytest.raises(ValueError):
        read(BytesIO(packet))


NEW = Scope(uuid4(), Assignment(APP, None, uuid4()))
FRESH = User(str(NEW.subject), "successor", 1441, "active", False)
RETIRED = replace(INTENT.users[0], state="retired")
UPDATED = Directory((RETIRED, INTENT.users[1], FRESH), ())
NOW = {SECOND.subject: SECOND.agent, NEW.subject: NEW.agent}
TRANSFER = {NEW.subject: SLOT.binding}


def test_successor_bound_by_retired_owner_and_requires_new_turn(book: Contacts):
    verified = exchange(book)
    active = book.current(FIRST)
    (route,) = book.routes(active)
    assert verified["challenge"] == str(route.version)
    assert NEW.agent is not None
    new = NEW.agent.binding
    book.reconcile(UPDATED, NOW, replacements=TRANSFER)
    current = book.current(NEW)
    assert current.agent == replace(NEW.agent, thread=THREAD)
    assert not book.admitted(UPDATED, NOW).active_users()
    with pytest.raises(Refused):
        book.resolve(active, route.version)
    with pytest.raises(Refused):
        book.resolve(current, route.version)
    with pytest.raises(Refused):
        book.claim(SECOND, THREAD)
    with pytest.raises(Refused):
        book.claim(NEW, uuid4())
    with pytest.raises(Refused):
        once(book, BASE | {"action": "available"})
    check: Message = {
        "version": 1,
        "action": "replacement",
        "thread": str(THREAD),
        "identity": str(NEW.subject),
        "binding": str(new),
        "previous": str(SLOT.binding),
    }
    assert once(book, check, NEW) == check
    for denied in (
        {"previous": str(new)},
        {"thread": str(uuid4())},
        {"binding": str(SLOT.binding)},
        {"action": "available"},
        {"extra": True},
    ):
        with pytest.raises(ValueError):
            once(book, check | denied, NEW)
    with pytest.raises(Refused):
        once(
            book,
            {
                "action": "available",
                "version": 1,
                "identity": str(NEW.subject),
                "binding": str(new),
            },
            NEW,
        )

    notices: list[Challenge] = []
    key = book.begin(current, Channel.WAKE, new, notices.append)
    with pytest.raises(Refused):
        book.confirm(current, key, notices[-1].answer, turn=TURN)
    assert not book.admitted(UPDATED, NOW).active_users()
    version = book.begin(current, Channel.WAKE, new, notices.append)
    book.confirm(current, version, notices[-1].answer, turn=uuid4())
    with pytest.raises(Refused):
        once(book, check, NEW)
    restart = Contacts(book.path, lambda: 1200)
    restart.reconcile(UPDATED, NOW, replacements=TRANSFER)
    assert restart.admitted(UPDATED, NOW).active_users() == (FRESH,)
    assert restart.resolve(current, version).destination == new
    with pytest.raises(Refused):
        restart.reconcile(INTENT, PLAN)
    with pytest.raises(Refused):
        restart.reconcile(UPDATED, NOW | {NEW.subject: SLOT})
    with pytest.raises(Refused):
        restart.reconcile(
            UPDATED, NOW | {NEW.subject: Assignment(APP, None, uuid4())}, replacements=TRANSFER
        )
    assert restart.resolve(current, version).destination == new


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "suspended",
        "absent",
        "active",
        "foreign",
        "existing",
        "other",
        "self",
        "thread",
        "group",
        "linger",
        "human",
        "duplicate",
        "unclaimed",
    ],
)
def test_reissue_refusal_is_atomic(book: Contacts, case: str):
    exchange(book)
    current = book.current(FIRST)
    (route,) = book.routes(current)
    assert NEW.agent is not None
    fresh = NEW.agent
    users = UPDATED
    targets = NOW.copy()
    transfers = TRANSFER.copy()
    if case == "missing":
        transfers = {uuid4(): SLOT.binding}
    elif case == "suspended":
        users = Directory((replace(RETIRED, state="suspended"), INTENT.users[1], FRESH), ())
    elif case == "absent":
        users = Directory(UPDATED.users[1:], ())
    elif case == "active":
        users = Directory((*INTENT.users, FRESH), ())
        targets[FIRST.subject] = SLOT
    elif case == "foreign":
        targets[NEW.subject] = replace(fresh, app=uuid4())
    elif case == "existing":
        transfers = {SECOND.subject: SLOT.binding}
    elif case == "other":
        transfers = {NEW.subject: uuid4()}
    elif case == "self":
        targets[NEW.subject] = SLOT
    elif case == "thread":
        targets[NEW.subject] = replace(fresh, thread=uuid4())
    elif case == "group":
        users = Directory(
            UPDATED.users, (Group(str(uuid4()), "other", 1541, "active", (FRESH.identity,)),)
        )
    elif case == "linger":
        users = Directory((*UPDATED.users[:2], replace(FRESH, linger=True)), ())
    elif case == "human":
        targets[NEW.subject] = None
    elif case == "duplicate":
        transfers[SECOND.subject] = SLOT.binding
    elif case == "unclaimed":
        assert SECOND.agent
        transfers = {NEW.subject: SECOND.agent.binding}
    with pytest.raises(Refused):
        book.reconcile(users, targets, replacements=transfers)
    assert book.resolve(current, route.version) == route
    book.reconcile(UPDATED, NOW, replacements=TRANSFER)
    assert not book.admitted(UPDATED, NOW).active_users()


def test_retirement_alone_does_not_authorize_takeover(book: Contacts):
    exchange(book)
    book.reconcile(UPDATED, NOW)
    with pytest.raises(Refused):
        book.claim(NEW, THREAD)
    with pytest.raises(Refused):
        book.replacement(book.current(NEW), SLOT.binding)


def test_second_retirement_fences_all_predecessors(book: Contacts):
    exchange(book)
    book.reconcile(UPDATED, NOW, replacements=TRANSFER)
    assert NEW.agent is not None
    last = Scope(uuid4(), Assignment(APP, None, uuid4()))
    final = Directory(
        (
            RETIRED,
            INTENT.users[1],
            replace(FRESH, state="retired"),
            User(str(last.subject), "third", 1442, "active", False),
        ),
        (),
    )
    targets = {SECOND.subject: SECOND.agent, last.subject: last.agent}
    with pytest.raises(Refused):
        book.reconcile(final, targets, replacements={last.subject: SLOT.binding})
    book.reconcile(final, targets, replacements={last.subject: NEW.agent.binding})
    assert last.agent
    assert book.current(last).agent == replace(last.agent, thread=THREAD)
    for slot in (FIRST, NEW):
        with pytest.raises(Refused):
            book.current(slot)
    with pytest.raises(Refused):
        book.reconcile(UPDATED, NOW, replacements=TRANSFER)
