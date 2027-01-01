"""Online thread creation, bounded setup, and admission on one owner record."""

import json
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_delegation import decode, encode
from domain_delegation.schema import Message
from domain_notifications.event import Channel

from domain_system import account_changes, hosting, publishers, storage, thread_enrollment
from domain_system.account_keys import AccountKeys
from domain_system.account_registry import AtCapacity, Registry
from domain_system.accounts import Directory, Group, PublisherAccount, User
from domain_system.contact_setup import Setup, read, send
from domain_system.contacts import Challenge, Contacts, Refused, Scope, initialize
from domain_system.hosting import HostingGrant
from domain_system.thread_accounts import (
    Creation,
    Reservation,
    ThreadAccounts,
)
from domain_system.thread_changes import Request, commit
from domain_system.thread_enrollment import Endpoint
from domain_system.thread_recovery import Recovery, recover
from system_contracts.credentials import enroll_key
from system_contracts.synthetic import key as public

HUMAN = uuid4()
APP = uuid4()
BASE = Directory(
    (User(str(HUMAN), "operator", 3100, "active", True),),
    (Group(str(uuid4()), "members", 3101, "active", (str(HUMAN),)),),
    (PublisherAccount(str(APP), 60120, str(HUMAN), 1, "active"),),
)


def creation(parent: UUID | None = None) -> Creation:
    return Creation(uuid4(), uuid4(), AccountKeys(public(), public()), parent)


class Owner:
    def __init__(self, path: Path):
        self.now = 100
        self.path = path
        self.policy = HostingGrant(APP, tuple(range(3100, 3108)), 3, 45, 500)
        initialize(path)
        self.restart()
        self.book.reconcile(BASE, {HUMAN: None})
        self.registry.initialize(BASE, {HUMAN: None})
        self.verify(Scope(HUMAN))

    def restart(self):
        self.book = Contacts(self.path, lambda: self.now)
        self.registry = Registry(self.book)
        self.app = ThreadAccounts(self.registry, lambda _: self.policy)

    def challenge(self, scope: Scope) -> Challenge:
        pending: list[Challenge] = []
        if scope.agent:
            self.book.begin(scope, Channel.WAKE, scope.agent.binding, pending.append)
        else:
            self.book.begin(scope, Channel.NTFY, uuid4(), pending.append)
        return pending[0]

    def verify(self, scope: Scope):
        proof = self.challenge(scope)
        enroll_key(self.book, scope)
        self.book.confirm(
            scope, proof.route.version, proof.answer, turn=uuid4() if scope.agent else None
        )


@pytest.fixture
def owner(tmp_path: Path) -> Owner:
    tmp_path.chmod(0o700)
    return Owner(tmp_path / "owner")


def test_fresh_creation_is_private_and_only_contact_verification_enables_admission(owner: Owner):
    item = creation()
    result = owner.app.reserve(item)
    assert (
        result.user.uid == 3102 and result.scope.agent and result.scope.agent.thread == item.thread
    )
    assert result.deadline == 145 and not result.user.linger
    requested, active = owner.registry.view()
    assert requested.users[-1] == result.user and active.active_users() == BASE.users
    assert active.groups == BASE.groups
    owner.restart()
    assert owner.app.reserve(item) == owner.app.reopen(item.thread) == result
    owner.verify(result.scope)
    owner.now = 180
    owner.restart()
    assert owner.registry.reap() == 0
    ready = owner.app.reserve(item)
    assert ready.scope == result.scope and ready.deadline is None
    assert owner.registry.view() == (requested, requested)
    owner.book.revoke(result.scope)
    assert owner.registry.view()[1].active_users() == BASE.users
    assert owner.app.reopen(item.thread).scope == result.scope


def test_exact_setup_exchange_and_status_after_a_lost_acknowledgment(owner: Owner):
    item = creation()
    result = owner.app.reserve(item)
    assert result.scope.agent
    binding = result.scope.agent.binding
    activated: list[UUID] = []

    def exchange(action: str, thread: UUID) -> object:
        source, sink = BytesIO(), BytesIO()
        send(
            source,
            {
                "version": 1,
                "identity": result.user.identity,
                "binding": str(binding),
                "action": action,
                "thread": str(thread),
            },
        )
        source.seek(0)
        Setup(owner.book, result.scope, activated.append).agent(source, sink)
        sink.seek(0)
        return read(sink)["action"]

    with pytest.raises(Refused):
        exchange("register", uuid4())
    assert exchange("status", item.thread) == "pending"
    owner.verify(result.scope)
    owner.restart()
    with pytest.raises(Refused):
        exchange("status", uuid4())
    assert not activated
    assert exchange("status", item.thread) == "verified"
    assert activated == [result.scope.subject]


def test_duplicate_creation_races_use_one_outcome_even_at_capacity(owner: Owner):
    owner.policy = replace(owner.policy, capacity=1)
    item = creation()
    with ThreadPoolExecutor(6) as pool:
        reservations = list(pool.map(owner.app.reserve, [item] * 12))
    assert len(set(reservations)) == 1
    assert len(owner.registry.view()[0].users) == 2
    with pytest.raises(AtCapacity):
        owner.app.reserve(creation())
    owner.restart()
    assert owner.app.reserve(item) == reservations[0]


def test_different_requests_race_for_one_budget(owner: Owner):
    owner.policy = replace(owner.policy, capacity=1)

    def reserve(_: int) -> Reservation | None:
        try:
            return owner.app.reserve(creation())
        except AtCapacity:
            return None

    with ThreadPoolExecutor(5) as pool:
        results = list(pool.map(reserve, range(5)))
    assert sum(r is not None for r in results) == 1
    assert len(owner.registry.view()[0].users) == 2


@pytest.mark.parametrize("change", ["thread", "request", "parent", "issuer", "expired"])
def test_replay_cannot_retarget_or_bypass_current_grant(owner: Owner, change: str):
    item = creation()
    owner.app.reserve(item)
    original = owner.registry.view()
    if change == "thread":
        item = replace(item, thread=uuid4())
    elif change == "request":
        item = replace(item, request=uuid4())
    elif change == "parent":
        item = replace(item, parent=uuid4())
    elif change == "issuer":
        owner.policy = replace(owner.policy, app=uuid4())
    else:
        owner.now = owner.policy.until
    with pytest.raises(Refused):
        owner.app.reserve(item)
    assert owner.registry.view() == original


def test_fork_requires_verified_parent_and_does_not_inherit_authority(owner: Owner):
    item = creation()
    parent = owner.app.reserve(item)
    fork = creation(item.thread)
    with pytest.raises(Refused):
        owner.app.reserve(fork)
    owner.verify(parent.scope)
    policy = owner.policy
    owner.policy = replace(policy, app=uuid4())
    with pytest.raises(Refused):
        owner.app.reserve(fork)
    owner.policy = policy
    child = owner.app.reserve(fork)
    assert child.scope.subject != parent.scope.subject and child.user.uid != parent.user.uid
    assert child.scope.agent and parent.scope.agent
    assert child.scope.agent.binding != parent.scope.agent.binding
    assert owner.book.routes(child.scope) == ()
    assert owner.registry.view()[1].active_users() == (*BASE.users, parent.user)
    with pytest.raises(Refused):
        owner.book.begin(child.scope, Channel.WAKE, parent.scope.agent.binding, lambda _: None)
    owner.verify(child.scope)
    assert owner.registry.view()[1].groups == BASE.groups


def test_setup_deadline_cannot_be_extended_and_expired_state_is_spent(owner: Owner):
    owner.policy = replace(owner.policy, capacity=1, until=112)
    item = creation()
    first = owner.app.reserve(item)
    proof = owner.challenge(first.scope)
    assert proof.expires == first.deadline == 112
    owner.policy = replace(owner.policy, until=600)
    owner.now = 112
    owner.restart()
    with pytest.raises(Refused):
        owner.book.confirm(first.scope, proof.route.version, proof.answer, turn=uuid4())
    with pytest.raises(Refused):
        owner.challenge(first.scope)
    with pytest.raises(Refused):
        owner.app.reserve(item)
    assert owner.registry.reap() == 1 and owner.registry.reap() == 0
    with pytest.raises(Refused):
        owner.app.reopen(item.thread)
    with pytest.raises(Refused):
        owner.app.reserve(item)
    second = owner.app.reserve(creation())
    assert first.user.uid != second.user.uid and first.scope != second.scope
    directory, active = owner.registry.view()
    assert directory.users[1].state == "retired" and active.active_users() == BASE.users


def test_retirement_requires_the_committed_outcome_and_live_issuer(owner: Owner):
    item = creation()
    issued = owner.app.reserve(item)
    assert issued.scope.agent
    endpoint = Endpoint(
        owner.registry, lambda _app, _generation: owner.policy, publish=lambda _: pytest.fail()
    )
    query: Message = {
        "version": 1,
        "action": "retirement",
        "thread": str(item.thread),
        "request": str(item.request),
    }
    for now in (100, 145):
        owner.now = now
        with pytest.raises(Refused):
            endpoint.enroll(owner.app, query)
    assert owner.registry.reap() == 1
    owner.restart()
    expected = {
        "version": 1,
        "state": "retired",
        "thread": str(item.thread),
        "request": str(item.request),
        "identity": issued.user.identity,
        "binding": str(issued.scope.agent.binding),
    }
    old = owner.registry.view()
    assert endpoint.enroll(owner.app, query) == endpoint.enroll(owner.app, query) == expected
    for field in ("request", "thread", "identity", "binding", "app"):
        with pytest.raises(Refused):
            endpoint.enroll(owner.app, query | {field: str(uuid4())})
    policy = owner.policy
    for changed in (
        replace(policy, app=uuid4()),
        replace(policy, until=145),
        replace(policy, uids=(4100, 4101, 4102)),
    ):
        owner.policy = changed
        with pytest.raises(Refused):
            endpoint.enroll(owner.app, query)
    assert owner.registry.view() == old


def test_verified_contact_withdrawal_is_not_account_retirement(owner: Owner):
    item = creation()
    issued = owner.app.reserve(item)
    owner.verify(issued.scope)
    owner.book.revoke(issued.scope)
    owner.now = 180
    assert owner.registry.reap() == 0
    with pytest.raises(Refused):
        owner.app.retirement(item.thread, item.request)


def test_stale_bootstrap_cannot_erase_online_identity_or_route(owner: Owner):
    item = creation()
    result = owner.app.reserve(item)
    owner.verify(result.scope)
    with pytest.raises(Refused):
        owner.registry.initialize(BASE, {HUMAN: None})
    with pytest.raises(Refused):
        owner.book.reconcile(BASE, {HUMAN: None})
    assert owner.registry.view()[1].active_users()[-1] == result.user


def test_unavailable_numeric_reservations_are_not_reused(owner: Owner):
    owner.policy = replace(owner.policy, uids=(3100, 3101), capacity=2)
    with pytest.raises(AtCapacity):
        owner.app.reserve(creation())
    assert owner.registry.view() == (BASE, BASE)


@pytest.mark.parametrize("uids", [(3100, 3100), (0, 3010), (60000,), (True,)])
def test_invalid_host_allocation(owner: Owner, uids: tuple[int, ...]):
    with pytest.raises(ValueError):
        replace(owner.policy, uids=uids, capacity=1)


def test_endpoint_binds_current_publisher_and_never_takes_identity_from_request(
    owner: Owner, monkeypatch: pytest.MonkeyPatch
):
    publisher = BASE.publishers[0]
    uid = publisher.uid
    seen: list[PublisherAccount] = []
    monkeypatch.setattr(publishers, "verify", seen.append)
    generation = publisher.generation

    def policy(app: UUID, revision: UUID) -> HostingGrant:
        if app != owner.policy.app or revision != generation:
            raise Refused
        return owner.policy

    service = Endpoint(owner.registry, policy)
    item = creation()
    request: Message = {
        "version": 1,
        "action": "reserve",
        "request": str(item.request),
        "thread": str(item.thread),
        "parent": None,
        "setup_key": item.keys.setup,
        "login_key": item.keys.login,
    }

    def exchange(data: Message) -> Message:
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right:
            left.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            right.sendall(encode(data))
            service.serve(left)
            return decode(right.recv(2048))

    denied: Message = {"version": 1, "error": "refused"}
    assert exchange(request) == denied

    def peer_identity(_: socket.socket) -> tuple[int, int, int]:
        return (1, uid, uid)

    monkeypatch.setattr(thread_enrollment, "credentials", peer_identity)
    for field in ("uid", "app", "identity", "binding", "generation", "login", "groups"):
        assert exchange(request | {field: str(uuid4())}) == denied
    assert exchange(request | {"version": True}) == denied
    assert not seen

    def unavailable(_: Reservation) -> None:
        raise OSError

    service = replace(service, publish=unavailable)
    assert exchange(request) == {"version": 1, "error": "publication_pending"}
    saved = owner.app.reopen(item.thread)
    service = replace(service, publish=None)
    response = exchange(request)
    assert response["identity"] == str(saved.scope.subject)
    assert seen == [publisher, publisher]
    assert response["login"] == owner.app.reopen(item.thread).user.name
    for field in ("setup_key", "login_key"):
        assert exchange({k: v for k, v in request.items() if k != field}) == denied
        for invalid in (None, True, "invalid", public()):
            assert exchange(request | {field: invalid}) == denied
    assert set(response) == {"version", "thread", "identity", "binding", "setup_until", "login"}
    assert exchange(request) == response
    assert exchange({"action": "reopen", "version": 1, "thread": str(item.thread)}) == response
    owner.policy = replace(owner.policy, capacity=1)
    assert exchange(request | {"request": str(uuid4()), "thread": str(uuid4())}) == {
        "version": 1,
        "error": "at_capacity",
    }
    retirement: Message = {
        "version": 1,
        "action": "retirement",
        "request": str(item.request),
        "thread": str(item.thread),
    }
    assert exchange(retirement) == denied
    owner.now = 145
    assert owner.registry.reap() == 1
    assert exchange(retirement) == {
        "version": 1,
        "state": "retired",
        "request": str(item.request),
        "thread": str(item.thread),
        "identity": response["identity"],
        "binding": response["binding"],
    }
    generation = uuid4()
    assert exchange(retirement) == denied
    assert exchange(request) == denied
    assert owner.registry.view()[1].active_users() == BASE.users


def test_reduced_allocation_denies_stale_retries_and_forks_without_reassigning(owner: Owner):
    item = creation()
    saved = owner.app.reserve(item)
    owner.verify(saved.scope)
    policy = owner.policy
    owner.policy = replace(policy, uids=tuple(n for n in policy.uids if n != saved.user.uid))
    with pytest.raises(Refused):
        owner.app.reopen(item.thread)
    with pytest.raises(Refused):
        owner.app.reserve(item)
    with pytest.raises(Refused):
        owner.app.reserve(creation(item.thread))
    owner.policy = policy
    assert owner.app.reopen(item.thread) == replace(saved, deadline=None)
    assert len(owner.registry.view()[0].users) == 2


@pytest.mark.parametrize("which", ["setup", "login", "swapped"])
def test_keys_cannot_move_across_threads_or_roles(owner: Owner, which: str):
    order = creation()
    first = owner.app.reserve(order)
    owner.verify(first.scope)
    other = creation(order.thread)
    if which == "setup":
        changed = replace(other.keys, setup=order.keys.setup)
    elif which == "login":
        changed = replace(other.keys, login=order.keys.login)
    else:
        changed = AccountKeys(order.keys.login, order.keys.setup)
    previous = owner.registry.view()
    owner.restart()
    with pytest.raises(Refused):
        owner.app.reserve(replace(other, keys=changed))
    with pytest.raises(Refused):
        owner.app.reserve(replace(order, keys=changed))
    assert owner.registry.view() == previous
    assert owner.app.reserve(other).user.uid == 3103


def test_keys_must_be_independent_and_absent_from_existing_enrollment(owner: Owner):
    key = public()
    with pytest.raises(ValueError):
        AccountKeys(key, key)
    with pytest.raises(ValueError):
        AccountKeys(public(), "command=bad " + key)
    item = creation()
    for granted in (item.keys.setup, item.keys.login):
        with pytest.raises(Refused):
            replace(owner.app, reserved_keys=frozenset({granted})).reserve(item)
    assert owner.registry.view() == (BASE, BASE)


def plan(**changes: object) -> bytes:
    definition: dict[str, object] = {
        "generation": str(BASE.publishers[0].generation),
        "uids": [3102, 3103],
        "capacity": 1,
        "setup_seconds": 90,
        "until": 700,
    }
    return json.dumps({str(APP): definition | changes}).encode()


def test_host_reserves_all_quota_slots_and_checks_the_current_generation(tmp_path: Path):
    path = tmp_path / "hosting.json"
    assert storage.quota_uids(tmp_path, BASE) == [3100, 60120]
    path.write_bytes(plan())
    path.chmod(0o600)
    assert storage.quota_uids(tmp_path, BASE) == [3100, 3102, 3103, 60120]
    policy = hosting.load(tmp_path, BASE)
    assert policy(APP, BASE.publishers[0].generation) == HostingGrant(
        APP, (3102, 3103), 1, 90, 700
    )
    assert not policy(APP, BASE.publishers[0].generation).rotate_keys
    assert not policy(APP, BASE.publishers[0].generation).manage_lifecycle
    assert hosting.read(plan(manage_lifecycle=True), BASE)(
        APP, BASE.publishers[0].generation
    ).manage_lifecycle
    assert hosting.read(plan(rotate_keys=True), BASE)(
        APP, BASE.publishers[0].generation
    ).rotate_keys
    with pytest.raises(Refused):
        policy(APP, uuid4())
    path.chmod(0o644)
    with pytest.raises(Refused):
        storage.quota_uids(tmp_path, BASE)
    path.chmod(0o600)
    (tmp_path / "alias").hardlink_to(path)
    with pytest.raises(Refused):
        hosting.load(tmp_path, BASE)
    path.unlink()
    path.symlink_to("alias")
    with pytest.raises(Refused):
        hosting.load(tmp_path, BASE)


@pytest.mark.parametrize(
    "data",
    [
        plan(generation=str(uuid4())),
        plan(uids=[3100]),
        plan(uids=[3101]),
        plan(uids=[3102, 3102]),
        plan(uids=[True]),
        plan(uids=[60110]),
        plan(until=0),
        plan(capacity=3),
        plan(extra="unsupported"),
        plan(rotate_keys=1),
        plan(manage_lifecycle=1),
        plan(setup_seconds=True),
        b"[]",
        b'{"x": {}, "x": {}}',
    ],
)
def test_invalid_hosting_policy_cannot_issue_any_grant(data: bytes):
    with pytest.raises(ValueError):
        hosting.read(data, BASE)


def test_overlap_or_inactive_authority_blocks_publication():
    first = BASE.publishers[0]
    second = replace(first, identity=str(uuid4()), uid=60121)
    extra = replace(BASE, publishers=(first, second))
    data = json.loads(plan())
    data[second.identity] = dict(data[first.identity], generation=str(second.generation))
    with pytest.raises(Refused):
        hosting.read(json.dumps(data).encode(), extra)
    data[second.identity]["uids"] = [3104]
    assert hosting.read(json.dumps(data).encode(), extra).uids == {3102, 3103, 3104}
    for state in ("suspended", "retired"):
        with pytest.raises(Refused):
            hosting.read(plan(), replace(BASE, publishers=(replace(first, state=state),)))


def test_publication_never_releases_the_ordinary_key_without_current_proof(owner: Owner):
    order = creation()
    result = owner.app.reserve(order)
    who = result.scope.subject
    setup = owner.registry.publication().threads[who]
    assert setup.scope == result.scope and setup.setup == order.keys.setup and setup.login is None
    owner.verify(result.scope)
    owner.restart()
    active = owner.registry.publication()
    assert result.user in active.admitted.active_users()
    assert active.threads[who] == replace(setup, login=order.keys.login)
    with pytest.raises(Refused):
        owner.registry.publication(frozenset({order.keys.login}))
    owner.book.revoke(result.scope)
    owner.restart()
    repair = owner.registry.publication()
    assert result.user not in repair.admitted.active_users() and repair.threads[who] == setup


def test_deadline_fences_restricted_keys_before_cleanup_and_keeps_them_spent(owner: Owner):
    order = creation()
    result = owner.app.reserve(order)
    owner.now = 145
    assert owner.registry.publication().threads == {}
    assert owner.registry.reap() == 1
    assert owner.registry.publication().threads == {}
    with pytest.raises(Refused):
        owner.app.reserve(replace(creation(), keys=order.keys))
    assert len(owner.registry.view()[0].users) == 2
    assert owner.app.reserve(creation()).user.uid != result.user.uid


def test_rename_tracks_stable_assignment_and_cannot_retarget_after_lost_reply(owner: Owner):
    request = creation()
    item = owner.app.reserve(request)
    with pytest.raises(Refused):
        account_changes.reserve(owner.registry, item.user, "future")
    owner.verify(item.scope)
    before = owner.registry.publication()
    first = account_changes.reserve(owner.registry, item.user, "build")
    assert first is not None and first.previous == item.user
    assert first.current == replace(item.user, name="build")
    assert first.current.home == item.user.home
    owner.restart()
    assert account_changes.pending(owner.registry) == [first]
    assert owner.app.reopen(request.thread).user == first.current
    assert owner.app.reserve(request).user == first.current
    during = owner.registry.publication()
    assert before.threads == during.threads and before.wakes == during.wakes
    for stale in [first.previous, first.current]:
        with pytest.raises(Refused):
            account_changes.reserve(owner.registry, stale, "second")
    human = BASE.users[0]
    with pytest.raises(Refused):
        account_changes.reserve(owner.registry, human, first.previous.name)
    account_changes.finish(owner.registry, first)
    assert not account_changes.pending(owner.registry)
    assert account_changes.reserve(owner.registry, first.current, "build") is None
    with pytest.raises(Refused):
        account_changes.reserve(owner.registry, item.user, "again")
    reused = account_changes.reserve(owner.registry, human, first.previous.name)
    assert reused is not None and reused.current.uid != item.user.uid
    assert reused.current.linger
    account_changes.finish(owner.registry, reused)
    state = owner.registry.publication()
    assert state.admitted.membership(BASE.groups[0]) == (first.previous.name,)
    assert state.wakes == before.wakes and state.threads == before.threads
    with owner.book.write() as (db, _):
        rows = db.execute(
            "SELECT subject,uid,previous,login,completed FROM account_changes ORDER BY revision"
        )
        assert [tuple(row) for row in rows] == [
            (c.current.identity, c.current.uid, c.previous.name, c.current.name, owner.now)
            for c in (first, reused)
        ]


def test_login_collision_serializes_reservations_without_changing_the_loser(owner: Owner):
    item = owner.app.reserve(creation())
    owner.verify(item.scope)
    users = (BASE.users[0], item.user)

    def compete(user: User) -> account_changes.Change | None:
        try:
            return account_changes.reserve(owner.registry, user, "contested")
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(compete, users))
    (won,) = (result for result in results if result is not None)
    assert sorted(u.name for u in owner.registry.view()[1].users) == sorted(
        "contested" if u == won.previous else u.name for u in users
    )
    assert account_changes.pending(owner.registry) == [won]


@pytest.mark.parametrize(
    "login", ["members", "domain-contact", "domain-pub-60005", "-a", "../a", "X", "a" * 32]
)
def test_rejected_rename_is_atomic(owner: Owner, login: str):
    with pytest.raises(ValueError):
        account_changes.reserve(owner.registry, BASE.users[0], login)
    assert owner.registry.view() == (BASE, BASE)
    assert not account_changes.pending(owner.registry)


def rotation(order: Creation, item: Reservation) -> Request:
    agent = item.scope.agent
    assert agent
    return Request(
        uuid4(),
        order.request,
        BASE.publishers[0].generation,
        order.thread,
        agent.binding,
        AccountKeys(public(), public()),
        "rotate",
    )


@pytest.mark.parametrize(
    "field",
    [
        "thread",
        "binding",
        "previous",
        "generation",
        "request",
        "setup",
        "login",
        "sibling",
        "reserved",
        "inactive",
        "revoked",
        "expired",
        "rename",
    ],
)
def test_rotation_must_match_verified_thread_and_current_keys(owner: Owner, field: str):
    order = creation()
    item = owner.app.reserve(order)
    operation = rotation(order, item)
    assert operation.keys
    owner.verify(item.scope)
    active = owner.registry.view()[1]
    with pytest.raises(Refused):
        commit(owner.app, operation, active)
    owner.policy = replace(owner.policy, rotate_keys=True)
    if field == "thread":
        operation = replace(operation, thread=uuid4())
    elif field == "binding":
        operation = replace(operation, binding=uuid4())
    elif field == "previous":
        operation = replace(operation, previous=uuid4())
    elif field == "generation":
        operation = replace(operation, generation=uuid4())
    elif field == "request":
        operation = replace(operation, request=order.request)
    elif field == "setup":
        operation = replace(operation, keys=AccountKeys(order.keys.login, public()))
    elif field == "login":
        operation = replace(operation, keys=AccountKeys(public(), order.keys.setup))
    elif field == "sibling":
        sibling = creation()
        owner.app.reserve(sibling)
        operation = replace(operation, keys=AccountKeys(public(), sibling.keys.login))
    elif field == "reserved":
        owner.app = replace(owner.app, reserved_keys=frozenset([operation.keys.setup]))
    elif field == "inactive":
        active = BASE
    elif field == "revoked":
        owner.book.revoke(item.scope)
    elif field == "expired":
        owner.now = owner.policy.until
    elif field == "rename":
        assert account_changes.reserve(owner.registry, item.user, "pending")
    before = owner.registry.publication()
    with pytest.raises(Refused):
        commit(owner.app, operation, active)
    assert owner.registry.publication() == before


def test_exact_rotation_retry_preserves_proof_and_never_restores_a_retired_key(owner: Owner):
    owner.policy = replace(owner.policy, rotate_keys=True)
    order = creation()
    item = owner.app.reserve(order)
    operation = rotation(order, item)
    assert operation.keys
    with pytest.raises(Refused):
        commit(owner.app, operation, owner.registry.view()[0])
    owner.verify(item.scope)
    before = owner.registry.publication()
    active = before.admitted
    job = commit(owner.app, operation, active)
    assert job and job.action == "rotate" and job.previous == job.current == item.user
    owner.restart()
    assert commit(owner.app, operation, BASE) == job
    assert account_changes.pending(owner.registry) == [job]
    next_rotation = replace(rotation(order, item), previous=operation.request)
    for other in (
        replace(operation, keys=AccountKeys(public(), public())),
        replace(operation, previous=uuid4()),
        next_rotation,
    ):
        with pytest.raises(Refused):
            commit(owner.app, other, active)
    account_changes.finish(owner.registry, job)
    assert commit(owner.app, operation, active) is None
    assert not account_changes.pending(owner.registry)
    current = owner.registry.publication()
    assert current.wakes == before.wakes and current.admitted == active
    assert current.threads[item.scope.subject] == replace(
        before.threads[item.scope.subject], setup=operation.keys.setup, login=operation.keys.login
    )
    for tried in (
        order,
        replace(order, keys=operation.keys),
        replace(creation(), keys=order.keys),
        replace(creation(), request=operation.request),
    ):
        with pytest.raises(Refused):
            owner.app.reserve(tried)
    with pytest.raises(Refused):
        commit(owner.app, replace(next_rotation, keys=order.keys), active)
    second = commit(owner.app, next_rotation, active)
    assert second and second.revision > job.revision
    account_changes.finish(owner.registry, second)
    with pytest.raises(Refused):
        commit(owner.app, operation, active)
    with owner.book.write() as (db, _):
        rows = db.execute("SELECT actor,subject,action FROM account_changes ORDER BY revision")
        assert [tuple(row) for row in rows] == [(str(APP), item.user.identity, "rotate")] * 2


@pytest.mark.parametrize("field", ["none", "unknown", "missing", "malformed", "wrong-version"])
def test_typed_rotation_over_current_hosting_socket(
    owner: Owner, monkeypatch: pytest.MonkeyPatch, field: str
):
    publisher = BASE.publishers[0]

    def verify(p: PublisherAccount) -> None:
        assert p == publisher

    monkeypatch.setattr(publishers, "verify", verify)

    def peer_identity(_: socket.socket) -> tuple[int, int, int]:
        return 1, publisher.uid, publisher.uid

    monkeypatch.setattr(thread_enrollment, "credentials", peer_identity)
    order = creation()
    item = owner.app.reserve(order)
    op = rotation(order, item)
    assert op.keys

    def rotate(accounts: ThreadAccounts, expected: Request) -> Message:
        assert expected == op and accounts.registry == owner.registry
        return {"version": 1, "status": "pending"}

    service = Endpoint(owner.registry, lambda app, generation: owner.policy, manage=rotate)
    data: Message = {
        "version": 1,
        "action": "rotate",
        "request": str(op.request),
        "previous": str(op.previous),
        "generation": str(op.generation),
        "thread": str(op.thread),
        "binding": str(op.binding),
        "setup_key": op.keys.setup,
        "login_key": op.keys.login,
    }
    if field == "unknown":
        data["uid"] = publisher.uid
    if field == "missing":
        del data["previous"]
    if field == "malformed":
        data["setup_key"] = True
    if field == "wrong-version":
        data["version"] = True
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        left.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        right.sendall(encode(data))
        service.serve(left)
        result = decode(right.recv(2048))
    assert result == (
        {"version": 1, "status": "pending"}
        if field == "none"
        else {"version": 1, "error": "refused"}
    )


def transition(owner: Owner, request: Request) -> account_changes.Change | None:
    from domain_system.thread_changes import prepare

    checked = prepare(owner.app, request)
    return commit(owner.app, request, owner.registry.view()[1], checked=checked)


def test_suspend_and_repair_require_fresh_setup_and_consume_each_revision_once(owner: Owner):
    from domain_system.account_registry import save
    from domain_system.accounts import Delegation
    from domain_system.thread_changes import prepare

    original = creation()
    item = owner.app.reserve(original)
    owner.verify(item.scope)
    sibling = owner.app.reserve(creation())
    owner.verify(sibling.scope)
    who = item.user.identity
    grant = Delegation(str(uuid4()), str(HUMAN), 1)
    with owner.book.write() as (db, _):
        before = owner.registry.current(db)
        group = replace(before.groups[0], members=(who, str(HUMAN)), administration=grant)
        save(db, before, replace(before, groups=(group,)))
    initial = owner.registry.publication()
    suspend = replace(rotation(original, item), keys=None, action="suspend")
    with pytest.raises(Refused):
        transition(owner, suspend)
    owner.policy = replace(owner.policy, manage_lifecycle=True, capacity=2)
    issued = prepare(owner.app, suspend)
    with pytest.raises(Refused):
        commit(owner.app, suspend, initial.admitted)
    owner.now = owner.policy.until
    with pytest.raises(Refused):
        commit(owner.app, suspend, initial.admitted, checked=issued)
    owner.policy = replace(owner.policy, until=owner.now + 500)
    job = transition(owner, suspend)
    assert job and job.current.state == "suspended"
    owner.restart()
    assert transition(owner, suspend) == job
    with pytest.raises(Refused):
        owner.app.reopen(original.thread)
    with pytest.raises(Refused):
        owner.book.current(item.scope)
    with pytest.raises(AtCapacity):
        owner.app.reserve(creation())
    state = owner.registry.publication()
    assert who not in state.wakes and item.scope.subject not in state.threads
    assert state.requested.groups[0] == replace(
        group, members=(str(HUMAN),), administration=replace(grant, revision=2)
    )
    assert state.wakes[sibling.user.identity] == initial.wakes[sibling.user.identity]
    repair = replace(rotation(original, item), previous=suspend.request, action="repair")
    with pytest.raises(Refused):
        transition(owner, repair)
    account_changes.finish(owner.registry, job)
    assert transition(owner, suspend) is None
    with pytest.raises(Refused):
        transition(owner, repair)
    owner.policy = replace(owner.policy, rotate_keys=True)
    for changed in (
        replace(repair, keys=original.keys),
        replace(repair, binding=uuid4()),
        replace(repair, thread=uuid4()),
    ):
        with pytest.raises(Refused):
            transition(owner, changed)
    fixed = transition(owner, repair)
    assert fixed and fixed.current == item.user
    account_changes.finish(owner.registry, fixed)
    state = owner.registry.publication()
    assert item.user not in state.admitted.active_users() and who not in state.wakes
    assert item.user == owner.app.reopen(original.thread).user
    assert state.threads[item.scope.subject].login is None
    with pytest.raises(Refused):
        transition(owner, suspend)
    owner.verify(item.scope)
    after = owner.registry.publication()
    assert after.wakes[who] != initial.wakes[who]
    assert who not in after.requested.groups[0].members
    assert repair.keys and after.threads[item.scope.subject].login == repair.keys.login
    assert transition(owner, repair) is None


def test_retire_only_suspended_account_without_reusing_identity_or_keys(owner: Owner):
    owner.policy = replace(owner.policy, manage_lifecycle=True, capacity=1)
    original = creation()
    item = owner.app.reserve(original)
    suspend = replace(rotation(original, item), action="suspend", keys=None)
    with pytest.raises(Refused):
        transition(owner, suspend)
    owner.verify(item.scope)
    with pytest.raises(Refused):
        transition(owner, replace(suspend, action="retire"))
    job = transition(owner, suspend)
    assert job
    retire = replace(suspend, request=uuid4(), previous=suspend.request, action="retire")
    with pytest.raises(Refused):
        transition(owner, retire)
    account_changes.finish(owner.registry, job)
    retired = transition(owner, retire)
    assert retired and retired.current.state == "retired"
    account_changes.finish(owner.registry, retired)
    owner.restart()
    assert transition(owner, retire) is None
    with pytest.raises(Refused):
        transition(owner, replace(retire, action="suspend"))
    owner.policy = replace(owner.policy, rotate_keys=True)
    with pytest.raises(Refused):
        transition(
            owner, replace(rotation(original, item), previous=retire.request, action="repair")
        )
    with pytest.raises(Refused):
        owner.app.reopen(original.thread)
    for attempt in (
        original,
        replace(creation(), keys=original.keys),
        replace(creation(), thread=original.thread),
        replace(creation(), request=retire.request),
    ):
        with pytest.raises(Refused):
            owner.app.reserve(attempt)
    new = owner.app.reserve(creation())
    assert new.user.uid != item.user.uid and new.user.home != item.user.home
    assert retired.current in owner.registry.view()[0].users


def recovery_order(owner: Owner) -> tuple[Creation, Reservation, Recovery]:
    owner.policy = replace(owner.policy, manage_lifecycle=True, rotate_keys=True, capacity=1)
    original = creation()
    first = owner.app.reserve(original)
    owner.verify(first.scope)
    suspend = replace(rotation(original, first), action="suspend", keys=None)
    retire = replace(suspend, request=uuid4(), previous=suspend.request, action="retire")
    recovery = Recovery(
        APP,
        retire.generation,
        first.scope.subject,
        retire.binding,
        retire.request,
        replace(creation(), thread=original.thread),
    )
    with pytest.raises(Refused):
        recover(owner.app, recovery)
    job = transition(owner, suspend)
    assert job
    account_changes.finish(owner.registry, job)
    with pytest.raises(Refused):
        recover(owner.app, recovery)
    job = transition(owner, retire)
    assert job
    with pytest.raises(Refused):
        recover(owner.app, recovery)
    account_changes.finish(owner.registry, job)
    return original, first, recovery


def test_recovery_preserves_thread_without_previous_authority(owner: Owner):
    original, first, order = recovery_order(owner)
    owner.restart()
    with ThreadPoolExecutor(2) as pool:
        jobs = [pool.submit(recover, owner.app, order) for _ in range(2)]
        fresh, retry = (job.result() for job in jobs)
    assert fresh == retry and fresh.deadline == 145
    assert fresh.user.uid != first.user.uid and fresh.user.home != first.user.home
    assert fresh.scope.agent and fresh.scope.agent.thread == original.thread
    assert fresh.scope.agent.binding != order.previous
    assert fresh.user.identity != first.user.identity and not fresh.user.linger
    owner.restart()
    owner.now += 5
    assert recover(owner.app, order) == fresh
    assert owner.app.reopen(original.thread) == fresh
    owner.book.replacement(fresh.scope, order.previous)
    with pytest.raises(Refused):
        owner.book.replacement(fresh.scope, uuid4())
    with pytest.raises(Refused):
        owner.book.current(first.scope)
    for replay in (original, order.creation, replace(creation(), thread=original.thread)):
        with pytest.raises(Refused):
            owner.app.reserve(replay)
    with pytest.raises(Refused):
        recover(owner.app, replace(order, creation=replace(order.creation, request=uuid4())))
    with pytest.raises(Refused):
        recover(owner.app, replace(order, creation=replace(order.creation, keys=creation().keys)))
    state = owner.registry.publication()
    assert state.threads[fresh.scope.subject].login is None
    assert fresh.user not in state.admitted.active_users() and not state.wakes
    assert first.scope.subject not in state.threads
    owner.verify(fresh.scope)
    owner.restart()
    view = owner.registry.publication()
    assert view.threads[fresh.scope.subject].login == order.creation.keys.login
    assert set(view.wakes) == {fresh.user.identity}
    assert all(fresh.user.identity not in g.members for g in view.admitted.groups)
    assert fresh.user in view.admitted.active_users()
    with pytest.raises(Refused):
        recover(owner.app, order)
    with pytest.raises(Refused):
        owner.book.replacement(fresh.scope, order.previous)


def test_recovery_cannot_substitute_scope_reuse_or_reactivate(owner: Owner):
    original, first, order = recovery_order(owner)
    before = owner.registry.view()
    for altered in (
        replace(order, app=uuid4()),
        replace(order, lost=uuid4()),
        replace(order, previous=uuid4()),
        replace(order, retirement=uuid4()),
        replace(order, generation=uuid4()),
        replace(order, creation=creation()),
        replace(order, creation=replace(order.creation, parent=uuid4())),
        replace(order, creation=replace(order.creation, request=original.request)),
        replace(order, creation=replace(order.creation, request=order.retirement)),
        replace(order, creation=replace(order.creation, keys=original.keys)),
        replace(
            order,
            creation=replace(order.creation, keys=AccountKeys(public(), original.keys.setup)),
        ),
    ):
        with pytest.raises(Refused):
            recover(owner.app, altered)
    assert owner.registry.view() == before
    policy = owner.policy
    for denied in (
        replace(policy, manage_lifecycle=False),
        replace(policy, rotate_keys=False),
        replace(policy, uids=(first.user.uid + 1,)),
        replace(policy, until=owner.now),
    ):
        owner.policy = denied
        with pytest.raises(Refused):
            recover(owner.app, order)
    owner.policy = policy
    with pytest.raises(Refused):
        recover(replace(owner.app, reserved_keys=frozenset({order.creation.keys.setup})), order)
    owner.app.reserve(creation())
    with pytest.raises(AtCapacity):
        recover(owner.app, order)


def test_expired_recovery_cannot_extend_or_reassign(owner: Owner):
    _, _, order = recovery_order(owner)
    pending = recover(owner.app, order)
    assert pending.deadline is not None
    owner.now = pending.deadline
    with pytest.raises(Refused):
        recover(owner.app, order)
    assert owner.registry.reap()
    owner.restart()
    with pytest.raises(Refused):
        recover(owner.app, order)
    with pytest.raises(Refused):
        owner.app.reopen(order.creation.thread)
    assert pending.scope.subject not in owner.registry.publication().threads


def test_owner_order_is_not_a_hosting_socket_request(owner: Owner):
    _, _, order = recovery_order(owner)
    item = order.creation
    packet: Message = {
        "version": 1,
        "app": str(order.app),
        "generation": str(order.generation),
        "lost": str(order.lost),
        "retirement": str(order.retirement),
        "previous": str(order.previous),
        "request": str(item.request),
        "thread": str(item.thread),
        "setup_key": item.keys.setup,
        "login_key": item.keys.login,
    }
    assert Recovery.parse(packet) == order
    for altered in (
        {"version": True},
        {"action": "recover"},
        {"thread": ""},
        {"setup_key": 1},
        {"identity": str(uuid4())},
    ):
        with pytest.raises(ValueError):
            Recovery.parse({**packet, **altered})

    def policy(app: UUID, generation: UUID) -> HostingGrant:
        assert (app, generation) == (order.app, order.generation)
        return owner.policy

    endpoint = Endpoint(owner.registry, policy)
    with pytest.raises(Refused):
        endpoint.enroll(owner.app, {**packet, "action": "recover"})


def retirement_order(owner: Owner) -> Request:
    owner.policy = replace(owner.policy, manage_lifecycle=True)
    original = creation()
    item = owner.app.reserve(original)
    owner.verify(item.scope)
    suspend = replace(rotation(original, item), action="suspend", keys=None)
    job = transition(owner, suspend)
    assert job
    account_changes.finish(owner.registry, job)
    return replace(suspend, request=uuid4(), previous=suspend.request, action="retire")


def retirement_packet(order: Request) -> Message:
    return {
        "version": 1,
        "action": "retire",
        "request": str(order.request),
        "previous": str(order.previous),
        "thread": str(order.thread),
        "generation": str(order.generation),
        "binding": str(order.binding),
    }


def test_retirement_completed_between_retry_plan_and_commit(owner: Owner):
    from domain_system.thread_changes import prepare, retirement_status

    peer = owner.app.reserve(creation())
    owner.verify(peer.scope)
    order = retirement_order(owner)
    assert retirement_status(owner.app, order) == "unknown"
    assert not account_changes.pending(owner.registry)
    job = transition(owner, order)
    assert job
    active = owner.registry.view()[1]
    checked = prepare(owner.app, order)
    assert checked.retry and checked.pending == job
    assert retirement_status(owner.app, order) == "pending"
    account_changes.finish(owner.registry, job)
    assert commit(owner.app, order, active, checked=checked) is None
    for other in (
        replace(checked, revision=job.revision + 1),
        replace(checked, order=replace(order, request=uuid4())),
        replace(checked, scope=peer.scope),
    ):
        with pytest.raises(Refused):
            commit(owner.app, order, active, checked=other)
    owner.restart()
    assert retirement_status(owner.app, order) == "applied"
    assert transition(owner, order) is None
    assert peer.user in owner.registry.view()[1].active_users()
    for conflict in (
        replace(order, request=uuid4()),
        replace(order, previous=uuid4()),
        replace(order, thread=uuid4()),
        replace(order, generation=uuid4()),
        replace(order, binding=uuid4()),
        replace(order, action="suspend"),
    ):
        with pytest.raises(Refused):
            retirement_status(owner.app, conflict)
    with owner.book.write() as (db, _):
        assert (
            db.execute("SELECT count(*) FROM account_changes WHERE action='retire'").fetchone()[0]
            == 1
        )
    policy = owner.policy
    for forbidden in (replace(policy, manage_lifecycle=False), replace(policy, until=owner.now)):
        owner.policy = forbidden
        with pytest.raises(Refused):
            retirement_status(owner.app, order)
        with pytest.raises(Refused):
            commit(owner.app, order, active, checked=checked)


def test_readback_cannot_submit_a_retirement(owner: Owner, monkeypatch: pytest.MonkeyPatch):
    from domain_system import thread_retirement

    order = retirement_order(owner)
    data = retirement_packet(order)
    publisher = BASE.publishers[0]

    def verify(current: PublisherAccount) -> None:
        assert current == publisher

    def peer_identity(_: socket.socket) -> tuple[int, int, int]:
        return 1, publisher.uid, publisher.uid

    monkeypatch.setattr(publishers, "verify", verify)
    monkeypatch.setattr(thread_enrollment, "credentials", peer_identity)
    calls: list[Request] = []

    def manage(accounts: ThreadAccounts, request: Request) -> Message:
        assert accounts.registry == owner.registry
        calls.append(request)
        assert transition(owner, request)
        raise OSError

    endpoint = Endpoint(owner.registry, lambda app, generation: owner.policy, manage=manage)

    def attempt(observe: bool) -> str:
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with left, right, ThreadPoolExecutor(max_workers=1) as pool:
            for side in (left, right):
                side.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                side.settimeout(2)
            task = pool.submit(endpoint.serve, left)
            result = thread_retirement.exchange(right, data, observe=observe)
            task.result(timeout=2)
            return result

    assert attempt(True) == "unknown" and not calls
    assert attempt(False) == "unknown"
    assert attempt(True) == "pending"
    (job,) = account_changes.pending(owner.registry)
    account_changes.finish(owner.registry, job)
    assert attempt(True) == "applied"
    owner.policy = replace(owner.policy, manage_lifecycle=False)
    assert attempt(True) == "refused"
    assert calls == [order]


@pytest.mark.parametrize(
    "reply",
    [
        "eof",
        "timeout",
        "partial",
        "wrong",
        "wrong-version",
        "extra",
        "oversize",
        "malformed",
        "refused",
        "applied",
        "pending",
    ],
)
def test_retirement_caller_never_retries_an_inconclusive_response(owner: Owner, reply: str):
    from domain_system.thread_retirement import exchange

    data = retirement_packet(retirement_order(owner))
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with left, right:
        right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        right.settimeout(0.05)
        response: Message = {"version": 1, "request": data["request"], "status": "applied"}
        if reply == "wrong":
            response["request"] = str(uuid4())
        if reply == "wrong-version":
            response["version"] = True
        if reply == "extra":
            response["other"] = None
        if reply == "pending":
            response["status"] = "pending"
        if reply == "refused":
            response = {"version": 1, "error": "refused"}
        if reply == "eof":
            left.shutdown(socket.SHUT_WR)
        elif reply != "timeout":
            raw = encode(response)
            left.send(
                {"partial": raw[:-1], "oversize": b"x" * 2049, "malformed": b"!"}.get(reply, raw)
            )
        expected = reply if reply in ("pending", "applied", "refused") else "unknown"
        assert exchange(right, data, observe=False) == expected
        assert decode(left.recv(2048)) == data
        left.setblocking(False)
        with pytest.raises(BlockingIOError):
            left.recv(2048)
