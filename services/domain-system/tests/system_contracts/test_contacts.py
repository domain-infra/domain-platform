"""Private, versioned method verification with no transport or external credentials."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_notifications.event import Channel

from domain_system.accounts import Delegation, Directory, Group, User
from domain_system.contacts import (
    TTL,
    Assignment,
    Challenge,
    Contacts,
    Refused,
    Route,
    Scope,
    initialize,
)
from domain_system.initialize import visible_users
from system_contracts.credentials import enroll_key

PERSON = Scope(UUID(int=1))
OTHER = Scope(UUID(int=2))
APP = Assignment(UUID(int=4), UUID(int=5), UUID(int=6))
AGENT = Scope(UUID(int=3), APP)
DIRECTORY = Directory(
    tuple(
        User(str(principal.subject), f"user{i}", 1400 + i, "active", False)
        for i, principal in enumerate((PERSON, OTHER, AGENT))
    ),
    (),
)
ASSIGNMENTS = {scope.subject: scope.agent for scope in (PERSON, OTHER, AGENT)}


@pytest.fixture
def book(tmp_path: Path) -> Contacts:
    tmp_path.chmod(0o700)
    path = tmp_path / "contacts"
    initialize(path)
    registry = Contacts(path, lambda: 1000)
    registry.reconcile(DIRECTORY, ASSIGNMENTS)
    return registry


def begin(
    book: Contacts,
    scope: Scope = PERSON,
    method: Channel = Channel.NTFY,
    *,
    replaces: UUID | None = None,
) -> Challenge:
    mailbox: list[Challenge] = []
    destination = scope.agent.binding if scope.agent else uuid4()
    version = book.begin(scope, method, destination, mailbox.append, replaces=replaces)
    (notice,) = mailbox
    assert notice.route == Route(scope, method, version, destination)
    assert notice.expires == book.now() + TTL
    assert notice.answer not in book.path.read_bytes()
    assert str(destination) not in repr(notice.route)
    assert repr(notice.answer) not in repr(notice)
    return notice


def enroll(book: Contacts, scope: Scope = PERSON, method: Channel = Channel.NTFY) -> Route:
    notice = begin(book, scope, method)
    enroll_key(book, scope)
    return book.confirm(
        scope, notice.route.version, notice.answer, turn=uuid4() if scope.agent else None
    )


def test_activation_requires_every_route_and_exact_thread(book: Contacts):
    assert not book.ready(DIRECTORY, ASSIGNMENTS)
    enroll(book)
    enroll(book, OTHER, Channel.NTFY)
    challenge = begin(book, AGENT, Channel.WAKE)
    assert not book.ready(DIRECTORY, ASSIGNMENTS)
    for wrong in (
        replace(APP, app=uuid4()),
        replace(APP, thread=uuid4()),
        replace(APP, binding=uuid4()),
    ):
        with pytest.raises(Refused):
            book.confirm(Scope(AGENT.subject, wrong), challenge.route.version, challenge.answer)
    assert not book.routes(AGENT)
    book.confirm(AGENT, challenge.route.version, challenge.answer, turn=uuid4())
    assert replace(book, now=lambda: 1200).ready(DIRECTORY, ASSIGNMENTS)
    with pytest.raises(Refused):
        book.confirm(AGENT, challenge.route.version, challenge.answer)


def test_challenge_cannot_move_between_users_versions_or_devices(book: Contacts):
    existing = enroll(book)
    stale = begin(book, replaces=existing.version)
    current = begin(book, replaces=existing.version)
    with pytest.raises(Refused):
        book.confirm(PERSON, stale.route.version, stale.answer)
    with pytest.raises(Refused):
        book.confirm(OTHER, current.route.version, current.answer)
    independent = begin(book)
    with pytest.raises(Refused):
        book.confirm(PERSON, current.route.version, independent.answer)
    with pytest.raises(Refused):
        book.confirm(PERSON, current.route.version, current.answer)
    assert book.routes(PERSON) == (existing,) and not book.routes(OTHER)
    assert book.confirm(PERSON, independent.route.version, independent.answer) == independent.route


def test_timeout_and_clock_rollback(book: Contacts):
    notice = begin(book)
    late = replace(book, now=lambda: notice.expires)
    with pytest.raises(Refused):
        late.confirm(PERSON, notice.route.version, notice.answer)
    with pytest.raises(Refused):
        book.confirm(PERSON, notice.route.version, notice.answer)
    assert not late.routes(PERSON)


def test_conflicting_replies_consume_once(book: Contacts):
    msg = begin(book)

    def confirm(_: int) -> bool:
        try:
            book.confirm(PERSON, msg.route.version, msg.answer)
        except Refused:
            return False
        return True

    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(confirm, range(2))) == 1


def test_change_requires_new_proof_preserves_preference_and_fences_queue(book: Contacts):
    primary = enroll(book)
    fallback = enroll(book, PERSON, Channel.NTFY)
    assert book.routes(PERSON) == (primary, fallback)
    book.prefer(PERSON, (fallback.version, primary.version))
    replacement = begin(book, replaces=fallback.version)
    assert book.routes(PERSON) == (fallback, primary)
    assert book.resolve(PERSON, fallback.version) == fallback
    fresh = book.confirm(PERSON, replacement.route.version, replacement.answer)
    assert book.routes(PERSON) == (fresh, primary)
    with pytest.raises(Refused):
        book.resolve(PERSON, fallback.version)
    with pytest.raises(Refused):
        book.prefer(PERSON, (primary.version,))
    with pytest.raises(Refused):
        book.withdraw(OTHER, primary.version, emergency=True)
    with pytest.raises(Refused):
        book.resolve(OTHER, primary.version)
    book.withdraw(PERSON, fresh.version)
    assert book.routes(PERSON) == (primary,)
    with pytest.raises(Refused):
        book.withdraw(PERSON, primary.version)


def test_delivery_failure_is_not_revocation(book: Contacts):
    first = enroll(book)

    def offline(_: Challenge) -> None:
        raise TimeoutError

    with pytest.raises(TimeoutError):
        book.begin(PERSON, Channel.NTFY, uuid4(), offline)
    assert book.routes(PERSON) == (first,)


def test_last_contact_emergency_revocation_requires_repair(book: Contacts):
    enroll(book)
    enroll(book, OTHER)
    route = enroll(book, AGENT, Channel.WAKE)
    old = begin(book, AGENT, Channel.WAKE)
    assert book.ready(DIRECTORY, ASSIGNMENTS)
    book.withdraw(AGENT, route.version, emergency=True)
    assert not book.ready(DIRECTORY, ASSIGNMENTS)
    with pytest.raises(Refused):
        book.confirm(AGENT, old.route.version, old.answer)
    repaired = enroll(book, AGENT, Channel.WAKE)
    assert repaired != route and book.ready(DIRECTORY, ASSIGNMENTS)


def test_reassignment_rejects_pending_and_queued_work(book: Contacts):
    route = enroll(book, AGENT, Channel.WAKE)
    msg = begin(book, AGENT, Channel.WAKE)
    target = Assignment(APP.app, uuid4(), uuid4())
    changed = ASSIGNMENTS | {AGENT.subject: target}
    book.reconcile(DIRECTORY, changed)
    successor = Scope(AGENT.subject, target)
    for who in (AGENT, successor):
        with pytest.raises(Refused):
            book.resolve(who, route.version)
        with pytest.raises(Refused):
            book.confirm(who, msg.route.version, msg.answer)
    assert not book.routes(successor)
    assert enroll(book, successor, Channel.WAKE).destination == target.binding
    book.reconcile(DIRECTORY, ASSIGNMENTS)
    assert not book.routes(AGENT)


def test_rename_preserves_assignment_and_suspension_destroys_proof(book: Contacts):
    first, *rest = DIRECTORY.users
    original = enroll(book)
    book.reconcile(Directory((replace(first, name="renamed"), *rest), ()), ASSIGNMENTS)
    assert book.routes(PERSON) == (original,)
    pending = begin(book)
    for state in ("suspended", "retired"):
        book.reconcile(
            Directory((replace(first, state=state), *rest), ()),
            {OTHER.subject: None, AGENT.subject: APP},
        )
        with pytest.raises(Refused):
            book.routes(PERSON)
    book.reconcile(DIRECTORY, ASSIGNMENTS)
    assert not book.routes(PERSON)
    with pytest.raises(Refused):
        book.confirm(PERSON, pending.route.version, pending.answer)


@pytest.mark.parametrize(
    "invalid",
    [
        {PERSON.subject: None, OTHER.subject: None},
        ASSIGNMENTS | {uuid4(): None},
        ASSIGNMENTS | {PERSON.subject: replace(APP, thread=uuid4())},
        ASSIGNMENTS | {PERSON.subject: replace(APP, binding=uuid4())},
    ],
)
def test_no_implicit_human_missing_authority_or_ambiguous_assignment(
    book: Contacts, invalid: dict[UUID, Assignment | None]
):
    with pytest.raises(Refused):
        book.reconcile(DIRECTORY, invalid)


@pytest.mark.parametrize(
    ("scope", "channel", "destination"),
    [
        (Scope(AGENT.subject), Channel.NTFY, uuid4()),
        (AGENT, Channel.WAKE, uuid4()),
        (AGENT, Channel.NTFY, uuid4()),
        (PERSON, Channel.WAKE, APP.binding),
        (Scope(uuid4()), Channel.NTFY, uuid4()),
    ],
)
def test_wrong_destination_never_dispatched(
    book: Contacts, scope: Scope, channel: Channel, destination: UUID
):
    mailbox: list[Challenge] = []
    with pytest.raises(Refused):
        book.begin(scope, channel, destination, mailbox.append)
    assert not mailbox


@pytest.mark.parametrize("fault", ["link", "writable", "parent", "lost"])
def test_private_store_required(book: Contacts, fault: str):
    if fault == "link":
        book.path.with_name("copy").hardlink_to(book.path)
    elif fault == "writable":
        book.path.chmod(0o660)
    elif fault == "parent":
        book.path.parent.chmod(0o755)
    else:
        book.path.unlink()
    with pytest.raises((ValueError, FileNotFoundError)):
        book.routes(PERSON)
    if fault == "lost":
        assert not book.path.exists()


def test_unverified_user_is_held_without_disabling_peers_or_changing_desired_state(book: Contacts):
    manager = Delegation(str(uuid4()), str(PERSON.subject), 1)
    group = Group(
        str(uuid4()),
        "approvers",
        1820,
        "active",
        (str(PERSON.subject), str(OTHER.subject)),
        manager,
    )
    desired = Directory(DIRECTORY.users, (group,))
    enroll(book, OTHER)
    before = book.admitted(desired, ASSIGNMENTS)
    assert before.recipients(group.identity) == (str(OTHER.subject),)
    assert before.groups[0].administration is None
    assert set(visible_users(before)) == {"1401"}
    assert visible_users(before)["1401"]["groups"] == {group.name: group.identity}
    owner = enroll(book)
    with_admin = book.admitted(desired, ASSIGNMENTS)
    assert with_admin.groups[0] == group
    assert set(visible_users(with_admin)) == {"1400", "1401"}
    book.withdraw(PERSON, owner.version, emergency=True)
    assert book.admitted(desired, ASSIGNMENTS) == before
    assert (
        desired.groups[0].administration == manager and desired.active_users() == DIRECTORY.users
    )


def test_missing_assignment_evidence_blocks_whole_projection(book: Contacts):
    with pytest.raises(Refused):
        book.admitted(DIRECTORY, ASSIGNMENTS | {AGENT.subject: None})
    with pytest.raises(Refused):
        book.admitted(DIRECTORY, ASSIGNMENTS | {AGENT.subject: replace(APP, thread=uuid4())})


def test_wrong_completed_turn_consumes_valid_challenge(book: Contacts):
    turn = uuid4()
    first = begin(book, AGENT, Channel.WAKE)
    book.confirm(AGENT, first.route.version, first.answer, turn=turn)
    for invalid in (None, turn, UUID(int=0)):
        pending = begin(book, AGENT, Channel.WAKE)
        with pytest.raises(Refused):
            book.confirm(AGENT, pending.route.version, pending.answer, turn=invalid)
        with pytest.raises(Refused):
            book.confirm(AGENT, pending.route.version, pending.answer, turn=uuid4())
        assert book.routes(AGENT) == (first.route,)


def test_restored_contact_proofs_expire_but_thread_and_turn_history_survive(book: Contacts):
    prior = enroll(book)
    outstanding = begin(book, PERSON, Channel.NTFY)
    turn = uuid4()
    challenge = begin(book, AGENT, Channel.WAKE)
    book.confirm(AGENT, challenge.route.version, challenge.answer, turn=turn)
    with pytest.raises(Refused):
        replace(book, now=lambda: 999).fence_restored()
    assert book.resolve(PERSON, prior.version) == prior
    book.fence_restored()
    book.reconcile(DIRECTORY, ASSIGNMENTS)
    assert not book.admitted(DIRECTORY, ASSIGNMENTS).active_users()
    assert book.current(AGENT) == AGENT
    with pytest.raises(Refused):
        book.resolve(PERSON, prior.version)
    with pytest.raises(Refused):
        book.confirm(PERSON, outstanding.route.version, outstanding.answer)
    fresh = begin(book, AGENT, Channel.WAKE)
    with pytest.raises(Refused):
        book.confirm(AGENT, fresh.route.version, fresh.answer, turn=turn)
    enroll(book, AGENT, Channel.WAKE)
    enroll_key(book, PERSON, repair=True)
    enroll_key(book, OTHER, repair=True)
    enroll(book)
    enroll(book, OTHER)
    assert book.ready(DIRECTORY, ASSIGNMENTS)


def test_missing_recovery_boundary_refuses_even_verified_contacts(book: Contacts):
    enroll(book)
    with book.write() as (db, _):
        db.execute("DELETE FROM recovery")
    with pytest.raises(Refused):
        book.routes(PERSON)
    with pytest.raises(Refused):
        book.fence_restored()


def test_cleanup_survives_wrong_answer_expiry_replacement_and_restart(book: Contacts):
    old = enroll(book)
    backup = enroll(book)
    first = begin(book, replaces=old.version)
    next_device = begin(book, replaces=old.version)
    with pytest.raises(Refused):
        book.confirm(PERSON, first.route.version, first.answer)
    with pytest.raises(Refused):
        book.confirm(PERSON, next_device.route.version, first.answer)
    assert book.routes(PERSON) == (old, backup)
    pending = begin(book)
    replacement = begin(book, replaces=old.version)
    book.confirm(PERSON, replacement.route.version, replacement.answer)
    assert book.routes(PERSON) == (replacement.route, backup)
    late = Contacts(book.path, lambda: pending.expires)
    removed: set[UUID] = set()

    def fail_one(subject: UUID, device: UUID) -> None:
        assert subject == PERSON.subject
        if device == old.destination:
            raise TimeoutError
        removed.add(device)

    assert late.drain_withdrawals(fail_one, subject=OTHER.subject) == 0
    assert late.drain_withdrawals(fail_one) == 3
    assert removed == {x.route.destination for x in (first, next_device, pending)}
    late.revoke(PERSON)
    assert late.drain_withdrawals(lambda _, device: removed.add(device)) == 3
    assert removed.issuperset({old.destination, backup.destination, replacement.route.destination})
    assert late.drain_withdrawals(fail_one) == 0


def test_lost_activation_reply_does_not_displace_verified_device(book: Contacts):
    prior = enroll(book)
    change = begin(book, replaces=prior.version)

    def lost(route: Route) -> None:
        assert route == change.route
        raise TimeoutError

    with pytest.raises(TimeoutError):
        book.confirm(PERSON, change.route.version, change.answer, activate=lost)
    assert book.routes(PERSON) == (prior,)
    assert (
        book.drain_withdrawals(lambda _subject, _route: pytest.fail("premature withdrawal")) == 0
    )
    acknowledged: list[Route] = []
    book.confirm(PERSON, change.route.version, change.answer, activate=acknowledged.append)
    assert acknowledged == [change.route]
    assert book.routes(PERSON) == (change.route,)


def test_pending_replacement_dies_with_its_target(book: Contacts):
    old = enroll(book)
    fallback = enroll(book)
    pending = begin(book, replaces=old.version)
    book.withdraw(PERSON, old.version)
    with pytest.raises(Refused):
        book.confirm(PERSON, pending.route.version, pending.answer)
    assert book.routes(PERSON) == (fallback,)


def test_recover_devices_preserves_peer_and_unrelated_assignment(book: Contacts):
    peer = enroll(book, OTHER)
    device = enroll(book)
    withdrawn = enroll(book)
    book.withdraw(PERSON, withdrawn.version)
    pending = begin(book, replaces=device.version)
    wake = begin(book, AGENT, Channel.WAKE)
    expected = {(r.scope.subject, r.version, r.destination) for r in (peer, device)}
    assert book.recover_devices() == book.recover_devices() == expected
    with pytest.raises(Refused):
        book.confirm(PERSON, pending.route.version, pending.answer)
    assert book.confirm(AGENT, wake.route.version, wake.answer, turn=uuid4()) == wake.route
    assert book.routes(PERSON) == (device,)
    assert book.routes(OTHER) == (peer,)
    removed: set[UUID] = set()
    assert book.drain_withdrawals(lambda _, destination: removed.add(destination)) == 2
    assert removed == {withdrawn.destination, pending.route.destination}
    book.fence_restored()
    assert not book.recover_devices()
