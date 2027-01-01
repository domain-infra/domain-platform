"""System-side proof gates, concurrency and independent recovery."""

import io
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from domain_notifications.enrollment import Client
from domain_notifications.event import Channel

from domain_system import administration, online, passkeys
from domain_system.contact_setup import Setup, read, send
from domain_system.contacts import TTL, Challenge, Contacts, Refused, Scope
from system_contracts.credentials import sample


def session(book: Contacts, scope: Scope, code: bytes, generation: str) -> passkeys.Session:
    with book.write() as (db, _):
        return passkeys.current(db, scope.subject, generation, code)


def device(book: Contacts, scope: Scope) -> None:
    sent: list[Challenge] = []
    route = book.begin(scope, Channel.NTFY, uuid4(), sent.append)
    book.confirm(scope, route, sent[0].answer)


@pytest.mark.parametrize("first_device", [True, False])
def test_both_proofs_before_any_human_authority(initial: online.Owner, first_device: bool):
    book = initial.registry.book
    first = initial.designation
    subject = first.subject
    policy = initial.contact_plan()[subject]
    scope = policy.scope
    code = secrets.token_bytes(32)
    with pytest.raises(Refused):
        session(book, scope, code, policy.generation)
    source = io.BytesIO()
    sink = io.BytesIO()
    send(source, {"version": 1, "action": "pair", "identity": str(subject), "pairing": code.hex()})
    source.seek(0)
    admit = Mock()
    Setup(book, scope, admit).human(source, sink, Client(Mock()), generation=policy.generation)
    admit.assert_not_called()
    sink.seek(0)
    assert read(sink) == {
        "version": 1,
        "identity": str(subject),
        "action": "paired",
        "expires": 100 + TTL,
    }
    active = session(book, scope, code, policy.generation)
    key = sample()
    if first_device:
        device(book, scope)
        assert book.routes(scope)
    else:
        passkeys.change(book, active, None, add=key)
    assert not initial.publication().admitted.active_users()
    assert not book.eligible(scope)
    with book.write() as (db, now):
        assert not administration.eligible(db, initial.seed, str(first.group))
        with pytest.raises(Refused):
            first.commission(db, initial.seed, 1500, now)
    if first_device:
        passkeys.change(book, active, None, add=key)
    else:
        device(book, scope)
    assert book.eligible(scope)
    assert initial.publication().admitted == initial.seed
    with book.write() as (db, now):
        first.commission(db, initial.seed, 1500, now)
    with pytest.raises(Refused):
        session(book, scope, code, policy.generation)
    assert initial.publication().commissioned


def test_retry_replacement_expiry_and_wrong_entitlement(initial: online.Owner):
    book = initial.registry.book
    who = initial.designation.subject
    scope = Scope(who)
    generation = initial.contact_plan()[who].generation
    code = secrets.token_bytes(32)
    deadline = passkeys.pair(book, who, generation, code)
    first = session(book, scope, code, generation)
    book = replace(book, now=lambda: 101)
    assert passkeys.pair(book, who, generation, code) == deadline
    assert first == session(book, scope, code, generation)
    with pytest.raises(Refused):
        session(book, scope, code, "b" * 64)
    with pytest.raises(Refused):
        passkeys.pair(book, uuid4(), generation, code)
    second = secrets.token_bytes(32)
    deadline = passkeys.pair(book, who, generation, second)
    with pytest.raises(Refused):
        passkeys.change(book, first, None, add=sample())
    latest = session(book, scope, second, generation)
    later = replace(book, now=lambda: deadline)
    with pytest.raises(Refused):
        passkeys.change(later, latest, None, add=sample())
    with later.write() as (db, _):
        assert not db.execute("SELECT 1 FROM browser_setup").fetchone()
        assert not passkeys.available(db, who)


def test_competing_withdrawals_preserve_coverage_and_block_reassignment(owner: online.Owner):
    book = owner.registry.book
    who = owner.designation.subject
    generation = owner.contact_plan()[who].generation
    code = secrets.token_bytes(32)
    passkeys.pair(book, who, generation, code)
    scope = Scope(who)
    original = session(book, scope, code, generation)
    (old,) = original.keys
    new = sample()
    with pytest.raises(Refused):
        passkeys.change(book, original, None, add=new)
    with pytest.raises(Refused):
        passkeys.change(book, original, old.handle, remove=old.handle)
    passkeys.change(book, original, old.handle, add=new)
    both = session(book, scope, code, generation)
    with pytest.raises(Refused):
        passkeys.change(book, original, old.handle, add=sample())

    def remove(key: passkeys.Credential) -> bool:
        try:
            passkeys.change(book, both, key.handle, remove=key.handle)
            return True
        except Refused:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(remove, both.keys)) == 1
    final = session(book, scope, code, generation)
    (live,) = final.keys
    (removed,) = set(both.keys) - {live}
    assert book.eligible(scope)
    with pytest.raises(Refused):
        passkeys.change(book, final, live.handle, add=removed)
    with pytest.raises(Refused):
        passkeys.change(book, final, removed.handle, add=sample())
    with book.write() as (db, _):
        assert (
            db.execute("SELECT public FROM passkeys WHERE handle=?", (removed.handle,)).fetchone()[
                0
            ]
            is None
        )
        assert administration.eligible(db, owner.seed, str(owner.designation.group)) == {str(who)}


@pytest.mark.parametrize("restore", [True, False])
def test_repair_requires_independent_authority_for_the_exact_replacement(
    owner: online.Owner, restore: bool
):
    book = owner.registry.book
    who = owner.designation.subject
    scope = Scope(who)
    gen = owner.contact_plan()[who].generation
    code = secrets.token_bytes(32)
    passkeys.pair(book, who, gen, code)
    before = session(book, scope, code, gen)
    (retired,) = before.keys
    with pytest.raises(Refused):
        passkeys.authorize_repair(book, who, gen, code)
    if restore:
        book.fence_restored()
    else:
        book.revoke(scope)
    with pytest.raises(Refused):
        passkeys.change(book, before, retired.handle, add=sample())
    device(book, scope)
    assert not owner.publication().admitted.active_users()
    passkeys.pair(book, who, gen, code)
    with pytest.raises(Refused):
        session(book, scope, code, gen)
    passkeys.authorize_repair(book, who, gen, code)
    fresh = secrets.token_bytes(32)
    passkeys.pair(book, who, gen, fresh)
    with pytest.raises(Refused):
        session(book, scope, fresh, gen)
    passkeys.authorize_repair(book, who, gen, fresh)
    approved = session(book, scope, fresh, gen)
    assert not approved.keys
    with pytest.raises(Refused):
        passkeys.change(book, approved, None, add=retired)
    passkeys.change(book, approved, None, add=sample())
    assert owner.publication().admitted == owner.seed
    assert owner.publication().commissioned
