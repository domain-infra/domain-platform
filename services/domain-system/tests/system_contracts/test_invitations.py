"""Exercise authorized human enrollment without changing the deployment seed."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_notifications.event import Channel

from domain_system import (
    account_service,
    admission,
    claims,
    contact_ssh,
    hosting,
    invitations,
    online,
    storage,
)
from domain_system.account_keys import AccountKeys
from domain_system.account_registry import AtCapacity, save
from domain_system.accounts import Group, User
from domain_system.contacts import Challenge, Refused
from domain_system.thread_accounts import Creation, ThreadAccounts
from system_contracts.credentials import enroll_key
from system_contracts.human import AUTH, issue, order, policy
from system_contracts.synthetic import key


def test_host_checks_slots_and_live_policy(issuer: online.Owner, tmp_path: Path):
    assert storage.quota_uids(tmp_path, issuer.seed) == [1420, 1421, 1500, 1701, 1702, 60008]
    path = tmp_path / "invitations.json"
    path.write_bytes(policy(issuer, purpose="review"))
    with pytest.raises(Refused):
        online.running(tmp_path, tmp_path)
    path.chmod(0o640)
    with pytest.raises(Refused):
        hosting.load(tmp_path, issuer.seed)


@pytest.mark.parametrize(
    "field,value",
    [
        ("uids", []),
        ("uids", [1400, 1400]),
        ("uids", [1420]),
        ("uids", [1500]),
        ("uids", [True]),
        ("uids", [60008]),
        ("administrator", str(uuid4())),
        ("purpose", "*"),
        ("until", True),
        ("manage_lifecycle", 1),
        ("repair_credentials", "yes"),
        ("override", True),
    ],
)
def test_invalid_delegation(owner: online.Owner, tmp_path: Path, field: str, value: object):
    with pytest.raises(ValueError):
        hosting.read(
            (tmp_path / "hosting.json").read_bytes(), owner.seed, policy(owner, **{field: value})
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("login", "person"),
        ("login", "domain-contact"),
        ("login", "-bad"),
        ("purpose", "review"),
        ("uid", 1234),
        ("actor", str(uuid4())),
        ("administrator", str(uuid4())),
        ("methods", {}),
        ("methods", {"wake": str(uuid4())}),
        ("methods", {"email": "test"}),
        ("groups", ["ops"]),
        ("version", True),
    ],
)
def test_invalid_or_overbroad(issuer: online.Owner, field: str, value: object):
    with pytest.raises(ValueError):
        issue(issuer, order() | {field: value})
    assert issuer.publication().requested == issuer.seed


def test_recheck_administrator_and_terms_on_replay(issuer: online.Owner):
    msg = order()
    original = issue(issuer, msg)
    assert issue(issuer, msg) == original
    with pytest.raises(Refused):
        issue(issuer, msg | {"login": "different"})
    with pytest.raises(Refused):
        invitations.reserve(
            issuer, issuer.seed.restrict(set()), issuer.seed.users[0], msg, lambda _: None
        )
    later = replace(issuer.registry.book, now=lambda: 200)
    with pytest.raises(Refused):
        issue(replace(issuer, registry=replace(issuer.registry, book=later)), msg)


def test_atomic_name_capacity_and_retry(issuer: online.Owner):
    msg = order()
    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = [pool.submit(issue, issuer, msg) for _ in range(6)]
        users = [f.result() for f in attempts]
    assert {u.uid for u in users} == {1701} and len(set(users)) == 1
    with pytest.raises(ValueError):
        issue(issuer, order())
    assert issue(issuer, order("sibling")).uid == 1702
    with pytest.raises(AtCapacity):
        issue(issuer, order("third"))
    assert len(issuer.publication().humans) == 2


def test_shared_keys_and_inviter_supplied_destinations_refused(issuer: online.Owner):
    msg = order()
    parsed = invitations.Order.parse(msg)
    with pytest.raises(Refused):
        issue(issuer, msg | {"methods": {"ntfy": str(uuid4())}})
    for public in issuer.reserved_keys:
        with pytest.raises(Refused):
            issue(issuer, msg | {"login_key": public})
    issue(issuer, msg)
    with pytest.raises(Refused):
        issue(issuer, order("other") | {"destination": str(uuid4())})
    with pytest.raises(Refused):
        issue(issuer, order("other") | {"setup_key": parsed.keys.login})
    (pub,) = issuer.seed.publishers
    grant = issuer.policy(UUID(pub.identity), pub.generation)
    threads = ThreadAccounts(issuer.registry, lambda _: grant, issuer.reserved_keys)
    with pytest.raises(Refused):
        threads.reserve(Creation(uuid4(), uuid4(), AccountKeys(key(), parsed.keys.setup)))
    assert len(issuer.publication().requested.users) == 2


def test_interrupted_publication_replays_one_claim(issuer: online.Owner, tmp_path: Path):
    msg = order()
    with (
        patch.object(account_service, "locked"),
        patch.object(online, "running", return_value=issuer),
        patch.object(admission, "effective", return_value=issuer.seed),
        patch.object(account_service, "unused"),
        patch.object(account_service, "ensure_home"),
        patch.object(contact_ssh, "publish", side_effect=[OSError, None, None]),
    ):
        with pytest.raises(RuntimeError):
            account_service.decide(1500, msg)
        result, job = account_service.decide(1500, msg)
        assert not job and result["status"] == "issued"
        subject = UUID(str(result["identity"]))
        assert subject not in issuer.contact_plan()
        offers = claims.published()
        offer = offers["guest"]
        claims.request(offers, offer.grant, claims.PREFIX + " claim development")
        assert account_service.decide(1500, msg) == (result, None)
    loaded = online.running(tmp_path, tmp_path)
    setup = loaded.contact_plan()[subject]
    assert not setup.scope.agent
    assert loaded.publication().admitted.active_users() == issuer.seed.active_users()
    book = issuer.registry.book
    sent: list[Challenge] = []
    challenge = book.begin(setup.scope, Channel.NTFY, uuid4(), sent.append)
    book.confirm(setup.scope, challenge, sent[0].answer)
    assert loaded.publication().admitted.active_users() == issuer.seed.active_users()
    enroll_key(book, setup.scope)
    first, person = loaded.publication().admitted.active_users()
    assert first == issuer.seed.users[0]
    assert person.uid == 1701 and person.identity == str(subject)
    assert loaded.publication().offers() == offers
    with book.write() as (db, _):
        assert [
            tuple(r)
            for r in db.execute("SELECT request,actor,authority,subject,issued FROM invitations")
        ] == [(msg["request"], issuer.seed.users[0].identity, str(AUTH), person.identity, 100)]


def test_racing_delegates_and_withdrawn_membership(issuer: online.Owner):
    peer = issue(issuer, order("second"))
    actor = issuer.seed.users[0]
    team = Group(str(uuid4()), "registrars", 1802, "active", (actor.identity, peer.identity))
    with issuer.registry.book.write() as (db, _):
        before = issuer.registry.current(db)
        active = replace(before, groups=(team, *before.groups))
        save(db, before, active)
    grant = replace(
        issuer.policy.invitations[AUTH], administrator=team.identity, uids=(1701, 1702, 1703)
    )
    delegated = replace(issuer, policy=replace(issuer.policy, invitations={AUTH: grant}))

    def attempt(caller: User) -> str | None:
        try:
            return invitations.reserve(delegated, active, caller, order(), lambda _: None).identity
        except ValueError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, [actor, peer]))
    assert results.count(None) == 1
    with issuer.registry.book.write() as (db, _):
        current = issuer.registry.current(db)
        save(
            db, current, replace(current, groups=(replace(team, members=()), *current.groups[1:]))
        )
    with pytest.raises(Refused):
        invitations.reserve(delegated, active, peer, order("again"), lambda _: None)
    assert len(issuer.registry.view()[0].users) == 3


def test_missing_authority(issuer: online.Owner):
    path = replace(issuer, policy=replace(issuer.policy, invitations={}))
    with pytest.raises(KeyError):
        issue(path, order())
    assert path.registry.view()[0] == issuer.seed


def test_restore_seals_even_an_unpublished_invitation(issuer: online.Owner):
    request = order()
    person = issue(issuer, request)
    book = issuer.registry.book
    book.fence_restored()
    state = issuer.publication()
    assert person in state.requested.active_users()
    assert person not in state.admitted.active_users()
    assert not state.offers() and UUID(person.identity) not in issuer.setup(state)
    with pytest.raises(Refused):
        issue(issuer, order("too-early"))
    later = replace(issuer, registry=replace(issuer.registry, book=replace(book, now=lambda: 101)))
    with pytest.raises(Refused):
        issue(later, request)
    with pytest.raises(Refused):
        issue(later, order("other") | {"login_key": request["setup_key"]})
    assert issue(later, order("other")).uid != person.uid
    assert UUID(person.identity) not in later.contact_plan()
