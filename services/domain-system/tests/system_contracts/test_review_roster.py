"""Keep approval delivery and current eligibility on one enrollment."""

import hashlib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_approvals import canonical
from domain_delegation import Route
from domain_delegation.roster import Duties
from domain_delegation.schema import mapping
from domain_notifications.event import Channel

from domain_system import contact_ssh, contacts, coverage, review_adapters, reviewers
from domain_system.accounts import Directory, Group, Review, User, read_directory
from domain_system.contacts import Refused
from domain_system.resources import Message
from system_contracts.test_contacts import enroll

OWNER, GENERATION, ONE, TWO, THREE, FIRST, SECOND = (UUID(int=i) for i in range(1, 8))
ROUTE = Route(OWNER, GENERATION, "service", "instance")
DUTY = Review(ROUTE.target, str(OWNER))
ENROLLED = Duties(ROUTE, frozenset({ONE}), frozenset({FIRST, SECOND}))
DIRECT = User(str(ONE), "first", 1420, "active", False, (DUTY,))
SHARED = User(str(TWO), "second", 1421, "active", False)
OUTSIDE = User(str(THREE), "unrelated", 1422, "active", False)
TEAM = Group(
    str(FIRST), "firstteam", 1520, "active", (DIRECT.identity, SHARED.identity), reviews=(DUTY,)
)
BACKUP = Group(str(SECOND), "secondteam", 1521, "active", (SHARED.identity,), reviews=(DUTY,))
CURRENT = Directory((DIRECT, SHARED, OUTSIDE), (TEAM, BACKUP))
TARGETS = {DUTY.target: ROUTE.envelope() | {"uid": 65000}}


HOSTED = contacts.Assignment(uuid4(), uuid4(), uuid4())
REVIEWER = contacts.Scope(TWO, HOSTED)


@pytest.fixture(autouse=True)
def registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> contacts.Contacts:
    tmp_path.chmod(0o700)
    path = tmp_path / "registry"
    contacts.initialize(path)
    book = contacts.Contacts(path, lambda: 1000)
    book.reconcile(CURRENT, {ONE: None, TWO: HOSTED, THREE: None})
    enroll(book, contacts.Scope(ONE))
    enroll(book, REVIEWER, Channel.WAKE)
    monkeypatch.setattr(contact_ssh, "registry", lambda: book)
    return book


def test_mixed_assignments_follow_identity_and_preserve_contact_privacy():
    assert read_directory(CURRENT.encode()) == CURRENT
    assert CURRENT.review_recipients(DUTY) == {DIRECT.identity, SHARED.identity}
    new = replace(CURRENT, users=(replace(DIRECT, name="renamed"), SHARED, OUTSIDE))
    assert new.review_recipients(DUTY) == CURRENT.review_recipients(DUTY)
    nonce = uuid4().bytes
    with patch.object(review_adapters, "routes", return_value=TARGETS):
        packet = reviewers.roster(new, DUTY, nonce)
        narrowed = reviewers.roster(new.restrict({DIRECT.identity}), DUTY, nonce)
    current = ENROLLED.decode(nonce, packet)
    assert current.agents == frozenset({TWO})
    assert current.agents_only().coverage(ENROLLED) == frozenset({TWO})
    assert not ENROLLED.decode(nonce, narrowed).agents
    assert all(
        str(item).encode() not in packet for item in (HOSTED.app, HOSTED.binding, HOSTED.thread)
    )
    assert current.users == frozenset({(ONE, DIRECT.uid), (TWO, SHARED.uid)})
    assert current.coverage(ENROLLED) == frozenset({ONE, TWO})
    assert ENROLLED.decode(nonce, narrowed).coverage(ENROLLED) == frozenset({ONE})
    assert not any(item in packet for item in (b"renamed", b"unrelated", str(THREE).encode()))
    with pytest.raises(ValueError):
        ENROLLED.decode(uuid4().bytes, packet)


def test_direct_duty_does_not_depend_on_group_membership():
    current = replace(CURRENT, groups=())
    nonce = uuid4().bytes
    with patch.object(review_adapters, "routes", return_value=TARGETS):
        packet = reviewers.roster(current, DUTY, nonce)
    named = replace(ENROLLED, groups=frozenset())
    assert named.decode(nonce, packet).reachable == frozenset({ONE})
    assert not current.restrict(set()).review_recipients(DUTY)


@pytest.mark.parametrize("change", ["owner", "generation", "resource", "missing"])
def test_refuse_inconsistent_issuer(change: str):
    route = ROUTE.envelope()
    route[change] = str(uuid4()) if change != "resource" else "alternate"
    replacement = {} if change == "missing" else {DUTY.target: route}
    with (
        patch.object(review_adapters, "routes", side_effect=[TARGETS, replacement]),
        pytest.raises(ValueError),
    ):
        reviewers.roster(CURRENT, DUTY, uuid4().bytes)


def test_cannot_register_conflicting_owners_or_duplicate_duties():
    with pytest.raises(ValueError):
        replace(CURRENT, users=(replace(DIRECT, reviews=(DUTY, DUTY)), SHARED, OUTSIDE))
    with pytest.raises(ValueError):
        replace(
            CURRENT,
            users=(replace(DIRECT, reviews=(replace(DUTY, owner=str(uuid4())),)), SHARED, OUTSIDE),
        )
    with pytest.raises(ValueError):
        replace(
            CURRENT,
            users=(replace(DIRECT, reviews=(replace(DUTY, owner=str(ONE)),)), SHARED, OUTSIDE),
            groups=(),
        )


@pytest.mark.parametrize("outcome", ["allow", "refuse", "stale", "replay", "substitution"])
def test_contacts_and_memberships_are_projected_together(outcome: str):
    replies: list[bytes] = []

    def respond(route: Message, packet: Message, *, limit: int) -> bytes:
        assert route == TARGETS[DUTY.target] and packet["command"] == "check-reviewers"
        body = mapping(packet["projection"])
        nonce = bytes.fromhex(str(body["challenge"]))
        wire = canonical(body).encode("ascii")
        projected = ENROLLED.decode(nonce, wire, proposed=True)
        assert projected.coverage(ENROLLED) == frozenset()
        with pytest.raises(ValueError):
            ENROLLED.decode(nonce, wire)
        answer: Message = {
            "version": 1,
            "covered": outcome != "refuse",
            "projection_sha256": hashlib.sha256(wire).hexdigest(),
        }
        if outcome == "stale":
            answer["projection_sha256"] = "0" * 64
        if outcome == "substitution":
            answer["other"] = True
        replies.append(canonical(answer).encode())
        return replies[0]

    after = replace(CURRENT, groups=(replace(TEAM, members=()), replace(BACKUP, members=())))
    with (
        patch.object(coverage, "os", SimpleNamespace(getuid=lambda: 0, geteuid=lambda: 0)),
        patch.object(review_adapters, "routes", return_value=TARGETS),
        patch.object(review_adapters, "exchange", side_effect=respond),
    ):
        coverage.check(CURRENT, CURRENT)
        assert not replies
        if outcome in {"allow", "replay"}:
            coverage.check(CURRENT, after, retained=set())
        if outcome != "allow":
            with pytest.raises(Refused):
                coverage.check(CURRENT, after, retained=set())
        assert len(replies) == (2 if outcome == "replay" else 1)


def test_single_group_uses_full_projection_for_agent_coverage():
    enrolled = Duties(ROUTE, frozenset(), frozenset({FIRST}))
    sole = replace(CURRENT, users=(replace(DIRECT, reviews=()), SHARED, OUTSIDE), groups=(TEAM,))
    assert read_directory(sole.encode()) == sole
    seen: list[frozenset[UUID]] = []

    def respond(route: Message, packet: Message, *, limit: int) -> bytes:
        assert route == TARGETS[DUTY.target] and packet["command"] == "check-reviewers"
        data = mapping(packet["projection"])
        raw = canonical(data).encode("ascii")
        proposal = enrolled.decode(bytes.fromhex(str(data["challenge"])), raw, proposed=True)
        seen.append(proposal.agents_only().coverage(enrolled))
        assert proposal.coverage(enrolled)
        return canonical(
            {
                "version": 1,
                "covered": bool(seen[-1]),
                "projection_sha256": hashlib.sha256(raw).hexdigest(),
            }
        ).encode()

    with (
        patch.object(coverage, "os", SimpleNamespace(getuid=lambda: 0, geteuid=lambda: 0)),
        patch.object(review_adapters, "routes", return_value=TARGETS),
        patch.object(review_adapters, "exchange", side_effect=respond),
    ):
        coverage.check(sole, sole.restrict({SHARED.identity}))
        with pytest.raises(Refused):
            coverage.check(sole, sole.restrict({DIRECT.identity}))
    assert seen == [frozenset({TWO}), frozenset()]


def test_stale_contact_stops_current_and_proposed_evidence(registry: contacts.Contacts):
    (route,) = registry.routes(REVIEWER)
    registry.withdraw(REVIEWER, route.version, emergency=True)
    with (
        patch.object(coverage, "os", SimpleNamespace(getuid=lambda: 0, geteuid=lambda: 0)),
        patch.object(review_adapters, "routes", return_value=TARGETS),
        patch.object(review_adapters, "exchange") as send,
    ):
        with pytest.raises(Refused):
            reviewers.roster(CURRENT, DUTY, uuid4().bytes)
        with pytest.raises(Refused):
            coverage.check(CURRENT, CURRENT.restrict({SHARED.identity}))
        send.assert_not_called()


def test_membership_only_is_limited_to_a_single_group():
    duty = replace(DUTY, projection="membership")
    user = replace(DIRECT, reviews=(duty,))
    team = replace(TEAM, reviews=(duty,))
    backup = replace(BACKUP, reviews=(duty,))
    with pytest.raises(ValueError):
        Directory((user,), ())
    with pytest.raises(ValueError):
        Directory((replace(DIRECT, reviews=()), SHARED), (team, backup))
    with pytest.raises(ValueError):
        replace(CURRENT, groups=(team,))
    with pytest.raises(ValueError):
        replace(DUTY, projection="invalid")
