"""Prove account observations against a real registry and synthetic Linux publication."""

import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

import pytest
from domain_delegation import Route
from domain_delegation.accounts import Lookup
from domain_delegation.transport import Publisher
from domain_notifications.event import Channel

from domain_system import (
    account_changes,
    account_observation,
    admission,
    contact_ssh,
    enrollment,
    hosting,
    online,
    publishers,
    review_adapters,
)
from domain_system.account_registry import Registry
from domain_system.accounts import PublisherAccount, Target
from domain_system.contacts import Contacts, initialize
from domain_system.initialize import visible_users
from system_contracts.test_contacts import AGENT, APP, ASSIGNMENTS, DIRECTORY, PERSON, enroll

OWNER = uuid4()
SERVICE = PublisherAccount(
    str(OWNER), 60012, str(PERSON.subject), 1, "active", (Target("instance", "service"),)
)
ENROLLED = replace(DIRECTORY, publishers=(SERVICE,))
ROUTE = Route(OWNER, SERVICE.generation, "service", "instance")
ENTRY = Publisher(ROUTE, SERVICE.uid)
ROUTES = {ROUTE.target: ROUTE.envelope() | {"uid": SERVICE.uid}}
NONCE = uuid4().bytes


@pytest.fixture
def system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> online.Owner:
    tmp_path.chmod(0o700)
    path = tmp_path / "registry"
    initialize(path)
    book = Contacts(path, lambda: 1000)
    book.reconcile(ENROLLED, ASSIGNMENTS)
    registry = Registry(book, ENROLLED)
    registry.initialize(ENROLLED, ASSIGNMENTS)
    enroll(book, PERSON)
    enroll(book, AGENT, Channel.WAKE)
    monkeypatch.setattr(admission, "IDENTITIES", tmp_path / "active")
    admission.publish(visible_users(ENROLLED))
    monkeypatch.setattr(admission, "pending", Mock(return_value=tmp_path / "pending"))
    monkeypatch.setattr(contact_ssh, "hold", Mock(return_value=tmp_path / "hold"))
    monkeypatch.setattr(enrollment, "account_present", Mock(return_value=True))

    def groups(name: str, gid: int) -> list[int]:
        return [gid]

    monkeypatch.setattr(os, "getgrouplist", groups)
    monkeypatch.setattr(publishers, "verify", Mock(return_value=None))
    monkeypatch.setattr(review_adapters, "routes", lambda: ROUTES)
    return online.Owner(ENROLLED, registry, hosting.Policy({}, b""), {}, frozenset())


def observe(system: online.Owner, subject: UUID | int) -> bytes:
    return account_observation.observe(
        system, OWNER, SERVICE.generation, ROUTE.target, NONCE + Lookup(ENTRY, subject).selector()
    )


@pytest.mark.parametrize("agent", [True, False])
@pytest.mark.parametrize("by_uid", [True, False])
def test_one_current_account(system: online.Owner, agent: bool, by_uid: bool):
    scope = AGENT if agent else PERSON
    uid = 1402 if agent else 1400
    subject = uid if by_uid else scope.subject
    lookup = Lookup(ENTRY, subject)
    wire = observe(system, subject)
    account = lookup.verify(NONCE, wire)
    assert account is not None and account.uid == uid
    assert account.user.individual == scope.subject and account.user.agent is agent
    assert all(str(k).encode() not in wire for k in (APP.app, APP.thread, APP.binding))
    assert not any(user.name.encode() in wire for user in ENROLLED.users)
    system.registry.book.revoke(scope)
    assert lookup.verify(NONCE, observe(system, subject)) is None


@pytest.mark.parametrize(
    "fault", ["unverified", "unknown", "unpublished", "held", "pending", "missing-linux"]
)
def test_no_admission(
    system: online.Owner, tmp_path: Path, fault: str, monkeypatch: pytest.MonkeyPatch
):
    uid = 1400
    if fault == "unverified":
        uid = 1401
    if fault == "unknown":
        uid = 1409
    if fault == "unpublished":
        admission.publish({})
    if fault in ("held", "pending"):
        (tmp_path / ("hold" if fault == "held" else fault)).touch()
    if fault == "missing-linux":
        monkeypatch.setattr(enrollment, "account_present", Mock(return_value=False))
    assert Lookup(ENTRY, uid).verify(NONCE, observe(system, uid)) is None


@pytest.mark.parametrize(
    "fault",
    ["owner", "generation", "target", "revoked", "uid", "replaced", "uncommissioned", "linux"],
)
def test_refuse_mismatched_or_unavailable_publisher(system: online.Owner, fault: str):
    state = system.publication()
    routes = [ROUTES, ROUTES]
    if fault == "revoked":
        state = replace(
            state, admitted=replace(ENROLLED, publishers=(replace(SERVICE, state="suspended"),))
        )
    if fault == "uncommissioned":
        state = replace(state, commissioned=False)
    if fault == "uid":
        routes[0] = {ROUTE.target: ROUTES[ROUTE.target] | {"uid": SERVICE.uid + 1}}
    if fault == "replaced":
        routes[1] = {}
    with (
        patch.object(online.Owner, "publication", return_value=state),
        patch.object(review_adapters, "routes", side_effect=routes),
        patch.object(publishers, "verify", side_effect=ValueError if fault == "linux" else None),
        pytest.raises(ValueError),
    ):
        account_observation.observe(
            system,
            uuid4() if fault == "owner" else OWNER,
            uuid4() if fault == "generation" else SERVICE.generation,
            "unrelated" if fault == "target" else ROUTE.target,
            NONCE + PERSON.subject.bytes,
        )


@pytest.mark.parametrize(
    "request_bytes", [NONCE, bytes(32), NONCE + bytes(3), NONCE + bytes(5), NONCE + bytes(17)]
)
def test_no_membership_queries_or_malformed_frames(system: online.Owner, request_bytes: bytes):
    with pytest.raises(ValueError):
        account_observation.observe(system, OWNER, SERVICE.generation, ROUTE.target, request_bytes)


def test_self_rename_preserves_identity_only_after_publication(system: online.Owner):
    person = ENROLLED.users[0]
    lookup = Lookup(ENTRY, person.uid)
    before = lookup.verify(NONCE, observe(system, person.uid))
    assert before and before.user.individual == PERSON.subject
    change = account_changes.reserve(system.registry, person, "renamed")
    assert change is not None
    assert lookup.verify(NONCE, observe(system, person.uid)) is None
    admission.publish(visible_users(system.publication().admitted))
    with pytest.raises(ValueError):
        observe(system, person.uid)
    account_changes.finish(system.registry, change)
    assert lookup.verify(NONCE, observe(system, person.uid)) == before
