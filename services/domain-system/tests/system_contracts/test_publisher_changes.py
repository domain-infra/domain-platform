"""Only current delegated peers can change a quota-backed service generation."""

import json
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_delegation.enrollment import Enrollment
from domain_delegation.schema import Message

from domain_system import admission, hosting, online, placement, publishers, storage
from domain_system import publisher_changes as changes
from domain_system import publisher_service as service
from domain_system.contacts import Refused
from system_contracts.human import confirm


def policy(owner: online.Owner, **overrides: object) -> bytes:
    return json.dumps(
        {"administrator": owner.seed.users[0].identity, "uids": [60009, 60010], "until": 200}
        | overrides
    ).encode()


@pytest.fixture
def assigned(owner: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> online.Owner:
    config = tmp_path / "publishing.json"
    config.write_bytes(policy(owner))
    config.chmod(0o600)
    hosting.FROZEN.write_bytes(hosting.load(tmp_path, owner.seed).digest)
    current = online.running(tmp_path, tmp_path)
    confirm(current, UUID(owner.seed.users[0].identity))
    monkeypatch.setattr(publishers, "ROOT", tmp_path / "domain" / "authorities")
    publishers.prepare_root()
    publishers.publish(current.seed)
    return current


def order(
    current: online.Owner,
    authority: str,
    op: str = "enroll",
    revision: int = 0,
    label: str = "task",
) -> Message:
    item: Message = {"version": 1, "action": "publisher", "publisher": authority, "operation": op}
    if op != "show":
        item.update(request=str(uuid4()), revision=revision)
    if op in ("enroll", "replace"):
        owner = current.seed.users[0].identity
        item.update(
            responsible=owner, deployer=owner, targets=[{"target": label, "resource": label}]
        )
    return item


def decide(current: online.Owner, proposal: Message) -> tuple[Message, int | None]:
    return changes.decide(current, current.publication().admitted, current.seed.users[0], proposal)


def complete(current: online.Owner, job: int | None):
    assert job is not None
    with (
        patch.object(service, "locked"),
        patch.object(online, "running", return_value=current),
        patch.object(service, "reconcile"),
        patch.object(publishers, "verify"),
    ):
        service.complete(job)


@pytest.mark.parametrize(
    "change",
    [
        {"uids": [60008]},
        {"uids": [59999]},
        {"uids": [61000]},
        {"uids": [60010, 60010]},
        {"uids": [True]},
        {"uids": []},
        {"administrator": str(uuid4())},
        {"until": True},
        {"extra": True},
    ],
)
def test_publisher_pool_is_explicit(owner: online.Owner, change: dict[str, object]):
    with pytest.raises(ValueError):
        hosting.read(b"{}", owner.seed, publishing=policy(owner, **change))


def test_capacity_preserves_the_seed_and_separates_service_slots(
    assigned: online.Owner, tmp_path: Path
):
    assert storage.quota_uids(tmp_path, assigned.seed) == [1420, 1421, 1500, 60008, 60009, 60010]
    identity = str(uuid4())
    msg = order(assigned, identity)
    response, job = decide(assigned, msg)
    assert response["status"] == "pending" and response["uid"] == 60009
    assert decide(assigned, msg) == (response, job)
    assert assigned.publication().admitted.publishers[-1].state == "suspended"
    assert not Enrollment(publishers.ROOT, os.geteuid()).current()
    with pytest.raises(Refused):
        decide(assigned, order(assigned, identity, "suspend", 1))
    complete(assigned, job)
    assert decide(assigned, msg) == (response | {"status": "applied"}, None)
    record = Enrollment(publishers.ROOT, os.geteuid())
    assert record.lookup("task").uid == 60009
    other = str(uuid4())
    for name, resource in (("task", "other"), ("other", "task")):
        with pytest.raises(ValueError):
            decide(
                assigned,
                order(assigned, other) | {"targets": [{"target": name, "resource": resource}]},
            )
    _, job = decide(assigned, order(assigned, other, label="peer"))
    complete(assigned, job)
    with pytest.raises(Refused):
        decide(assigned, order(assigned, str(uuid4()), label="third"))
    assert record.lookup("peer").uid == 60010
    assert assigned.publication().requested.publishers[0] == assigned.seed.publishers[0]
    with pytest.raises(Refused):
        decide(assigned, order(assigned, assigned.seed.publishers[0].identity, "suspend", 1))


def test_replacement_withdraws_only_the_target_and_recovers_after_interruption(
    assigned: online.Owner,
):
    a, b = str(uuid4()), str(uuid4())
    for owner, label in [(a, "first"), (b, "sibling")]:
        complete(assigned, decide(assigned, order(assigned, owner, label=label))[1])
    book = Enrollment(publishers.ROOT, os.geteuid())
    sibling = book.lookup("sibling")
    old = book.lookup("first")
    msg = order(assigned, a, "replace", 1, "replacement")
    ack, job = decide(assigned, msg)
    assert job is not None and ack["generation"] != str(old.route.generation)
    assert book.current() == {"sibling": sibling}
    with (
        patch.object(service, "locked"),
        patch.object(online, "running", return_value=assigned),
        patch.object(service, "reconcile", side_effect=OSError),
        pytest.raises(OSError),
    ):
        service.complete(job)
    assert book.current() == {"sibling": sibling}
    assert decide(assigned, msg) == (ack, job)
    with patch.object(service, "schedule") as queued:
        service.recover(assigned)
        queued.assert_called_once_with(job)
    assert book.current() == {"sibling": sibling}
    complete(assigned, job)
    assert book.lookup("sibling") == sibling and book.lookup("replacement").uid == old.uid
    for revision, op in enumerate(("suspend", "resume", "suspend", "retire"), 2):
        step = order(assigned, a, op, revision)
        response, job = decide(assigned, step)
        assert book.current() == {"sibling": sibling}
        complete(assigned, job)
        assert decide(assigned, step) == (response | {"status": "applied"}, None)
        assert ("replacement" in book.current()) == (op == "resume")
    assert decide(assigned, order(assigned, a, "show"))[0]["state"] == "retired"
    for op in ("resume", "replace", "enroll", "suspend", "retire"):
        with pytest.raises(ValueError):
            decide(assigned, order(assigned, a, op, 6))
    with pytest.raises(Refused):
        decide(assigned, msg)
    with pytest.raises(Refused):
        decide(assigned, order(assigned, str(uuid4()), label="third"))


def test_peer_expiration_replay_and_live_membership(assigned: online.Owner):
    data = order(assigned, str(uuid4()))
    owner = assigned.seed.users[0]
    with pytest.raises(Refused):
        changes.decide(assigned, assigned.seed.restrict(set()), owner, data)
    for invalid in (
        {"uid": 60010},
        {"revision": True},
        {"responsible": str(uuid4())},
        {"deployer": str(uuid4())},
        {"actor": owner.identity},
        {"targets": list[object]()},
    ):
        with pytest.raises(ValueError):
            decide(assigned, data | invalid)
    _, job = decide(assigned, data)
    complete(assigned, job)
    with pytest.raises(Refused):
        decide(assigned, data | {"targets": [{"target": "x", "resource": "x"}]})
    assigned.registry.book.fence_restored()
    restored = replace(
        assigned,
        registry=replace(assigned.registry, book=replace(assigned.registry.book, now=lambda: 101)),
    )
    confirm(restored, UUID(owner.identity), repair=True)
    with pytest.raises(Refused):
        decide(restored, data)
    expired = replace(
        assigned,
        registry=replace(assigned.registry, book=replace(assigned.registry.book, now=lambda: 200)),
    )
    with pytest.raises(Refused):
        decide(expired, data)


def test_pending_deployment_cannot_be_superseded(
    assigned: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    authority = str(uuid4())
    complete(assigned, decide(assigned, order(assigned, authority))[1])
    account = assigned.publication().requested.publishers[-1]
    # Both code placement and enrollment serialize on the same numeric service slot.
    monkeypatch.setattr(publishers, "LOCKS", tmp_path)
    with (
        publishers.gate(account.uid),
        patch.object(service, "locked"),
        patch.object(online, "running", return_value=assigned),
        patch.object(admission, "effective", return_value=assigned.publication().admitted),
        pytest.raises(BlockingIOError),
    ):
        service.request(1500, order(assigned, authority, "suspend", 1))
    assert not changes.pending(assigned.registry)
    assert placement.service(account).endswith("60009.service")


def test_large_publisher_order_survives_registry_round_trip(assigned: online.Owner):
    proposal = order(assigned, str(uuid4()))
    proposal["targets"] = [
        {"target": f"shared-{index}", "resource": "workspace-test"} for index in range(401)
    ]
    assert len(json.dumps(proposal).encode()) < 32768
    _, job = decide(assigned, proposal)
    complete(assigned, job)
    entries = assigned.publication().admitted.publishers
    assert len(entries[-1].targets) == 401
