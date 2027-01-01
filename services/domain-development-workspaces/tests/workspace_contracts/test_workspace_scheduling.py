from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_delegation.ledger import Ledger

from domain_development_workspaces.scheduler import (
    Assignment,
    Capacity,
    Permission,
    Refused,
    Scheduler,
    State,
    Status,
)
from workspace_contracts.workspace_keys import HOST_KEY, client, destination


class Lab:
    def __init__(self, root: Path):
        self.now = 100
        self.profile = uuid4()
        self.hosts = [
            Capacity(uuid4(), uuid4(), self.profile, t, 900, True, destination(t))
            for t in (800, 900)
        ]
        self.approved: dict[UUID, Permission] = {}
        self.service = Scheduler(
            root / "queue",
            uuid4(),
            lambda: self.now,
            10,
            lambda tx, request: self.approved.get(request),
            lambda tx, permission, state: None,
            lambda: tuple(self.hosts),
        )
        self.service.initialize()

    def request(self, profile: UUID | None = None, duration: int = 60) -> Permission:
        permit = Permission(uuid4(), uuid4(), uuid4(), profile or self.profile, duration, 1000)
        self.approved[permit.request] = permit
        self.service.submit(permit.consumer, permit.request)
        return permit

    def status(self, permit: Permission) -> Status:
        return self.service.status(permit.consumer, permit.request)

    def claim(self, permit: Permission) -> Assignment:
        generation = self.status(permit).generation
        assert generation
        return self.service.claim(permit.consumer, permit.request, generation, client(generation))


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)


def test_fifo_matching_and_consumer_bound_offers(lab: Lab):
    svc = lab.service
    unsupported = lab.request(uuid4())
    first = lab.request()
    second = lab.request()
    third = lab.request()
    svc.submit(first.consumer, first.request)
    svc.reconcile()
    assert lab.status(unsupported).state == State.QUEUED
    assert lab.status(third).state == State.QUEUED
    a, b = lab.claim(first), lab.claim(second)
    assert a.system == lab.hosts[0].system and b.system == lab.hosts[1].system
    assert a.generation != b.generation
    for action in (svc.status, svc.cancel, svc.submit):
        with pytest.raises(Refused):
            action(second.consumer, first.request)
    with pytest.raises(Refused):
        svc.claim(second.consumer, first.request, a.generation, client(a.generation))
    svc.reconcile()
    assert lab.status(third).state == State.QUEUED


def test_only_eligible_host_and_no_silent_shortening(lab: Lab):
    req = lab.request(duration=750)
    lab.service.reconcile()
    assert lab.status(req).claim_before == 110
    assert lab.claim(req).system == lab.hosts[1].system
    exact = lab.request(duration=700)
    lab.service.reconcile()
    assert lab.status(exact).claim_before == 101
    lab.now = 101
    with pytest.raises(Refused):
        lab.claim(exact)
    lab.service.reconcile()
    assert lab.status(exact).state == State.EXPIRED


def test_claim_timeout_releases_only_unclaimed_offers(lab: Lab):
    lab.hosts.pop()
    first, second = lab.request(), lab.request()
    lab.service.reconcile()
    lab.now = 110
    lab.service.reconcile()
    assert lab.status(first).state == State.EXPIRED
    assert lab.status(second).state == State.OFFERED
    with pytest.raises(Refused):
        lab.claim(first)
    lab.service.submit(first.consumer, first.request)
    assert lab.status(first).state == State.EXPIRED


def test_concurrent_claims_and_recovery_after_lost_provision_reply(lab: Lab):
    lab.hosts.pop()
    req, next_req = lab.request(), lab.request()
    lab.service.reconcile()
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lab.claim, [req] * 5))
    first = results[0]
    assert results == [first] * 5
    lab.service = replace(lab.service)
    assert lab.service.pending() == ((State.PROVISIONING, first),)
    lab.now = 120
    lab.service.reconcile()
    assert lab.claim(req) == first and first.deadline == 160
    assert lab.status(next_req).state == State.QUEUED
    with pytest.raises(Refused):
        lab.service.started(replace(first, generation=uuid4()), HOST_KEY)
    lab.service.started(first, HOST_KEY)
    lab.service.started(first, HOST_KEY)
    assert lab.service.pending() == ()
    assert lab.status(req).state == State.ACTIVE


@pytest.mark.parametrize("active", [True, False])
@pytest.mark.parametrize("cause", ["deadline", "revoke", "release", "replacement", "shorter"])
def test_no_reallocation_before_independent_retirement(lab: Lab, active: bool, cause: str):
    svc = lab.service
    lab.hosts.pop()
    a, b = lab.request(), lab.request()
    svc.reconcile()
    order = lab.claim(a)
    archive = uuid4() if active else None
    if active:
        svc.started(order, HOST_KEY)
    if cause == "deadline":
        lab.now = order.deadline
    elif cause == "revoke":
        del lab.approved[a.request]
    elif cause == "release":
        svc.cancel(a.consumer, a.request)
    elif cause == "replacement":
        lab.hosts[0] = replace(lab.hosts[0], allocation=uuid4())
    else:
        lab.hosts[0] = replace(lab.hosts[0], valid_until=order.deadline - 1)
    with pytest.raises(Refused):
        svc.started(order, HOST_KEY)
    with pytest.raises(Refused):
        lab.claim(a)
    svc.reconcile()
    assert svc.pending() == ((State.RECLAIMING, order),)
    assert lab.status(b).state == State.QUEUED
    with pytest.raises(Refused):
        svc.retired(replace(order, allocation=uuid4()), uuid4(), archive=archive)
    with pytest.raises(Refused):
        svc.started(order, HOST_KEY)
    svc.reconcile()
    assert lab.status(b).state == State.QUEUED
    receipt = uuid4()
    svc.retired(order, receipt, archive=archive)
    svc.retired(order, receipt, archive=archive)
    with pytest.raises(Refused):
        svc.retired(order, uuid4(), archive=archive)
    lab.hosts[0] = replace(lab.hosts[0], valid_until=800)
    svc.reconcile()
    newer = lab.claim(b)
    assert newer.generation != order.generation
    svc.retired(order, receipt, archive=archive)
    assert svc.pending() == ((State.PROVISIONING, newer),)


@pytest.mark.parametrize("change", ["stale", "busy", "profile", "allocation", "lost"])
def test_recheck_offer_and_preserve_position(lab: Lab, change: str):
    lab.hosts.pop()
    original = lab.hosts[0]
    first, second = lab.request(), lab.request()
    lab.service.reconcile()
    token = lab.status(first).generation
    assert token
    if change == "lost":
        lab.hosts.clear()
    else:
        lab.hosts[0] = {
            "stale": replace(original, fresh_until=lab.now),
            "busy": replace(original, available=False),
            "profile": replace(original, profile=uuid4()),
            "allocation": replace(original, allocation=uuid4(), available=False),
        }[change]
    with pytest.raises(Refused):
        lab.claim(first)
    lab.service.reconcile()
    assert lab.status(first).state == State.QUEUED
    lab.hosts[:] = [original]
    lab.service.reconcile()
    with pytest.raises(Refused):
        lab.service.claim(first.consumer, first.request, token, client(token))
    assert lab.claim(first).generation != token
    assert lab.status(second).state == State.QUEUED


def test_missing_inventory_does_not_extend_or_abandon_an_active_lease(lab: Lab):
    req = lab.request()
    lab.service.reconcile()
    item = lab.claim(req)
    lab.service.started(item, HOST_KEY)
    lab.hosts.clear()
    lab.now += 1
    lab.service.reconcile()
    assert lab.status(req).deadline == item.deadline
    assert lab.status(req).state == State.ACTIVE
    with pytest.raises(Refused):
        lab.claim(req)
    lab.now = item.deadline
    lab.service.reconcile()
    assert lab.service.pending() == ((State.RECLAIMING, item),)


def test_owner_clock_and_duplicate_capacity_refused(lab: Lab):
    req = lab.request()
    svc = lab.service
    with pytest.raises(Refused):
        replace(svc, owner=uuid4()).reconcile()
    lab.now -= 1
    with pytest.raises(Refused):
        svc.reconcile()
    lab.now += 1
    for bad in (replace(lab.hosts[0], system=uuid4()), replace(lab.hosts[0], allocation=uuid4())):
        lab.hosts.append(bad)
        with pytest.raises(Refused):
            svc.reconcile()
        lab.hosts.pop()
    assert lab.status(req).state == State.QUEUED
    with pytest.raises(FileNotFoundError):
        replace(svc, path=svc.path.with_name("lost")).reconcile()


def test_policy_replacement_never_inherits_an_earlier_request(lab: Lab):
    a, b = lab.request(), lab.request()
    lab.service.reconcile()
    lab.approved[a.request] = replace(a, reference=uuid4())
    del lab.approved[b.request]
    with pytest.raises(Refused):
        lab.service.submit(a.consumer, a.request)
    with pytest.raises(Refused):
        lab.claim(a)
    lab.service.reconcile()
    assert lab.status(a).state == lab.status(b).state == State.REVOKED


def test_no_fixed_pending_ticket_limit(lab: Lab):
    requests = [lab.request() for _ in range(260)]
    lab.service.reconcile()
    assert [lab.status(item).state for item in requests[:3]] == [
        State.OFFERED,
        State.OFFERED,
        State.QUEUED,
    ]
    assert lab.status(requests[-1]).state == State.QUEUED


def test_renamed_or_replaced_system_cannot_double_assign_same_host_allocation(lab: Lab):
    lab.hosts.pop()
    a, b = lab.request(), lab.request()
    lab.service.reconcile()
    first = lab.claim(a)
    lab.service.started(first, HOST_KEY)
    lab.hosts[0] = replace(lab.hosts[0], system=uuid4())
    lab.service.reconcile()
    assert lab.status(b).state == State.QUEUED
    lab.service.cancel(a.consumer, a.request)
    lab.service.reconcile()
    assert lab.status(b).state == State.QUEUED
    lab.service.retired(first, uuid4(), archive=uuid4())
    lab.service.reconcile()
    second = lab.claim(b)
    assert second.system != first.system
    assert second.allocation == first.allocation


def test_current_host_report_can_withdraw_capacity_early(lab: Lab):
    lab.hosts.pop()
    a, b = lab.request(), lab.request()
    lab.service.reconcile()
    assignment = lab.claim(a)
    lab.service.started(assignment, HOST_KEY)
    lab.hosts[0] = replace(lab.hosts[0], valid_until=lab.now)
    lab.service.reconcile()
    assert lab.service.pending() == ((State.RECLAIMING, assignment),)
    lab.service.retired(assignment, uuid4(), archive=uuid4())
    lab.service.reconcile()
    assert lab.status(b).state == State.QUEUED


def test_offline_authority_stops_new_claims_but_allows_withdrawal(lab: Lab):
    def unavailable(tx: Ledger, request: UUID) -> Permission | None:
        raise ConnectionError

    first, second = lab.request(), lab.request()
    lab.service.reconcile()
    claimed = lab.claim(first)
    lab.service = replace(lab.service, resolve=unavailable)
    with pytest.raises(ConnectionError):
        lab.claim(second)
    with pytest.raises(ConnectionError):
        lab.service.started(claimed, HOST_KEY)
    lab.service.cancel(first.consumer, first.request)
    lab.service.cancel(second.consumer, second.request)
    assert lab.service.pending() == ((State.RECLAIMING, claimed),)
    assert lab.status(second).state == State.CANCELLED
