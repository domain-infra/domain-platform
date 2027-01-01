"""Admission shares the caller, live offer, decision and transaction with scheduling."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_approvals import Group, Outcome, Policy, Respondent
from domain_approvals.client import inspection, query
from domain_approvals.journal import Journal
from domain_config.statements import canonical
from domain_delegation import Caller, Invocation, Route, Ticket
from domain_delegation.fulfillment import Reviewers
from domain_delegation.ledger import Ledger
from domain_delegation.schema import Message

from domain_development_workspaces.admission import (
    Admission,
    ClockUnavailable,
    ServiceClock,
    WorkspacePolicy,
)
from domain_development_workspaces.channel import Channel
from domain_development_workspaces.inventory import Inventory, Observation, Qualification
from domain_development_workspaces.lease import LeaseEndpoint
from domain_development_workspaces.project import Transfer
from domain_development_workspaces.scheduler import Permission, Refused, Scheduler, State
from workspace_contracts.workspace_keys import HOST_KEY, destination
from workspace_contracts.workspace_keys import client as client_key

OWNER, USER, REVIEWER, TEAM, OTHER = (UUID(int=i) for i in range(1, 6))
ROUTE = Route(OWNER, uuid4(), "workspaces", "development")
CALLER = Caller(ROUTE, USER)
REVIEW = Respondent(REVIEWER)
HOST = Channel(OWNER, uuid4(), uuid4(), uuid4(), destination(1))
NESTED = Channel(OWNER, uuid4(), uuid4(), uuid4(), destination(2))


def qualify(link: Channel, nested: bool = False, /, **overrides: object) -> Qualification:
    data = link.binding() | {
        "image": "a" * 64,
        "cpus": 2,
        "memory_mib": 6144 if nested else 2048,
        "home_gib": 8,
        "inodes": 180224,
        "project_gib": 2,
        "project_inodes": 131072,
        "host_tasks": 128,
        "outer_kvm": True,
        "docker_rootless": True,
        "buildx_build": True,
        "podman_rootless": True,
        "podman_build": True,
        "nested_device": nested,
        "nested_kvm": nested,
        "nested_io": nested,
    }
    report = canonical(data | overrides)
    return Qualification(
        link,
        "nested" if nested else "standard",
        180 if nested else 300,
        hashlib.sha256(report).hexdigest(),
        report,
    )


SMALL = qualify(HOST)
LARGE = qualify(NESTED, True)


class Site:
    def __init__(self, path: Path):
        self.now = 100
        self.users = {USER}
        self.team = {REVIEWER, USER}
        self.named: set[UUID] = set()
        self.reachable = {REVIEWER, USER}
        self.digest = SMALL.digest
        self.source = HOST
        self.fresh = 300
        inventory = Inventory(
            OWNER,
            (SMALL, LARGE),
            lambda: (Observation(self.source, self.digest, 400, self.fresh, True),),
        )
        self.policy = WorkspacePolicy(
            ROUTE,
            uuid4(),
            TEAM,
            inventory,
            self.users.__contains__,
            lambda: frozenset(self.team),
            self.reviewers,
        )
        self.skew = 0
        clock = ServiceClock(lambda: self.now + self.skew, lambda: self.now, 3)
        self.grantor = Admission(OWNER, path, self.policy, clock, 120)
        self.service().initialize()

    def reviewers(self, invocation: Invocation) -> Reviewers:
        policy = Policy(
            OWNER,
            invocation.offer.operation,
            individuals=frozenset(self.named),
            groups=(Group(TEAM, frozenset(self.team)),),
        )
        return Reviewers(policy, frozenset(self.reachable))

    def service(self) -> Scheduler:
        return self.grantor.scheduler(20)

    def request(self, index: int = 0) -> Ticket:
        offer = self.grantor.describe(CALLER)[index]
        ticket = Ticket(CALLER, uuid4())
        inv = Invocation(ticket, USER, offer, offer.bind({"seconds": 80}))
        assert self.grantor.request(inv)["state"] == "pending"
        return ticket

    def approve(self, ticket: Ticket) -> None:
        token = str(ticket.identifier)
        action = inspection(self.grantor.review(REVIEW, query("show", token)))
        reply = self.grantor.review(REVIEW, query("approve", token, action.fingerprint, 140))
        assert reply["group"] == str(TEAM)

    def offer(self) -> tuple[Ticket, UUID]:
        ticket = self.request()
        self.approve(ticket)
        svc = self.service()
        svc.reconcile()
        gen = svc.status(USER, ticket.identifier).generation
        assert gen
        return ticket, gen


@pytest.fixture
def site(tmp_path: Path) -> Site:
    return Site(tmp_path / "workspaces")


def test_request_substitution_and_scope(site: Site):
    owner = site.grantor
    assert owner.describe(Caller(ROUTE, OTHER)) == ()
    assert owner.describe(replace(CALLER, route=replace(ROUTE, generation=uuid4()))) == ()
    op = owner.describe(CALLER)[0]
    invocation = Invocation(Ticket(CALLER, uuid4()), USER, op, op.bind({"seconds": 60}))
    with pytest.raises(ValueError):
        op.bind({"seconds": SMALL.maximum + 1})
    with pytest.raises(ValueError):
        owner.request(replace(invocation, consumer=OTHER))
    owner.request(invocation)
    with pytest.raises(ValueError):
        owner.request(replace(invocation, terms=op.bind({"seconds": 61})))
    with pytest.raises(ValueError):
        owner.inspect(invocation.ticket.identifier, Respondent(USER))
    with pytest.raises(ValueError):
        owner.status(Ticket(Caller(ROUTE, OTHER), invocation.ticket.identifier))
    with pytest.raises(Refused):
        site.service().submit(USER, invocation.ticket.identifier)


def test_current_coverage_and_named_reviewer(site: Site):
    owner = site.grantor
    ticket = site.request()
    assert owner.recipients(ticket) == (REVIEWER,)
    site.reachable.remove(REVIEWER)
    assert owner.status(ticket)["state"] == "blocked"
    assert owner.recipients(ticket) == ()
    with pytest.raises(ValueError):
        owner.inspect(ticket.identifier, REVIEW)
    site.named.add(OTHER)
    assert owner.recipients(ticket) == ()
    site.reachable.add(OTHER)
    assert owner.recipients(ticket) == (OTHER,)
    reviewer = Respondent(OTHER)
    request = owner.inspect(ticket.identifier, reviewer)
    decision = owner.decide(
        ticket.identifier, reviewer, request.fingerprint, Outcome.APPROVED, 140
    )
    assert decision.group is None
    svc = site.service()
    svc.reconcile()
    assert svc.status(USER, ticket.identifier).state == State.OFFERED
    with pytest.raises(ValueError):
        owner.revoke(ticket, OTHER)
    owner.revoke(ticket, REVIEWER)
    assert owner.status(ticket)["state"] == "revoked"


def test_recover_approval_order_and_match_only_measured_capacity(site: Site):
    first, second, nested = site.request(), site.request(), site.request(1)
    for ticket in (nested, second, first):
        site.approve(ticket)
    svc = site.service()
    svc.reconcile()
    assert svc.status(USER, second.identifier).state == State.OFFERED
    assert svc.status(USER, first.identifier).state == State.QUEUED
    assert svc.status(USER, nested.identifier).state == State.QUEUED
    svc.cancel(USER, second.identifier)
    assert site.grantor.status(second)["state"] == "cancelled"
    svc.reconcile()
    assert svc.status(USER, first.identifier).state == State.OFFERED
    assert svc.status(USER, nested.identifier).state == State.QUEUED


def test_no_charge_for_queue_time_or_replay_after_lost_reply(site: Site):
    t = site.request()
    owner = site.grantor
    site.approve(t)
    with pytest.raises(Refused):
        owner.fulfill(t)
    site.now = 139
    svc = site.service()
    svc.reconcile()
    receipt = svc.status(USER, t.identifier)
    gen = receipt.generation
    assert gen and receipt.claim_before == 140
    with ThreadPoolExecutor(3) as workers:
        results = [
            workers.submit(svc.claim, USER, t.identifier, gen, client_key(gen)) for _ in range(3)
        ]
        attempts = [r.result() for r in results]
    order = attempts[0]
    assert attempts == [order] * 3 and order.deadline == 219
    assert owner.status(t)["state"] == "reconcile"
    site.now = 145
    assert svc.claim(USER, t.identifier, gen, client_key(gen)) == order
    svc.started(order, HOST_KEY)
    svc.started(order, HOST_KEY)
    assert owner.status(t)["deadline"] == 219
    assert owner.status(t)["state"] == "active"
    owner.revoke(t, REVIEWER)
    assert HOST.pending(HOST.exchange(svc, HOST.message("poll"))) == (State.RECLAIMING, order)
    svc.retired(order, uuid4(), archive=uuid4())
    with pytest.raises(Refused):
        svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.reconcile()
    assert svc.status(USER, t.identifier).state == State.RELEASED


def test_claim_failure_rolls_back_decision_and_reservation_together(site: Site):
    t, gen = site.offer()
    svc = site.service()

    def crash(tx: Ledger, grant: Permission, state: State) -> None:
        svc.record(tx, grant, state)
        raise ConnectionError

    with pytest.raises(ConnectionError):
        replace(svc, record=crash).claim(USER, t.identifier, gen, client_key(gen))
    with svc.write() as tx:
        receipt = Journal(tx.db).receipt(tx.get(t).request)
        assert receipt and receipt.consumed is None
    assert site.grantor.status(t)["state"] == "approved"
    assert svc.pending() == ()
    assert svc.claim(USER, t.identifier, gen, client_key(gen)).generation == gen


@pytest.mark.parametrize(
    "change", ["time", "profile", "team", "contact", "user", "stale", "revision", "route"]
)
def test_recheck_offer_before_claim(site: Site, change: str):
    t, gen = site.offer()
    policy = site.policy
    if change == "time":
        site.now = 140
    elif change == "profile":
        policy = replace(
            policy, inventory=replace(policy.inventory, systems=(qualify(HOST, memory_mib=4096),))
        )
    elif change == "contact":
        site.reachable.remove(REVIEWER)
    elif change == "team":
        site.team.remove(REVIEWER)
    elif change == "user":
        site.users.clear()
    elif change == "stale":
        site.fresh = site.now
    elif change == "revision":
        policy = replace(policy, revision=uuid4())
    else:
        policy = replace(policy, route=replace(ROUTE, generation=uuid4()))
    svc = replace(site.grantor, authority=policy).scheduler(20)
    with pytest.raises(Refused):
        svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.reconcile()
    assert svc.pending() == ()
    assert svc.status(USER, t.identifier).state in {State.QUEUED, State.REVOKED, State.EXPIRED}


def test_denial_and_ineligible_respondent_cannot_issue_a_lease(site: Site):
    t = site.request()
    owner = site.grantor
    request = owner.inspect(t.identifier, REVIEW)
    owner.decide(t.identifier, REVIEW, request.fingerprint, Outcome.DENIED, 140)
    assert owner.status(t)["state"] == "denied"
    svc = site.service()
    svc.reconcile()
    with pytest.raises(Refused):
        svc.status(USER, t.identifier)
    site.team.clear()
    assert owner.outstanding(REVIEW) == ()
    assert (
        owner.request(
            Invocation(
                Ticket(CALLER, uuid4()), USER, owner.describe(CALLER)[0], (("seconds", 20),)
            )
        )["state"]
        == "blocked"
    )


def test_withdrawal_between_poll_and_dispatch(site: Site):
    t, gen = site.offer()
    svc = site.service()
    item = svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.reconcile()
    site.grantor.revoke(t, REVIEWER)
    with pytest.raises(Refused):
        svc.dispatch(HOST.system)
    with pytest.raises(Refused):
        svc.started(item, HOST_KEY)
    svc.reconcile()
    assert svc.dispatch(HOST.system) == (State.RECLAIMING, item)


def test_expiry_even_when_no_poll_runs_and_host_cannot_acknowledge(site: Site):
    t, gen = site.offer()
    svc = site.service()
    item = svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.started(item, HOST_KEY)
    site.now = item.deadline
    assert site.grantor.status(t)["state"] == "expired"
    with pytest.raises(Refused):
        svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.reconcile()
    assert svc.dispatch(HOST.system) == (State.RECLAIMING, item)
    assert site.grantor.status(t)["state"] == "expired"


def lease_request(ticket: Ticket, action: str = "status") -> Message:
    return {
        "version": 1,
        "resource": ROUTE.resource,
        "command": "lease",
        "action": action,
        "identity": str(USER),
        "id": str(ticket.identifier),
    }


def test_lease_status_tracks_eligible_position_and_cancellation(site: Site):
    client = LeaseEndpoint(site.grantor, 20)
    first, second, independent, third = (
        site.request(),
        site.request(),
        site.request(1),
        site.request(),
    )
    assert client.lease(CALLER, lease_request(first))["state"] == "pending"
    for t in (first, second, independent, third):
        site.approve(t)
    site.service().reconcile()
    assert client.lease(CALLER, lease_request(independent))["position"] == 1
    assert client.lease(CALLER, lease_request(third))["position"] == 2
    with pytest.raises(Refused):
        client.lease(CALLER, lease_request(second, "release"))
    assert client.lease(CALLER, lease_request(second, "cancel"))["state"] == "cancelled"
    site.service().reconcile()
    assert client.lease(CALLER, lease_request(third))["position"] == 1
    site.now = 121
    assert client.lease(CALLER, lease_request(first))["state"] == "expired"


def test_no_other_identity_or_route_can_control_ticket(site: Site):
    ticket, gen = site.offer()
    endpoint = LeaseEndpoint(site.grantor, 20)
    req = lease_request(ticket, "claim") | {"offer": str(gen), "client_key": client_key(gen)}
    for data in (
        req | {"identity": str(OTHER)},
        req | {"version": True},
        req | {"resource": "another"},
        req | {"seconds": 12},
        req | {"action": "release"},
    ):
        with pytest.raises(ValueError):
            endpoint.lease(CALLER, data)
    with pytest.raises(ValueError):
        endpoint.lease(replace(CALLER, identity=OTHER), req | {"identity": str(OTHER)})
    with pytest.raises(ValueError):
        endpoint.lease(replace(CALLER, route=replace(ROUTE, generation=uuid4())), req)
    assert site.service().pending() == ()


@pytest.mark.parametrize("skew", [-35, 35])
def test_suspend_blocks_claim_or_reuse_until_reference_time_restored(site: Site, skew: int):
    t, gen = site.offer()
    svc = site.service()
    site.skew = skew
    with pytest.raises(ClockUnavailable):
        svc.claim(USER, t.identifier, gen, client_key(gen))
    site.skew = 0
    item = svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.started(item, HOST_KEY)
    site.now = item.deadline
    site.skew = skew
    with pytest.raises(ClockUnavailable):
        site.grantor.status(t)
    with pytest.raises(ClockUnavailable):
        HOST.exchange(svc, HOST.message("poll"))
    site.skew = 0
    assert site.grantor.status(t)["state"] == "expired"
    assert HOST.pending(HOST.exchange(svc, HOST.message("poll"))) == (State.RECLAIMING, item)


def test_clock_never_ignores_missing_or_malformed_reference():
    def lost() -> int:
        raise ConnectionError

    for clock in (
        ServiceClock(lambda: 10, lost, 2),
        ServiceClock(lambda: 10, lambda: False, 2),
        ServiceClock(lambda: -1, lambda: 0, 2),
    ):
        with pytest.raises(ClockUnavailable):
            clock()
    assert ServiceClock(lambda: 99, lambda: 100, 2)() == 100


@pytest.mark.parametrize("change", ["revoke", "expire", "other", "inventory", "eligibility"])
def test_new_ssh_configuration_requires_live_access(site: Site, change: str):
    t, gen = site.offer()
    svc = site.service()
    item = svc.claim(USER, t.identifier, gen, client_key(gen))
    svc.started(item, HOST_KEY)
    who = USER
    assert svc.connection(USER, t.identifier) == (item, HOST_KEY)
    if change == "revoke":
        site.grantor.revoke(t, REVIEWER)
    if change == "expire":
        site.now = item.deadline
    if change == "other":
        who = OTHER
    if change == "inventory":
        site.fresh = site.now
    if change == "eligibility":
        site.users.remove(USER)
    with pytest.raises(ValueError):
        svc.connection(who, t.identifier)


@pytest.mark.parametrize(
    "field,value",
    [
        ("outer_kvm", False),
        ("docker_rootless", False),
        ("podman_rootless", False),
        ("buildx_build", False),
        ("podman_build", False),
        ("nested_device", True),
        ("nested_io", True),
        ("nested_kvm", True),
        ("nested_kvm", 0),
        ("cpus", False),
        ("inodes", 0),
        ("project_gib", 0),
        ("project_inodes", True),
        ("image", "invalid"),
        ("version", True),
        ("unverified", True),
    ],
)
def test_qualification_refuses_unproven_capability(field: str, value: object):
    with pytest.raises(ValueError):
        qualify(HOST, **{field: value})


def test_profile_revision_binds_verified_image():
    before = SMALL.profile.offer(OWNER, TEAM)
    after = qualify(HOST, image="b" * 64).profile.offer(OWNER, TEAM)
    assert before.revision != after.revision


def test_large_guest_fits_discovery_description():
    measured = qualify(
        NESTED,
        True,
        cpus=64,
        memory_mib=262144,
        host_tasks=16384,
        home_gib=512,
        inodes=33554432,
        project_gib=4096,
        project_inodes=268435456,
    )
    measured.profile.offer(OWNER, TEAM)


def test_project_limits_bind_approval_revision():
    offer = SMALL.profile.offer(OWNER, TEAM)
    for changed in (qualify(HOST, project_gib=4), qualify(HOST, project_inodes=2048)):
        assert offer.revision != changed.profile.offer(OWNER, TEAM).revision


def test_measurement_cannot_move_between_allocations():
    with pytest.raises(ValueError):
        replace(SMALL, channel=replace(HOST, allocation=uuid4()))
    with pytest.raises(ValueError):
        replace(SMALL, digest=LARGE.digest)
    with pytest.raises(ValueError):
        replace(SMALL, report=LARGE.report)


def test_equivalent_systems_share_an_offer_but_never_an_allocation(site: Site):
    peer = Channel(OWNER, uuid4(), uuid4(), HOST.profile, destination(3))
    current = site.policy.inventory
    fleet = replace(current, systems=(SMALL, qualify(peer), LARGE))
    assert fleet.profiles == (SMALL.profile, LARGE.profile)
    for changed in (
        replace(peer, system=HOST.system),
        replace(peer, allocation=HOST.allocation),
        replace(peer, destination=HOST.destination),
        replace(peer, owner=uuid4()),
    ):
        with pytest.raises(ValueError):
            replace(current, systems=(SMALL, qualify(changed)))
    with pytest.raises(ValueError):
        replace(current, systems=(SMALL, qualify(peer, memory_mib=3072)))
    with pytest.raises(ValueError):
        replace(current, systems=(SMALL, qualify(NESTED)))


@pytest.mark.parametrize(
    "change", ["host", "allocation", "profile", "owner", "destination", "report"]
)
def test_changed_observation_cannot_fill_offer(site: Site, change: str):
    ticket, gen = site.offer()
    if change == "host":
        site.source = replace(HOST, system=uuid4())
    elif change == "allocation":
        site.source = replace(HOST, allocation=uuid4())
    elif change == "profile":
        site.source = replace(HOST, profile=NESTED.profile)
    elif change == "owner":
        site.source = replace(HOST, owner=uuid4())
    elif change == "destination":
        site.source = replace(HOST, destination=destination(3))
    else:
        site.digest = LARGE.digest
    svc = site.service()
    with pytest.raises(ValueError):
        svc.claim(USER, ticket.identifier, gen, client_key(gen))
    svc.reconcile()
    assert svc.status(USER, ticket.identifier).state == State.QUEUED
    site.source = HOST
    site.digest = SMALL.digest
    svc.reconcile()
    assert svc.status(USER, ticket.identifier).state == State.OFFERED
    assert svc.status(USER, ticket.identifier).generation != gen


def test_changed_running_report_stops_access_and_keeps_order_for_fencing(site: Site):
    ticket, gen = site.offer()
    svc = site.service()
    item = svc.claim(USER, ticket.identifier, gen, client_key(gen))
    svc.started(item, HOST_KEY)
    site.digest = LARGE.digest
    with pytest.raises(ValueError):
        svc.connection(USER, ticket.identifier)
    svc.reconcile()
    assert svc.dispatch(HOST.system) == (State.RECLAIMING, item)


def test_transfer_needs_two_workspace_decisions_and_separate_project_authority(site: Site):
    source, generation = site.offer()
    scheduler = site.service()
    old = scheduler.claim(USER, source.identifier, generation, client_key(generation))
    scheduler.started(old, HOST_KEY)
    site.users.add(OTHER)
    caller = Caller(ROUTE, OTHER)
    target = Ticket(caller, uuid4())
    offer = site.grantor.describe(caller)[0]
    request = Invocation(target, OTHER, offer, offer.bind({"seconds": 80}))
    assert site.grantor.request(request)["state"] == "pending"
    approved = Transfer(uuid4(), generation, target.identifier, "a" * 64)

    def allow(tx: Ledger, plan: Transfer, before: Permission, after: Permission) -> bool:
        return plan == approved and before == old.permission and after.consumer == OTHER

    site.grantor = replace(site.grantor, authority=replace(site.policy, allow_transfer=allow))
    with pytest.raises(Refused):
        site.service().transfer(approved)
    site.approve(target)
    site.service().reconcile()
    with pytest.raises(Refused):
        scheduler.transfer(approved)
    site.service().transfer(approved)
    assert site.grantor.status(source)["state"] == "revoked"
    assert site.grantor.status(target)["state"] == "approved"
    site.service().preserved(approved, uuid4(), lambda plan, reference: plan == approved)
    site.service().retired(old, uuid4(), archive=uuid4())
    site.service().reconcile()
    current = site.service().status(OTHER, target.identifier).generation
    assert current and current != generation
    fresh = site.service().claim(OTHER, target.identifier, current, client_key(current))
    assert fresh.project and fresh.project.inventory == approved.inventory
    site.service().started(fresh, client_key(uuid4()))
    assert site.grantor.status(target)["state"] == "active"
    assert site.grantor.status(source)["state"] == "revoked"
