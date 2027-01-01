from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_config.statements import canonical, unpack

from domain_development_workspaces.channel import Channel, decode, encode
from domain_development_workspaces.scheduler import (
    Assignment,
    Capacity,
    Permission,
    Refused,
    Scheduler,
    State,
)
from domain_development_workspaces.slot import Slot
from workspace_contracts.workspace_archives import proof
from workspace_contracts.workspace_keys import HOST_KEY, client, destination


class Site:
    def __init__(self, root: Path):
        self.now = 100
        self.links = [
            Channel(UUID(int=3), UUID(int=i), uuid4(), UUID(int=4), destination(i)) for i in (1, 2)
        ]
        self.grants: dict[UUID, Permission] = {}
        self.service = Scheduler(
            root / "jobs",
            UUID(int=3),
            self.clock,
            15,
            lambda tx, request: self.grants.get(request),
            lambda tx, permission, state: None,
            lambda: tuple(
                Capacity(c.system, c.allocation, c.profile, 500, 200, True, c.destination)
                for c in self.links
            ),
        )
        self.service.initialize()
        self.slots = [
            Slot(root / str(i), link, 500, 120, self.clock) for i, link in enumerate(self.links)
        ]
        for slot in self.slots:
            slot.initialize()

    def clock(self) -> int:
        return self.now

    def submit(self) -> Permission:
        grant = Permission(uuid4(), uuid4(), uuid4(), UUID(int=4), 60, 300)
        self.grants[grant.request] = grant
        self.service.submit(grant.consumer, grant.request)
        return grant

    def claim(self, grant: Permission) -> Assignment:
        self.service.reconcile()
        token = self.service.status(grant.consumer, grant.request).generation
        assert token
        return self.service.claim(grant.consumer, grant.request, token, client(token))

    def poll(self, index: int = 0) -> tuple[State, Assignment] | None:
        channel = self.links[index]
        return channel.pending(channel.exchange(self.service, channel.message("poll")))


@pytest.fixture
def site(tmp_path: Path) -> Site:
    return Site(tmp_path)


def test_lost_start_and_retirement_replies_do_not_duplicate_effects(site: Site):
    first = site.claim(site.submit())
    second = site.claim(site.submit())
    waiting = site.submit()
    link = site.links[0]
    assert site.poll() == (State.PROVISIONING, first)
    assert site.poll(1) == (State.PROVISIONING, second)
    slot = site.slots[0]
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert sorted(pool.map(slot.reserve, [first] * 4)) == [False, False, False, True]
    slot = replace(slot)
    assert not slot.reserve(first)
    run = uuid4()
    ack = slot.running(first, run, HOST_KEY)
    assert site.poll() == (State.PROVISIONING, first)
    assert slot.running(first, run, HOST_KEY) == ack
    with pytest.raises(Refused):
        slot.running(first, uuid4(), HOST_KEY)
    for _ in range(2):
        assert link.exchange(site.service, ack) == link.message("accepted", first)
    assert site.poll() is None
    site.service.cancel(first.permission.consumer, first.permission.request)
    assert site.poll() == (State.RECLAIMING, first)
    held = slot.withdraw(first)
    assert held.invocation == run
    with pytest.raises(Refused):
        slot.retire(held, lambda _: False)
    assert slot.current() == held
    assert site.service.status(waiting.consumer, waiting.request).state == State.QUEUED
    slot.preserve(held, proof(first.generation), lambda r, evidence: r == held)
    reply = slot.retire(held, lambda r: r.invocation == run)
    assert slot.current() is None and site.poll() == (State.RECLAIMING, first)
    assert slot.retire(held, lambda _: False) == reply
    for _ in range(2):
        assert link.exchange(site.service, reply) == link.message("accepted", first)
    fresh = site.claim(waiting)
    assert fresh.system == first.system and slot.reserve(fresh)
    with pytest.raises(Refused):
        slot.reserve(first)
    assert link.exchange(site.service, reply) == link.message("accepted", first)
    assert site.poll() == (State.PROVISIONING, fresh)


def test_wrong_peer_cannot_view_acknowledge_or_release_another_system(site: Site):
    a = site.claim(site.submit())
    first, second = site.links
    assert site.poll(1) is None
    assert decode(encode(a)) == a
    for packet in (
        first.message("poll"),
        first.message("started", a, host_key=HOST_KEY),
        first.message("retired", a, uuid4()),
    ):
        with pytest.raises(Refused):
            second.exchange(site.service, packet)
    with pytest.raises(Refused):
        second.pending(first.message("provisioning", a))
    with pytest.raises(Refused):
        site.slots[1].reserve(a)
    with pytest.raises(Refused):
        replace(first, owner=uuid4()).exchange(site.service, first.message("poll"))


def test_late_start_after_early_fencing_is_refused(site: Site):
    assignment = site.claim(site.submit())
    slot = site.slots[0]
    held = slot.withdraw(assignment)
    assert held.invocation is None
    with pytest.raises(Refused):
        slot.reserve(assignment)
    with pytest.raises(Refused):
        slot.running(assignment, uuid4(), HOST_KEY)
    slot.retire(held, lambda _: True, unprovisioned=lambda r: r.invocation is None)
    with pytest.raises(Refused):
        slot.reserve(assignment)
    with pytest.raises(Refused):
        slot.reserve(replace(assignment, generation=uuid4()))


def test_local_deadline_while_controller_unavailable(site: Site):
    a = site.claim(site.submit())
    slot = site.slots[0]
    assert slot.reserve(a)
    site.now = a.deadline
    with pytest.raises(Refused):
        slot.running(a, uuid4(), HOST_KEY)
    current = slot.current()
    assert current is not None and current.state == State.RECLAIMING
    site.now -= 1
    with pytest.raises(Refused):
        slot.current()
    site.now += 1
    assert site.poll() == (State.RECLAIMING, a)


def test_host_bounds_replacement_and_missing_local_state(site: Site):
    a = site.claim(site.submit())
    slot = site.slots[0]
    oversized = replace(a, permission=replace(a.permission, seconds=121))
    for changed in (oversized, replace(a, deadline=161), replace(a, allocation=uuid4())):
        with pytest.raises(Refused):
            slot.reserve(changed)
    assert slot.reserve(a)
    for changed in (
        replace(a, deadline=159),
        replace(a, generation=uuid4(), permission=replace(a.permission, request=uuid4())),
    ):
        with pytest.raises(Refused):
            slot.reserve(changed)
    with pytest.raises(Refused):
        replace(slot, maximum=121).current()
    with pytest.raises(FileNotFoundError):
        replace(slot, path=slot.path.with_name("lost")).current()


def test_revocation_precedes_ack_and_unverified_retirement(site: Site):
    item = site.claim(site.submit())
    link = site.links[0]
    del site.grants[item.permission.request]
    with pytest.raises(Refused):
        link.exchange(site.service, link.message("started", item, host_key=HOST_KEY))
    with pytest.raises(Refused):
        link.exchange(site.service, link.message("retired", item, uuid4()))
    assert site.poll() == (State.RECLAIMING, item)


@pytest.mark.parametrize(
    "key", ["command", "key", "profile", "system", "allocation", "version", "secret"]
)
def test_channel_refuses_unrecognized_or_rebound_fields(site: Site, key: str):
    link = site.links[0]
    packet = unpack(link.message("poll"))
    packet[key] = "other"
    with pytest.raises(ValueError):
        link.exchange(site.service, canonical(packet))
    job = site.claim(site.submit())
    fields = unpack(encode(job))
    fields[key] = True
    with pytest.raises(ValueError):
        decode(canonical(fields))


def test_public_keys_bound_to_one_order_and_one_host_invocation(site: Site):
    svc = site.service
    first, second = site.submit(), site.submit()
    order = site.claim(first)
    token = svc.status(second.consumer, second.request).generation
    assert token
    with pytest.raises(Refused):
        svc.claim(first.consumer, first.request, order.generation, client(uuid4()))
    with pytest.raises(Refused):
        svc.claim(second.consumer, second.request, token, order.client_key)
    with pytest.raises(Refused):
        svc.started(order, order.client_key)
    slot, link = site.slots[0], site.links[0]
    assert slot.reserve(order)
    run = uuid4()
    message = slot.running(order, run, HOST_KEY)
    with pytest.raises(Refused):
        slot.running(order, run, client(uuid4()))
    link.exchange(svc, message)
    with pytest.raises(Refused):
        link.exchange(svc, link.message("started", order, host_key=client(uuid4())))
    with pytest.raises(Refused):
        svc.claim(second.consumer, second.request, token, HOST_KEY)
    assert svc.connection(first.consumer, first.request) == (order, HOST_KEY)


def test_ssh_requires_matching_capacity_and_enrolled_host(site: Site):
    grant = site.submit()
    order = site.claim(grant)
    link = site.links[0]
    svc = site.service
    changed = destination(9)
    with pytest.raises(Refused):
        replace(link, destination=changed).pending(link.message("provisioning", order))
    with pytest.raises(Refused):
        link.message("started", replace(order, destination=changed), host_key=HOST_KEY)
    svc.started(order, HOST_KEY)
    site.links[0] = replace(link, destination=changed)
    with pytest.raises(Refused):
        svc.connection(grant.consumer, grant.request)
    svc.reconcile()
    assert svc.pending() == ((State.RECLAIMING, order),)


def test_reject_ambiguous_ssh_destinations(site: Site):
    site.links[1] = replace(site.links[1], destination=site.links[0].destination)
    with pytest.raises(Refused):
        site.service.reconcile()


@pytest.mark.parametrize(
    "address",
    ["0.0.0.0", "::", "224.1.2.3", "localhost", "::1%x", "192.0.2.1\nHost other", "-p22"],
)
def test_assignment_requires_numeric_unicast(site: Site, address: str):
    assignment = unpack(encode(site.claim(site.submit())))
    with pytest.raises(ValueError):
        decode(canonical(assignment | {"address": address}))


@pytest.mark.parametrize("port", [False, 0, 65536, "22"])
def test_assignment_requires_numeric_port(site: Site, port: object):
    assignment = unpack(encode(site.claim(site.submit())))
    with pytest.raises(ValueError):
        decode(canonical(assignment | {"port": port}))
