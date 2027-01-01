from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from domain_config.statements import canonical, unpack
from domain_delegation.ledger import Ledger

from domain_development_workspaces.channel import decode, encode
from domain_development_workspaces.project import Project, Transfer
from domain_development_workspaces.scheduler import Permission, Refused, State
from workspace_contracts.test_development_channel import Site
from workspace_contracts.workspace_archives import proof
from workspace_contracts.workspace_keys import HOST_KEY, client


class Trial:
    def __init__(self, root: Path):
        self.site = site = Site(root)
        self.source = source = site.claim(site.submit())
        slot = site.slots[0]
        assert slot.reserve(source)
        site.links[0].exchange(site.service, slot.running(source, uuid4(), HOST_KEY))
        self.recipient = site.submit()
        self.plan = Transfer(uuid4(), source.generation, self.recipient.request, "ab" * 32)
        self.custody = uuid4()
        self.allowed = True
        site.service = replace(site.service, allow_transfer=self.authorize)

    def authorize(self, tx: Ledger, plan: Transfer, old: Permission, new: Permission) -> bool:
        return (
            self.allowed
            and plan == self.plan
            and old == self.source.permission
            and new == self.recipient
        )

    def state(self, p: Permission) -> State:
        return self.site.service.status(p.consumer, p.request).state

    def checkpoint(self) -> None:
        self.site.service.preserved(
            self.plan, self.custody, lambda p, c: p == self.plan and c == self.custody
        )

    def retire(self) -> bytes:
        site = self.site
        held = site.slots[0].withdraw(self.source)
        self.checkpoint()
        site.slots[0].preserve(held, proof(self.source.generation), lambda r, e: r == held)
        reply = site.slots[0].retire(held, lambda r: r == held)
        site.links[0].exchange(site.service, reply)
        return reply


@pytest.fixture
def trial(tmp_path: Path) -> Trial:
    return Trial(tmp_path)


def test_interrupted_cross_host_transfer(trial: Trial):
    site, source, dest = trial.site, trial.source, trial.recipient
    svc = site.service
    svc.reconcile()
    old_offer = svc.status(dest.consumer, dest.request).generation
    assert old_offer
    svc.transfer(trial.plan)
    site.service = svc = replace(svc)
    svc.transfer(trial.plan)
    assert trial.state(source.permission) == State.RECLAIMING
    assert svc.preservation(source) == (trial.plan, None)
    with pytest.raises(Refused):
        svc.connection(source.permission.consumer, source.permission.request)
    with pytest.raises(Refused):
        svc.claim(dest.consumer, dest.request, old_offer, client(old_offer))
    assert site.poll(1) is None and trial.state(dest) == State.QUEUED
    assert site.poll() == (State.RECLAIMING, source)
    held = site.slots[0].withdraw(source)
    with pytest.raises(Refused):
        svc.retired(source, uuid4(), archive=uuid4())
    with pytest.raises(Refused):
        svc.preserved(trial.plan, trial.custody, lambda p, c: False)
    assert svc.preservation(source) == (trial.plan, None)
    trial.checkpoint()
    site.service = svc = replace(svc)
    assert svc.preservation(source) == (trial.plan, trial.custody)
    svc.preserved(trial.plan, trial.custody, lambda p, c: False)
    with pytest.raises(Refused):
        svc.preserved(trial.plan, uuid4(), lambda p, c: True)
    assert site.poll(1) is None and trial.state(dest) == State.QUEUED
    site.slots[0].preserve(held, proof(source.generation), lambda r, e: r == held)
    reply = site.slots[0].retire(held, lambda r: r == held)
    assert site.poll(1) is None and trial.state(dest) == State.QUEUED
    site.links[0].exchange(svc, reply)
    # Source allocation leaves the inventory. The destination must use a new host.
    inventory = svc.inventory()
    site.service = svc = replace(svc, inventory=lambda: inventory[1:])
    fresh = site.claim(dest)
    assert fresh.system != source.system and fresh.generation not in (old_offer, source.generation)
    assert fresh.client_key != source.client_key and fresh.project == Project(
        trial.plan.approval, source.generation, trial.custody, trial.plan.inventory
    )
    assert site.poll(1) == (State.PROVISIONING, fresh)
    assert decode(encode(fresh)) == fresh
    slot = site.slots[1]
    assert slot.reserve(fresh)
    assert not replace(slot).reserve(fresh)
    invocation = uuid4()
    host = client(invocation)
    with pytest.raises(Refused):
        slot.running(fresh, invocation, host)
    with pytest.raises(Refused):
        slot.running(fresh, invocation, host, installed=lambda a, i: False)
    with pytest.raises(Refused):
        slot.running(replace(fresh, project=None), invocation, host)
    with pytest.raises(Refused):
        svc.started(replace(fresh, project=None), host)
    with pytest.raises(Refused):
        svc.connection(dest.consumer, dest.request)
    ack = slot.running(
        fresh, invocation, host, installed=lambda a, i: a == fresh and i == invocation
    )
    assert replace(slot).running(fresh, invocation, host) == ack
    for _ in range(2):
        site.links[1].exchange(replace(svc), ack)
        site.links[0].exchange(replace(svc), reply)
        svc.transfer(trial.plan)
    assert svc.connection(dest.consumer, dest.request) == (fresh, host)
    for who in (source.permission.consumer, dest.consumer):
        with pytest.raises(Refused):
            replace(svc).connection(who, source.permission.request)
    with pytest.raises(Refused):
        replace(svc).connection(source.permission.consumer, dest.request)
    assert trial.state(source.permission) == State.RELEASED
    assert svc.preservation(source) == (trial.plan, trial.custody)


def test_transfer_requires_scoped_authority_and_current_permissions(trial: Trial):
    svc, plan = trial.site.service, trial.plan
    with pytest.raises(Refused):
        replace(svc, allow_transfer=None).transfer(plan)
    for change in (
        replace(plan, approval=uuid4()),
        replace(plan, source=uuid4()),
        replace(plan, recipient=uuid4()),
        replace(plan, inventory="fe" * 32),
    ):
        with pytest.raises(Refused):
            svc.transfer(change)
    for grant in (trial.recipient, trial.source.permission):
        del trial.site.grants[grant.request]
        with pytest.raises(Refused):
            svc.transfer(plan)
        trial.site.grants[grant.request] = grant
    assert trial.state(trial.source.permission) == State.ACTIVE
    trial.site.now = trial.source.deadline
    with pytest.raises(Refused):
        svc.transfer(plan)


def test_lost_decision_does_not_unfence_source_or_reassign_work(trial: Trial):
    site = trial.site
    svc = site.service
    svc.transfer(trial.plan)
    trial.allowed = False
    svc.reconcile()
    assert trial.state(trial.recipient) == State.REVOKED
    assert trial.state(trial.source.permission) == State.RECLAIMING
    trial.retire()
    assert svc.preservation(trial.source) == (trial.plan, trial.custody)
    assert site.claim(site.submit()).project is None
    trial.allowed = True
    svc.transfer(trial.plan)
    assert trial.state(trial.recipient) == State.REVOKED


def test_revalidate_before_dispatch_and_activation(trial: Trial):
    site = trial.site
    svc = site.service
    svc.transfer(trial.plan)
    trial.retire()
    fresh = site.claim(trial.recipient)
    trial.allowed = False
    with pytest.raises(Refused):
        svc.dispatch(fresh.system)
    with pytest.raises(Refused):
        svc.started(fresh, client(uuid4()))
    svc.reconcile()
    assert svc.dispatch(fresh.system) == (State.RECLAIMING, fresh)
    assert svc.preservation(fresh) is None


def test_competing_handoffs_and_unchanged_retry(trial: Trial):
    site = trial.site
    competitor = replace(trial.plan, recipient=site.submit().request, approval=uuid4())

    def allow(tx: Ledger, p: Transfer, a: Permission, b: Permission) -> bool:
        return True

    svc = replace(site.service, allow_transfer=allow)

    def transfer(plan: Transfer) -> Transfer | None:
        try:
            svc.transfer(plan)
        except Refused:
            return None
        return plan

    with ThreadPoolExecutor(max_workers=4) as pool:
        answers = list(pool.map(transfer, [trial.plan, competitor] * 2))
    result = svc.preservation(trial.source)
    assert result is not None and answers.count(result[0]) == answers.count(None) == 2
    with pytest.raises(Refused):
        svc.transfer(replace(result[0], inventory="aa" * 32))


def test_malformed_project_wire(trial: Trial):
    with pytest.raises(ValueError):
        replace(trial.plan, inventory="abc")
    for bad in (True, {}, {"custody": "x"}, ["bad"]):
        with pytest.raises((KeyError, ValueError)):
            decode(canonical(unpack(encode(trial.source)) | {"project": bad}))


def test_failed_preservation_and_cancelled_recipient_keep_custody(trial: Trial):
    site = trial.site
    svc = site.service
    svc.transfer(trial.plan)
    svc.cancel(trial.recipient.consumer, trial.recipient.request)
    with pytest.raises(Refused):
        svc.preserved(replace(trial.plan, inventory="ac" * 32), trial.custody, lambda p, c: True)
    assert svc.preservation(trial.source) == (trial.plan, None)
    trial.retire()
    assert svc.preservation(trial.source) == (trial.plan, trial.custody)
    assert trial.state(trial.recipient) == State.CANCELLED
    svc.transfer(trial.plan)
    assert site.claim(site.submit()).project is None


def test_transfer_cannot_recall_an_already_claimed_generation(trial: Trial):
    dest = trial.site.claim(trial.recipient)
    assert dest.project is None
    with pytest.raises(Refused):
        trial.site.service.transfer(trial.plan)
    assert trial.state(trial.source.permission) == State.ACTIVE


def test_withdrawal_failure_rolls_back_both_jobs(trial: Trial):
    def stop(tx: Ledger, permission: Permission, state: State):
        raise OSError

    with pytest.raises(OSError):
        replace(trial.site.service, record=stop).transfer(trial.plan)
    assert trial.state(trial.source.permission) == State.ACTIVE
    assert trial.site.claim(trial.recipient).project is None
