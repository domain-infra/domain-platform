"""Delegated withdrawal, fresh reacquisition, terminal retirement and name reuse."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_delegation.schema import Message

from domain_system import (
    account_changes,
    account_service,
    admission,
    claims,
    human_changes,
    online,
)
from domain_system.account_registry import save
from domain_system.accounts import Delegation, Directory, Group
from domain_system.contacts import Refused
from system_contracts.human import AUTH, claim, confirm, issue, order, plan
from system_contracts.synthetic import key


def delegate(owner: online.Owner, *, manage: bool = True, repair: bool = True) -> online.Owner:
    grant = replace(
        owner.policy.invitations[AUTH], manage_lifecycle=manage, repair_credentials=repair
    )
    return replace(owner, policy=replace(owner.policy, invitations={AUTH: grant}))


def query(owner: online.Owner) -> Message:
    return {
        "version": 1,
        "action": "credentials",
        "authority": str(AUTH),
        "subject": owner.publication().requested.users[-1].identity,
    }


def request(owner: online.Owner, action: str) -> Message:
    status = query(owner)
    item = plan(owner, status, admin=True)
    msg = status | {
        "action": action,
        "request": str(uuid4()),
        "revision": item.invitation.revision,
    }
    if action in ("reactivate", "repair"):
        msg.update(setup_key=key(), login_key=key())
    return msg


def publish(owner: online.Owner, msg: Message) -> account_changes.Change:
    checked = plan(owner, msg, admin=True)
    job = human_changes.commit(owner, checked)
    assert job.previous_grant
    claims.withdraw(job.current.name, job.current.identity, job.previous_grant)
    assert account_changes.pending(owner.registry) == [job]
    account_changes.finish(owner.registry, job)
    assert plan(owner, msg, admin=True).retry
    return job


def group(owner: online.Owner, *, responsible: bool = False) -> None:
    before = owner.publication().requested
    actor, user = before.users
    team = Group(
        str(uuid4()),
        "reviewers",
        1802,
        "active",
        (actor.identity, user.identity),
        Delegation(str(uuid4()), (user if responsible else actor).identity, 5),
    )
    with owner.registry.book.write() as (db, _):
        save(db, before, replace(before, groups=(team, *before.groups)))


def test_withdrawal_revokes_membership_and_requires_new_proof(enrolled: online.Owner):
    owner = delegate(enrolled)
    group(owner)
    view = owner.publication()
    ((subject, original),) = view.humans.items()
    old = view.requested.users[-1]
    msg = request(owner, "suspend")
    stopped = publish(owner, msg)
    offline = owner.publication()
    assert offline.requested.users[-1] == replace(old, state="suspended")
    assert not offline.humans and not offline.offers() and subject not in owner.setup(offline)
    assert not claims.keys(view.offers(), "guest")
    assert offline.requested.groups[0].members == (owner.seed.users[0].identity,)
    grant = offline.requested.groups[0].administration
    assert grant and grant.revision == 6
    for action in ("repair", "suspend"):
        with pytest.raises(Refused):
            plan(owner, request(owner, action), admin=True)
    activate = request(owner, "reactivate")
    for reduced in [delegate(owner, repair=False), delegate(owner, manage=False)]:
        with pytest.raises(Refused):
            plan(reduced, activate, admin=True)
    with pytest.raises(Refused):
        publish(owner, activate | {"setup_key": original.order.keys.login})
    assert owner.publication() == offline
    updated = publish(owner, activate)
    assert updated.revision > stopped.revision and updated.current == old
    with pytest.raises(Refused):
        plan(owner, msg, admin=True)
    current = owner.publication()
    assert current.humans[subject].grant != original.grant
    assert subject not in owner.contact_plan()
    claim(owner, subject)
    assert old not in owner.publication().admitted.active_users()
    assert not owner.registry.book.routes(original.setup().scope)
    confirm(owner, subject)
    assert old in owner.publication().admitted.active_users()
    assert owner.publication().admitted.groups[0] == offline.requested.groups[0]


def test_retirement_reserves_uid_and_history_under_a_reused_login(issuer: online.Owner):
    owner = delegate(issuer)
    confirm(owner, UUID(owner.seed.users[0].identity))
    invitation = order()
    user = issue(owner, invitation)
    stopped = publish(owner, request(owner, "suspend"))
    msg = request(owner, "retire")
    job = human_changes.commit(owner, plan(owner, msg, admin=True))
    assert job.current.state == "retired" and job.revision > stopped.revision
    with pytest.raises(Refused):
        issue(owner, order())
    account_changes.finish(owner.registry, job)
    assert plan(owner, msg, admin=True).retry
    for action in ("reactivate", "suspend", "retire", "repair"):
        with pytest.raises(Refused):
            plan(owner, request(owner, action), admin=True)
    with pytest.raises(ValueError):
        issue(owner, invitation)
    with pytest.raises(Refused):
        issue(owner, order() | {"login_key": invitation["setup_key"]})
    new = issue(owner, order())
    assert new.name == user.name and new.uid != user.uid and new.home != user.home
    state = owner.publication()
    assert set(state.humans) == {UUID(new.identity)}
    assert new not in state.admitted.active_users()
    assert plan(owner, msg, admin=True).retry


def test_no_direct_duties_or_actor_override(enrolled: online.Owner):
    owner = delegate(enrolled)
    msg = request(owner, "suspend")
    for other in (enrolled, delegate(owner, manage=False)):
        with pytest.raises(Refused):
            plan(other, msg, admin=True)
    with pytest.raises(Refused):
        plan(owner, msg)
    group(owner, responsible=True)
    with pytest.raises(Refused):
        plan(owner, msg, admin=True)
    assert not account_changes.pending(owner.registry)


@pytest.mark.parametrize("action", ["suspend", "reactivate", "retire"])
def test_lifecycle_requires_exact_current_order(enrolled: online.Owner, action: str):
    owner = delegate(enrolled)
    if action != "suspend":
        publish(owner, request(owner, "suspend"))
    msg = request(owner, action)
    for wrong in (
        {"actor": str(uuid4())},
        {"authority": str(uuid4())},
        {"revision": False},
        {"revision": 1000},
        {"keys": None},
    ):
        with pytest.raises(ValueError):
            plan(owner, msg | wrong, admin=True)
    job = publish(owner, msg)
    with pytest.raises(Refused):
        plan(delegate(owner, manage=False), msg, admin=True)
    assert (
        plan(owner, query(owner), admin=True).status(pending=False)["state"] == job.current.state
    )


def test_only_one_reactivation_or_retirement_can_win(enrolled: online.Owner):
    owner = delegate(enrolled)
    publish(owner, request(owner, "suspend"))
    items = [plan(owner, request(owner, a), admin=True) for a in ("reactivate", "retire")]

    def attempt(item: human_changes.Plan) -> bool:
        try:
            human_changes.commit(owner, item)
        except Refused:
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(attempt, items)) == 1
    assert len(account_changes.pending(owner.registry)) == 1


def test_pending_status_and_recovery_do_not_repeat_the_transition(enrolled: online.Owner):
    def effective(directory: Directory) -> Directory:
        return directory

    owner = delegate(enrolled, repair=False)
    msg = request(owner, "suspend")
    with (
        patch.object(account_service, "locked"),
        patch.object(online, "running", return_value=owner),
        patch.object(admission, "effective", side_effect=effective),
        patch.object(account_service, "fence") as fence,
    ):
        ack, job = account_service.decide(1500, msg)
        assert job and ack["status"] == "pending"
        assert account_service.decide(1500, msg) == (ack, job)
        assert account_service.decide(1500, query(owner))[0]["status"] == "pending"
        account_changes.finish(owner.registry, job)
        assert account_service.decide(1500, msg) == (ack | {"status": "applied"}, None)
        assert account_service.decide(1500, query(owner))[0]["status"] == "applied"
        fence.assert_called_once_with(job)
