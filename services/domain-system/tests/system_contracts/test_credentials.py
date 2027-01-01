"""Online key replacement, immutable human grants and delegated repair."""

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
    contact_ssh,
    coverage,
    enrollment,
    human_changes,
    online,
)
from domain_system.accounts import CLAIM_LOGIN
from domain_system.contacts import Refused
from system_contracts.human import AUTH, claim, confirm, issue, order, plan
from system_contracts.synthetic import key


def change(owner: online.Owner, *, repair: bool = False) -> Message:
    guest = owner.publication().requested.users[-1]
    item = owner.publication().humans[UUID(guest.identity)]
    msg: Message = {
        "action": "repair" if repair else "rotate",
        "version": 1,
        "request": str(uuid4()),
        "revision": item.revision,
        "setup_key": key(),
        "login_key": key(),
    }
    if repair:
        msg.update(subject=guest.identity, authority=str(AUTH))
    return msg


def allow(owner: online.Owner) -> online.Owner:
    grant = replace(owner.policy.invitations[AUTH], repair_credentials=True)
    return replace(owner, policy=replace(owner.policy, invitations={AUTH: grant}))


def test_rotation_has_one_immutable_credential_and_preserves_contact(enrolled: online.Owner):
    view = enrolled.publication()
    ((subject, item),) = view.humans.items()
    routes = enrolled.registry.book.routes(item.setup().scope)
    msg = change(enrolled)
    before = claims.published()
    assert (
        plan(enrolled, {"action": "credentials", "version": 1}).status(pending=False)["revision"]
        == 0
    )
    job = human_changes.commit(enrolled, plan(enrolled, msg))
    assert account_changes.pending(enrolled.registry) == [job]
    claims.withdraw(job.current.name, job.current.identity, str(item.grant))
    assert claims.keys(before, CLAIM_LOGIN) == claims.keys(before, "guest") == []
    with pytest.raises(ValueError):
        claims.request(before, str(item.grant), claims.PREFIX + " status")
    changed = enrolled.publication()
    replacement = changed.humans[subject]
    assert replacement.grant != item.grant and replacement.revision == job.revision
    assert replacement.setup().generation != item.setup().generation
    assert changed.requested == view.requested
    assert job.current not in changed.admitted.active_users()
    assert subject not in enrolled.contact_plan()
    assert enrolled.registry.book.routes(replacement.setup().scope) == routes
    with (
        patch.object(enrollment, "logged_in", return_value=False),
        patch.object(enrollment, "busy", return_value=False),
        patch.object(enrollment, "account_present", return_value=False),
        patch.object(account_service, "ensure_home"),
        patch.object(
            admission,
            "pending",
            return_value=enrolled.registry.book.path.parent / "marker",
        ),
        patch.object(contact_ssh, "publish", side_effect=[OSError, None]),
    ):
        with pytest.raises(OSError):
            account_service.project(enrolled, job)
        assert account_changes.pending(enrolled.registry) == [job]
        claim(enrolled, subject)
        account_service.project(enrolled, job)
    assert not account_changes.pending(enrolled.registry)
    with pytest.raises(Refused):
        issue(enrolled, order("another") | {"request": msg["request"]})
    assert enrolled.publication().admitted == view.admitted
    assert plan(enrolled, msg).retry
    assert (
        plan(enrolled, {"action": "credentials", "version": 1}).status(pending=False)["revision"]
        == job.revision
    )
    with pytest.raises(Refused):
        plan(enrolled, msg | {"login_key": key()})
    with pytest.raises(Refused):
        plan(enrolled, msg | {"request": str(uuid4())})
    with pytest.raises(Refused):
        human_changes.commit(
            enrolled, plan(enrolled, change(enrolled) | {"setup_key": item.order.keys.login})
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("revision", True),
        ("revision", 1),
        ("actor", str(uuid4())),
        ("subject", str(uuid4())),
        ("authority", str(uuid4())),
        ("setup_key", "invalid"),
        ("login_key", "invalid"),
    ],
)
def test_bad_rotation_is_atomic(enrolled: online.Owner, field: str, value: object):
    before = enrolled.publication()
    with pytest.raises(ValueError):
        plan(enrolled, change(enrolled) | {field: value})
    assert enrolled.publication() == before


def test_concurrent_requests_bind_one_revision(enrolled: online.Owner):
    def publish(proposal: human_changes.Plan) -> bool:
        try:
            human_changes.commit(enrolled, proposal)
        except Refused:
            return False
        return True

    proposals = [plan(enrolled, change(enrolled)) for _ in range(2)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(publish, proposals)) == 1
    assert len(account_changes.pending(enrolled.registry)) == 1


def test_only_current_independent_authority_can_repair(enrolled: online.Owner):
    msg = change(enrolled, repair=True)
    with pytest.raises(Refused):
        plan(enrolled, msg, admin=True)
    authorized = allow(enrolled)
    with pytest.raises(Refused):
        plan(authorized, msg)
    with pytest.raises(Refused):
        plan(authorized, msg | {"authority": str(uuid4())}, admin=True)
    subject = UUID(str(msg["subject"]))
    target = authorized.publication().humans[subject]
    job = human_changes.commit(authorized, plan(authorized, msg, admin=True))
    assert not authorized.registry.book.routes(target.setup().scope)
    assert plan(authorized, msg, admin=True).retry
    assert job.current not in authorized.publication().admitted.active_users()
    account_changes.finish(authorized.registry, job)
    claims.withdraw(job.current.name, job.current.identity, str(target.grant))
    claim(authorized, subject)
    assert job.current not in authorized.publication().admitted.active_users()
    confirm(authorized, subject)
    assert job.current in authorized.publication().admitted.active_users()


def test_restored_invitation_needs_new_authorized_repair(enrolled: online.Owner):
    owner = allow(enrolled)
    msg = change(owner, repair=True)
    job = human_changes.commit(owner, plan(owner, msg, admin=True))
    account_changes.finish(owner.registry, job)
    owner.registry.book.fence_restored()
    later = replace(owner.registry.book, now=lambda: 101)
    owner = replace(owner, registry=replace(owner.registry, book=later))
    confirm(owner, UUID(owner.seed.users[0].identity), repair=True)
    subject = UUID(str(msg["subject"]))
    assert subject not in owner.setup(owner.publication())
    with pytest.raises(Refused):
        plan(owner, msg, admin=True)
    new = msg | {
        "revision": job.revision,
        "request": str(uuid4()),
        "login_key": key(),
        "setup_key": key(),
    }
    replacement = human_changes.commit(owner, plan(owner, new, admin=True))
    assert owner.publication().humans[subject].revision == replacement.revision
    assert subject not in owner.contact_plan()
    assert replacement.current not in owner.publication().admitted.active_users()


@pytest.mark.parametrize("case", ["authority", "coverage", "setup", "actor", "allowed"])
def test_recheck_after_coverage(enrolled: online.Owner, case: str):
    current = allow(enrolled)
    msg = change(current, repair=True)
    active = current.publication().admitted
    views = [active, active.restrict(set()) if case == "actor" else active]
    owners = [current, enrolled if case == "authority" else current]
    effects = Refused if case == "coverage" else None
    with (
        patch.object(account_service, "locked"),
        patch.object(online, "running", side_effect=owners),
        patch.object(admission, "effective", side_effect=views),
        patch.object(coverage, "check", side_effect=effects) as check_coverage,
        patch.object(account_service, "fence") as fence,
    ):
        if case == "allowed":
            result, job = account_service.decide(1500, msg)
            assert job and result["revision"] == job.revision
            fence.assert_called_once_with(job)
        else:
            with pytest.raises((ValueError, OSError)):
                if case == "setup":
                    with contact_ssh.setup_lock(UUID(str(msg["subject"])), exclusive=False):
                        account_service.decide(1500, msg)
                else:
                    account_service.decide(1500, msg)
            fence.assert_not_called()
            assert not account_changes.pending(current.registry)
        check_coverage.assert_called_once()
