"""Exercise first access, recovery and simultaneous authority changes with synthetic identities."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_notifications.event import Channel

from domain_system import (
    account_changes,
    account_service,
    administration,
    admission,
    contact_ssh,
    online,
)
from domain_system.account_registry import save
from domain_system.accounts import Directory, Review, User
from domain_system.contacts import Challenge, Refused, Scope
from system_contracts.credentials import enroll_key
from system_contracts.human import confirm
from system_contracts.synthetic import key


def commission(uid: int) -> None:
    answer, job = account_service.decide(uid, {"version": 1, "action": "commission"})
    assert answer == {"version": 1, "status": "commissioned"} and job is None


def test_first_login_closes_only_after_proof_and_authenticated_admission(
    initial: online.Owner, tmp_path: Path
):
    def published(current: Directory) -> Directory:
        return current

    entry = initial.designation
    subject = entry.subject
    book = initial.registry.book
    assert not initial.publication().admitted.active_users()
    only = initial.contact_plan()
    assert set(only) == {subject} and only[subject].public == entry.setup_key
    assert entry.setup_key in initial.reserved_keys
    with book.write() as (db, _), pytest.raises(Refused):
        save(db, initial.seed, initial.seed)
    with (
        patch.object(account_service, "locked"),
        patch.object(online, "running", return_value=initial),
        patch.object(contact_ssh, "LOCKS", tmp_path),
        patch.object(contact_ssh, "publish", side_effect=[OSError, None]) as publish,
        patch.object(admission, "effective", side_effect=published),
    ):
        with pytest.raises(Refused):
            commission(1500)
        confirm(initial, subject)
        current = initial.publication()
        assert not current.commissioned and current.admitted == initial.seed
        waiting: list[Challenge] = []
        pending = book.begin(Scope(subject), Channel.NTFY, uuid4(), waiting.append)
        with pytest.raises(Refused):
            commission(0)
        with (
            patch.object(admission, "effective", return_value=initial.seed.restrict(set())),
            pytest.raises(Refused),
        ):
            commission(1500)
        with contact_ssh.setup_lock(subject, exclusive=False), pytest.raises(BlockingIOError):
            commission(1500)
        assert not initial.publication().commissioned
        publish.assert_not_called()
        with pytest.raises(OSError):
            commission(1500)
        assert initial.publication().commissioned
        assert initial.contact_plan()[subject].generation != only[subject].generation
        with pytest.raises(Refused):
            book.confirm(Scope(subject), pending, waiting[0].answer)
        with patch.object(contact_ssh, "registry", return_value=replace(book, now=lambda: 150)):
            commission(1500)
        assert publish.call_count == 2
    restarted = online.running(tmp_path, tmp_path)
    assert restarted.contact_plan() == initial.plan
    with book.write() as (db, _):
        assert db.execute("SELECT closed FROM designation").fetchone()[0] == 100
    book.fence_restored()
    assert not restarted.publication().admitted.active_users()
    assert restarted.publication().commissioned and restarted.contact_plan() == initial.plan


@pytest.mark.parametrize(
    "fault",
    ["changed", "reused", "role", "subject", "unknown", "public", "missing", "missing-record"],
)
def test_bad_custody_never_rearms_setup(owner: online.Owner, tmp_path: Path, fault: str):
    path = tmp_path / "bootstrap.json"
    data: dict[str, str] = json.loads(path.read_bytes())
    if fault == "missing-record":
        with owner.registry.book.write() as (db, _):
            db.execute("DELETE FROM designation")
    elif fault == "missing":
        path.unlink()
    elif fault == "public":
        path.chmod(0o644)
    else:
        if fault == "changed":
            data["setup_key"] = key()
        elif fault == "reused":
            data["setup_key"] = owner.plan[owner.designation.subject].public
        elif fault == "role":
            data["group"] = str(uuid4())
        elif fault == "subject":
            data["subject"] = str(uuid4())
        else:
            data["destination"] = str(uuid4())
        path.write_text(json.dumps(data))
    with pytest.raises((ValueError, OSError)):
        online.running(tmp_path, tmp_path)


def test_emergency_withdrawal_preserves_closed_setup_and_allows_repair(owner: online.Owner):
    book = owner.registry.book
    subject = owner.designation.subject
    scope = Scope(subject)
    (route,) = book.routes(scope)
    with pytest.raises(Refused):
        book.withdraw(scope, route.version)
    book.revoke(scope)
    assert owner.publication().commissioned
    assert not owner.publication().admitted.active_users()
    assert owner.contact_plan()[subject].public != owner.designation.setup_key
    with book.write() as (db, _):
        assert not administration.eligible(db, owner.seed, str(owner.designation.group))
    enroll_key(book, scope, repair=True)
    confirm(owner, subject)
    assert owner.publication().admitted == owner.seed


@pytest.mark.parametrize("rename", [False, True])
def test_two_drains_cannot_both_rely_on_the_other_administrator(owner: online.Owner, rename: bool):
    first = owner.seed.users[0]
    peer = User(str(uuid4()), "second", 1706, "active", False)
    book = owner.registry.book
    (team,) = owner.seed.groups

    def changed(before: Directory, members: tuple[str, ...]) -> Directory:
        (group,) = before.groups
        grant = group.administration
        assert grant
        return replace(
            before,
            groups=(
                replace(
                    group,
                    members=members,
                    administration=replace(grant, revision=grant.revision + 1),
                ),
            ),
        )

    with book.write() as (db, _):
        current = owner.registry.current(db)
        db.execute("INSERT INTO known_users VALUES(?)", (peer.identity,))
        db.execute("INSERT INTO profiles VALUES(?,NULL,NULL,NULL)", (peer.identity,))
        expanded = replace(current, users=(first, peer))
        save(db, current, changed(expanded, (first.identity, peer.identity)))

    def drain(user: User) -> bool:
        if rename:
            try:
                return (
                    account_changes.reserve(owner.registry, user, user.name + "next") is not None
                )
            except Refused:
                return False
        return remove(user.identity)

    def remove(subject: str) -> bool:
        try:
            with book.write() as (db, _):
                prior = owner.registry.current(db)
                members = tuple(m for m in prior.recipients(team.identity) if m != subject)
                save(db, prior, changed(prior, members))
            return True
        except Refused:
            return False

    assert not drain(first)
    delivered: list[Challenge] = []
    scope = Scope(UUID(peer.identity))
    version = book.begin(scope, Channel.NTFY, uuid4(), delivered.append)
    book.confirm(scope, version, delivered[0].answer)
    enroll_key(book, scope)
    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(drain, (first, peer))) == 1
    with book.write() as (db, _):
        remaining = administration.eligible(db, owner.registry.current(db), team.identity)
        assert len(remaining) == 1
        with pytest.raises(Refused):
            current = owner.registry.current(db)
            administration.preserve(db, current, current, unavailable=next(iter(remaining)))


def test_no_drain_of_last_admin_even_for_unchanged_group(owner: online.Owner):
    first = owner.seed.users[0]
    assert account_changes.reserve(owner.registry, first, first.name) is None
    with pytest.raises(Refused):
        account_changes.reserve(owner.registry, first, "moving")
    with owner.registry.book.write() as (db, _):
        with pytest.raises(Refused):
            save(db, owner.seed, owner.seed, draining=first.identity)
        assert owner.registry.current(db) == owner.seed
    assert not account_changes.pending(owner.registry)


def test_coverage_uses_effective_linux_users_and_owner_review(owner: online.Owner):
    (team,) = owner.seed.groups
    (publisher,) = owner.seed.publishers
    duty = Review("project-access", publisher.identity)
    requested = replace(owner.seed, groups=(replace(team, reviews=(duty,)),))
    with owner.registry.book.write() as (db, _):
        result = administration.coverage(db, owner.designation, requested, requested)
        named = replace(
            requested, users=tuple(replace(user, reviews=(duty,)) for user in requested.users)
        )
        direct = replace(named, groups=(replace(team, members=(), reviews=(duty,)),))
        assert (
            administration.coverage(db, owner.designation, direct, direct)["uncovered_reviews"]
            == []
        )
        assert administration.coverage(db, owner.designation, named, named.restrict(set()))[
            "uncovered_reviews"
        ] == [duty.target]
        assert result == {
            "version": 1,
            "commissioned": True,
            "verified_human_administrators": 1,
            "uncovered_reviews": [],
            "uncovered_publishers": [],
            "uncovered_group_administration": [],
            "pending_device_withdrawals": 0,
        }
        assert administration.coverage(
            db, owner.designation, requested, requested.restrict(set())
        ) == {
            **result,
            "verified_human_administrators": 0,
            "uncovered_reviews": ["project-access"],
            "uncovered_publishers": [publisher.identity],
            "uncovered_group_administration": [team.identity],
        }


def test_inspection_after_emergency_is_independent_and_repeatable(
    owner: online.Owner, capsys: pytest.CaptureFixture[str]
):
    who = owner.designation.subject
    with (
        patch.object(admission, "locked"),
        patch.object(online, "running", return_value=owner),
        patch.object(admission, "effective", return_value=owner.seed.restrict(set())),
        patch.object(admission, "os") as system,
        patch.object(admission, "reconcile") as withdraw,
    ):
        system.getuid.return_value = system.geteuid.return_value = 0
        owner.registry.book.revoke(Scope(who))
        admission.main(["withdraw", str(who)])
        withdraw.assert_called_once_with("withdraw", who)
        report = capsys.readouterr().out
        fields = json.loads(report)
        assert fields["verified_human_administrators"] == 0
        assert fields["pending_device_withdrawals"] == 1
        assert fields["commissioned"] is True
        assert str(who) not in report and owner.designation.setup_key not in report
        admission.main(["coverage"])
        assert capsys.readouterr().out == report
        withdraw.assert_called_once()
    with patch.object(os, "getuid", return_value=1000), pytest.raises(Refused):
        admission.coverage()
