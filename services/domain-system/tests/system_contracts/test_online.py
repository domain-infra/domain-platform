"""Boot authority, live SSH eligibility and closed-store recovery for dynamic accounts."""

import grp
import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_notifications.event import Channel

from domain_system import (
    account_changes,
    account_service,
    admission,
    claims,
    contact_ssh,
    coverage,
    enrollment,
    hosting,
    initialize,
    online,
    thread_service,
)
from domain_system.account_keys import AccountKeys
from domain_system.accounts import Directory, User
from domain_system.contacts import Challenge, Contacts, Refused, Scope, snapshot_directory
from domain_system.thread_accounts import Creation, ThreadAccounts
from system_contracts.synthetic import key


def reserve(owner: online.Owner, order: Creation):
    (pub,) = owner.seed.publishers

    def grant(current: Directory) -> hosting.HostingGrant:
        assert current.publishers == (pub,)
        return owner.policy(UUID(pub.identity), pub.generation)

    return ThreadAccounts(owner.registry, grant, owner.reserved_keys).reserve(order)


def verify(book: Contacts, scope: Scope):
    proofs: list[Challenge] = []
    assert scope.agent
    version = book.begin(scope, Channel.WAKE, scope.agent.binding, proofs.append)
    book.confirm(scope, version, proofs[0].answer, turn=uuid4())


def test_reserved_key_and_per_user_ssh_publication_across_restart(
    owner: online.Owner, tmp_path: Path
):
    assert len(owner.reserved_keys) == 3
    for public in owner.reserved_keys:
        with pytest.raises(Refused):
            reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), public)))
    order = Creation(uuid4(), uuid4(), AccountKeys(key(), key()))
    result = reserve(owner, order)
    subject = result.scope.subject
    with (
        patch.object(thread_service, "ensure_home") as make,
        patch.object(contact_ssh, "publish") as publish,
    ):
        thread_service.publish(owner, result)
        make.assert_called_once_with(result.user)
        publish.assert_called_once_with(owner.setup(owner.publication()))
    state = owner.publication()
    assert not state.wakes and result.user not in state.admitted.active_users()
    assert owner.setup(state)[subject].scope == result.scope
    assert owner.setup(state)[subject].forced().endswith(order.keys.setup)
    with pytest.raises(ValueError):
        initialize.enrollment(result.user, state.threads[subject])
    verify(owner.registry.book, result.scope)
    restarted = online.running(tmp_path, tmp_path)
    live = restarted.publication()
    assert result.user in live.admitted.active_users()
    assert set(live.wakes) == {result.user.identity}
    assert (
        initialize.enrollment(result.user, live.threads[subject])
        == (order.keys.login + "\n").encode()
    )
    assert reserve(restarted, order).user == result.user
    assert (tmp_path / "directory.json").read_bytes() == owner.seed.encode()
    assert (tmp_path / ".identities").read_bytes() == owner.seed.encode()
    owner.registry.book.revoke(result.scope)
    assert not owner.publication().wakes
    verify(owner.registry.book, result.scope)
    assert owner.publication().wakes != live.wakes


def test_private_snapshot_includes_current_directory_without_mutating_store(owner: online.Owner):
    book = owner.registry.book
    result = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
    verify(book, result.scope)
    current = owner.publication()
    raw = book.path.read_bytes()
    assert snapshot_directory(book.path, owner.seed) == current.requested
    with pytest.raises(Refused):
        snapshot_directory(book.path, current.requested)
    assert book.path.read_bytes() == raw
    book.fence_restored()
    restored = owner.publication()
    assert restored.requested == current.requested and not restored.admitted.active_users()
    assert not restored.wakes and restored.threads[result.scope.subject].login is None


@pytest.mark.parametrize(
    "name", ["directory.json", ".identities", "contacts.json", "hosting.json"]
)
def test_online_state_rejects_replaced_bootstrap_or_unchecked_allocation(
    owner: online.Owner, tmp_path: Path, name: str
):
    path = tmp_path / name
    if name == "hosting.json":
        path.write_bytes(path.read_bytes().replace(b"1421", b"1422"))
    elif name == "contacts.json":
        path.write_bytes(b"{}")
    else:
        path.write_bytes(replace(owner.seed, groups=(), publishers=()).encode())
    with pytest.raises(ValueError):
        online.running(tmp_path, tmp_path)


def test_only_enrolled_hosting_publishers_receive_sockets(
    owner: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    units = tmp_path / "units"
    units.mkdir()
    monkeypatch.setattr(thread_service, "UNITS", units)
    thread_service.install(owner.seed, owner.policy)
    (socket,) = (units / "sockets.target.wants").iterdir()
    assert socket.is_symlink()
    text = socket.read_text()
    assert "SocketUser=domain-pub-60008" in text and "SocketMode=0600" in text
    assert "PassCredentials=yes" in text and "ListenSequentialPacket=" in text
    assert (units / "timers.target.wants/domain-hosting-expiry.timer").is_file()


def test_existing_key_list_must_not_allow_group_writes(owner: online.Owner, tmp_path: Path):
    (user,) = owner.seed.users
    (tmp_path / "authorized" / user.identity).chmod(0o660)
    with pytest.raises(ValueError):
        online.running(tmp_path, tmp_path)


def test_self_rename_requires_exact_live_peer_and_fresh_login(
    owner: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    entry = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
    user = entry.user
    request: dict[str, object] = {
        "version": 1,
        "action": "rename",
        "previous": user.name,
        "login": "next-login",
    }
    monkeypatch.setattr(enrollment, "AUTHORIZED", tmp_path)

    def admitted(directory: Directory) -> Directory:
        return directory

    with patch.object(admission, "effective", side_effect=admitted):
        with pytest.raises(ValueError):
            account_service.accept(owner, user.uid, request)
        verify(owner.registry.book, entry.scope)
        for uid in (0, 60008, 1500):
            with pytest.raises(ValueError):
                account_service.accept(owner, uid, request)
        for fields in (
            {"uid": user.uid},
            {"login": "root"},
            {"previous": "stale"},
            {"version": True},
            {"action": "suspend"},
        ):
            with pytest.raises(ValueError):
                account_service.accept(owner, user.uid, request | fields)
        change = account_service.accept(owner, user.uid, request)
        assert change is not None and change.current.name == "next-login"
    state = owner.publication()
    unit = tmp_path / "units"
    unit.mkdir()
    monkeypatch.setattr(account_service, "UNITS", unit)
    account_service.install(owner.registry, state)
    assert not account_changes.pending(owner.registry)
    assert (
        "PassCredentials=yes" in (unit / "sockets.target.wants/domain-account.socket").read_text()
    )
    assert "Restart=on-failure" in (unit / "domain-account.service").read_text()


def test_login_wait_releases_publication_lock_and_fences_reopen(owner: online.Owner):
    from threading import Lock

    from domain_system.thread_accounts import Reservation

    item = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
    verify(owner.registry.book, item.scope)
    change = account_changes.reserve(owner.registry, item.user, "moved")
    assert change
    current = Reservation(change.current, item.scope, None)
    lock = Lock()

    def wait(uid: int) -> None:
        assert uid == item.user.uid
        assert not lock.locked()
        with lock:
            with pytest.raises(Refused):
                thread_service.publish(owner, current)
            peer = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
            assert peer.user.uid != uid

    def publish(registrar: online.Owner, job: account_changes.Change) -> None:
        assert lock.locked()
        assert job == change
        account_changes.finish(registrar.registry, job)

    with (
        patch.object(account_service, "locked", return_value=lock),
        patch.object(online, "running", return_value=owner),
        patch.object(account_service, "fence") as fence,
        patch.object(enrollment, "wait_drained", side_effect=wait),
        patch.object(account_service, "project", side_effect=publish) as project,
    ):
        account_service.complete(change.revision)
        account_service.complete(change.revision)
        fence.assert_called_once_with(change)
        project.assert_called_once_with(owner, change)
    assert not account_changes.pending(owner.registry)


def test_lost_contact_during_login_change_cannot_reactivate_the_user(
    owner: online.Owner, tmp_path: Path
):
    item = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
    verify(owner.registry.book, item.scope)
    change = account_changes.reserve(owner.registry, item.user, "builder")
    assert change
    owner.registry.book.revoke(item.scope)
    user = change.current
    with (
        patch.object(account_service, "source_user", return_value=user),
        patch.object(enrollment, "logged_in", return_value=False),
        patch.object(enrollment, "busy", return_value=False),
        patch.object(enrollment, "account_present", return_value=True),
        patch.object(grp, "getgrgid") as group,
        patch.object(claims, "published", return_value={}),
        patch.object(admission, "admit") as admitted,
        patch.object(admission, "suspend") as suspended,
        patch.object(admission, "pending", return_value=tmp_path / "held"),
    ):
        group.return_value.gr_name = user.name
        account_service.project(owner, change)
        admitted.assert_not_called()
        suspended.assert_called_once_with(user)
    assert not account_changes.pending(owner.registry)
    assert user not in owner.publication().admitted.active_users()


@pytest.mark.parametrize(
    "fault", ["none", "unavailable", "expired", "actor", "target", "grant", "linux", "interrupted"]
)
def test_group_change_rechecks_after_coverage_and_recovers_only_committed_work(
    owner: online.Owner, tmp_path: Path, fault: str
):
    from threading import Lock

    from domain_system.account_registry import save
    from domain_system.accounts import Delegation, Group
    from domain_system.membership import WINDOW

    first = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
    second = reserve(owner, Creation(uuid4(), uuid4(), AccountKeys(key(), key())))
    actor, member = first.user, second.user
    book = owner.registry.book
    grant = Delegation(str(uuid4()), actor.identity, 1)
    team = Group(str(uuid4()), "team", 1654, "active", (), grant)
    with book.write() as (db, _):
        base = owner.registry.current(db)
        save(db, base, replace(base, groups=(team, *base.groups)))
    verify(book, first.scope)
    request: dict[str, object] = {
        "action": "add",
        "member": member.identity,
        "version": 1,
        "group": team.identity,
        "grant": grant.grant,
        "revision": 1,
    }
    lock = Lock()
    withdrawn: set[str] = set()

    def effective(current: Directory) -> Directory:
        return current.restrict({u.identity for u in current.active_users()} - withdrawn)

    def check_coverage(old: Directory, new: Directory) -> None:
        assert not lock.locked()
        assert not old.recipients(team.identity) and new.recipients(team.identity) == (
            member.identity,
        )
        if fault == "unavailable":
            raise TimeoutError
        if fault == "expired":
            object.__setattr__(book, "now", lambda: 100 + WINDOW)
        if fault == "actor":
            book.revoke(first.scope)
        if fault == "target":
            book.revoke(second.scope)
        if fault == "linux":
            withdrawn.add(member.identity)
        if fault == "grant":
            with book.write() as (db, _):
                current = owner.registry.current(db)
                save(
                    db,
                    current,
                    replace(
                        current, groups=(replace(team, administration=None), *current.groups[1:])
                    ),
                )

    with (
        patch.object(account_service, "locked", return_value=lock),
        patch.object(online, "running", return_value=owner),
        patch.object(admission, "effective", side_effect=effective),
        patch.object(coverage, "check", side_effect=check_coverage) as check,
        patch.object(account_service, "fence") as fence,
    ):
        with pytest.raises(ValueError):
            account_service.decide(actor.uid, request)
        verify(book, second.scope)
        for uid in (0, member.uid, 60008):
            with pytest.raises(ValueError):
                account_service.decide(uid, request)
        for fields in (
            {"version": True},
            {"revision": 2},
            {"grant": str(uuid4())},
            {"member": actor.identity},
            {"administrator": actor.identity},
        ):
            with pytest.raises(ValueError):
                account_service.decide(actor.uid, request | fields)
        check.assert_not_called()
        if fault not in ("none", "interrupted"):
            with pytest.raises((ValueError, TimeoutError)):
                account_service.decide(actor.uid, request)
            check.assert_called_once()
            fence.assert_not_called()
            assert not account_changes.pending(owner.registry)
            assert not owner.publication().requested.recipients(team.identity)
            return
        if fault == "interrupted":
            fence.side_effect = OSError
            with pytest.raises(RuntimeError):
                account_service.decide(actor.uid, request)
            (job,) = account_changes.pending(owner.registry)
        else:
            result, job = account_service.decide(actor.uid, request)
            assert result == request | {"revision": 2, "status": "pending"}
            assert job and job.previous == job.current == member
        fence.assert_called_once_with(job)
        with pytest.raises(ValueError):
            account_service.decide(actor.uid, request)
        with pytest.raises(ValueError):
            account_changes.reserve(owner.registry, member, "other")
        assert account_changes.pending(owner.registry) == [job]
        with patch.object(account_service, "schedule") as schedule:
            account_service.recover()
            schedule.assert_called_once_with(job)
        state = owner.publication()
        assert state.admitted.recipients(team.identity) == (member.identity,)
        with book.write() as (db, _):
            rows = db.execute(
                "SELECT actor,subject,action,group_id,grant_id,grant_revision,completed FROM account_changes"
            )
            assert [tuple(row) for row in rows] == [
                (actor.identity, member.identity, "add", team.identity, grant.grant, 1, None)
            ]
        with patch.object(account_service, "UNITS", tmp_path):
            account_service.install(owner.registry, state)
        assert not account_changes.pending(owner.registry)


@pytest.mark.parametrize(
    "case", ["authorized", "coverage", "lost-contact", "policy", "rename", "setup"]
)
def test_delegated_suspension_revalidates_after_coverage(
    owner: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
):
    from threading import Lock

    from domain_system import thread_changes
    from domain_system.account_registry import save
    from domain_system.accounts import Group, Review

    order = Creation(uuid4(), uuid4(), AccountKeys(key(), key()))
    item = reserve(owner, order)
    verify(owner.registry.book, item.scope)
    agent = item.scope.agent
    assert agent
    pub = owner.seed.publishers[0]
    with owner.registry.book.write() as (db, _):
        start = owner.registry.current(db)
        team = Group(
            str(uuid4()),
            "team",
            1654,
            "active",
            (item.user.identity,),
            reviews=(Review("owner", str(uuid4())),),
        )
        save(db, start, replace(start, groups=(team, *start.groups)))
    role = replace(owner.policy(agent.app, pub.generation), manage_lifecycle=True)
    current = replace(
        owner, policy=hosting.Policy({agent.app: (pub.generation, role)}, owner.policy.digest)
    )
    accounts = ThreadAccounts(owner.registry, lambda d: current.policy(agent.app, pub.generation))
    request = thread_changes.Request(
        uuid4(), order.request, pub.generation, order.thread, agent.binding, None, "suspend"
    )
    lock = Lock()
    after = current

    def check(before: Directory, proposed: Directory):
        nonlocal after
        assert not lock.locked()
        assert before.recipients(team.identity) == (item.user.identity,)
        assert not proposed.recipients(team.identity)
        if case == "coverage":
            raise TimeoutError
        if case == "lost-contact":
            owner.registry.book.revoke(item.scope)
        if case == "policy":
            after = owner
        if case == "rename":
            assert account_changes.reserve(owner.registry, item.user, "different")

    def current_owner(*_: object) -> online.Owner:
        return after

    def effective(directory: Directory) -> Directory:
        return directory

    monkeypatch.setattr(contact_ssh, "LOCKS", tmp_path)
    monkeypatch.setattr(enrollment, "AUTHORIZED", tmp_path)
    with (
        patch.object(thread_service, "locked", return_value=lock),
        patch.object(coverage, "check", side_effect=check) as called,
        patch.object(admission, "effective", side_effect=effective),
        patch.object(admission, "pending", return_value=tmp_path / "pending"),
        patch.object(online, "running", side_effect=current_owner),
        patch.object(account_service, "schedule") as queued,
    ):
        if case == "authorized":
            assert thread_service.manage(current, accounts, request) == {
                "version": 1,
                "status": "pending",
                "request": str(request.request),
            }
            (job,) = account_changes.pending(owner.registry)
            assert job.action == "suspend" and job.current.state == "suspended"
            queued.assert_called_once_with(job)
        elif case == "setup":
            with (
                contact_ssh.setup_lock(item.scope.subject, exclusive=False),
                pytest.raises(BlockingIOError),
            ):
                thread_service.manage(current, accounts, request)
        else:
            with pytest.raises((ValueError, TimeoutError)):
                thread_service.manage(current, accounts, request)
            queued.assert_not_called()
        called.assert_called_once()
        if case != "authorized":
            assert owner.registry.view()[0].recipients(team.identity) == (item.user.identity,)


def test_large_human_directory_checks_every_claim_and_contact(tmp_path: Path):
    users = tuple(User(str(uuid4()), f"person{i}", 2000 + i, "active", False) for i in range(300))
    from system_contracts.fixtures import designate

    seed = Directory(users, (designate(tmp_path, UUID(users[0].identity)),))
    plan = {user.identity: {"key": key()} for user in users}
    offers = {
        user.identity: {"key": key(), "grant": str(uuid4()), "purpose": "review"} for user in users
    }
    path = tmp_path / "claims.json"
    path.write_text(json.dumps(offers))
    book = Contacts(tmp_path / "registry.sqlite3", lambda: 100)
    source = json.dumps(plan).encode()
    loaded = online.load(tmp_path, book, seed, source)
    assert not loaded.policy.grants
    assert len(loaded.plan) == len(users)
    assert len(loaded.reserved_keys) == 2 * len(users) + 1

    last = users[-1].identity
    del plan[last]
    with pytest.raises(Refused):
        online.load(tmp_path, book, seed, json.dumps(plan).encode())
    offers[last]["key"] = plan[users[0].identity]["key"]
    path.write_text(json.dumps(offers))
    with pytest.raises(Refused):
        online.load(tmp_path, book, seed, source)


def test_direct_login_and_setup_cannot_share_key_without_hosting(
    owner: online.Owner, tmp_path: Path
):
    (who,) = owner.plan
    (tmp_path / "hosting.json").unlink()
    (tmp_path / "authorized" / str(who)).write_text(owner.plan[who].public + " comment\n")
    with pytest.raises(Refused):
        online.load(tmp_path, owner.registry.book, owner.seed, contact_ssh.POLICY.read_bytes())


def test_recovery_retries_interrupted_publication_without_bootstrap_changes(owner: online.Owner):
    from domain_system import thread_changes, thread_recovery
    from domain_system.account_changes import finish
    from domain_system.thread_recovery import Recovery

    (publisher,) = owner.seed.publishers
    app = UUID(publisher.identity)
    grant = replace(
        owner.policy(app, publisher.generation), manage_lifecycle=True, rotate_keys=True
    )
    policy = replace(owner.policy, grants={app: (publisher.generation, grant)})
    current = replace(owner, policy=policy)
    original = Creation(uuid4(), uuid4(), AccountKeys(key(), key()))
    result = reserve(current, original)
    verify(current.registry.book, result.scope)
    agent = result.scope.agent
    assert agent
    accounts = ThreadAccounts(current.registry, lambda _: grant, current.reserved_keys)
    previous = original.request
    for action in ("suspend", "retire"):
        change = thread_changes.Request(
            uuid4(), previous, publisher.generation, original.thread, agent.binding, None, action
        )
        plan = thread_changes.prepare(accounts, change)
        job = thread_changes.commit(accounts, change, current.publication().admitted, checked=plan)
        assert job
        finish(owner.registry, job)
        previous = change.request
    fresh = Creation(uuid4(), original.thread, AccountKeys(key(), key()))
    order = Recovery(
        app, publisher.generation, result.scope.subject, agent.binding, previous, fresh
    )
    with (
        patch.object(thread_recovery, "locked"),
        patch.object(online, "running", return_value=current),
        patch("domain_system.publishers.verify"),
        patch.object(thread_service, "ensure_home"),
        patch.object(contact_ssh, "publish", side_effect=[OSError, None]) as publish,
    ):
        with pytest.raises(OSError):
            thread_recovery.apply(order)
        pending = accounts.reopen(original.thread)
        reply = thread_recovery.apply(order)
        assert reply["identity"] == pending.user.identity
        assert reply["setup_until"] == pending.deadline
        assert pending.scope.agent and reply["binding"] == str(pending.scope.agent.binding)
        assert publish.call_args_list[0] == publish.call_args_list[1]
    assert current.seed == owner.seed and current.plan == owner.plan
    assert current.setup(current.publication())[pending.scope.subject].public == fresh.keys.setup
    verify(current.registry.book, pending.scope)
    state = current.publication()
    assert state.threads[pending.scope.subject].login == fresh.keys.login
    assert result.user not in state.admitted.active_users()
    assert set(state.wakes) == {pending.user.identity}


@pytest.mark.parametrize(
    ("action", "outcome"),
    [
        ("rotate", "restored"),
        ("rotate", "unchanged"),
        ("suspend", "unchanged"),
        ("repair", "unchanged"),
        ("rotate", "lost-peer"),
        ("rotate", "still-pending"),
        ("rotate", "missing-login"),
    ],
)
def test_retry_overlapping_account_worker(
    owner: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, action: str, outcome: str
):
    from threading import Lock

    from domain_system import thread_changes

    original = Creation(uuid4(), uuid4(), AccountKeys(key(), key()))
    item = reserve(owner, original)
    verify(owner.registry.book, item.scope)
    agent = item.scope.agent
    assert agent
    pub = owner.seed.publishers[0]
    role = replace(
        owner.policy(agent.app, pub.generation), manage_lifecycle=True, rotate_keys=True
    )
    current = replace(
        owner, policy=hosting.Policy({agent.app: (pub.generation, role)}, owner.policy.digest)
    )
    accounts = ThreadAccounts(owner.registry, lambda _: role, current.reserved_keys)

    def start(request: thread_changes.Request) -> account_changes.Change:
        plan = thread_changes.prepare(accounts, request)
        job = thread_changes.commit(
            accounts, request, current.publication().admitted, checked=plan
        )
        assert job
        return job

    request = thread_changes.Request(
        uuid4(), original.request, pub.generation, original.thread, agent.binding, None, "suspend"
    )
    if action == "repair":
        account_changes.finish(owner.registry, start(request))
        request = replace(request, request=uuid4(), previous=request.request)
    if action != "suspend":
        request = replace(request, keys=AccountKeys(key(), key()), action=action)
    job = start(request)
    admitted = current.publication().admitted
    without_user = admitted.restrict(
        {u.identity for u in admitted.active_users() if u != item.user}
    )
    before = admitted if outcome == "unchanged" else without_user
    after = admitted
    if outcome == "lost-peer":
        after = admitted.restrict({item.user.identity})
    if outcome == "missing-login":
        after = without_user

    def worker(*_: object) -> online.Owner:
        if outcome != "still-pending":
            account_changes.finish(owner.registry, job)
        return current

    monkeypatch.setattr(contact_ssh, "LOCKS", tmp_path)
    monkeypatch.setattr(enrollment, "AUTHORIZED", tmp_path)
    with (
        patch.object(thread_service, "locked", return_value=Lock()),
        patch.object(admission, "effective", side_effect=[before, after]),
        patch.object(admission, "pending", return_value=tmp_path / "pending"),
        patch.object(online, "running", side_effect=worker),
        patch.object(account_service, "schedule") as queued,
    ):
        if outcome in {"restored", "unchanged"}:
            assert thread_service.manage(current, accounts, request) == {
                "version": 1,
                "request": str(request.request),
                "status": "applied",
            }
        else:
            with pytest.raises(Refused):
                thread_service.manage(current, accounts, request)
        queued.assert_not_called()
    checked = thread_changes.prepare(accounts, request)
    assert checked.revision == job.revision
    assert checked.pending == (job if outcome == "still-pending" else None)
