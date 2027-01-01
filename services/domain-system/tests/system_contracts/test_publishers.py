"""Service publishers reserve authority and runtime space, never an operator login."""

import grp
import json
import pwd
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import Mock, call
from uuid import UUID, uuid4

import pytest
from domain_notifications import delivery
from domain_notifications.event import Channel

from domain_system import admission, contact_ssh, notification_delivery, publishers
from domain_system.accounts import (
    Directory,
    Group,
    ImageConflict,
    PublisherAccount,
    Target,
    User,
    read_directory,
)
from domain_system.contacts import (
    Assignment,
    Challenge,
    Contacts,
    Refused,
    Scope,
    initialize,
    scopes,
)
from domain_system.initialize import visible_users
from domain_system.publisher_notices import Notice
from system_contracts.credentials import enroll_key


def subject(n: int) -> str:
    return str(UUID(int=n))


HUMAN = User(subject(1), "operator", 1301, "active", False)
AGENT = User(subject(2), "thread", 1302, "active", False)
GROUP = Group(subject(3), "builders", 1800, "active", (HUMAN.identity, AGENT.identity))
HOST = PublisherAccount(subject(4), 60001, GROUP.identity, 1, "active")
APP = PublisherAccount(subject(5), 60002, AGENT.identity, 1, "active")
PLAN = Directory((HUMAN, AGENT), (GROUP,), (HOST, APP))


def notice(account: PublisherAccount) -> Notice:
    return Notice(UUID(account.identity), account.generation, uuid4(), 100, 500)


def encode(plan: Directory) -> bytes:
    return json.dumps(asdict(plan)).encode()


def test_only_operators_receive_membership_contact_and_login():
    assert read_directory(encode(PLAN)) == PLAN
    assert set(visible_users(PLAN)) == {str(HUMAN.uid), str(AGENT.uid)}
    assert PLAN.membership(GROUP) == ("operator", "thread")
    for service in PLAN.publishers:
        for kind in ("user", "group"):
            with pytest.raises(ValueError):
                PLAN.resolve(f"{kind}:{service.name}")
        assert PLAN.recipients(service.identity) == ()
        with pytest.raises(ValueError):
            replace(PLAN, groups=(replace(GROUP, members=(service.identity,)),))
        with pytest.raises(Refused):
            scopes(PLAN, {UUID(u.identity): None for u in (*PLAN.users, service)})
    with pytest.raises(ValueError):
        replace(PLAN, users=(replace(AGENT, name=HOST.name), HUMAN))


@pytest.mark.parametrize("uid", [0, 890, 59999, 61000, 65534, True])
def test_reserved_number_range(uid: int):
    with pytest.raises(ValueError):
        replace(HOST, uid=uid)


def test_ambiguous_or_unassigned_publisher_is_refused():
    for bad in (
        replace(APP, uid=HOST.uid),
        replace(APP, identity=HUMAN.identity),
        replace(APP, identity=HOST.identity),
        replace(APP, responsible=HOST.identity),
    ):
        with pytest.raises(ValueError):
            replace(PLAN, publishers=(HOST, bad))
    with pytest.raises(ValueError):
        read_directory(encode(replace(PLAN, groups=(replace(GROUP, members=()),))))
    with pytest.raises(ValueError):
        read_directory(encode(PLAN).replace(b'"publishers":', b'"publishers": [], "publishers":'))
    with pytest.raises(ValueError):
        read_directory(encode(PLAN).replace(b'"publishers":', b'"bad":'))


@pytest.mark.parametrize("use_name", [True, False])
def test_image_accounts_are_checked_before_install(
    monkeypatch: pytest.MonkeyPatch, use_name: bool
):
    login = HOST.name if use_name else "daemon"
    gid = 50 if use_name else APP.uid
    monkeypatch.setattr(
        pwd, "getpwall", lambda: [pwd.struct_passwd((login, "x", 50, 50, "", "/", ""))]
    )
    monkeypatch.setattr(grp, "getgrall", lambda: [grp.struct_group(("daemon", "x", gid, []))])
    with pytest.raises(ImageConflict):
        PLAN.check_image()


def test_sequence_cannot_reassign_or_resurrect_reserved_accounts():
    old = notice(HOST)
    moved = replace(HOST, revision=2, responsible=AGENT.identity)
    updated = replace(PLAN, publishers=(moved, APP))
    updated.check_successor(PLAN)
    assert moved.generation != HOST.generation
    with pytest.raises(ValueError):
        old.recipients(updated)
    assert notice(moved).recipients(updated) == (UUID(AGENT.identity),)
    for changed in (
        replace(moved, revision=1),
        replace(moved, uid=60015),
        replace(moved, identity=subject(99)),
    ):
        with pytest.raises(ValueError):
            replace(PLAN, publishers=(changed, APP)).check_successor(PLAN)
    with pytest.raises(ValueError):
        PLAN.check_successor(updated)
    with pytest.raises(ValueError):
        replace(PLAN, publishers=(APP,)).check_successor(PLAN)
    retired = replace(PLAN, publishers=(replace(HOST, state="retired", revision=3), APP))
    retired.check_successor(updated)
    with pytest.raises(ValueError):
        replace(PLAN, publishers=(replace(HOST, revision=4), APP)).check_successor(retired)


def test_notice_follows_verified_admission_and_withdrawal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from contextlib import nullcontext

    from domain_notifications.handoff import Dispatch, Reference

    from domain_system import publisher_notices as worker

    tmp_path.chmod(0o700)
    path = tmp_path / "registry"
    initialize(path)
    book = Contacts(path, lambda: 101)
    human = Scope(UUID(HUMAN.identity))
    agent = Scope(UUID(AGENT.identity), Assignment(uuid4(), uuid4(), uuid4()))
    assignments = {s.subject: s.agent for s in (human, agent)}
    book.reconcile(PLAN, assignments)
    host = notice(HOST)
    app = notice(APP)

    def live() -> Directory:
        return book.admitted(PLAN, assignments)

    with pytest.raises(Refused):
        host.recipients(live())
    for scope in (human, agent):
        proofs: list[Challenge] = []
        method = Channel.WAKE if scope.agent else Channel.NTFY
        destination = scope.agent.binding if scope.agent else uuid4()
        challenge = book.begin(scope, method, destination, proofs.append)
        book.confirm(scope, challenge, proofs[0].answer, turn=uuid4() if scope.agent else None)
        enroll_key(book, scope)
    assert host.recipients(live()) == (human.subject, agent.subject)
    assert app.recipients(live()) == (agent.subject,)
    packets: list[Dispatch] = []
    monkeypatch.setattr(worker, "locked", nullcontext)
    monkeypatch.setattr(admission, "current", lambda: (PLAN, live()))
    monkeypatch.setattr(contact_ssh, "registry", lambda: book)
    selected = Mock(return_value=nullcontext(packets.append))
    monkeypatch.setattr(notification_delivery, "channel", selected)
    monkeypatch.setattr(contact_ssh, "BOOK", path)
    delivery.initialize(contact_ssh.health_store())
    host.dispatch()
    host.dispatch()
    assert selected.call_args_list == [call(book.routes(human)[0]), call(book.routes(agent)[0])]
    invitation, wake = packets
    assert invitation.provider is Channel.NTFY and invitation.reference is None
    assert invitation.notice.route == book.routes(human)[0].version
    assert wake.provider is Channel.WAKE and wake.reference == Reference(
        host.authority, host.event
    )
    assert agent.agent and wake.binding == agent.agent.binding
    assert str(agent.agent.thread).encode() not in wake.encode()
    book.revoke(agent)
    with pytest.raises(Refused):
        app.dispatch()
    host.dispatch()
    assert len(packets) == 2
    assert host.recipients(live()) == (human.subject,)
    with pytest.raises(Refused):
        app.recipients(live())
    with pytest.raises(ValueError):
        host.recipients(replace(live(), publishers=(APP,)))


@pytest.mark.parametrize("fallback", [True, False])
def test_health_retry_only_uses_an_original_verified_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fallback: bool
):
    from contextlib import nullcontext

    from domain_notifications.handoff import Dispatch

    from domain_system import publisher_notices as worker

    tmp_path.chmod(0o700)
    now = 101
    path = tmp_path / "registry"
    monkeypatch.setattr(contact_ssh, "BOOK", path)
    delivery.initialize(contact_ssh.health_store())
    initialize(path)
    book = Contacts(path, lambda: now)
    human = Scope(UUID(HUMAN.identity))
    agent = Scope(UUID(AGENT.identity), Assignment(uuid4(), uuid4(), uuid4()))
    assignments = {s.subject: s.agent for s in (human, agent)}
    book.reconcile(PLAN, assignments)

    def device(replaces: UUID | None = None) -> UUID:
        proofs: list[Challenge] = []
        version = book.begin(human, Channel.NTFY, uuid4(), proofs.append, replaces=replaces)
        book.confirm(human, version, proofs[0].answer)
        enroll_key(book, human)
        return version

    first = device()
    other = device() if fallback else None
    assert agent.agent
    answers: list[Challenge] = []
    version = book.begin(agent, Channel.WAKE, agent.agent.binding, answers.append)
    book.confirm(agent, version, answers[0].answer, turn=uuid4())
    packets: list[Dispatch] = []

    def send(packet: Dispatch) -> None:
        packets.append(packet)
        if packet.notice.route == first:
            raise OSError

    monkeypatch.setattr(worker, "locked", nullcontext)
    monkeypatch.setattr(admission, "current", lambda: (PLAN, book.admitted(PLAN, assignments)))
    monkeypatch.setattr(contact_ssh, "registry", lambda: book)
    monkeypatch.setattr(notification_delivery, "channel", Mock(return_value=nullcontext(send)))
    host = notice(HOST)
    with pytest.raises(Refused):
        host.dispatch()
    assert [p.notice.route for p in packets] == [first, version]
    replacement = device(first)
    now += 2
    if fallback:
        host.dispatch()
        assert [p.notice.route for p in packets] == [first, version, other]
        assert packets[0].notice.identifier == packets[-1].notice.identifier
    else:
        with pytest.raises(Refused):
            host.dispatch()
        assert len(packets) == 2
    assert all(p.notice.route != replacement for p in packets)


def test_boot_namespace_must_be_empty(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    folder = tmp_path / "domain"
    root = folder / "authorities"
    root.mkdir(parents=True)
    folder.chmod(0o755)
    root.chmod(0o755)
    (root / HOST.identity).symlink_to(tmp_path)
    monkeypatch.setattr(publishers, "ROOT", root)
    with pytest.raises(ValueError, match="Occupied"):
        publishers.prepare_root()


def test_public_addresses_are_unique_and_bound_to_the_enrollment_revision():
    build = Target("build", "workspace")
    alias = Target("tools", "workspace")
    host = replace(HOST, targets=(build, alias))
    plan = replace(PLAN, publishers=(host, APP))
    assert read_directory(encode(plan)) == plan
    with pytest.raises(ValueError):
        plan.check_successor(PLAN)
    changed = replace(host, revision=2)
    replace(PLAN, publishers=(changed, APP)).check_successor(PLAN)
    assert changed.generation != host.generation
    for collision in (Target("build", "other"), Target("another", "workspace")):
        with pytest.raises(ValueError):
            replace(plan, publishers=(host, replace(APP, targets=(collision,))))
    with pytest.raises(ValueError):
        replace(plan, publishers=(replace(host, targets=(build, build)), APP))
    with pytest.raises(ValueError):
        Target("../service", "workspace")
