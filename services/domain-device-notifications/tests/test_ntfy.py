"""Synthetic provider roles, interrupted allocation and idempotent fences."""

import sqlite3
import ssl
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Event
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_config import Invalid
from domain_notifications.delivery import Notice
from domain_notifications.enrollment import SETUP_SECONDS, Subscription, topic
from domain_notifications.event import Channel, Kind, Severity
from domain_notifications.handoff import Dispatch
from domain_notifications.receipts import Outcome
from domain_notifications.receipts import initialize as create_receipts

from domain_device_notifications.admin import Unavailable, verify_binary
from domain_device_notifications.devices import Devices, initialize
from domain_device_notifications.publication import Delivery, Publisher


@dataclass
class Transport:
    accounts: set[UUID] = field(default_factory=set[UUID])
    interrupted: bool = False
    now: int = 1000

    def install(self, setup: Subscription) -> None:
        assert setup.route not in self.accounts
        self.accounts.add(setup.route)
        if self.interrupted:
            raise Unavailable

    def withdraw(self, route: UUID) -> None:
        self.accounts.discard(route)
        if self.interrupted:
            raise Unavailable


@pytest.fixture
def transport() -> Transport:
    return Transport()


@pytest.fixture
def provider(tmp_path: Path, transport: Transport) -> Devices:
    path = tmp_path / "devices.db"
    initialize(path)
    return Devices(path, transport, lambda: transport.now)


def test_single_use_subscriptions_and_independent_withdrawal(
    provider: Devices, transport: Transport
):
    subject, peer, first, second = uuid4(), uuid4(), uuid4(), uuid4()
    one = provider.issue(subject, first, 1000)
    two = provider.issue(subject, second, 1000)
    assert one.topic != two.topic and one.username != two.username and one.password != two.password
    assert (
        one.password not in repr(one) and one.password.encode() not in provider.path.read_bytes()
    )
    assert one.topic == topic(one.route)
    provider.require(subject, one.route, setup=True)
    for user in subject, peer:
        with pytest.raises(Invalid):
            provider.issue(user, first, 1000)
        with pytest.raises(Invalid):
            provider.require(user, one.route)
    with pytest.raises(Invalid):
        provider.activate(peer, one.route)
    with pytest.raises(Invalid):
        provider.revoke(peer, one.route)
    provider.activate(subject, one.route)
    provider.activate(subject, one.route)
    provider.activate(subject, two.route)
    with pytest.raises(Invalid):
        provider.require(subject, one.route, setup=True)
    transport.now += SETUP_SECONDS
    assert provider.sweep() == 0
    provider.require(subject, one.route)
    provider.revoke(subject, one.route)
    provider.revoke(subject, one.route)
    assert transport.accounts == {two.route}
    provider.require(subject, two.route)
    with pytest.raises(Invalid):
        provider.activate(subject, one.route)
    provider.sweep()
    with pytest.raises(Invalid):
        provider.issue(subject, first, 1000)


@pytest.mark.parametrize("interrupted", [True, False])
def test_abandoned_setup_collected_on_restart(
    provider: Devices, transport: Transport, interrupted: bool
):
    subject, request = uuid4(), uuid4()
    transport.interrupted = interrupted
    if interrupted:
        with pytest.raises(Unavailable):
            provider.issue(subject, request, 1000)
    else:
        provider.issue(subject, request, 1000)
    transport.interrupted = False
    reopened = Devices(provider.path, transport, provider.now)
    with pytest.raises(Invalid):
        reopened.issue(subject, request, 1000)
    (route,) = transport.accounts
    transport.now += SETUP_SECONDS
    with pytest.raises(Invalid):
        reopened.require(subject, route, setup=True)
    with pytest.raises(Invalid):
        reopened.activate(subject, route)
    assert reopened.sweep() == 1
    assert not transport.accounts and reopened.sweep() == 0
    with sqlite3.connect(provider.path) as db:
        assert db.execute("SELECT count(*) FROM devices").fetchone()[0] == 0


def test_uncertain_removal_fences_both_paths_and_reconciles(
    provider: Devices, transport: Transport
):
    subject = uuid4()
    setup = provider.issue(subject, uuid4(), 1000)
    provider.activate(subject, setup.route)
    transport.interrupted = True
    with pytest.raises(Unavailable):
        provider.revoke(subject, setup.route)
    for pending in True, False:
        with pytest.raises(Invalid):
            provider.require(subject, setup.route, setup=pending)
    with pytest.raises(Invalid):
        provider.activate(subject, setup.route)
    transport.interrupted = False
    assert Devices(provider.path, transport, provider.now).sweep() == 1
    assert not transport.accounts


def test_missing_ledger_and_unselected_binary_refused(tmp_path: Path, provider: Devices):
    with pytest.raises(FileExistsError):
        initialize(provider.path)
    provider.path.unlink()
    with pytest.raises(FileNotFoundError):
        provider.issue(uuid4(), uuid4(), 1000)
    assert not provider.path.exists()
    fake = tmp_path / "ntfy"
    fake.write_bytes(b"synthetic")
    fake.chmod(0o700)
    with pytest.raises(Invalid):
        verify_binary(fake)


def test_retirement_fences_all_devices_before_cleanup(provider: Devices, transport: Transport):
    subject, peer = uuid4(), uuid4()
    one = provider.issue(subject, uuid4(), 1000)
    two = provider.issue(subject, uuid4(), 1000)
    other = provider.issue(peer, uuid4(), 1000)
    provider.activate(subject, one.route)
    provider.activate(peer, other.route)
    transport.interrupted = True
    with pytest.raises(Unavailable):
        provider.retire(subject)
    with pytest.raises(Invalid):
        provider.require(subject, one.route)
    with pytest.raises(Invalid):
        provider.require(subject, two.route, setup=True)
    provider.require(peer, other.route)
    transport.interrupted = False
    assert provider.sweep() == 2 and transport.accounts == {other.route}
    provider.retire(subject)


def test_removal_waits_for_the_current_handoff(provider: Devices, transport: Transport):
    subject = uuid4()
    setup = provider.issue(subject, uuid4(), transport.now)
    provider.activate(subject, setup.route)
    started = Event()

    def remove() -> None:
        started.set()
        provider.revoke(subject, setup.route)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with provider.handoff(subject, setup.route):
            task = pool.submit(remove)
            assert started.wait(timeout=1)
            assert not task.done()
            assert setup.route in transport.accounts
        task.result(timeout=3)
    assert not transport.accounts
    with pytest.raises(Invalid):
        provider.require(subject, setup.route)


def test_stale_or_future_request_cannot_allocate(provider: Devices, transport: Transport):
    for issued in (transport.now - SETUP_SECONDS, transport.now + 1):
        with pytest.raises(Invalid):
            provider.issue(uuid4(), uuid4(), issued)
    assert not transport.accounts


def test_expired_withdrawal_remains_idempotent_after_provider_collection(
    provider: Devices, transport: Transport
):
    identity = uuid4()
    sub = provider.issue(identity, uuid4(), transport.now)
    transport.now += SETUP_SECONDS
    assert provider.sweep() == 1
    provider.revoke(identity, sub.route)
    assert not transport.accounts


@pytest.mark.parametrize(
    "field", ["topic", "callback", "webhook", "username", "device", "destination"]
)
def test_unregistered_fields_cannot_select_a_device(
    provider: Devices, transport: Transport, field: str
):
    from domain_notifications.enrollment import handle

    with pytest.raises(ValueError):
        handle(
            {
                "version": 1,
                "action": "issue",
                "identity": str(uuid4()),
                "request": str(uuid4()),
                "issued": transport.now,
                field: str(uuid4()),
            },
            provider,
            lambda _a, _b, _c, _d, _e: pytest.fail("unverified publication"),
        )
    assert not transport.accounts


def test_publication_reservation_survives_lost_https_reply(
    provider: Devices, transport: Transport
):
    who = uuid4()
    device = provider.issue(who, uuid4(), transport.now)
    pending = provider.issue(who, uuid4(), transport.now)
    version = uuid4()
    expires = transport.now + SETUP_SECONDS
    for subject, end in ((uuid4(), expires), (who, expires + 1), (who, transport.now)):
        with pytest.raises(Invalid):
            provider.claim_challenge(subject, device.route, version, end)
    provider.claim_challenge(who, device.route, version, expires)
    restarted = Devices(provider.path, transport, provider.now)
    for route, challenge in (
        (device.route, version),
        (device.route, uuid4()),
        (pending.route, version),
    ):
        with pytest.raises(Invalid):
            restarted.claim_challenge(who, route, challenge, expires)
    provider.revoke(who, pending.route)
    with pytest.raises(Invalid):
        restarted.claim_challenge(who, pending.route, uuid4(), expires)


def test_registration_rejects_untrusted_peer_and_unframed_calls(
    provider: Devices, transport: Transport
):
    import os
    import socket

    from domain_device_notifications.registration import Registration, encode

    owner = Registration(provider, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "", 30200)
    message = encode(
        {
            "version": 1,
            "action": "issue",
            "identity": str(uuid4()),
            "request": str(uuid4()),
            "issued": transport.now,
        }
    )
    for user, wire in (
        (os.getuid() + 1, message),
        (os.getuid(), message + message),
        (os.getuid(), message[:-1]),
        (os.getuid(), message.replace(b"{", b'{"version":1,', 1)),
        (os.getuid(), b"x" * 2049),
    ):
        local, remote = socket.socketpair()
        with local, remote:
            local.sendall(wire)
            local.shutdown(socket.SHUT_WR)
            with pytest.raises(ValueError):
                owner.receive(remote, user)
    assert not transport.accounts


def test_registration_rejects_redirects_and_never_repeats_ambiguous_post(
    provider: Devices, transport: Transport
):

    from domain_device_notifications.registration import Registration

    owner = Registration(provider, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "", 30200)
    subject = uuid4()
    device = provider.issue(subject, uuid4(), transport.now)
    with patch("domain_device_notifications.publication.http.client.HTTPSConnection") as factory:
        origin = factory.return_value
        origin.getresponse.return_value.status = 307
        for _ in range(2):
            with pytest.raises(Invalid):
                owner.challenge(subject, device.route, uuid4(), bytes(32), transport.now + 30)
        factory.assert_called_once_with("127.0.0.1", 30200, timeout=1, context=owner.trust)
        origin.request.assert_called_once()
        origin.close.assert_called_once()
    assert len(transport.accounts) == 1


def test_restore_requires_exact_proof_and_never_grants_missing_access(
    provider: Devices, transport: Transport
):
    subject, version = uuid4(), uuid4()
    device = provider.issue(subject, uuid4(), transport.now)
    provider.claim_challenge(subject, device.route, version, transport.now + SETUP_SECONDS)
    pending = provider.issue(subject, uuid4(), transport.now)
    legitimate = (subject, version, device.route)
    with pytest.raises(Invalid):
        provider.reconcile_restored(frozenset([legitimate]))
    provider.activate(subject, device.route)
    for wrong in (
        (uuid4(), version, device.route),
        (subject, uuid4(), device.route),
        (subject, version, uuid4()),
    ):
        with pytest.raises(Invalid):
            provider.reconcile_restored(frozenset([wrong]))
        provider.require(subject, device.route)
        provider.require(subject, pending.route, setup=True)
    transport.interrupted = True
    with pytest.raises(Unavailable):
        provider.reconcile_restored(frozenset([legitimate]))
    with pytest.raises(Invalid):
        provider.activate(subject, pending.route)
    transport.interrupted = False
    provider.reconcile_restored(frozenset([legitimate]))
    assert transport.accounts == {device.route}
    provider.require(subject, device.route)
    provider.reconcile_restored(frozenset())
    assert not transport.accounts
    with pytest.raises(Invalid):
        provider.reconcile_restored(frozenset([legitimate]))


def test_recovery_requires_a_single_private_drained_pair(provider: Devices, tmp_path: Path):
    from domain_device_notifications.recovery import checkpoint, restore

    snapshot = tmp_path / "backup"
    work = tmp_path / "staging"
    snapshot.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    users = tmp_path / "users.db"
    users.write_bytes(b"synthetic store")
    users.chmod(0o600)
    (tmp_path / "cache.db").touch()
    journal = tmp_path / "users.db-wal"
    journal.touch()
    with pytest.raises(Invalid):
        checkpoint(provider.path.parent, snapshot)
    journal.unlink()
    digest = checkpoint(provider.path.parent, snapshot)
    assert {file.name for file in snapshot.iterdir()} == {"users.db", "devices.db"}
    with pytest.raises(Invalid):
        checkpoint(provider.path.parent, snapshot)
    extra = snapshot / "cache.db"
    extra.touch()
    with pytest.raises(Invalid):
        restore(tmp_path / "absent", snapshot, digest, work, frozenset(), publisher_password="")
    extra.unlink()
    (snapshot / "users.db").write_bytes(b"other generation")
    with pytest.raises(Invalid):
        restore(tmp_path / "absent", snapshot, digest, work, frozenset(), publisher_password="")
    assert not list(work.iterdir())


@pytest.fixture
def pending_delivery(provider: Devices, transport: Transport) -> tuple[Delivery, Dispatch]:
    subject, version = uuid4(), uuid4()
    phone = provider.issue(subject, uuid4(), transport.now)
    provider.claim_challenge(subject, phone.route, version, transport.now + SETUP_SECONDS)
    notice = Notice(uuid4(), subject, version, Kind.DECISION_REQUESTED, Severity.WARNING, 1050)
    item = Dispatch(notice, Channel.NTFY, phone.route, 1000)
    store = provider.path.parent / "delivery.db"
    create_receipts(store)
    publisher = Publisher(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "", provider.now, 30200)

    return Delivery(publisher, store, "https://approvals.example/", provider.admit), item


def test_eligible_native_handoff_rechecks_exact_live_binding(
    provider: Devices, pending_delivery: tuple[Delivery, Dispatch]
):
    sink, item = pending_delivery
    notice = item.notice
    origin = sink.origin
    with pytest.raises(ValueError):
        replace(sink, origin="https://invalid.example/private")
    with patch.object(Publisher, "publish", return_value=Outcome.ACCEPTED) as send:
        with pytest.raises(Invalid):
            sink.accept(item.encode())
        provider.activate(notice.recipient, item.binding)
        for wrong in (replace(notice, recipient=uuid4()), replace(notice, route=uuid4())):
            with pytest.raises(Invalid):
                sink.accept(replace(item, notice=wrong).encode())
        send.assert_not_called()
        assert sink.accept(item.encode()) == sink.accept(item.encode()) == item.accepted()
        send.assert_called_once_with(
            item.binding, "An approval is waiting for review.", 1050, origin
        )
        health = replace(item, notice=replace(notice, kind=Kind.DEGRADED, identifier=uuid4()))
        assert sink.accept(health.encode()) == health.accepted()
        send.assert_called_with(item.binding, "A service status has changed.", 1050, None)
        provider.revoke(notice.recipient, item.binding)
        with pytest.raises(Invalid):
            sink.accept(item.encode())
        assert send.call_count == 2


def test_lost_native_reply_never_triggers_blind_republication(
    provider: Devices, pending_delivery: tuple[Delivery, Dispatch]
):
    sink, item = pending_delivery
    provider.activate(item.notice.recipient, item.binding)
    with patch("domain_device_notifications.publication.http.client.HTTPSConnection") as factory:
        native = factory.return_value
        native.connect.side_effect = ConnectionRefusedError
        assert sink.accept(item.encode()) is None
        native.request.assert_not_called()
        native.connect.side_effect = None
        native.getresponse.side_effect = TimeoutError
        with pytest.raises(TimeoutError):
            sink.accept(item.encode())
        assert sink.accept(item.encode()) is None
        native.request.assert_called_once()


def test_installed_admission_waits_for_commit_and_fences_replay(
    provider: Devices,
    transport: Transport,
    pending_delivery: tuple[Delivery, Dispatch],
):
    import os
    import socket
    import time

    from domain_device_notifications.admission import authorize

    _, item = pending_delivery
    provider.activate(item.notice.recipient, item.binding)
    now = int(time.time())
    current = replace(item, created=now, notice=replace(item.notice, expires=now + 60))
    server, writer = socket.socketpair()
    writer.settimeout(3)

    def withdraw() -> None:
        started.set()
        provider.revoke(item.notice.recipient, item.binding)

    started = Event()
    with server, writer, ThreadPoolExecutor(max_workers=2) as threads:
        ticket = threads.submit(authorize, server, os.getuid(), provider.path)
        writer.sendall(current.encode() + b"\n")
        assert writer.recv(1) == b"+"
        refused = threads.submit(withdraw)
        assert started.wait(2)
        with (
            sqlite3.connect(provider.path, timeout=0) as db,
            pytest.raises(sqlite3.OperationalError, match="locked"),
        ):
            db.execute("BEGIN IMMEDIATE")
        db.close()
        assert not refused.done() and item.binding in transport.accounts
        writer.sendall(b".")
        writer.shutdown(socket.SHUT_WR)
        assert writer.recv(1) == b"."
        ticket.result()
        refused.result()
    assert item.binding not in transport.accounts
    server, writer = socket.socketpair()
    with server, writer, pytest.raises(Invalid):
        writer.sendall(current.encode() + b"\n")
        authorize(server, os.getuid(), provider.path)


def test_admission_rejects_wrong_peer_abandonment_and_changed_proof(
    provider: Devices, pending_delivery: tuple[Delivery, Dispatch]
):
    import os
    import socket
    import time

    from domain_device_notifications.admission import authorize

    _, item = pending_delivery
    provider.activate(item.notice.recipient, item.binding)
    now = int(time.time())
    good = replace(item, created=now, notice=replace(item.notice, expires=now + 60))
    changed = replace(good, notice=replace(good.notice, route=uuid4()))
    for uid, packet in ((os.getuid() + 1, good), (os.getuid(), changed), (os.getuid(), good)):
        server, writer = socket.socketpair()
        with server, writer:
            writer.sendall(packet.encode() + b"\n")
            writer.shutdown(socket.SHUT_WR)
            with pytest.raises(Invalid):
                authorize(server, uid, provider.path)
            if uid == os.getuid() and good == packet:
                assert writer.recv(1) == b"+"
    provider.revoke(item.notice.recipient, item.binding)


@pytest.mark.parametrize("existing", ["users.db", "initial.db", "cache.db", "devices.db"])
def test_initial_publisher_never_replaces_state(tmp_path: Path, existing: str):
    from domain_device_notifications.admin import provision

    state = tmp_path / existing
    state.write_bytes(b"retained")
    with pytest.raises(Invalid):
        provision(tmp_path / "missing", tmp_path, "x" * 43)
    assert list(tmp_path.iterdir()) == [state]
    assert state.read_bytes() == b"retained"


def test_refuse_unusable_publisher_material(tmp_path: Path):
    from domain_device_notifications.admin import provision

    with pytest.raises(Invalid):
        provision(tmp_path / "missing", tmp_path, "invalid")
    assert not list(tmp_path.iterdir())
