"""A wait observes only its original ticket. It can enqueue one private wake."""

import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_delegation import Route
from domain_delegation.schema import Message
from domain_delegation.transport import Publisher

from domain_system import access, cli, review_adapters, user_manager, waits, wakes
from domain_system.interface import VERSION

ACTOR, GRANT, OWNER, GEN, TICKET, WAKE = (str(UUID(int=n)) for n in range(1, 7))
ROUTE = Route(UUID(OWNER), UUID(GEN), "workspace", "development")
ENTRY = Publisher(ROUTE, 60009)


@pytest.fixture
def watch() -> waits.Watch:
    return waits.Watch(WAKE, "access", ROUTE.target, OWNER, GEN, TICKET, int(time.time()) + 600)


@pytest.fixture
def queue(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> waits.Queue:
    grants = tmp_path / "grants"
    grants.mkdir()
    (grants / ACTOR).write_text(GRANT)
    monkeypatch.setattr(wakes, "GRANTS", grants)
    monkeypatch.setattr(wakes, "ROOT", tmp_path)

    def simulated_timer(enable: bool) -> None:
        pass

    monkeypatch.setattr(waits, "timer", simulated_timer)
    monkeypatch.setattr(user_manager, "require_linger", lambda: None)
    q = waits.Queue(ACTOR, GRANT)
    q.root.mkdir(mode=0o700, parents=True)
    return q


@pytest.mark.parametrize("state", sorted(waits.PENDING))
def test_unattended_refusal_leaves_no_wait_or_signal(
    queue: waits.Queue, watch: waits.Watch, state: str, capsys: pytest.CaptureFixture[str]
):
    with (
        patch.object(cli, "identity_for", return_value={"identity": ACTOR}),
        patch.object(waits.Watch, "observe", return_value=state),
        patch.object(user_manager, "require_linger", side_effect=user_manager.LingerRequired),
        patch.object(waits, "timer") as timer,
        pytest.raises(SystemExit) as done,
    ):
        cli.main(
            [
                "--require-version",
                "1",
                "wait",
                "start",
                "--kind",
                watch.kind,
                "--target",
                watch.target,
                "--owner",
                OWNER,
                "--generation",
                GEN,
                "--id",
                TICKET,
                "--wake",
                WAKE,
                "--until",
                str(watch.until),
            ]
        )
    out = capsys.readouterr()
    assert done.value.code == 1 and not out.out
    assert json.loads(out.err) == {"version": 1, "error": "wait_requires_linger"}
    timer.assert_not_called()
    with wakes.store(queue.root) as db:
        assert waits.current(db, WAKE) is None
        assert wakes.pending_wakes(db) == 0
    with (
        patch.object(waits.Watch, "observe", return_value="denied"),
        patch.object(user_manager, "require_linger", side_effect=AssertionError),
    ):
        queue.start(watch)
        queue.start(watch)
        assert queue.status(WAKE, cancel=False)["state"] == "signaled"


def test_losing_linger_preserves_reconciliation(queue: waits.Queue, watch: waits.Watch):
    with patch.object(waits.Watch, "observe", return_value="pending") as observe:
        queue.start(watch)
        with patch.object(user_manager, "require_linger", side_effect=user_manager.LingerRequired):
            with pytest.raises(user_manager.LingerRequired):
                queue.start(watch)
            assert queue.status(WAKE, cancel=False)["state"] == "waiting"
            assert queue.status(WAKE, cancel=True)["state"] == "cancelled"
            queue.start(watch)
        observe.assert_called_once_with(ACTOR)


def test_access_status_uses_original_request_and_live_issuer(watch: waits.Watch):
    with patch.object(access, "ENROLLMENT") as registry:
        registry.lookup.return_value = ENTRY
        registry.contact.return_value = {"result": {"state": "approved"}}
        assert watch.observe(ACTOR) == "approved"
        registry.contact.assert_called_once_with(
            ENTRY, ROUTE.envelope() | {"identity": ACTOR, "action": "status", "id": TICKET}
        )
        for changed in (replace(watch, owner=ACTOR), replace(watch, generation=ACTOR)):
            with pytest.raises(ValueError):
                changed.observe(ACTOR)
        assert registry.contact.call_count == 1


def test_offers_observed_through_owner_without_claiming(watch: waits.Watch):
    lease = replace(watch, kind="lease")
    packet: Message = {
        "version": 1,
        "identity": ACTOR,
        "resource": ROUTE.resource,
        "command": "lease",
        "action": "status",
        "id": TICKET,
    }
    with (
        patch.object(access, "ENROLLMENT") as registry,
        patch.object(review_adapters, "exchange") as send,
    ):
        registry.lookup.return_value = ENTRY
        reply = packet | {
            "state": "offered",
            "position": 0,
            "deadline": 440,
            "offer": str(uuid4()),
        }
        send.return_value = json.dumps(reply).encode()
        assert lease.observe(ACTOR) == "offered"
        send.assert_called_once_with(ROUTE.envelope() | {"uid": ENTRY.uid}, packet, limit=4096)
        send.return_value = json.dumps(reply | {"identity": OWNER}).encode()
        with pytest.raises(ValueError):
            lease.observe(ACTOR)


def test_wait_survives_loss_then_signals_once(queue: waits.Queue, watch: waits.Watch):
    with (
        patch.object(
            waits.Watch,
            "observe",
            side_effect=["pending", OSError(), "approved", "provisioning", "active"],
        ) as observe,
        patch.object(waits, "timer") as timer,
    ):
        queue.start(watch)
        queue.start(watch)
        timer.assert_called_once_with(True)
        for _ in range(3):
            assert queue.poll() == 0
            assert queue.status(WAKE, cancel=False)["state"] == "waiting"
        assert replace(queue).poll() == 1
        assert queue.poll() == 0
        timer.assert_called_with(False)
        queue.start(watch)
        assert observe.call_count == 5
    assert queue.status(WAKE, cancel=False)["state"] == "signaled"
    with wakes.store(queue.root) as db:
        assert db.execute("SELECT count(*) FROM requests").fetchone() == (1,)
        now = int(time.time())
        first = wakes.change(db, now, "next")
        assert first and first["request"] == WAKE
        wakes.change(db, now, "claim", WAKE)
        wakes.change(db, now, "ack", WAKE)
        assert wakes.change(db, now, "next") is None
    assert queue.status(WAKE, cancel=False)["id"] == TICKET
    with pytest.raises(ValueError):
        queue.status(WAKE, cancel=True)


@pytest.mark.parametrize(
    "ready", ["offered", "blocked", "denied", "released", "expired", "reconcile"]
)
def test_immediate_action_and_cancellation(queue: waits.Queue, watch: waits.Watch, ready: str):
    with (
        patch.object(waits.Watch, "observe", return_value=ready),
        patch.object(waits, "timer") as timer,
    ):
        queue.start(watch)
        timer.assert_not_called()
        assert queue.status(WAKE, cancel=False)["state"] == "signaled"
        for _ in range(2):
            assert queue.status(WAKE, cancel=True)["state"] == "cancelled"
    with wakes.store(queue.root) as db:
        assert wakes.change(db, int(time.time()), "next") is None


def test_wait_is_private_and_immutable(queue: waits.Queue, watch: waits.Watch):
    with patch.object(waits.Watch, "observe", return_value="queued"):
        queue.start(watch)
        for changed in (
            replace(watch, owner=ACTOR),
            replace(watch, request=OWNER),
            replace(watch, until=watch.until + 1),
        ):
            with pytest.raises(ValueError):
                queue.start(changed)
        with pytest.raises(sqlite3.IntegrityError):
            queue.start(replace(watch, wake=GEN))
        with pytest.raises(ValueError):
            wakes.run(ACTOR, "request", WAKE, 0, 10, None)
        with pytest.raises(FileNotFoundError):
            replace(queue, identity=GEN).status(WAKE, cancel=False)
        (wakes.GRANTS / ACTOR).write_text(OWNER)
        with pytest.raises(ValueError):
            queue.poll()


def test_cancel_during_remote_read_cannot_be_undone(queue: waits.Queue, watch: waits.Watch):
    def observe(identity: str) -> str:
        assert identity == ACTOR
        assert queue.status(WAKE, cancel=True)["state"] == "cancelled"
        return "offered"

    with patch.object(waits.Watch, "observe", return_value="queued"):
        queue.start(watch)
    with patch.object(waits.Watch, "observe", side_effect=observe):
        assert queue.poll() == 0
    with wakes.store(queue.root) as db:
        assert wakes.change(db, int(time.time()), "next") is None


def test_concurrent_deliveries_and_timer_failure(queue: waits.Queue, watch: waits.Watch):
    with patch.object(waits.Watch, "observe", return_value="pending"):
        with patch.object(waits, "timer", side_effect=OSError()), pytest.raises(OSError):
            queue.start(watch)
        with pytest.raises(ValueError):
            queue.status(WAKE, cancel=False)
        queue.start(watch)
    ready = Barrier(2)

    def observe(identity: str) -> str:
        ready.wait(timeout=5)
        return "offered"

    with patch.object(waits.Watch, "observe", side_effect=observe), ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(queue.poll) for _ in range(2)]
        assert sorted(f.result(timeout=6) for f in futures) == [0, 1]


def test_expiry_during_read_discards_late_result(queue: waits.Queue, watch: waits.Watch):
    with patch.object(waits.Watch, "observe", return_value="pending"):
        queue.start(watch)
    with (
        patch.object(waits.Watch, "observe", return_value="active"),
        patch.object(time, "time", side_effect=[watch.until - 1, watch.until, watch.until]),
    ):
        assert queue.poll() == 0
        assert queue.status(WAKE, cancel=False)["state"] == "expired"


def test_users_install_only_fixed_unprivileged_units(tmp_path: Path):
    with patch.object(waits, "UNITS", tmp_path):
        waits.install()
    service = (tmp_path / "domain-wait.service").read_text()
    assert "ExecStart=/usr/local/bin/domain --require-version 1 wait poll" in service
    assert "NoNewPrivileges=yes" in service
    assert "OnUnitInactiveSec=" in (tmp_path / waits.TIMER).read_text()


def test_wake_polls_collect_old_waits_but_keep_their_delivery_receipts(
    queue: waits.Queue, watch: waits.Watch
):
    now = watch.until - 5
    with (
        patch.object(time, "time", return_value=now),
        patch.object(waits.Watch, "observe", return_value="active"),
    ):
        queue.start(watch)
        wakes.run(ACTOR, "claim", WAKE, 0, 0, GRANT)
        wakes.run(ACTOR, "ack", WAKE, 0, 0, GRANT)
    deadline = watch.until + wakes.DAY
    for instant, keep in ((deadline - 1, True), (deadline, False)):
        with patch.object(time, "time", return_value=instant):
            assert wakes.run(ACTOR, "next", None, 0, 0, GRANT)["wake"] is None
        with wakes.store(queue.root) as db:
            assert (waits.current(db, WAKE) is not None) is keep
            assert db.execute("SELECT state FROM requests").fetchall() == [("acknowledged",)]


def test_wait_timer_cleans_old_wake_receipts_and_preserves_claims(
    queue: waits.Queue, watch: waits.Watch
):
    now = watch.until - 10
    with wakes.store(queue.root) as db:
        wakes.change(db, now - wakes.DAY - 1, "request", OWNER, ttl=1)
        wakes.change(db, now, "request", TICKET)
        wakes.change(db, now, "claim", TICKET)
        db.execute("INSERT INTO waits VALUES (?,?,?,?,?,?,?,'waiting',0)", watch.columns())
    with (
        patch.object(time, "time", return_value=now),
        patch.object(waits.Watch, "observe", return_value="pending"),
    ):
        assert queue.poll() == 0
    with wakes.store(queue.root) as db:
        assert db.execute("SELECT request,state FROM requests").fetchall() == [(TICKET, "claimed")]
        assert waits.current(db, WAKE) == (watch, "waiting")


def test_rejected_grant_change_rolls_back_both_collections(queue: waits.Queue, watch: waits.Watch):
    with wakes.store(queue.root) as db:
        wakes.change(db, watch.until, "request", TICKET, ttl=1)
        db.execute("INSERT INTO waits VALUES (?,?,?,?,?,?,?,'waiting',0)", watch.columns())
    with (
        patch.object(time, "time", return_value=watch.until + wakes.DAY + 1),
        patch.object(Path, "read_text", side_effect=[GRANT, GEN]),
        pytest.raises(ValueError),
    ):
        wakes.run(ACTOR, "capacity", None, 0, 0, None)
    with wakes.store(queue.root) as db:
        assert db.execute("SELECT request FROM requests").fetchall() == [(TICKET,)]
        assert waits.current(db, WAKE) == (watch, "waiting")


def test_signed_in_capacity_reports_aggregate_pressure_only(
    queue: waits.Queue, capsys: pytest.CaptureFixture[str]
):
    with patch.object(cli, "identity_for", return_value={"identity": ACTOR}):
        cli.main(["--require-version", "1", "wake", "capacity"])
    with wakes.store(queue.root) as db:
        assert json.loads(capsys.readouterr().out) == {
            "version": VERSION,
            "capacity": wakes.capacity(db),
        }
        assert not wakes.capacity(db)["pressure"]
        now = int(time.time())
        for n in range(24):
            assert not wakes.capacity(db)["pressure"]
            wakes.change(db, now, "request", str(UUID(int=n + 10)), ttl=10)
        assert wakes.capacity(db)["pressure"]
        assert wakes.capacity(db)["pending_wakes"] == 24
        wakes.change(db, now + 10, "next")
        assert not wakes.capacity(db)["pressure"]


def test_wait_pressure_releases_on_deadline_before_collection(
    queue: waits.Queue, watch: waits.Watch
):
    with wakes.store(queue.root) as db:
        for n in range(24):
            item = replace(watch, wake=str(UUID(int=n + 10)), request=str(UUID(int=n + 100)))
            db.execute("INSERT INTO waits VALUES (?,?,?,?,?,?,?,'waiting',0)", item.columns())
        assert wakes.capacity(db)["pressure"]
        assert wakes.capacity(db)["pending_waits"] == 24
        wakes.change(db, watch.until, "next")
        assert not wakes.capacity(db)["pressure"]
        assert db.execute("SELECT count(*) FROM waits WHERE state='expired'").fetchone() == (24,)
        wakes.change(db, watch.until + wakes.DAY, "next")
        assert db.execute("SELECT count(*) FROM waits").fetchone() == (0,)
