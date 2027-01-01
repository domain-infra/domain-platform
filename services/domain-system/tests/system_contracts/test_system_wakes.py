"""Only the current UID and active System grant can address a self-wake queue."""

import json
import os
from pathlib import Path
from uuid import UUID

import pytest

from domain_system import cli, wakes
from domain_system.accounts import Directory, User


def key(value: int) -> str:
    return str(UUID(int=value))


ONE = key(1)
TWO = key(2)
GRANT = key(3)
USER = User(ONE, "one", 1404, "active", False)
DIRECTORY = Directory((USER, User(TWO, "two", 1405, "active", False)), ())


@pytest.fixture
def queue(tmp_path: Path) -> Path:
    tmp_path.chmod(0o700)
    return tmp_path


def test_restart_due_order_and_idempotency(queue: Path):
    with wakes.store(queue) as db:
        original = wakes.change(db, 100, "request", ONE, 10, 20)
        assert original == {"request": ONE, "due": 110, "expires": 130, "state": "queued"}
        assert wakes.change(db, 105, "request", ONE, 10, 20) == original
        wakes.change(db, 105, "request", TWO, 5)
        assert wakes.change(db, 109, "next") is None
        with pytest.raises(ValueError):
            wakes.change(db, 109, "claim", ONE)
        with pytest.raises(ValueError):
            wakes.change(db, 110, "claim", TWO)
        with pytest.raises(ValueError):
            wakes.change(db, 110, "request", ONE, 2, 20)
    with wakes.store(queue) as db:
        assert wakes.change(db, 110, "next") == original
        first = wakes.change(db, 110, "claim", ONE)
        assert first and first["state"] == "claimed"
        assert wakes.change(db, 111, "claim", ONE) == first
        with pytest.raises(ValueError):
            wakes.change(db, 111, "cancel", ONE)
    with wakes.store(queue) as db:
        assert wakes.change(db, 112, "next") == first
        done = wakes.change(db, 112, "ack", ONE)
        assert done and done["state"] == "acknowledged"
        assert wakes.change(db, 113, "ack", ONE) == done
        assert wakes.change(db, 113, "request", ONE, 10, 20) == done
        assert wakes.change(db, 113, "next") == wakes.change(db, 113, "status", TWO)


def test_cancel_deadline_and_expiry(queue: Path):
    with wakes.store(queue) as db:
        wakes.change(db, 10, "request", ONE, delay=5, ttl=2)
        wakes.change(db, 10, "request", TWO, ttl=1)
        cancelled = wakes.change(db, 10, "cancel", ONE)
        assert cancelled and cancelled["state"] == "cancelled"
        assert wakes.change(db, 10, "cancel", ONE) == cancelled
        assert wakes.change(db, 10, "claim", TWO)
        assert wakes.change(db, 11, "next") is None
        expired = wakes.change(db, 11, "status", TWO)
        assert expired and expired["state"] == "expired"
        for action in ("claim", "ack", "cancel"):
            with pytest.raises(ValueError):
                wakes.change(db, 11, action, TWO)
        assert wakes.change(db, 17, "next") is None
        with pytest.raises(ValueError):
            wakes.change(db, 11 + wakes.DAY, "status", TWO)


@pytest.mark.parametrize(
    "request_id,delay,ttl",
    [
        ("other", 0, 1),
        (ONE, True, 1),
        (ONE, -1, 1),
        (ONE, 604801, 1),
        (ONE, 0, 0),
        (ONE, 1, 86401),
    ],
)
def test_bounds(request_id: str, delay: int, ttl: int, queue: Path):
    with wakes.store(queue) as db, pytest.raises(ValueError):
        wakes.change(db, 1, "request", request_id, delay, ttl)


def test_capacity_and_rollback(queue: Path):
    with wakes.store(queue) as db:
        for n in range(wakes.PENDING):
            wakes.change(db, 10, "request", key(n))
        assert wakes.change(db, 11, "request", ONE)
        with pytest.raises(ValueError):
            wakes.change(db, 11, "request", key(80))
    with pytest.raises(InterruptedError), wakes.store(queue) as db:
        wakes.change(db, 12, "cancel", ONE)
        raise InterruptedError
    with wakes.store(queue) as db:
        active = wakes.change(db, 13, "status", ONE)
        assert active and active["state"] == "queued"
        wakes.change(db, 13, "cancel", ONE)
        assert wakes.change(db, 13, "request", key(80))


def test_config_is_one_to_one(queue: Path):
    config = queue / "settings"
    assert wakes.declared(config, DIRECTORY) == {}
    config.touch(mode=0o600)
    for value in ({ONE: GRANT, TWO: GRANT}, {key(99): GRANT}, {ONE: "other"}):
        config.write_text(json.dumps(value))
        with pytest.raises(ValueError):
            wakes.declared(config, DIRECTORY)
    config.write_text(json.dumps({ONE: GRANT}))
    assert wakes.declared(config, DIRECTORY) == {ONE: GRANT}
    config.chmod(0o666)
    with pytest.raises(ValueError):
        wakes.declared(config, DIRECTORY)


def test_revoke_and_no_revival(queue: Path, monkeypatch: pytest.MonkeyPatch):
    root = queue / "storage"
    public = queue / "public"
    config = queue / "settings"
    config.touch(mode=0o600)
    config.write_text(json.dumps({ONE: GRANT}))
    monkeypatch.setattr(wakes, "ROOT", root)
    monkeypatch.setattr(wakes, "GRANTS", public)
    # Exercise owner checks with the unprivileged test runner's actual UID.
    uid = os.getuid()
    if not 1000 <= uid < 60000:
        pytest.skip("requires a conventional UID")
    directory = Directory((User(ONE, "one", uid, "active", False),), ())

    def simulated(path: Path, owner: int, group: int) -> None:
        assert owner in (-1, uid) and group == uid

    monkeypatch.setattr(os, "chown", simulated)
    wakes.install(directory, config)
    assert (public / ONE).read_text() == GRANT
    assert wakes.run(ONE, "request", key(9), 0, 60, None)["binding"] == GRANT
    path = root / GRANT / "queue"
    assert (root / GRANT).stat().st_mode & 0o777 == 0o710
    path.chmod(0o777)
    with pytest.raises(ValueError):
        wakes.run(ONE, "status", key(9), 0, 60, None)
    (public / ONE).unlink()
    wakes.install(directory, config)
    assert path.stat().st_mode & 0o777 == 0o700
    with pytest.raises(ValueError):
        wakes.run(ONE, "claim", key(9), 0, 60, key(7))
    with pytest.raises(FileNotFoundError):
        wakes.run(TWO, "next", None, 0, 60, GRANT)
    wakes.withdraw(ONE)
    wakes.install(directory, config)
    assert not (public / ONE).exists()
    config.write_text(json.dumps({ONE: key(4)}))
    wakes.install(directory, config)
    assert wakes.run(ONE, "next", None, 0, 60, key(4))["wake"] is None


def test_no_authority_or_cross_user_arguments(capsys: pytest.CaptureFixture[str]):
    for field in ("--thread", "--user", "--prompt", "--binding"):
        with pytest.raises(SystemExit):
            cli.main(["wake", "request", "--id", ONE, field, TWO])
        capture = capsys.readouterr()
        assert not capture.out and json.loads(capture.err)["error"] == "invalid_request"
