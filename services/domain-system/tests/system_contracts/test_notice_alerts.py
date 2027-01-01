"""Independent owner observation of exhausted approval delivery and recovery."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_health import Status

from domain_system import approval_notices, contact_ssh
from domain_system import notice_alerts as alerts
from domain_system import notice_service as monitor

ENTITY = UUID(int=8)
REVISION = "b" * 40


@pytest.fixture
def owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    queue = tmp_path / ".local/share/domain-system/home/.contacts"
    queue.mkdir(parents=True, mode=0o700)
    config = tmp_path / ".config/domain-system/config/notices.json"
    config.parent.mkdir(parents=True, mode=0o700)
    config.write_text(
        json.dumps(
            {
                "version": 1,
                "schedules": {
                    "example": {"resource": "example", "provider": "ntfy", "entity": str(ENTITY)}
                },
            }
        )
    )
    config.chmod(0o600)
    units = tmp_path / "units"
    units.mkdir()
    monkeypatch.setattr(contact_ssh, "BOOK", queue / "registry.sqlite3")
    monkeypatch.setattr(monitor, "UNITS", units)
    monkeypatch.setattr(monitor, "ROOT", tmp_path / "runtime")
    monkeypatch.setattr(monitor, "PLAN", config)
    monkeypatch.setattr(approval_notices, "now", lambda: 100)
    monitor.install(REVISION, fresh=True)
    return queue


def tick(at: int, result: str):
    with (
        patch.object(approval_notices, "now", return_value=at),
        patch.object(approval_notices, "run", return_value=result),
    ):
        monitor.tick("example")


def test_incident_survives_repeated_failure_empty_inbox_and_outage(owner: Path, tmp_path: Path):
    file = alerts.path(owner, "example")
    tick(100, "pending")
    assert alerts.observe(tmp_path, "example", REVISION, 100) == "retrying"
    for t, result in enumerate(("failed", "failed", "unavailable", "empty"), 101):
        tick(t, result)
        assert alerts.observe(tmp_path, "example", REVISION, t) == "delivery-exhausted"
        alert = alerts.read(file)
        assert alert.opened == 101 and alert.resolved == 0
    tick(105, "pending")
    assert alerts.observe(tmp_path, "example", REVISION, 105) == "recovering"
    tick(106, "delivered")
    tick(107, "empty")
    assert alerts.observe(tmp_path, "example", REVISION, 107) == "recovered"
    assert alerts.read(file).resolved == 106
    assert file.stat().st_size <= alerts.LIMIT and file.stat().st_mode & 0o777 == 0o600
    assert set(owner.iterdir()) == {file, approval_notices.store("example")}
    tick(108, "revoked")
    assert alerts.read(file).opened == 108 and alerts.read(file).resolved == 0
    assert alerts.observe(tmp_path, "example", REVISION, 108) == "delivery-revoked"


def test_overlapping_schedules_both_publish_alerts(owner: Path):
    human = alerts.path(owner, "human-repository")
    agent = alerts.path(owner, "agent-repository")
    reading = Event()
    release = Event()
    read = alerts.read

    def hold_first(target: Path) -> alerts.Alert:
        if target == human:
            reading.set()
            assert release.wait(5)
        return read(target)

    def publish(name: str, entity: UUID, fault: str):
        alerts.record(
            owner, name, entity, REVISION, 100, 55, fault=fault, retrying=False, accepted=False
        )

    with patch.object(alerts, "read", side_effect=hold_first), ThreadPoolExecutor(2) as pool:
        first = pool.submit(publish, "human-repository", ENTITY, "notice-unavailable")
        try:
            assert reading.wait(5)
            second = pool.submit(publish, "agent-repository", UUID(int=9), "")
            with pytest.raises(TimeoutError):
                second.result(timeout=0.1)
        finally:
            release.set()
        first.result(timeout=5)
        second.result(timeout=5)

    assert read(human).state(100) == "notice-unavailable"
    assert read(agent).state(100) == "clear"


def test_pending_ends_without_acceptance(owner: Path, tmp_path: Path):
    tick(100, "delivering")
    tick(101, "empty")
    assert alerts.observe(tmp_path, "example", REVISION, 101) == "delivery-unconfirmed"


def test_host_can_read_without_system_or_contact_transport(owner: Path, tmp_path: Path):
    tick(100, "unknown")
    (monitor.ROOT / "example" / "health.json").unlink()
    with patch.object(approval_notices, "run") as dispatch:
        assert alerts.observe(tmp_path, "example", REVISION, 102) == "notice-unavailable"
        assert alerts.observe(tmp_path, "example", REVISION, 156) == "stale"
        assert alerts.observe(tmp_path, "example", REVISION, 99) == "unknown"
        dispatch.assert_not_called()


@pytest.mark.parametrize(
    "fault",
    [
        "symlink",
        "link",
        "mode",
        "config-mode",
        "large",
        "unsafe",
        "identity",
        "revision",
        "malformed",
    ],
)
def test_untrusted_data_never_reaches_the_console(owner: Path, tmp_path: Path, fault: str):
    tick(100, "failed")
    file = alerts.path(owner, "example")
    revision = REVISION
    if fault == "symlink":
        file.rename(owner / "other")
        file.symlink_to("other")
    elif fault == "link":
        (owner / "other").hardlink_to(file)
    elif fault == "mode":
        file.chmod(0o644)
    elif fault == "config-mode":
        monitor.PLAN.chmod(0o660)
    elif fault == "large":
        file.write_bytes(b"x" * 2048)
    elif fault == "unsafe":
        file.write_bytes(file.read_bytes().replace(b"delivery-exhausted", b"arbitrary"))
    elif fault == "identity":
        monitor.PLAN.write_text(
            json.dumps(
                {
                    "version": 1,
                    "schedules": {
                        "example": {
                            "resource": "example",
                            "provider": "ntfy",
                            "entity": str(uuid4()),
                        }
                    },
                }
            )
        )
    elif fault == "revision":
        revision = "c" * 40
    else:
        file.write_bytes(b"{}")
    with pytest.raises((TypeError, ValueError, OSError)):
        alerts.observe(tmp_path, "example", revision, 104)


def test_corrupt_owner_record_cannot_hide_live_health(owner: Path):
    file = alerts.path(owner, "example")
    file.write_bytes(b"broken")
    file.chmod(0o600)
    with pytest.raises(ValueError):
        tick(100, "failed")
    assert monitor.health("example") == (Status.UNHEALTHY, "delivery-exhausted")
    assert file.read_bytes() == b"broken"


def test_reject_old_observation_and_cleanup_on_failed_write(owner: Path):
    tick(105, "empty")
    file = alerts.path(owner, "example")
    before = file.read_bytes()
    with pytest.raises(ValueError):
        alerts.record(
            owner,
            "example",
            ENTITY,
            REVISION,
            104,
            55,
            fault="notice-unavailable",
            retrying=False,
            accepted=False,
        )
    with patch.object(os, "replace", side_effect=OSError), pytest.raises(OSError):
        alerts.record(
            owner, "example", ENTITY, REVISION, 106, 55, fault="", retrying=False, accepted=True
        )
    assert file.read_bytes() == before
    assert set(owner.iterdir()) == {file, approval_notices.store("example")}
