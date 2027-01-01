"""Timer configuration, protected publication and observation without a transport."""

import json
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest
from domain_health import Status

from domain_system import approval_notices, contact_ssh
from domain_system import notice_service as monitor

ENTITY = str(UUID(int=6))
REVISION = "a" * 40
RESOURCE = "repository"
HUMAN = {"resource": RESOURCE, "provider": "ntfy", "entity": ENTITY}
AGENT = {"resource": RESOURCE, "provider": "wake", "entity": str(UUID(int=7))}


@pytest.fixture
def installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    tmp_path.chmod(0o700)
    monkeypatch.setattr(monitor, "ROOT", tmp_path / "observations")
    monkeypatch.setattr(monitor, "UNITS", tmp_path / "units")
    monkeypatch.setattr(monitor, "PLAN", tmp_path / "notices.json")
    monkeypatch.setattr(contact_ssh, "BOOK", tmp_path / "contacts")
    monkeypatch.setattr(approval_notices, "now", lambda: 100)
    monitor.UNITS.mkdir()
    monitor.PLAN.write_text(json.dumps({"version": 1, "schedules": {RESOURCE: HUMAN}}))


def test_timer_is_opt_in_and_bound_to_installed_release(installed: None):
    with patch.object(approval_notices, "run") as dispatch:
        monitor.install(REVISION, fresh=True)
        dispatch.assert_not_called()
    assert approval_notices.store(RESOURCE).is_file()
    timer = monitor.UNITS / "timers.target.wants" / f"domain-notices@{RESOURCE}.timer"
    assert timer.is_symlink() and timer.read_text() == monitor.TIMER
    assert "OnUnitInactiveSec=" in monitor.TIMER
    unit = (monitor.UNITS / "domain-notices@.service").read_text()
    assert "domain_system.notice_service poll %i" in unit and "StandardError=null" in unit
    assert monitor.current(monitor.configured()[RESOURCE]).policy.revision == REVISION
    assert monitor.health(RESOURCE)[0] == Status.UNKNOWN


def test_no_configuration_keeps_bootstrap_independent(installed: None):
    monitor.PLAN.unlink()
    monitor.install(REVISION, fresh=True)
    assert not monitor.ROOT.exists() and not list(monitor.UNITS.iterdir())


def test_normal_boot_cannot_recreate_missing_durable_delivery_state(installed: None):
    monitor.install(REVISION, fresh=False)
    assert not approval_notices.store(RESOURCE).exists()


@pytest.mark.parametrize(
    "bad",
    [
        b'{"version":true,"schedules":{}}',
        b'{"version":1,"schedules":{}}',
        b'{"version":1,"schedules":{"../x":"bad"}}',
        b'{"version":1,"version":1,"schedules":{}}',
        json.dumps(
            {"version": 1, "schedules": {"a": HUMAN, "b": AGENT | {"entity": ENTITY}}}
        ).encode(),
        json.dumps({"version": 1, "schedules": {"a": HUMAN}, "recipient": "bad"}).encode(),
        json.dumps({"version": 1, "schedules": {"a\\nb": ENTITY}}).encode(),
        json.dumps(
            {"version": 1, "schedules": {"a": HUMAN | {"entity": str(UUID(int=0))}}}
        ).encode(),
    ],
)
def test_only_typed_local_schedule_inputs(installed: None, bad: bytes):
    monitor.PLAN.write_bytes(bad)
    with pytest.raises(ValueError):
        monitor.install(REVISION, fresh=True)
    assert not list(monitor.UNITS.iterdir())


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("empty", Status.HEALTHY),
        ("delivered", Status.HEALTHY),
        ("pending", Status.DEGRADED),
        ("delivering", Status.DEGRADED),
        ("revoked", Status.UNHEALTHY),
        ("failed", Status.UNHEALTHY),
        ("expired", Status.UNHEALTHY),
        ("unexpected", Status.UNHEALTHY),
    ],
)
def test_health_is_observational_and_expires(installed: None, state: str, expected: Status):
    monitor.install(REVISION, fresh=False)
    with patch.object(approval_notices, "run", return_value=state) as dispatch:
        monitor.tick(RESOURCE)
        assert monitor.health(RESOURCE)[0] == expected
        with patch.object(
            approval_notices, "now", return_value=100 + monitor.INTERVAL + monitor.DELAY + 1
        ):
            assert monitor.health(RESOURCE) == (Status.STALE, "observation-unavailable")
        dispatch.assert_called_once_with("poll", monitor.configured()[RESOURCE])


def test_outage_is_visible_without_leaking_data_and_recovers(installed: None):
    monitor.install(REVISION, fresh=False)
    with patch.object(
        approval_notices, "run", side_effect=ValueError("synthetic private content")
    ):
        monitor.tick(RESOURCE)
    assert monitor.health(RESOURCE) == (Status.UNHEALTHY, "notice-unavailable")
    assert b"synthetic" not in (monitor.ROOT / RESOURCE / "health.json").read_bytes()
    with (
        patch.object(approval_notices, "run", return_value="delivered"),
        patch.object(approval_notices, "now", return_value=111),
    ):
        monitor.tick(RESOURCE)
        assert monitor.health(RESOURCE) == (Status.HEALTHY, "transport-accepted")
    assert monitor.health(RESOURCE)[0] == Status.UNKNOWN
    (monitor.ROOT / RESOURCE / "health.json").write_bytes(b"bad")
    assert monitor.health(RESOURCE)[0] == Status.UNKNOWN


@pytest.mark.parametrize(
    "change",
    [
        {"provider": "email"},
        {"resource": "../example"},
        {"recipient": "other"},
        {"provider": "ntfy"},
        {"entity": ENTITY},
    ],
)
def test_schedules_refuse_duplicate_poll_or_entity_and_arbitrary_destinations(
    installed: None, change: dict[str, str]
):
    monitor.PLAN.write_text(
        json.dumps({"version": 1, "schedules": {"a": HUMAN, "b": AGENT | change}})
    )
    with pytest.raises(ValueError):
        monitor.install(REVISION, fresh=True)
    assert not monitor.ROOT.exists()


def test_isolate_agent_and_portal_queues_and_health(installed: None):
    monitor.PLAN.write_text(
        json.dumps({"version": 1, "schedules": {"people": HUMAN, "agents": AGENT}})
    )
    monitor.install(REVISION, fresh=True)
    assert not approval_notices.store("people").samefile(approval_notices.store("agents"))
    with patch.object(approval_notices, "run", side_effect=[OSError, "delivered"]):
        monitor.tick("people")
        monitor.tick("agents")
    assert monitor.health("people") == (Status.UNHEALTHY, "notice-unavailable")
    assert monitor.health("agents") == (Status.HEALTHY, "transport-accepted")
