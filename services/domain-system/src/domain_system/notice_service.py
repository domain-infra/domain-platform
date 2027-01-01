"""Automatic System approval dispatch and independent, read-only local Health."""

import json
import os
import sys
from pathlib import Path

from domain_delegation import schema
from domain_health import (
    Assessment,
    Directory,
    Policy,
    Record,
    Status,
    deploy,
    effective,
    publish,
    retrieve,
)
from domain_notifications import delivery
from domain_notifications.event import Channel

from domain_system import approval_notices, notice_alerts
from domain_system.accounts import unique_fields
from domain_system.approval_notices import Schedule
from domain_system.contact_setup import key
from domain_system.contacts import require
from domain_system.initialize import CONFIG
from domain_system.interface import VERSION

PLAN = CONFIG / "notices.json"
ROOT = Path("/run/domain-notices")
UNITS = Path("/run/systemd/system")
INTERVAL = 10
TIMEOUT = 40
DELAY = TIMEOUT + 5
SERVICE = f"""[Unit]
Description=Domain approval notification check for %i
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB -m domain_system.notice_service poll %i
StandardOutput=null
StandardError=null
NoNewPrivileges=yes
CapabilityBoundingSet=
UMask=0077
LimitCORE=0
TasksMax=8
MemoryMax=96M
MemorySwapMax=0
TimeoutStartSec={TIMEOUT}
TimeoutStopSec=2
"""
TIMER = f"""[Timer]
OnActiveSec=2s
OnUnitInactiveSec={INTERVAL}s
AccuracySec=1s
"""
OUTCOMES = {
    "empty": (Status.HEALTHY, "no-pending-review"),
    "delivered": (Status.HEALTHY, "transport-accepted"),
    "pending": (Status.DEGRADED, "delivery-retrying"),
    "delivering": (Status.DEGRADED, "delivery-outstanding"),
    "revoked": (Status.UNHEALTHY, "delivery-revoked"),
    "expired": (Status.UNHEALTHY, "delivery-expired"),
    "failed": (Status.UNHEALTHY, "delivery-exhausted"),
}


def configured() -> dict[str, Schedule]:
    try:
        raw = PLAN.read_bytes()
    except FileNotFoundError:
        return {}
    require(len(raw) <= 16384)
    packet = schema.mapping(json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields))
    require(
        packet.keys() == {"version", "schedules"} and schema.natural(packet["version"]) == VERSION
    )
    items = schema.mapping(packet["schedules"])
    require(0 < len(items) <= 128)
    result: dict[str, Schedule] = {}
    for name, value in items.items():
        data = schema.mapping(value)
        require(data.keys() == {"resource", "provider", "entity"})
        result[name] = Schedule(
            schema.name(name),
            schema.name(data["resource"]),
            Channel(schema.name(data["provider"])),
            key(data["entity"]),
        )
    require(len({job.entity for job in result.values()}) == len(result))
    require(len({(job.resource, job.provider) for job in result.values()}) == len(result))
    return result


def install(revision: str, *, fresh: bool) -> None:
    """Enable only operator-enrolled schedules. An outage cannot prevent a login."""
    schedules = configured()
    if not schedules:
        return
    ROOT.mkdir(mode=0o700)
    wants = UNITS / "timers.target.wants"
    wants.mkdir(exist_ok=True)
    (UNITS / "domain-notices@.service").write_text(SERVICE)
    (UNITS / "domain-notices@.timer").write_text(TIMER)
    when = approval_notices.now()
    for name, job in schedules.items():
        policy = Policy(job.entity, revision, when, INTERVAL, DELAY)
        if fresh:
            delivery.initialize(approval_notices.store(name))
        path = ROOT / name
        path.mkdir(mode=0o700)
        deploy(Directory(path), policy, now=when)
        (wants / f"domain-notices@{name}.timer").symlink_to("../domain-notices@.timer")


def current(job: Schedule) -> Record:
    record = retrieve(Directory(ROOT / job.name), job.entity)
    if record is None:
        raise ValueError
    return record


def tick(name: str) -> None:
    job = configured()[schema.name(name)]
    policy = current(job).policy
    try:
        state = approval_notices.run("poll", job)
        status, summary = OUTCOMES[state]
    except Exception:
        # A refused owner check, a missing store or an admission failure is
        # never evidence that the inbox is empty. Keep private data local.
        status, summary = Status.UNHEALTHY, "notice-unavailable"
    when = approval_notices.now()
    # The owner can still read this escalation when the worker, collector
    # or transport goes away. A failed alert write must not mask local Health.
    try:
        notice_alerts.record(
            approval_notices.store(name).parent,
            name,
            policy.entity,
            policy.revision,
            when,
            policy.cadence + policy.delay,
            fault=summary if status == Status.UNHEALTHY else "",
            retrying=status == Status.DEGRADED,
            accepted=summary == "transport-accepted",
        )
    finally:
        publish(Directory(ROOT / name), policy, Assessment(when, status, summary), now=when)


def health(name: str) -> tuple[Status, str]:
    """Pure read. A stopped timer or inaccessible state cannot replay old success."""
    try:
        record = current(configured()[schema.name(name)])
        status = effective(record, now=approval_notices.now())
        if status in (Status.STALE, Status.UNKNOWN) or record.latest is None:
            return status, "observation-unavailable"
        return status, record.latest.summary
    except Exception:
        return Status.UNKNOWN, "observation-unavailable"


def main() -> None:
    require(os.getuid() == os.geteuid() == 0)
    action, name = sys.argv[1:]
    if action == "provision":
        print(approval_notices.run(action, configured()[schema.name(name)]))
        return
    if action == "poll":
        tick(name)
        return
    require(action == "health")
    status, summary = health(name)
    print(status.value, summary)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Notice service unavailable") from None
