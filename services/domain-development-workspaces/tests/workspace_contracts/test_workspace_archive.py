"""The host cannot recycle a started tenancy on a cleanup receipt alone."""

from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from domain_archive import Receipt
from domain_config.statements import canonical, unpack

from domain_development_workspaces.scheduler import Refused, State
from workspace_contracts.test_development_channel import Site
from workspace_contracts.workspace_archives import proof
from workspace_contracts.workspace_keys import HOST_KEY, client


@pytest.mark.parametrize("withdrawal", ["release", "expiry", "revocation"])
@pytest.mark.parametrize("lost_start", [True, False])
def test_archive_outage_blocks_reuse_until_verified_cleanup(
    tmp_path: Path, withdrawal: str, lost_start: bool
):
    site = Site(tmp_path)
    item = site.claim(site.submit())
    slot, link = site.slots[0], site.links[0]
    assert slot.reserve(item)
    start = slot.running(item, uuid4(), HOST_KEY)
    if not lost_start:
        link.exchange(site.service, start)
    grant = item.permission
    if withdrawal == "expiry":
        site.now = item.deadline
    elif withdrawal == "revocation":
        del site.grants[grant.request]
    else:
        site.service.cancel(grant.consumer, grant.request)
    assert site.poll() == (State.RECLAIMING, item)
    held = slot.withdraw(item)
    record = proof(item.generation, created=site.now)
    with pytest.raises(Refused):
        slot.preserve(held, record, lambda _held, _archive: False)
    with pytest.raises(Refused):
        slot.retire(held, lambda _: True, unprovisioned=lambda _: True)
    assert slot.current() == held
    other = site.claim(site.submit())
    waiting = site.submit()
    assert other.system != item.system and site.poll() == (State.RECLAIMING, item)
    assert site.service.status(waiting.consumer, waiting.request).state == State.QUEUED
    slot = replace(slot)
    archive = slot.preserve(
        held, record, lambda reservation, evidence: reservation == held and evidence == record
    )
    assert archive == record.record.description.archive
    with pytest.raises(Refused):
        slot.retire(held, lambda _: False)
    assert slot.current() == held
    assert replace(slot).preserve(held, record, lambda _held, _archive: False) == archive
    result = slot.retire(held, lambda r: r == held)
    assert replace(slot).retire(held, lambda _: False) == result
    assert record.version.version_id.encode() not in result
    assert (
        record.inventory.encode() not in result
        and record.version.target.bucket.encode() not in result
    )
    assert unpack(result)["archive"] == str(archive)
    link.exchange(site.service, result)
    link.exchange(site.service, result)
    for altered in (None, str(uuid4())):
        with pytest.raises(Refused):
            link.exchange(site.service, canonical(unpack(result) | {"archive": altered}))
    assert site.claim(waiting).system == item.system
    assert site.poll(1) == (State.PROVISIONING, other)


def test_partial_launch_needs_positive_proof_of_no_workspace(tmp_path: Path):
    site = Site(tmp_path)
    item = site.claim(site.submit())
    slot = site.slots[0]
    assert slot.reserve(item)
    held = slot.withdraw(item)
    assert held.invocation is None
    with pytest.raises(Refused):
        slot.retire(held, lambda _: True)
    with pytest.raises(Refused):
        slot.retire(held, lambda _: True, unprovisioned=lambda _: False)
    assert slot.current() == held
    packet = slot.retire(held, lambda _: True, unprovisioned=lambda r: r == held)
    assert unpack(packet)["archive"] is None


def test_archive_is_bound_to_reclaiming_generation_and_independent_version(tmp_path: Path):
    site = Site(tmp_path)
    item = site.claim(site.submit())
    slot = site.slots[0]
    assert slot.reserve(item)
    slot.running(item, uuid4(), HOST_KEY)
    record = proof(item.generation)
    active = slot.current()
    assert active
    with pytest.raises(Refused):
        slot.preserve(active, record, lambda _held, _archive: True)
    held = slot.withdraw(item)
    for invalid in (
        proof(uuid4()),
        proof(item.generation, created=101),
        proof(item.generation, days=89),
    ):
        with pytest.raises(Refused):
            slot.preserve(held, invalid, lambda _held, _archive: True)
    slot.preserve(held, record, lambda _held, _archive: True)
    pin = Receipt(1, "ff" * 32)
    for changed in (
        proof(item.generation),
        replace(record, inventory="ab" * 32),
        replace(record, version=replace(record.version, version_id="another")),
        replace(
            record,
            version=replace(
                record.version, target=replace(record.version.target, bucket="another")
            ),
        ),
        replace(
            record,
            record=replace(record.record, receipt=pin),
            version=replace(record.version, target=replace(record.version.target, pin=pin)),
        ),
    ):
        with pytest.raises(Refused):
            slot.preserve(held, changed, lambda _held, _archive: True)
    site.now = record.record.description.created + 90 * 86400
    with pytest.raises(Refused):
        slot.preserve(held, record, lambda _held, _archive: True)
    assert slot.current() == held
    with pytest.raises(Refused):
        slot.retire(held, lambda _: True)
    fresh = proof(item.generation, created=site.now)
    slot.preserve(held, fresh, lambda r, e: r == held and e == fresh)
    assert unpack(slot.retire(held, lambda _: True))["archive"] == str(
        fresh.record.description.archive
    )


def test_service_rejects_missing_or_reused_archive_after_start(tmp_path: Path):
    site = Site(tmp_path)
    archive = uuid4()
    for i in range(2):
        item = site.claim(site.submit())
        site.service.started(item, client(uuid4()))
        site.service.cancel(item.permission.consumer, item.permission.request)
        site.service.reconcile()
        with pytest.raises(Refused):
            site.service.retired(item, uuid4(), archive=None)
        if i:
            with pytest.raises(Refused):
                site.service.retired(item, uuid4(), archive=archive)
        else:
            site.service.retired(item, uuid4(), archive=archive)


def test_metadata_and_ciphertext_must_name_the_same_archive():
    evidence = proof(uuid4())
    info = evidence.record.description
    for invalid in (
        replace(info, kind="repository"),
        replace(info, retain_until=None),
        replace(info, archive=uuid4()),
    ):
        with pytest.raises(Refused):
            replace(evidence, record=replace(evidence.record, description=invalid))
    with pytest.raises(Refused):
        replace(evidence, record=replace(evidence.record, receipt=Receipt(7, "12" * 32)))


def test_replay_after_archive_expiration_keeps_original_release(tmp_path: Path):
    site = Site(tmp_path)
    item = site.claim(site.submit())
    slot = site.slots[0]
    assert slot.reserve(item)
    slot.running(item, uuid4(), HOST_KEY)
    held = slot.withdraw(item)
    evidence = proof(item.generation)
    with pytest.raises(Refused):
        replace(slot, retention=86400).current()
    slot.preserve(held, evidence, lambda r, e: r == held and e == evidence)
    result = slot.retire(held, lambda _: True)
    site.now += 90 * 86400
    assert slot.retire(held, lambda _: False) == result
    assert slot.current() is None
