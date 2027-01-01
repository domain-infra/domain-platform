"""Account allocations shared by the System and the mapped host quota check."""

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import NotRequired, TypedDict, cast
from uuid import UUID

from domain_notifications.event import clock, valid

from domain_system.accounts import Directory, canonical, check_purpose, unique_fields
from domain_system.contacts import require


def check_pool(uids: tuple[int, ...]) -> None:
    require(bool(uids) and all(type(uid) is int and 1000 <= uid < 60000 for uid in uids))
    require(len(set(uids)) == len(uids))


@dataclass(frozen=True, slots=True)
class InvitationGrant:
    administrator: str
    purpose: str
    uids: tuple[int, ...]
    until: int
    repair_credentials: bool = False
    manage_lifecycle: bool = False

    def __post_init__(self) -> None:
        require(type(self.repair_credentials) is bool and type(self.manage_lifecycle) is bool)
        valid(UUID(canonical(self.administrator)))
        check_purpose(self.purpose)
        check_pool(self.uids)
        clock(self.until)


@dataclass(frozen=True, slots=True)
class HostingGrant:
    """Current operator policy for an authenticated hosting app, never a request field."""

    app: UUID
    uids: tuple[int, ...]
    capacity: int
    setup_seconds: int
    until: int
    rotate_keys: bool = False
    manage_lifecycle: bool = False

    def __post_init__(self) -> None:
        valid(self.app)
        require(type(self.rotate_keys) is bool and type(self.manage_lifecycle) is bool)
        for n in (self.capacity, self.setup_seconds, self.until):
            clock(n)
            require(n > 0)
        check_pool(self.uids)
        require(self.capacity <= len(self.uids))


class InvitationAllocation(TypedDict):
    repair_credentials: NotRequired[bool]
    manage_lifecycle: NotRequired[bool]
    administrator: str
    purpose: str
    uids: list[int]
    until: int


class Allocation(TypedDict):
    generation: str
    uids: list[int]
    capacity: int
    setup_seconds: int
    until: int
    rotate_keys: NotRequired[bool]
    manage_lifecycle: NotRequired[bool]


@dataclass(frozen=True, slots=True)
class PublishingGrant:
    administrator: str
    uids: tuple[int, ...]
    until: int

    def __post_init__(self) -> None:
        valid(UUID(canonical(self.administrator)))
        require(bool(self.uids) and all(type(n) is int and 60000 <= n < 61000 for n in self.uids))
        require(len(set(self.uids)) == len(self.uids))
        clock(self.until)


class PublishingAllocation(TypedDict):
    administrator: str
    uids: list[int]
    until: int


@dataclass(frozen=True, slots=True)
class Policy:
    grants: dict[UUID, tuple[UUID, HostingGrant]]
    digest: bytes
    invitations: dict[UUID, InvitationGrant] = field(default_factory=dict[UUID, InvitationGrant])

    publishing: PublishingGrant | None = None

    @property
    def allocated(self) -> set[int]:
        return self.uids | (set(self.publishing.uids) if self.publishing else set())

    def __call__(self, app: UUID, generation: UUID) -> HostingGrant:
        approved, grant = self.grants[app]
        require(approved == generation and grant.app == app)
        return grant

    @property
    def uids(self) -> set[int]:
        return {uid for _, grant in self.grants.values() for uid in grant.uids} | {
            uid for entry in self.invitations.values() for uid in entry.uids
        }


def read(
    source: bytes, directory: Directory, invitations: bytes = b"{}", publishing: bytes = b"{}"
) -> Policy:
    data: dict[str, object] = json.loads(source, object_pairs_hook=unique_fields)
    require(type(data) is dict)
    publishers = {p.identity: p.generation for p in directory.publishers if p.state == "active"}
    reserved = {u.uid for u in directory.users} | {g.gid for g in directory.groups}
    grants: dict[UUID, tuple[UUID, HostingGrant]] = {}
    for identifier, raw in data.items():
        require(type(raw) is dict)
        entry = cast(Allocation, raw)
        require(
            set(entry) - {"rotate_keys", "manage_lifecycle"}
            == {"generation", "uids", "capacity", "setup_seconds", "until"}
        )
        app = UUID(canonical(identifier))
        generation = UUID(canonical(entry["generation"]))
        require(publishers.get(identifier) == generation and type(entry["uids"]) is list)
        grant = HostingGrant(
            app,
            tuple(entry["uids"]),
            entry["capacity"],
            entry["setup_seconds"],
            entry["until"],
            entry.get("rotate_keys", False),
            entry.get("manage_lifecycle", False),
        )
        require(reserved.isdisjoint(grant.uids))
        reserved.update(grant.uids)
        grants[app] = (generation, grant)
    issuers: dict[UUID, InvitationGrant] = {}
    authorities = {
        a.identity for a in (*directory.users, *directory.groups) if a.state == "active"
    }
    grants_by_id: dict[str, object] = json.loads(invitations, object_pairs_hook=unique_fields)
    require(type(grants_by_id) is dict)
    for identifier, value in grants_by_id.items():
        require(type(value) is dict)
        fields = cast(InvitationAllocation, value)
        authority = UUID(canonical(identifier))
        valid(authority)
        require(
            fields.keys() - {"repair_credentials", "manage_lifecycle"}
            == {"administrator", "purpose", "uids", "until"}
        )
        require(type(fields["uids"]) is list)
        delegation = InvitationGrant(
            fields["administrator"],
            fields["purpose"],
            tuple(fields["uids"]),
            fields["until"],
            fields.get("repair_credentials", False),
            fields.get("manage_lifecycle", False),
        )
        require(delegation.administrator in authorities and reserved.isdisjoint(delegation.uids))
        reserved.update(delegation.uids)
        issuers[authority] = delegation
    allocation: object = json.loads(publishing, object_pairs_hook=unique_fields)
    require(type(allocation) is dict)
    pool = None
    if allocation:
        slots = cast(PublishingAllocation, allocation)
        require(slots.keys() == {"administrator", "uids", "until"} and type(slots["uids"]) is list)
        pool = PublishingGrant(slots["administrator"], tuple(slots["uids"]), slots["until"])
        reserved.update(p.uid for p in directory.publishers)
        require(pool.administrator in authorities and reserved.isdisjoint(pool.uids))
    digest = hashlib.sha256(b"\0".join((source, invitations, publishing))).digest()
    return Policy(grants, digest, issuers, pool)


FROZEN = Path("/run/domain-hosting.sha256")


def source(path: Path) -> bytes:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return b"{}"
    require(
        info.st_uid == os.geteuid() and info.st_mode == stat.S_IFREG | 0o600 and info.st_nlink == 1
    )
    return path.read_bytes()


def load(config: Path, directory: Directory) -> Policy:
    return read(
        source(config / "hosting.json"),
        directory,
        source(config / "invitations.json"),
        source(config / "publishing.json"),
    )
