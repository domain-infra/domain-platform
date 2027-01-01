"""Verified Development System reports and fresh observations from enrolled hosts."""

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from uuid import UUID, uuid5

from domain_approvals import identity, instant
from domain_config.statements import canonical, unpack
from domain_delegation import Operation
from domain_delegation.schema import name, natural

from .channel import Channel
from .scheduler import Capacity, Refused, require


@dataclass(frozen=True, slots=True)
class Profile:
    """One verified guest configuration. Capacity and occupancy are separate observations."""

    identifier: UUID
    operation: str
    cpus: int
    memory_mib: int
    home_gib: int
    inodes: int
    project_gib: int
    project_inodes: int
    host_tasks: int
    nested: bool
    maximum: int
    image: str

    def __post_init__(self) -> None:
        identity(self.identifier)
        name(self.operation)
        require(re.fullmatch(r"[0-9a-f]{64}", self.image) is not None)
        for n in (
            self.cpus,
            self.memory_mib,
            self.home_gib,
            self.inodes,
            self.project_gib,
            self.project_inodes,
            self.host_tasks,
            self.maximum,
        ):
            instant(n)
            require(n > 0)
        require(type(self.nested) is bool)

    def offer(self, revision: UUID, team: UUID) -> Operation:
        label = (
            f"KVM {self.cpus} vCPU, {self.memory_mib} MiB. "
            f"Home {self.home_gib} GiB/{self.inodes} inodes. "
            f"Project {self.project_gib} GiB/{self.project_inodes} inodes. "
            f"{self.host_tasks} host tasks. "
            f"Rootless Docker, Buildx, Podman. Nested KVM {'yes' if self.nested else 'no'}."
        )
        return Operation(
            {
                "operation": self.operation,
                "revision": str(
                    uuid5(
                        revision, f"{self.identifier}:{self.image}:{label}:{self.maximum}:{team}"
                    )
                ),
                "description": label,
                "responsible": {"kind": "group", "id": str(team)},
                "eligibility": "requestable",
                "approval": "required",
                "lifetime": "lease",
                "renewable": False,
                "inputs": {"seconds": {"type": "integer", "min": 1, "max": self.maximum}},
                "requires": [],
            }
        )


@dataclass(frozen=True, slots=True)
class Qualification:
    """An owner-pinned report from the authenticated host, separate from live occupancy."""

    channel: Channel
    operation: str
    maximum: int
    digest: str
    report: bytes = field(repr=False)
    profile: Profile = field(init=False)

    def __post_init__(self) -> None:
        require(hashlib.sha256(self.report).hexdigest() == self.digest)
        data = unpack(self.report)
        image = data.get("image")
        nested = data.get("nested_kvm")
        if not isinstance(image, str) or type(nested) is not bool:
            raise Refused("Missing guest evidence")
        profile = Profile(
            self.channel.profile,
            self.operation,
            natural(data.get("cpus")),
            natural(data.get("memory_mib")),
            natural(data.get("home_gib")),
            natural(data.get("inodes")),
            natural(data.get("project_gib")),
            natural(data.get("project_inodes")),
            natural(data.get("host_tasks")),
            nested,
            self.maximum,
            image,
        )
        # Compare the complete encoding. In particular 1 cannot stand in for true.
        expected = self.channel.binding() | {
            "image": image,
            "cpus": profile.cpus,
            "memory_mib": profile.memory_mib,
            "home_gib": profile.home_gib,
            "inodes": profile.inodes,
            "project_gib": profile.project_gib,
            "project_inodes": profile.project_inodes,
            "host_tasks": profile.host_tasks,
            "outer_kvm": True,
            "docker_rootless": True,
            "buildx_build": True,
            "podman_rootless": True,
            "podman_build": True,
            "nested_device": nested,
            "nested_kvm": nested,
            "nested_io": nested,
        }
        require(self.report == canonical(expected))
        object.__setattr__(self, "profile", profile)


@dataclass(frozen=True, slots=True)
class Observation:
    """Read through the enrolled channel. Authority comes from the local binding."""

    channel: Channel
    digest: str
    valid_until: int
    fresh_until: int
    available: bool

    def capacity(self, enrolled: Qualification) -> Capacity:
        link = enrolled.channel
        require(self.channel == link)
        # A fresh change of the running configuration explicitly withdraws the slot.
        matched = self.digest == enrolled.digest
        return Capacity(
            link.system,
            link.allocation,
            link.profile,
            self.valid_until if matched else 0,
            self.fresh_until,
            self.available if matched else False,
            link.destination,
        )


@dataclass(frozen=True, slots=True)
class Inventory:
    """One source of profiles and schedulable capacity, with independent freshness."""

    owner: UUID
    systems: tuple[Qualification, ...]
    readings: Callable[[], tuple[Observation, ...]]

    def __post_init__(self) -> None:
        identity(self.owner)
        links = [entry.channel for entry in self.systems]
        require(all(link.owner == self.owner for link in links))
        require(len({link.system for link in links}) == len(links))
        require(len({link.allocation for link in links}) == len(links))
        require(len({link.destination for link in links}) == len(links))
        profiles = self.profiles
        require(len({p.operation for p in profiles}) == len(profiles))
        require(len({p.identifier for p in profiles}) == len(profiles))

    @property
    def profiles(self) -> tuple[Profile, ...]:
        return tuple(dict.fromkeys(entry.profile for entry in self.systems))

    def capacity(self) -> tuple[Capacity, ...]:
        enrolled = {entry.channel: entry for entry in self.systems}
        return tuple(
            reading.capacity(enrolled[reading.channel])
            for reading in self.readings()
            if reading.channel in enrolled
        )
