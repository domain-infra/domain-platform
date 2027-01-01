"""The visible offer and the authority check use the same current assignment."""

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Literal, Self
from uuid import UUID

from domain_delegation import Caller, Invocation, Operation
from domain_delegation.schema import Message, check, key, mapping, name, natural

from domain_network.validation import address as parse_address
from domain_network.validation import fields, hostname


@dataclass(frozen=True, slots=True)
class Service:
    name: str
    port: int
    identity: str
    address: IPv4Address
    upstream_port: int
    exposure: Literal["private", "tunnel"]
    lifetime: Literal["lease", "durable"]
    max_seconds: int

    @classmethod
    def parse(cls, record: Message) -> Self:
        keys = {"name", "port", "identity", "address", "upstream_port", "exposure", "lifetime"}
        if record.get("lifetime") == "lease":
            keys.add("max_seconds")
        check(record.keys() == keys)
        address = parse_address(record["address"], IPv4Address)
        check(not address.is_reserved)
        exposure = record["exposure"]
        lifetime = record["lifetime"]
        check(exposure in ("private", "tunnel") and lifetime in ("lease", "durable"))
        port = natural(record["port"])
        upstream = natural(record["upstream_port"])
        check((port == 443 or 1024 <= port <= 65535) and 1024 <= upstream <= 65535)
        if lifetime == "lease":
            limit = natural(record["max_seconds"])
            check(1 <= limit <= 3600)
        else:
            limit = 0
        return cls(
            hostname(record["name"]),
            port,
            hostname(record["identity"]),
            address,
            upstream,
            "private" if exposure == "private" else "tunnel",
            "lease" if lifetime == "lease" else "durable",
            limit,
        )

    def inputs(self) -> Message:
        inputs: Message = {
            "hostname": {"type": "fixed", "value": self.name},
            "port": {"type": "integer", "min": self.port, "max": self.port},
            "upstream": {"type": "fixed", "value": self.identity},
            "address": {"type": "fixed", "value": str(self.address)},
            "upstream-port": {
                "type": "integer",
                "min": self.upstream_port,
                "max": self.upstream_port,
            },
            "exposure": {"type": "fixed", "value": self.exposure},
        }
        if self.lifetime == "lease":
            inputs["seconds"] = {"type": "integer", "min": 1, "max": self.max_seconds}
        return inputs


@dataclass(frozen=True, slots=True)
class Placement:
    """An owner assignment independent of client input and the requested route."""

    role: Literal["approvals", "stream", "notifications"]
    target: str
    public_name: str
    origin_name: str
    listener: IPv4Address
    port: int
    first: IPv4Address
    last: IPv4Address
    upstream_port: int | None = None

    def __post_init__(self) -> None:
        name(self.target)
        check(self.role in ("approvals", "stream", "notifications"))
        check(hostname(self.public_name) != hostname(self.origin_name))
        check(
            type(self.listener) is IPv4Address
            and not (
                self.listener.is_unspecified
                or self.listener.is_multicast
                or self.listener.is_reserved
                or self.listener.is_link_local
            )
        )
        check(type(self.port) is int and (self.port == 443 or 1024 <= self.port <= 65535))
        check(type(self.first) is type(self.last) is IPv4Address and self.first <= self.last)
        for bound in (self.first, self.last):
            parse_address(str(bound), IPv4Address)
            check(not bound.is_reserved)
        if self.upstream_port is not None:
            check(type(self.upstream_port) is int and 1024 <= self.upstream_port <= 65535)
        if self.role == "notifications":
            check(self.first == self.last and self.upstream_port is not None and self.port == 443)

    def permits(self, service: Service) -> bool:
        if not (
            service.name == self.public_name
            and service.identity == self.origin_name
            and type(service.port) is int
            and service.port == self.port
            and type(service.address) is IPv4Address
            and self.first <= service.address <= self.last
            and not (
                service.address.is_loopback
                or service.address.is_link_local
                or service.address.is_multicast
                or service.address.is_reserved
            )
            and type(service.upstream_port) is int
            and 1024 <= service.upstream_port <= 65535
            and (self.upstream_port is None or service.upstream_port == self.upstream_port)
            and type(service.max_seconds) is int
        ):
            return False
        if self.role == "stream":
            return (
                service.exposure == "tunnel"
                and service.lifetime == "lease"
                and 1 <= service.max_seconds <= 3600
            )
        return (
            service.exposure == "private"
            and service.lifetime == "durable"
            and service.max_seconds == 0
        )


def policy(source: str, placements: Mapping[str, Placement]) -> Message:
    """Check the exact enrolled targets and their owner-approved bounds."""
    data = fields(tomllib.loads(source), "version", "services")
    check(type(data["version"]) is int and data["version"] == 1)
    services = fields(data["services"], *placements)
    for target, value in services.items():
        placement = placements[target]
        check(placement.target == target and placement.permits(Service.parse(mapping(value))))
    return data


@dataclass(frozen=True, slots=True)
class Assignment:
    """Trusted enrollment and current references from the DNS and Network grantors."""

    caller: Caller
    consumer: UUID
    group: UUID
    revision: UUID
    dns: UUID
    network: UUID
    service: Service
    placement: Placement

    def enabled(self) -> bool:
        route = self.caller.route
        return (
            route.resource == "ingress"
            and route.target == self.placement.target
            and self.placement.permits(self.service)
        )

    def permits(self, invocation: Invocation) -> bool:
        return (
            self.enabled()
            and self.caller == invocation.ticket.caller
            and self.consumer == invocation.consumer
            and self.offer() == invocation.offer
            and invocation.offer.bind(dict(invocation.terms)) == invocation.terms
        )

    def offer(self) -> Operation:
        check(self.enabled())
        inputs = self.service.inputs()
        inputs["listener"] = {"type": "fixed", "value": str(self.placement.listener)}
        inputs["profile"] = {"type": "fixed", "value": self.placement.role}
        for label, identifier in (
            ("dns-grant", self.dns),
            ("network-grant", self.network),
            ("service-account", self.consumer),
        ):
            inputs[label] = {"type": "fixed", "value": str(key(str(identifier)))}
        return Operation(
            {
                "operation": "publish",
                "revision": str(self.revision),
                "description": "Publish one HTTPS service through shared Ingress",
                "responsible": {"kind": "group", "id": str(self.group)},
                "eligibility": "requestable",
                "approval": "required",
                "lifetime": self.service.lifetime,
                "renewable": False,
                "inputs": inputs,
                "requires": [
                    {"target": "dns", "operation": "name"},
                    {"target": "network", "operation": "access"},
                ],
            }
        )
