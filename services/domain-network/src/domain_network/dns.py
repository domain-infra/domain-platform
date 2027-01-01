"""Validate static DNS, roaming and dynamic records against enrolled zones."""

import tomllib
from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import cast

from domain_network.validation import address, fields, hostname, require


@dataclass(frozen=True, slots=True)
class Authority:
    zone: str
    client: str
    duckdns_zone: str
    cloudflare_zone: str

    def __post_init__(self) -> None:
        names = (self.zone, self.duckdns_zone, self.cloudflare_zone)
        require(type(self.client) is str and bool(self.client.strip()))
        for i, zone in enumerate(names):
            hostname(zone)
            for other in names[:i]:
                require(
                    zone != other
                    and not zone.endswith("." + other)
                    and not other.endswith("." + zone)
                )


def local(host: object, zone: str, child: str) -> str:
    label = hostname(host)
    require(label.endswith("." + zone))
    require(label != child and not label.endswith("." + child))
    return label


def bindings(data: dict[str, object], owner: Authority, child: str) -> str:
    """A client reference grants no authority to reassign a LAN or VPN address."""
    mobile = fields(data["roaming"], "name", "client", "fallback", "misses", "fresh_seconds")
    require(mobile["client"] == owner.client)
    require(mobile["fallback"] in ("wake-lan", "vpn"))
    require(type(mobile["misses"]) is int and mobile["misses"] == 2)
    lifetime = mobile["fresh_seconds"]
    require(type(lifetime) is int and 10 <= lifetime <= 300)
    wan = fields(data["wan"], "duckdns", "cloudflare")
    for provider, suffix in (
        ("duckdns", owner.duckdns_zone),
        ("cloudflare", owner.cloudflare_zone),
    ):
        label = hostname(wan[provider])
        require(label.endswith("." + suffix) and label.count(".") == suffix.count(".") + 1)
    return local(mobile["name"], owner.zone, child)


def policy(source: str, owner: Authority) -> dict[str, object]:
    """Local answers never overlap a child delegated to another authority."""
    data = fields(
        tomllib.loads(source),
        "version",
        "zone",
        "default_upstream",
        "forward_zone",
        "forward_upstream",
        "records",
        "roaming",
        "wan",
    )
    require(type(data["version"]) is int and data["version"] == 2)
    zone = hostname(data["zone"])
    require(zone == owner.zone)
    child = hostname(data["forward_zone"])
    require(child.endswith("." + zone))
    require(data["default_upstream"] == "primary" and data["forward_upstream"] == "partner")
    require(type(data["records"]) is dict)
    records = cast(dict[str, object], data["records"])
    require(bool(records))
    mobile = bindings(data, owner, child)
    for host, ip in records.items():
        require(local(host, zone, child) != mobile)
        address(ip, IPv4Address)
    return data
