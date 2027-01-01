"""Strict input parsing shared by the network components."""

import re
from ipaddress import IPv4Address, IPv4Interface, IPv6Interface
from typing import cast


def require(value: bool) -> None:
    if not value:
        raise ValueError("Component policy refused")


def fields(value: object, *names: str) -> dict[str, object]:
    require(type(value) is dict)
    table = cast(dict[str, object], value)
    require(table.keys() == set(names))
    return table


def address[T: (IPv4Address, IPv4Interface, IPv6Interface)](value: object, kind: type[T]) -> T:
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Component address refused")
    result = kind(value)
    require(
        str(result) == value
        and not result.is_multicast
        and not result.is_unspecified
        and not result.is_loopback
        and not result.is_link_local
    )
    return result


def hostname(value: object) -> str:
    """Accept only canonical multi-label DNS names, with no port or trailing dot."""
    if not isinstance(value, str):
        raise ValueError("DNS name refused")
    labels = value.split(".")
    require(len(value) <= 253 and len(labels) >= 2 and not labels[-1].isdecimal())
    require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels))
    return value
