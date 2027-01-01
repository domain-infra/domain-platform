"""Network requests from an owner-controlled domain checkout."""

import tomllib
from ipaddress import IPv4Address, IPv4Interface, IPv6Interface

from domain_network.validation import address, fields, require


def policy(source: str, *, client_name: str) -> dict[str, object]:
    """Validate the domain request. The host independently restricts its allocation."""
    data = fields(
        tomllib.loads(source), "version", "lan", "wan", "lan6", "wan6", "reservation", "forwarding"
    )
    require(type(data["version"]) is int and data["version"] == 1)
    lan = address(data["lan"], IPv4Interface)
    wan = address(data["wan"], IPv4Interface)
    lan6 = address(data["lan6"], IPv6Interface)
    wan6 = address(data["wan6"], IPv6Interface)
    require(not lan.network.overlaps(wan.network) and not lan6.network.overlaps(wan6.network))
    for port in (lan, wan):
        require(port.ip not in (port.network.network_address, port.network.broadcast_address))
    for port6 in (lan6, wan6):
        require(port6.ip != port6.network.network_address)

    reservation = fields(data["reservation"], "client", "address")
    require(
        type(client_name) is str
        and bool(client_name.strip())
        and reservation["client"] == client_name
    )
    client = address(reservation["address"], IPv4Address)
    require(
        client in lan.network
        and client not in (lan.ip, lan.network.network_address, lan.network.broadcast_address)
    )
    rules = fields(data["forwarding"], "lan_to_wan", "vpn_echo_to_reservation")
    require(all(type(value) is bool for value in rules.values()))
    return data
