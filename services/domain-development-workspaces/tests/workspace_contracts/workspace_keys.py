"""Deterministic public test records without any private material."""

import base64
from uuid import UUID

from domain_config.ssh import Destination


def client(seed: UUID) -> str:
    wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + seed.bytes * 2
    return "ssh-ed25519 " + base64.b64encode(wire).decode("ascii")


def destination(index: int) -> Destination:
    return Destination("192.0.2.1", 2200 + index)


HOST_KEY = client(UUID(int=10))
