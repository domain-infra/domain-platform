"""Independent synthetic public enrollment inputs."""

import base64
from uuid import uuid4


def key() -> str:
    data = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + uuid4().bytes + uuid4().bytes
    return "ssh-ed25519 " + base64.b64encode(data).decode("ascii")
