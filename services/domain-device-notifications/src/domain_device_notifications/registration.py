"""Host-local device registration for the authorized System service account."""

import http.client
import json
import os
import re
import socket
import ssl
import stat
import struct
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from domain_config.statements import check
from domain_notifications.enrollment import Message, handle
from domain_notifications.receipts import Outcome

from .admin import Administrator, Unavailable
from .devices import Devices
from .publication import Publisher

LISTENER = Path("/run/domain-owners/notifications.devices")
STATE = Path("/var/lib/domain-device-notifications")
BINARY = Path("/opt/domain-device-notifications/ntfy")
LIMIT = 2048
INTERVAL = 30


@dataclass(frozen=True, slots=True)
class Registration:
    devices: Devices
    trust: ssl.SSLContext
    password: str = field(repr=False)
    port: int

    def challenge(
        self, subject: UUID, device: UUID, version: UUID, proof: bytes, expires: int
    ) -> None:
        """Reserve before POST. An ambiguous result requires fresh setup after expiry."""
        self.devices.claim_challenge(subject, device, version, expires)
        with self.devices.handoff(subject, device, setup=True):
            publisher = Publisher(self.trust, self.password, self.devices.now, self.port)
            check(publisher.publish(device, proof.hex(), expires) is Outcome.ACCEPTED)

    def receive(self, connection: socket.socket, system: int) -> None:
        check(connection.family == socket.AF_UNIX and connection.type == socket.SOCK_STREAM)
        pid, user, _ = struct.unpack(
            "3i",
            connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")),
        )
        check(pid > 0 and user == system)
        connection.settimeout(3)
        with connection.makefile("rb") as stream:
            wire = stream.readline(LIMIT + 1)
            check(0 < len(wire) <= LIMIT and wire.endswith(b"\n") and stream.read(1) == b"")
            packet: Message = json.loads(wire.decode("ascii"))
            check(type(packet) is dict and encode(packet) == wire)
            result = handle(packet, self.devices, self.challenge)
            connection.sendall(encode(result))


def encode(packet: Message) -> bytes:
    data = json.dumps(packet, allow_nan=False, separators=(",", ":")).encode("ascii") + b"\n"
    check(len(data) <= LIMIT)
    return data


def listener_uid(listener: socket.socket, path: Path) -> int:
    """The protected systemd socket owner is the only authorized host user."""
    info = path.lstat()
    check(
        listener.family == socket.AF_UNIX
        and listener.type == socket.SOCK_STREAM
        and listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        and listener.getsockname() == str(path)
        and path.resolve(strict=True) == path
        and info.st_mode == stat.S_IFSOCK | 0o600
        and info.st_nlink == 1
        and info.st_uid not in (0, os.geteuid())
    )
    return info.st_uid


def serve(listener: socket.socket, owner: Registration) -> None:
    system = listener_uid(listener, LISTENER)
    listener.settimeout(INTERVAL)
    deadline = 0.0
    while True:
        if time.monotonic() >= deadline:
            # Closing allocations remain fenced between independent retries.
            with suppress(Unavailable):
                owner.devices.sweep()
            deadline = time.monotonic() + INTERVAL
        try:
            client, _ = listener.accept()
        except TimeoutError:
            continue
        with client:
            try:
                owner.receive(client, system)
            except (OSError, ValueError, RecursionError, http.client.HTTPException, Unavailable):
                # Refusals close the private connection without echoing any input.
                continue


def main(native_port: int) -> None:
    check(type(native_port) is int and 1024 <= native_port <= 65535)
    check(
        os.getuid() == os.geteuid() != 0
        and os.environ.get("LISTEN_PID") == str(os.getpid())
        and os.environ.get("LISTEN_FDS") == "1"
        and os.environ.get("LISTEN_FDNAMES") == "registration"
    )
    secrets = Path(os.environ["CREDENTIALS_DIRECTORY"])
    password = (secrets / "publisher").read_text(encoding="ascii")
    check(re.fullmatch("[A-Za-z0-9_-]{43}", password) is not None)
    trust = ssl.create_default_context(cafile=str(secrets / "tls.pem"))
    devices = Devices(STATE / "devices.db", Administrator(BINARY, STATE))
    with socket.socket(fileno=3) as listener:
        serve(listener, Registration(devices, trust, password, native_port))
