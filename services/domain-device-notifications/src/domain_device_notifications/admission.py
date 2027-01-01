"""Registration owns device admission. Publishing can hold one exact binding only."""

import os
import pwd
import socket
import stat
import struct
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from domain_config.statements import check
from domain_notifications.event import Channel
from domain_notifications.handoff import LIMIT, Dispatch

from .devices import active

LISTENER = Path("/run/domain-device-notifications-admission")


def peer(connection: socket.socket, expected: int) -> None:
    check(connection.family == socket.AF_UNIX and connection.type == socket.SOCK_STREAM)
    pid, uid, _ = struct.unpack(
        "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    )
    check(pid > 0 and uid == expected)


def authorize(connection: socket.socket, uid: int, ledger: Path) -> None:
    peer(connection, uid)
    connection.settimeout(4)
    with connection.makefile("rb") as reader:
        line = reader.readline(LIMIT + 1)
        check(line.endswith(b"\n"))
        request = Dispatch.decode(line[:-1])
        with active(ledger, request):
            connection.sendall(b"+")
            check(reader.read(1) == b"." and reader.read(1) == b"")
        connection.sendall(b".")


def main(publisher: str) -> None:
    from .registration import STATE

    uid = pwd.getpwnam(publisher).pw_uid
    info = LISTENER.lstat()
    check(os.getuid() == os.geteuid() != 0 and uid not in (0, os.getuid()))
    check(info.st_uid == uid and info.st_mode == stat.S_IFSOCK | 0o600 and info.st_nlink == 1)
    with socket.socket(fileno=0) as client:
        check(client.getsockname() == str(LISTENER))
        authorize(client, uid, STATE / "devices.db")


@contextmanager
def hold(request: Dispatch) -> Generator[None]:
    """Release the registration lock only after the provider attempt completes."""
    check(request.provider is Channel.NTFY)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.connect(str(LISTENER))
        peer(client, 0)
        client.sendall(request.encode() + b"\n")
        check(client.recv(1) == b"+")
        yield
        client.sendall(b".")
        client.shutdown(socket.SHUT_WR)
        check(client.recv(1) == b".")
