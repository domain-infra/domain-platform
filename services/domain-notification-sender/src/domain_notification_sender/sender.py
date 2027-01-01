"""Accept a single local System request and contact only the enrolled service."""

import os
import pwd
import re
import socket
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_config.statements import check
from domain_notifications.event import Channel
from domain_notifications.handoff import LIMIT, Dispatch
from domain_notifications.transport import Endpoint, Identity

DIRECTORY = Path("/run/domain-owners")


@dataclass(frozen=True, slots=True)
class Routes:
    """The owner selects dedicated accounts and loopback receivers before activation."""

    device_user: str
    wake_user: str
    device_port: int
    wake_port: int

    def __post_init__(self) -> None:
        check(self.device_user != self.wake_user and self.device_port != self.wake_port)
        for user in (self.device_user, self.wake_user):
            check(user != "root" and re.fullmatch(r"[a-z_][a-z0-9_-]*", user) is not None)
        for port in (self.device_port, self.wake_port):
            check(type(port) is int and 1024 <= port <= 65535)

    def enrollment(self, account: str, listener: Path) -> tuple[Channel, int]:
        """Match both socket and effective service account before reading a request."""
        check(listener.parent == DIRECTORY)
        if account == self.device_user:
            check(listener.name == "notifications.delivery")
            return Channel.NTFY, self.device_port
        check(account == self.wake_user)
        prefix = "notifications.wake-"
        app = UUID(listener.name.removeprefix(prefix))
        check(app.int != 0 and listener.name == prefix + str(app))
        return Channel.WAKE, self.wake_port


def forward(connection: socket.socket, owner: int, endpoint: Endpoint) -> None:
    check(connection.family == socket.AF_UNIX and connection.type == socket.SOCK_STREAM)
    pid, uid, _ = struct.unpack(
        "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    )
    check(pid > 0 and uid == owner != 0)
    connection.settimeout(4)
    with connection.makefile("rb") as stream:
        request = Dispatch.decode(stream.read(LIMIT + 1))
    check(endpoint.post(request) == request.notice.identifier)
    connection.sendall(request.accepted())


def main(routes: Routes) -> None:
    uid = os.getuid()
    check(uid == os.geteuid() != 0)
    with socket.socket(fileno=0) as connection:
        listener = Path(connection.getsockname())
        provider, port = routes.enrollment(pwd.getpwuid(uid).pw_name, listener)
        info = listener.lstat()
        check(info.st_mode == stat.S_IFSOCK | 0o600 and info.st_nlink == 1)
        check(info.st_uid not in (0, uid) and listener.resolve(strict=True) == listener)
        root = Path(os.environ["CREDENTIALS_DIRECTORY"])
        identity = Identity(root / "sender.pem", root / "sender.key", root / "receiver.pem")
        endpoint = Endpoint(provider, "127.0.0.1", port, identity, lambda: int(time.time()))
        forward(connection, info.st_uid, endpoint)
