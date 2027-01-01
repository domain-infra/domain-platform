"""One mTLS notification request under the write-only publishing account."""

import os
import pwd
import re
import socket
import ssl
import time
from pathlib import Path

from domain_config.statements import check
from domain_notifications.receiver import receive
from domain_notifications.transport import Identity

from .admission import hold
from .publication import Delivery, Publisher

STATE = Path("/var/lib/domain-device-notifications-publish")


def now() -> int:
    return int(time.time())


def main(publisher: str, native_port: int, delivery_port: int) -> None:
    check(
        type(delivery_port) is int
        and 1024 <= delivery_port <= 65535
        and delivery_port != native_port
    )
    address = ("127.0.0.1", delivery_port)
    check(os.getuid() == os.geteuid() == pwd.getpwnam(publisher).pw_uid != 0)
    root = Path(os.environ["CREDENTIALS_DIRECTORY"])
    identity = Identity(root / "receiver.pem", root / "receiver.key", root / "sender.pem")
    password = (root / "publisher").read_text(encoding="ascii")
    check(re.fullmatch(r"[A-Za-z0-9_-]{43}", password) is not None)
    origin = (root / "approvals").read_text(encoding="ascii")
    trust = ssl.create_default_context(cafile=str(root / "tls.pem"))
    adapter = Delivery(
        Publisher(trust, password, now, native_port), STATE / "receipts.db", origin, hold
    )
    with socket.socket(fileno=0) as connection:
        check(connection.family == socket.AF_INET and connection.type == socket.SOCK_STREAM)
        check(connection.getsockname() == address and connection.getpeername()[0] == address[0])
        receive(connection, identity, f"{address[0]}:{address[1]}", adapter.accept)
