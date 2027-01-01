"""Select host review sockets from the current System enrollment."""

import os
import socket
import stat
from pathlib import Path

from domain_approvals import canonical
from domain_delegation.enrollment import Enrollment
from domain_delegation.schema import name

from domain_system import resources
from domain_system.resources import Message, check

LIMIT = 16384
ENROLLMENT = Enrollment()


def readonly(path: Path) -> bool:
    return bool(os.statvfs(path).f_flag & os.ST_RDONLY)


def routes() -> dict[str, Message]:
    """Only a protected host adapter for an enrolled resource can carry reviews."""
    directory = resources.DIRECTORY
    info = directory.lstat()
    check(info.st_mode == stat.S_IFDIR | 0o755 and directory.resolve(strict=True) == directory)
    check(readonly(directory))
    enrolled = ENROLLMENT.current()
    result: dict[str, Message] = {}
    for target, entry in enrolled.items():
        path = directory / (entry.route.resource + ".sock")
        try:
            endpoint = path.lstat()
        except FileNotFoundError:
            # Some publishers only expose delegated operations.
            continue
        check(stat.S_ISSOCK(endpoint.st_mode) and endpoint.st_nlink == 1)
        check((endpoint.st_uid, endpoint.st_gid) == (info.st_uid, info.st_gid))
        result[target] = entry.route.envelope() | {"uid": entry.uid}
    check(os.path.samestat(info, directory.lstat()) and enrolled == ENROLLMENT.current())
    return result


def exchange(route: Message, packet: Message, *, limit: int) -> bytes:
    """Recheck the assigned publisher and socket before dispatch and after reply."""
    wire = canonical(packet).encode("ascii")
    check(len(wire) <= limit)
    target = name(route["target"])
    path = resources.DIRECTORY / (name(route["resource"]) + ".sock")
    check(routes().get(target) == route)
    info = path.lstat()

    def verify() -> None:
        check(routes().get(target) == route and os.path.samestat(info, path.lstat()))

    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(5)
        peer.connect(str(path))
        verify()
        check(peer.send(wire) == len(wire))
        response = peer.recv(LIMIT + 1)
        check(0 < len(response) <= LIMIT)
        verify()
        return response
