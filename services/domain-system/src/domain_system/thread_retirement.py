"""Submit or observe exactly one hosted retirement as the authenticated publisher."""

import os
import socket
import sys
from typing import Literal

from domain_delegation import decode, encode
from domain_delegation.schema import Message
from domain_delegation.transport import credentials, receive

from domain_system.contacts import require
from domain_system.interface import VERSION
from domain_system.thread_changes import Request
from domain_system.thread_enrollment import LIMIT
from domain_system.thread_service import path

type Outcome = Literal["applied", "pending", "refused", "unknown"]
EXIT = {"applied": 0, "pending": 2, "refused": 3, "unknown": 4}


def exchange(peer: socket.socket, data: Message, *, observe: bool) -> Outcome:
    """Do not retry a mutation after a partial or absent acknowledgment."""
    require(type(data["version"]) is int and data["version"] == VERSION)
    order = Request.parse(data)
    require(order.action == "retire")
    raw = encode({**data, "action": "retire_status" if observe else "retire"}, LIMIT)
    try:
        require(peer.send(raw) == len(raw))
        result = decode(receive(peer, LIMIT, server=False), LIMIT)
        require(type(result["version"]) is int and result["version"] == VERSION)
        if result == {"version": VERSION, "error": "refused"}:
            return "refused"
        status = result["status"]
        require(result == {"version": VERSION, "request": str(order.request), "status": status})
        if status == "applied":
            return "applied"
        if status == "pending":
            return "pending"
    except (OSError, ValueError, TypeError, KeyError):
        return "unknown"
    return "unknown"


def run(command: list[str], raw: bytes) -> Outcome:
    if command not in (["submit"], ["check"]):
        return "refused"
    try:
        data = decode(raw.removesuffix(b"\n"), LIMIT)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(15)
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.connect(str(path(os.getuid())))
            require(credentials(peer)[1] == 0)
            return exchange(peer, data, observe=command == ["check"])
    except OSError:
        return "unknown"
    except (ValueError, TypeError, KeyError):
        return "refused"


if __name__ == "__main__":
    outcome = run(sys.argv[1:], sys.stdin.buffer.read(LIMIT + 2))
    print(outcome)
    raise SystemExit(EXIT[outcome])
