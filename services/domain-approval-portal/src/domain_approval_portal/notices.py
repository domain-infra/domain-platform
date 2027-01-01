"""Optional host-protected read channels for the System notification worker."""

import asyncio
import json
import os
import socket
import stat
import struct
from collections.abc import AsyncGenerator
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from aiohttp import web
from domain_approvals.transport import LOCAL

from domain_approval_portal.identity import require
from domain_approval_portal.review import Portal


@dataclass(frozen=True)
class Listener:
    stream: socket.socket
    user: int


def inherited(resources: set[str]) -> dict[str, Listener]:
    """Match each activated socket by its protected path, independently of fd order."""
    if "LISTEN_FDS" not in os.environ:
        return {}
    raw = os.environ["LISTEN_FDS"]
    require(raw.isdecimal() and 0 < int(raw) <= len(resources))
    count = int(raw)
    require(
        os.environ.get("LISTEN_PID") == str(os.getpid())
        and os.environ.get("LISTEN_FDNAMES", "").split(":") == ["notices"] * count
    )
    expected = {str(LOCAL / (r + ".approval")): r for r in resources}
    listeners: dict[str, Listener] = {}
    for number in range(3, 3 + count):
        stream = socket.socket(fileno=number)
        path = stream.getsockname()
        require(path in expected)
        resource = expected.pop(path)
        listeners[resource] = validate(stream, LOCAL / (resource + ".approval"))
    return listeners


def validate(stream: socket.socket, path: Path) -> Listener:
    info = path.lstat()
    require(
        stream.family == socket.AF_UNIX
        and stream.type == socket.SOCK_STREAM
        and stream.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        and stream.getsockname() == str(path)
        and path.resolve(strict=True) == path
        and info.st_mode == stat.S_IFSOCK | 0o600
        and info.st_nlink == 1
        and info.st_uid not in (0, os.getuid())
    )
    return Listener(stream, info.st_uid)


def install(app: web.Application, listener: Listener, portal: Portal, resource: str) -> None:
    # A poll cannot take or allocate a browser ceremony. Keep slow owner
    # lookups bounded independently of the interactive passkey worker.
    serial = asyncio.Lock()

    async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("socket")
            credentials = peer.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            pid, uid, _ = struct.unpack("3i", credentials)
            require(pid > 0 and uid == listener.user)
            async with asyncio.timeout(2):
                who = UUID(bytes=await reader.readexactly(16))
                require(who.int > 0 and await reader.read(1) == b"")
            require(not serial.locked())
            async with serial:
                notice = await asyncio.to_thread(portal.notice, resource, who)
            writer.write(json.dumps(notice, separators=(",", ":")).encode("ascii") + b"\n")
            async with asyncio.timeout(2):
                await writer.drain()
        except Exception:
            # No reply signifies an unavailable check. A valid empty poll
            # is an explicit response from the grantor.
            return
        finally:
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()

    async def serve(_: web.Application) -> AsyncGenerator[None, None]:
        async with await asyncio.start_unix_server(
            respond, sock=listener.stream, limit=128, backlog=4
        ):
            yield

    app.cleanup_ctx.append(serve)
