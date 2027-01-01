"""Short-lived private files for an authenticated domain user."""

import fcntl
import json
import os
import pwd
import re
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, TypedDict
from uuid import UUID

from domain_system.accounts import INPUT_OWNER as OWNER
from domain_system.accounts import User, unique_fields
from domain_system.interface import VERSION, identity_for

ROOT = Path("/run/domain-inputs")
SOCKET = "/run/domain-input.sock"
MAX_FILES = 16
MAX_BYTES = 2**20
UNITS = Path("/run/systemd/system")
LISTENER = """[Socket]
ListenStream=/run/domain-input.sock
SocketMode=0666
Accept=yes
MaxConnections=16
TriggerLimitIntervalSec=0
"""
ALLOCATION = """[Slice]
CPUQuota=50%
MemoryMax=256M
MemorySwapMax=0
TasksMax=48
"""
HANDLER = """[Service]
Slice=inputs.slice
User=domain-input
StandardInput=socket
StandardOutput=null
StandardError=null
ExecStart=/usr/bin/python3 -IB -m domain_system.inputs receive
ExecStopPost=/usr/bin/python3 -IB -m domain_system.inputs cleanup
NoNewPrivileges=yes
CapabilityBoundingSet=
UMask=0077
TasksMax=4
MemoryMax=48M
RuntimeMaxSec=150
TimeoutStopSec=5
LimitCORE=0
"""


def install() -> None:
    subprocess.run(
        [
            "/usr/sbin/useradd",
            "--system",
            "--user-group",
            "--no-create-home",
            "--home-dir",
            "/nonexistent",
            "--shell",
            "/usr/sbin/nologin",
            OWNER,
        ],
        capture_output=True,
        check=True,
    )
    # The unprivileged post-stop worker enumerates batches by invocation.
    # Domain users can traverse to a known path but cannot list the parent.
    ROOT.mkdir(mode=0o700)
    os.chown(ROOT, 0, pwd.getpwnam(OWNER).pw_gid)
    ROOT.chmod(0o751)
    for name, unit in (
        ("domain-input.socket", LISTENER),
        ("domain-input@.service", HANDLER),
        ("inputs.slice", ALLOCATION),
    ):
        (UNITS / name).write_text(unit)
    wants = UNITS / "sockets.target.wants"
    wants.mkdir(exist_ok=True)
    (wants / "domain-input.socket").symlink_to("../domain-input.socket")


def prepare(user: User) -> None:
    """Setgid inheritance grants the recipient's private primary group read access."""
    root = ROOT / user.identity
    owner = pwd.getpwnam(OWNER).pw_uid
    if owner == user.uid or not 0 < owner < 1000:
        raise ValueError
    try:
        root.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        os.chown(root, owner, user.uid)
        root.chmod(0o2710)
    check_directory(root.lstat(), owner, user.uid)


def check_directory(info: os.stat_result, owner: int, group: int) -> None:
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != owner
        or info.st_gid != group
        or stat.S_IMODE(info.st_mode) != 0o2710
    ):
        raise ValueError("Unexpected input directory")


class Header(TypedDict):
    version: int
    sizes: list[int]


def lengths(line: bytes) -> list[int]:
    if not line.endswith(b"\n") or len(line) > 512:
        raise ValueError
    request: Header = json.loads(line, object_pairs_hook=unique_fields)
    if (
        set(request) != {"version", "sizes"}
        or type(request["version"]) is not int
        or request["version"] != VERSION
    ):
        raise ValueError
    sizes = request["sizes"]
    if (
        type(sizes) is not list
        or not 1 <= len(sizes) <= MAX_FILES
        or any(type(size) is not int or size < 0 for size in sizes)
        or sum(sizes) > MAX_BYTES
    ):
        raise ValueError
    return sizes


def invocation() -> str:
    value = os.environ["INVOCATION_ID"]
    if not re.fullmatch("[0-9a-f]{32}", value):
        raise ValueError
    return value


def discard(path: Path) -> None:
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError
    if path.is_symlink():
        raise ValueError
    if path.exists():
        shutil.rmtree(path)


def cleanup() -> None:
    # systemd runs this for the same invocation even if the receiver was killed.
    token = invocation()
    for parent in ROOT.iterdir():
        if parent.is_symlink() or str(UUID(parent.name)) != parent.name:
            raise ValueError
        discard(parent / token)


@contextmanager
def staged(stream: BinaryIO, parent: Path, token: str, gid: int) -> Generator[Path, None, None]:
    if not re.fullmatch("[0-9a-f]{32}", token):
        raise ValueError
    folder = parent / token
    sizes = lengths(stream.readline(513))
    folder.mkdir(mode=0o700)
    try:
        for index, size in enumerate(sizes):
            path = folder / str(index)
            data = stream.read(size)
            if len(data) != size:
                raise ValueError
            with path.open("xb") as out:
                out.write(data)
                if os.fstat(out.fileno()).st_gid != gid:
                    raise ValueError
                os.fchmod(out.fileno(), 0o440)
        if folder.stat().st_gid != gid:
            raise ValueError
        folder.chmod(0o710)
        yield folder
    finally:
        discard(folder)


def receive(peer: socket.socket) -> None:
    _, uid, _ = struct.unpack(
        "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    )
    identity = identity_for(uid)["identity"]
    if str(UUID(identity)) != identity or not 1000 <= uid < 60000:
        raise ValueError
    parent = ROOT / identity
    check_directory(parent.lstat(), os.geteuid(), uid)
    lock = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any(parent.iterdir()):
            raise ValueError
        peer.settimeout(10)
        with peer.makefile("rb") as stream:
            with staged(stream, parent, invocation(), uid) as path:
                if identity_for(uid)["identity"] != identity:
                    raise ValueError
                message = {"version": VERSION, "directory": str(path)}
                peer.sendall(json.dumps(message).encode() + b"\n")
                peer.settimeout(120)
                if stream.read(1):
                    raise ValueError
            peer.sendall(b'{"closed":true}\n')
    finally:
        os.close(lock)


def deliver() -> None:
    """Relay only between this login's stdio and the local admission socket."""
    with socket.socket(socket.AF_UNIX) as peer:
        peer.connect(SOCKET)
        reading = True
        while True:
            ready, _, _ = select.select([peer, 0] if reading else [peer], [], [])
            if peer in ready:
                block = peer.recv(4096)
                if not block:
                    return
                sys.stdout.buffer.write(block)
                sys.stdout.buffer.flush()
            if 0 in ready:
                data = os.read(0, 65536)
                if data:
                    peer.sendall(data)
                else:
                    peer.shutdown(socket.SHUT_WR)
                    reading = False


def main() -> None:
    if os.geteuid() == 0 or os.geteuid() != pwd.getpwnam(OWNER).pw_uid:
        raise RuntimeError
    if sys.argv[1:] == ["cleanup"]:
        cleanup()
    elif sys.argv[1:] == ["receive"]:
        with socket.socket(fileno=0) as peer:
            try:
                receive(peer)
            except (OSError, ValueError, TypeError, KeyError, RecursionError):
                # Refuse a bad or interrupted request without failing the service manager.
                return
    else:
        raise RuntimeError


if __name__ == "__main__":
    main()
