"""Run one personal signer in the signed-in user's transient service."""

import os
import signal
import subprocess
import sys
import time
from collections.abc import Generator
from contextlib import contextmanager, suppress
from pathlib import Path
from types import FrameType

from domain_delegation.publisher import ready
from domain_delegation.schema import check

from domain_system.interface import identity_for
from domain_system.ssh import read_public
from domain_system.workspace import Session


def remaining(deadline: int) -> int:
    seconds = int(deadline - time.time())
    check(seconds > 0)
    return seconds


@contextmanager
def session_folder(folder: Path) -> Generator[None]:
    """Own a fresh directory. Never walk an existing tree during teardown."""
    check(folder.parent.resolve(strict=True) == folder.parent)
    folder.mkdir(mode=0o700)
    info = folder.lstat()
    try:
        yield
    finally:
        check(os.path.samestat(info, folder.lstat()))
        access = folder / "access"
        if access.exists():
            with open_directory(access) as fd:
                for entry in ("config", "known_hosts"):
                    with suppress(FileNotFoundError):
                        os.unlink(entry, dir_fd=fd)
            access.rmdir()
        for leaf in ("client.pub", "agent"):
            (folder / leaf).unlink(missing_ok=True)
        folder.rmdir()


@contextmanager
def open_directory(path: Path) -> Generator[int]:
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        yield fd
    finally:
        os.close(fd)


def hold(session: Session, private: Path, deadline: int) -> None:
    """No notification until the only remaining private copy is in the agent."""
    endpoint = session.folder / "agent"
    with subprocess.Popen(
        ["/usr/bin/ssh-agent", "-D", "-a", str(endpoint)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as agent:
        try:
            for _ in range(100):
                if endpoint.is_socket():
                    break
                check(agent.poll() is None)
                time.sleep(0.02)
            check(endpoint.is_socket())
            session.command("/usr/bin/ssh-add", "-t", str(remaining(deadline)), str(private))
            private.unlink()
            session.verify_signer()
            seconds = remaining(deadline)
            ready(os.environ["NOTIFY_SOCKET"])
            try:
                agent.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                return
            raise OSError("Signer stopped early")
        finally:
            agent.terminate()


def serve(session: Session) -> None:
    uid = os.getuid()
    check(uid != 0 and identity_for(uid)["identity"] == str(session.ticket.caller.identity))
    runtime = Path("/run/user") / str(uid) / session.label
    check(
        os.environ["RUNTIME_DIRECTORY"] == str(runtime) and runtime.resolve(strict=True) == runtime
    )
    info = runtime.stat()
    check(info.st_uid == uid and not info.st_mode & 0o077)
    private = runtime / "client"
    public = runtime / "client.pub"
    with session_folder(session.folder):
        check(not os.path.lexists(private) and not os.path.lexists(public))
        try:
            session.command(
                "/usr/bin/ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "",
                "-f",
                str(private),
            )
            client = read_public(public)
            with (session.folder / "client.pub").open("xb") as output:
                output.write(client.encode("ascii") + b"\n")
            deadline = session.claim(client)
            hold(session, private, deadline)
        finally:
            private.unlink(missing_ok=True)
            public.unlink(missing_ok=True)


def stop(signum: int, frame: FrameType | None) -> None:
    raise SystemExit(0)


if __name__ == "__main__":
    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    _, identity, target, owner, generation, request, offer = sys.argv
    serve(Session.resolve(identity, target, owner, generation, request, offer))
