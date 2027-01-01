"""System-owned Linux publisher identities, protected namespaces and live assignments."""

import fcntl
import grp
import os
import pwd
import stat
import subprocess
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from uuid import UUID

from domain_delegation import Route
from domain_delegation.enrollment import Enrollment, assignments
from domain_delegation.transport import ROOT as ROOT
from domain_delegation.transport import Publisher

from domain_system.accounts import Directory, PublisherAccount
from domain_system.authority import private_parent

LOCKS = Path("/run")
SHELL = "/usr/sbin/nologin"
HOME = "/nonexistent"


@contextmanager
def gate(uid: int) -> Generator[None]:
    with (LOCKS / f"domain-publisher-{uid}.lock").open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def verify_user(publisher: PublisherAccount) -> None:
    account = pwd.getpwnam(publisher.name)
    group = grp.getgrgid(publisher.uid)
    if (
        account.pw_uid != publisher.uid
        or account.pw_gid != publisher.uid
        or account.pw_dir != HOME
        or account.pw_shell != SHELL
        or group.gr_name != publisher.name
        or group.gr_mem
        or os.getgrouplist(publisher.name, publisher.uid) != [publisher.uid]
    ):
        raise ValueError("Publisher account drift")


def verify(publisher: PublisherAccount) -> None:
    verify_user(publisher)
    endpoint = ROOT / publisher.identity
    info = endpoint.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o711
        or info.st_uid != publisher.uid
        or info.st_gid != publisher.uid
        or endpoint.resolve(strict=True) != endpoint
    ):
        raise ValueError("Publisher namespace drift")


def provision(publisher: PublisherAccount) -> None:
    uid = str(publisher.uid)
    subprocess.run(
        ["/usr/sbin/groupadd", "--gid", uid, publisher.name],
        check=True,
        capture_output=True,
        timeout=15,
    )
    subprocess.run(
        [
            "/usr/sbin/useradd",
            "--system",
            "--uid",
            uid,
            "--gid",
            uid,
            "--no-create-home",
            "--home-dir",
            HOME,
            "--no-log-init",
            "--shell",
            SHELL,
            "--expiredate",
            "1970-01-02",
            publisher.name,
        ],
        check=True,
        capture_output=True,
        timeout=15,
    )
    directory = ROOT / publisher.identity
    directory.mkdir(mode=0o700)
    directory.chmod(0o711)
    os.chown(directory, publisher.uid, publisher.uid)
    verify(publisher)


def prepare_root() -> None:
    private_parent(ROOT.parent, 0o755)
    private_parent(ROOT, 0o755)
    if any(ROOT.iterdir()):
        raise ValueError("Occupied authority namespace")


def install(directory: Directory) -> None:
    """Initialize a fresh volatile namespace from the durable directory."""
    if os.geteuid() != 0 or not Path(SHELL).is_file():
        raise ValueError("System installation required")
    prepare_root()
    for publisher in directory.publishers:
        if publisher.state == "active":
            provision(publisher)
    publish(directory)


def encode(directory: Directory) -> bytes:
    enrolled = tuple(
        Publisher(
            Route(UUID(account.identity), account.generation, target.resource, target.target),
            account.uid,
        )
        for account in directory.publishers
        if account.state == "active"
        for target in account.targets
    )
    return assignments(enrolled)


def publish(directory: Directory) -> None:
    path = Enrollment(ROOT).record
    stage = path.with_suffix(".new")
    stage.unlink(missing_ok=True)
    with stage.open("xb") as stream:
        stream.write(encode(directory))
        os.fchmod(stream.fileno(), 0o644)
    stage.replace(path)
