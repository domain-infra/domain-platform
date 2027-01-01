"""Narrow administrative interface to the offline-qualified ntfy server."""

import hashlib
import os
import re
import stat
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_config.statements import check
from domain_notifications.enrollment import Subscription, subscriber, topic

VERSION = "2.41.0"
ARCHIVE_SHA256 = "6ae74a3d33d939d02c771c13804b4dbced9120803c48663f0c2c3b0f837a53c6"
BINARY_SHA256 = "98e5b73959417d1a59e12f7b8a5833432aba8db86551b81b16260c1c60924339"
PUBLISHER = "publisher"


class Unavailable(RuntimeError):
    """No administrative response may escape into receipts."""


def verify_binary(binary: Path) -> None:
    info = binary.lstat()
    check(
        binary.is_absolute()
        and binary.resolve() == binary
        and stat.S_ISREG(info.st_mode)
        and info.st_uid in (0, os.geteuid())
        and not (info.st_mode & 0o022)
        and bool(info.st_mode & 0o100)
    )
    with binary.open("rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == BINARY_SHA256)


def require_directory(root: Path) -> None:
    info = root.lstat()
    check(
        root.is_absolute()
        and root.resolve() == root
        and info.st_mode == stat.S_IFDIR | 0o700
        and info.st_uid == os.geteuid()
    )


def require_store(path: Path) -> None:
    info = path.lstat()
    check(
        info.st_uid == os.geteuid()
        and stat.S_ISREG(info.st_mode)
        and not info.st_mode & 0o077
        and info.st_nlink == 1
        and info.st_size > 0
    )


def _invoke(
    binary: Path, store: Path, *args: str, password: str | None = None, absent: str | None = None
) -> None:
    env = {
        "HOME": str(store.parent),
        "PATH": "/usr/bin:/bin",
        "NTFY_AUTH_FILE": str(store),
        "NTFY_AUTH_DEFAULT_ACCESS": "deny-all",
    }
    if password is not None:
        env["NTFY_PASSWORD"] = password
    try:
        result = subprocess.run(
            [binary, *args],
            cwd=store.parent,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Unavailable("Provider administration unavailable") from None
    if result.returncode == 0:
        return
    if (
        absent is not None
        and result.returncode == 1
        and result.stderr.strip() == f"user {absent} does not exist".encode()
    ):
        return
    raise Unavailable("Provider administration refused")


def provision(binary: Path, directory: Path, password: str) -> None:
    """First installation only. Never retry over partial or restored state."""
    require_directory(directory)
    check(not any(directory.iterdir()))
    check(re.fullmatch(r"[A-Za-z0-9_-]{43}", password) is not None)
    verify_binary(binary)
    # ntfy requires an existing file. Publish it only after creating the account.
    staged = directory / "initial.db"
    os.close(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    _invoke(binary, staged, "user", "add", PUBLISHER, password=password)
    require_store(staged)
    check(set(directory.iterdir()) == {staged})
    os.link(staged, directory / "users.db", follow_symlinks=False)
    staged.unlink()


@dataclass(frozen=True, slots=True)
class Administrator:
    """Run only under the provider account. Never grant a client this interface."""

    binary: Path
    directory: Path

    def __post_init__(self) -> None:
        verify_binary(self.binary)
        require_directory(self.directory)
        require_store(self.directory / "users.db")

    def _run(self, *args: str, password: str | None = None, absent: str | None = None) -> None:
        store = self.directory / "users.db"
        require_store(store)
        _invoke(self.binary, store, *args, password=password, absent=absent)

    def replace_publisher(self, routes: Iterable[UUID], password: str) -> None:
        """On a private recovery copy, drop old authority before provisioning the new publisher."""
        check(re.fullmatch(r"[A-Za-z0-9_-]{43}", password) is not None)
        self._run("user", "del", PUBLISHER)
        self._run("user", "add", PUBLISHER, password=password)
        for route in routes:
            self._run("access", PUBLISHER, topic(route), "wo")

    def install(self, setup: Subscription) -> None:
        self._run("user", "add", setup.username, password=setup.password)
        self._run("access", setup.username, setup.topic, "ro")
        self._run("access", PUBLISHER, setup.topic, "wo")

    def withdraw(self, route: UUID) -> None:
        # An existing subscription can outlive its reader ACL. Stop every write first.
        self._run("access", "--reset", PUBLISHER, topic(route))
        name = subscriber(route)
        self._run("user", "del", name, absent=name)
