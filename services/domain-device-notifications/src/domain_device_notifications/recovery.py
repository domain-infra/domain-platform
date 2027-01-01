"""Recover only the private provider state that still has independent System proof."""

import hashlib
import os
import shutil
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

from domain_config.statements import check

from .admin import Administrator, require_directory, require_store
from .devices import Devices

_FILES = ("users.db", "devices.db")


def _digest(root: Path) -> bytes:
    require_directory(root)
    check({p.name for p in root.iterdir()} == set(_FILES))
    digest = hashlib.sha256(b"managed-ntfy-v1\0")
    for name in _FILES:
        path = root / name
        require_store(path)
        with path.open("rb") as source:
            digest.update(hashlib.file_digest(source, "sha256").digest())
    return digest.digest()


def _copy(source: Path, destination: Path) -> None:
    require_directory(source)
    require_directory(destination)
    check(not any(destination.iterdir()))
    for name in _FILES:
        path = source / name
        require_store(path)
        check(not any(source.glob(name + "-*")))
        with path.open("rb") as reader, (destination / name).open("xb") as writer:
            os.fchmod(writer.fileno(), 0o600)
            shutil.copyfileobj(reader, writer)


def checkpoint(source: Path, destination: Path) -> bytes:
    """Call under a verified drain. Pin this digest in the protected recovery inventory."""
    _copy(source, destination)
    return _digest(destination)


def restore(
    binary: Path,
    snapshot: Path,
    expected: bytes,
    destination: Path,
    current: frozenset[tuple[UUID, UUID, UUID]],
    *,
    publisher_password: str,
) -> None:
    """Build a new offline pair. Never install the snapshot or trust its own list of readers."""
    require_directory(destination)
    check(not any(destination.iterdir()) and _digest(snapshot) == expected)
    with TemporaryDirectory(dir=destination) as directory:
        work = Path(directory)
        _copy(snapshot, work)
        check(_digest(work) == expected)
        auth = sqlite3.connect((work / "users.db").as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            auth.execute("PRAGMA trusted_schema=OFF")
            check(auth.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok")
        finally:
            auth.close()
        admin = Administrator(binary, work)
        Devices(work / "devices.db", admin).reconcile_restored(current)
        admin.replace_publisher((route for _, _, route in current), publisher_password)
        _digest(work)
        for name in _FILES:
            os.link(work / name, destination / name)
