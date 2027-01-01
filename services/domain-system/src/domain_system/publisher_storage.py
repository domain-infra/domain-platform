"""Shared filesystem contract for installed and recovered administrative components."""

import os
import stat
from pathlib import Path
from uuid import UUID

from domain_system.accounts import Directory, PublisherAccount

STORE_NAME = ".publishers"
LIMIT = 128 * 1024


def check(valid: bool) -> None:
    if not valid:
        raise ValueError("Invalid publisher storage")


def verify_state(info: os.stat_result, account: PublisherAccount) -> None:
    check(info.st_mode == stat.S_IFDIR | 0o700 and info.st_uid == info.st_gid == account.uid)


def verify_program(info: os.stat_result, account: PublisherAccount) -> None:
    check(info.st_mode == stat.S_IFREG | 0o640 and info.st_uid == os.geteuid())
    check(info.st_gid == account.uid and info.st_nlink == 1 and 0 < info.st_size <= LIMIT)


def protected(path: Path) -> None:
    info = path.lstat()
    check(info.st_mode == stat.S_IFDIR | 0o711 and info.st_uid == os.geteuid())
    check(not path.is_mount())


def programs(homes: Path, directory: Directory) -> list[Path]:
    """Validate reserved UIDs, including dormant accounts and earlier release generations."""
    root = homes / STORE_NAME
    known = {p.identity: p for p in directory.publishers}
    required = {
        p.identity for p in known.values() if p.state == "active" and p.deployer is not None
    }
    if not os.path.lexists(root):
        check(not required)
        return []
    protected(root)
    present = {path.name for path in root.iterdir()}
    check(bool(known) and required <= present <= known.keys())
    result: list[Path] = []
    for identity in sorted(present):
        folder = root / identity
        protected(folder)
        account = known[identity]
        state = folder / "state"
        check(os.path.lexists(state))
        verify_state(state.lstat(), account)
        check(not state.is_mount())
        for path in folder.iterdir():
            if path == state:
                continue
            # Earlier generations survive assignment changes. None may start after a restore.
            generation = UUID(path.stem)
            check(generation.version == 5 and path.name == f"{generation}.pyz")
            verify_program(path.lstat(), account)
            check(not path.is_mount())
            result.append(path)
    return result
