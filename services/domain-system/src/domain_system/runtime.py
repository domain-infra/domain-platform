"""Retire volatile runtime files when the user manager stops on a shared allocation."""

import os
import shutil
import stat
import sys
from pathlib import Path

from domain_system.accounts import CLAIM_UID, CONTACT_UID, Directory

RUNTIME = Path("/run/user")
DROP_IN = Path("/run/systemd/system/user-runtime-dir@.service.d")
STOP_POLICY = """[Service]
ExecStop=
ExecStop=/usr/bin/python3 -IB -m domain_system.runtime %i
"""


def check_mounts(parent: Path, mountinfo: str) -> None:
    """Never descend into a nested mount or unprotected parent."""
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("Unprotected runtime root")
    targets = [line.split()[4] for line in mountinfo.splitlines()]
    if targets.count(str(parent)) != 1 or any(name.startswith(f"{parent}/") for name in targets):
        raise ValueError("Unexpected runtime mount")


def discard(parent: Path, uid: int) -> None:
    if type(uid) is not int or (uid not in (CLAIM_UID, CONTACT_UID) and not 1000 <= uid < 60000):
        raise ValueError("Invalid domain user")
    target = parent / str(uid)
    try:
        info = target.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_dev != parent.stat().st_dev:
        raise ValueError("Unexpected runtime directory")
    # The parent is owned by the System. Python's fd-based walk unlinks inner
    # symlinks without following them, including links to the persistent home.
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError("Descriptor-relative cleanup required")
    shutil.rmtree(target)
    if os.path.lexists(target):
        raise RuntimeError("Runtime files remain")


def recover(parent: Path, directory: Directory) -> None:
    """Before PID 1 admits users, clean only recognized active or reserved UIDs."""
    known = {str(user.uid): user.uid for user in directory.users}
    known[str(CLAIM_UID)] = CLAIM_UID
    known[str(CONTACT_UID)] = CONTACT_UID
    for entry in parent.iterdir():
        if entry.name not in known:
            raise ValueError("Unknown runtime directory")
        discard(parent, known[entry.name])


def prepare(directory: Directory) -> None:
    check_mounts(RUNTIME, Path("/proc/self/mountinfo").read_text())
    recover(RUNTIME, directory)
    DROP_IN.mkdir(parents=True, exist_ok=True)
    (DROP_IN / "50-domain.conf").write_text(STOP_POLICY)


def stop(value: str) -> None:
    if (
        os.geteuid() != 0
        or not value.isascii()
        or not value.isdecimal()
        or str(int(value)) != value
    ):
        raise ValueError("System runtime only")
    check_mounts(RUNTIME, Path("/proc/self/mountinfo").read_text())
    discard(RUNTIME, int(value))


if __name__ == "__main__":
    try:
        stop(sys.argv[1])
    except Exception:
        raise SystemExit("Runtime directory cleanup refused") from None
