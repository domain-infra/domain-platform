"""Root-owned directories for persistent System grants."""

import fcntl
import os
import pwd
import stat
import subprocess
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path


def private_parent(path: Path, mode: int = 0o711) -> None:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        path.chmod(mode)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != mode
    ):
        raise ValueError


def setup_login(login: str, uid: int, limits: str) -> None:
    """Service identity with a bounded slice. Accept only forced-command keys."""
    subprocess.run(
        [
            "/usr/sbin/useradd",
            "--system",
            "--user-group",
            "--uid",
            str(uid),
            "--no-create-home",
            "--home-dir",
            "/",
            "--shell",
            "/bin/sh",
            login,
        ],
        check=True,
        capture_output=True,
    )
    policy = Path(f"/run/systemd/system/user-{uid}.slice.d")
    policy.mkdir()
    (policy / "50-domain.conf").write_text(limits)

    account = pwd.getpwnam(login)
    if (account.pw_uid, account.pw_gid, account.pw_dir) != (uid, uid, "/"):
        raise ValueError


@contextmanager
def locked() -> Generator[None]:
    with Path("/run/domain-publication.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield
