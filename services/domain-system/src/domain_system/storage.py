"""Read host-enforced user quotas in the same rootless mapping as the System."""

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from domain_system import hosting
from domain_system.accounts import Directory, read_directory, unique_fields


@dataclass(frozen=True)
class Allocation:
    user_kib: int
    user_inodes: int
    total_kib: int
    total_inodes: int

    def __post_init__(self) -> None:
        for user, total in (
            (self.user_kib, self.total_kib),
            (self.user_inodes, self.total_inodes),
        ):
            if type(user) is not int or type(total) is not int or not 0 < user <= total:
                raise ValueError("Invalid storage limits")

    def check_capacity(self, kib: int, inodes: int) -> None:
        if not (
            self.user_kib <= kib <= self.total_kib
            and self.user_inodes <= inodes <= self.total_inodes
        ):
            raise ValueError("Storage allocation outside policy")

    def check_user(self, report: str, *, uid: int, status: int) -> None:
        # quota --no-wrap --raw-grace, one filesystem selected. Never read usage as limits.
        lines = report.splitlines()
        if (
            len(lines) != 3
            or not lines[0].startswith("Disk quotas for user ")
            or not lines[0].rstrip().endswith(f"(uid {uid}):")
            or lines[1].split()
            != [
                "Filesystem",
                "blocks",
                "quota",
                "limit",
                "grace",
                "files",
                "quota",
                "limit",
                "grace",
            ]
        ):
            raise ValueError("Unrecognized quota report")
        fields = lines[2].split()
        if len(fields) != 9:
            raise ValueError("Invalid quota row")
        full = False
        for offset, limit in ((1, self.user_kib), (5, self.user_inodes)):
            used, soft, hard, grace = fields[offset : offset + 4]
            if (soft, hard, grace) != ("0", str(limit), "0"):
                raise ValueError("Missing or incorrect hard limits")
            if used == f"{limit}*":
                full = True
            elif not used.isascii() or not used.isdecimal() or int(used) >= limit:
                raise ValueError("Invalid quota usage")
        # A full account can still prove its limits at preflight.
        if status != int(full):
            raise ValueError("Inconsistent quota status")


def quota_uids(config: Path, directory: Directory) -> list[int]:
    assigned = {user.uid for user in directory.active_users()}
    assigned.update(p.uid for p in directory.publishers if p.state == "active")
    return sorted(assigned | hosting.load(config, directory).allocated)


def preflight(home: Path) -> None:
    config = home / ".config/domain-system/config"
    directory = read_directory((config / "directory.json").read_bytes())
    allocation = Allocation(
        **json.loads((config / "storage.json").read_bytes(), object_pairs_hook=unique_fields)
    )
    pool = (home / ".local/share/domain-system").resolve(strict=True)
    if not pool.is_mount():
        raise ValueError("Missing allocation mount")
    info = os.statvfs(pool)
    allocation.check_capacity(info.f_blocks * info.f_frsize // 1024, info.f_files)
    device = pool.stat().st_dev
    for name in ("home", "tmp", "var-tmp", "runtime", "locks", "shm"):
        part = pool / name
        if part.is_symlink() or not part.is_dir() or part.stat().st_dev != device:
            raise ValueError("Unexpected storage mapping")
    for uid in quota_uids(config, directory):
        result = subprocess.run(
            ["/usr/bin/quota", "-v", "-w", "-p", "-u", "-f", str(pool)],
            cwd="/",
            env={"LC_ALL": "C"},
            user=uid,
            group=uid,
            extra_groups=[],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        allocation.check_user(result.stdout, uid=uid, status=result.returncode)


if __name__ == "__main__":
    try:
        preflight(Path.home())
    except Exception:
        raise SystemExit("System storage preflight refused") from None
