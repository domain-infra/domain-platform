"""Public SSH material for a single authenticated workspace claim."""

import os
import re
import stat
from base64 import b32encode
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_config.ssh import Destination, public_key


def read_public(path: Path) -> str:
    """Read a single OpenSSH public record. Drop the local comment at the caller."""
    if path.suffix != ".pub":
        raise ValueError
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= 4096:
            raise ValueError
        line = os.read(fd, 4097).removesuffix(b"\n")
    finally:
        os.close(fd)
    if len(line) > 4096 or b"\n" in line or b"\r" in line:
        raise ValueError
    return public_key(b" ".join(line.split(maxsplit=2)[:2]).decode("ascii"))


@dataclass(frozen=True, slots=True)
class WorkspaceProfile:
    """Install and recheck an OpenSSH configuration for one enrolled destination."""

    destination: Destination

    def _files(self, folder: Path, generation: UUID, host_key: str) -> dict[str, bytes]:
        public_key(host_key)
        if (
            not re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(folder))
            or generation.version != 4
            or folder.name in ("", "..")
        ):
            raise ValueError
        login = "dev-" + b32encode(generation.bytes).decode().rstrip("=").lower()
        alias = f"workspace-{generation.hex}"
        known = folder / "known_hosts"
        config = f"""Host workspace
    HostName {self.destination.address}
    Port {self.destination.port}
    User {login}
    HostKeyAlias {alias}
    UserKnownHostsFile {known}
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    UpdateHostKeys no
    IdentitiesOnly yes
    IdentityAgent none
    ForwardAgent no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    BatchMode yes
"""
        return {
            "known_hosts": f"{alias} {host_key}\n".encode("ascii"),
            "config": config.encode("ascii"),
        }

    def install(self, target: Path, generation: UUID, host_key: str) -> None:
        """Supply only a new pinned configuration. The user supplies -i to OpenSSH."""
        folder = target.parent.resolve(strict=True) / target.name
        files = self._files(folder, generation, host_key)
        folder.mkdir(mode=0o700)
        for name, data in files.items():
            with (folder / name).open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(data)

    def verify(self, target: Path, generation: UUID, host_key: str) -> None:
        """Compare the original files to current owner evidence without parsing SSH directives."""
        folder = target.parent.resolve(strict=True) / target.name
        files = self._files(folder, generation, host_key)
        directory = os.open(folder, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(directory)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError
            for name, data in files.items():
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                try:
                    info = os.fstat(fd)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_uid != os.getuid()
                        or info.st_nlink != 1
                        or info.st_mode & 0o022
                        or os.read(fd, len(data) + 1) != data
                    ):
                        raise ValueError
                finally:
                    os.close(fd)
        finally:
            os.close(directory)
