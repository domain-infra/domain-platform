"""OpenSSH accepts only validated, generation-specific lease material."""

import os
from pathlib import Path
from uuid import uuid4

import pytest
from domain_config.ssh import Destination

from domain_system.ssh import WorkspaceProfile, read_public
from system_contracts.synthetic import key

HOST_KEY = key()


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "wrong",
        "restrict " + HOST_KEY,
        HOST_KEY + "\n" + HOST_KEY,
        HOST_KEY + "\r",
        HOST_KEY + " " + ("x" * 4096),
    ],
)
def test_public_record_only(tmp_path: Path, bad: str):
    path = tmp_path / "lease.pub"
    path.write_text(bad)
    with pytest.raises(ValueError):
        read_public(path)


def test_no_private_input_or_indirection(tmp_path: Path):
    plain = tmp_path / "lease"
    plain.write_text(HOST_KEY)
    with pytest.raises(ValueError):
        read_public(plain)
    link = tmp_path / "lease.pub"
    link.symlink_to(plain)
    with pytest.raises(OSError):
        read_public(link)


def test_no_config_expansion_or_overwrites(tmp_path: Path):
    target = tmp_path / "workspace"
    d = WorkspaceProfile(Destination("192.0.2.1", 2203))
    for name in ("%h", "two words", "path\nHost wildcard"):
        with pytest.raises(ValueError):
            d.install(tmp_path / name, uuid4(), HOST_KEY)
    with pytest.raises(ValueError):
        d.install(target, uuid4(), HOST_KEY + "\nother")
    assert not target.exists()
    d.install(target, uuid4(), HOST_KEY)
    assert target.stat().st_mode & 0o777 == 0o700
    with pytest.raises(FileExistsError):
        d.install(target, uuid4(), HOST_KEY)


@pytest.mark.parametrize("name", ["config", "known_hosts"])
@pytest.mark.parametrize(
    "damage", ["append", "missing", "alias", "shared", "link", "pipe", "unsafe"]
)
def test_verify_refuses_changed_files_without_repair(tmp_path: Path, name: str, damage: str):
    d, generation = WorkspaceProfile(Destination("192.0.2.1", 2201)), uuid4()
    folder = tmp_path / "access"
    d.install(folder, generation, HOST_KEY)
    d.verify(folder, generation, HOST_KEY)
    file = folder / name
    other = tmp_path / "other"
    if damage == "append":
        with file.open("ab") as stream:
            stream.write(b"Include replacement\n")
    elif damage == "missing":
        file.unlink()
    elif damage == "alias":
        file.rename(other)
        file.symlink_to(other)
    elif damage == "shared":
        folder.chmod(0o750)
    elif damage == "link":
        other.hardlink_to(file)
    elif damage == "pipe":
        file.unlink()
        os.mkfifo(file)
    else:
        file.chmod(0o620)
    with pytest.raises((OSError, ValueError)):
        d.verify(folder, generation, HOST_KEY)
    if damage == "missing":
        assert not file.exists()
    if damage == "append":
        assert file.read_bytes().endswith(b"Include replacement\n")


def test_pinned_directory_cannot_follow_another_tenancy(tmp_path: Path):
    folder = tmp_path / "access"
    d, generation = WorkspaceProfile(Destination("192.0.2.1", 2201)), uuid4()
    d.install(folder, generation, HOST_KEY)
    with pytest.raises(ValueError):
        d.verify(folder, uuid4(), HOST_KEY)
    with pytest.raises(ValueError):
        d.verify(folder, generation, key())
    with pytest.raises(ValueError):
        WorkspaceProfile(Destination("192.0.2.1", 2202)).verify(folder, generation, HOST_KEY)
    alias = tmp_path / "alias"
    alias.symlink_to(folder)
    with pytest.raises(OSError):
        d.verify(alias, generation, HOST_KEY)
    d.verify(folder, generation, HOST_KEY)


def test_install_does_not_depend_on_login_umask(tmp_path: Path):
    folder = tmp_path / "workspace"
    d, generation = WorkspaceProfile(Destination("192.0.2.1", 2201)), uuid4()
    previous = os.umask(0o002)
    try:
        d.install(folder, generation, HOST_KEY)
    finally:
        os.umask(previous)
    for name in ("config", "known_hosts"):
        assert (folder / name).stat().st_mode & 0o777 == 0o600
    d.verify(folder, generation, HOST_KEY)
