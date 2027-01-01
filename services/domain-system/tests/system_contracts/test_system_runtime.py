"""Cleanup is limited to the verified quota directory for a stopped UID."""

import os
from pathlib import Path

import pytest

from domain_system.accounts import Directory, User
from domain_system.runtime import check_mounts, discard, recover


def mount(path: Path) -> str:
    return f"11 12 7:0 /runtime {path} rw - ext4 partition rw,usrquota\n"


def test_unexpected_mount_refused(tmp_path: Path):
    tmp_path.chmod(0o700)
    record = mount(tmp_path)
    check_mounts(tmp_path, record)
    for bad in ("", record + record, record + mount(tmp_path / "1401" / "nested")):
        with pytest.raises(ValueError):
            check_mounts(tmp_path, bad)
    tmp_path.chmod(0o777)
    with pytest.raises(ValueError):
        check_mounts(tmp_path, record)


def test_unknown_entry_and_wrong_owner_are_kept(tmp_path: Path):
    other = 1401 if os.geteuid() != 1401 else 1402
    path = tmp_path / str(other)
    path.mkdir()
    with pytest.raises(ValueError):
        recover(tmp_path, Directory((), ()))
    with pytest.raises(ValueError):
        discard(tmp_path, other)
    assert path.is_dir()


def test_top_level_symlink_is_not_followed(tmp_path: Path):
    target = tmp_path / "safe"
    target.mkdir()
    (tmp_path / "1401").symlink_to(target)
    with pytest.raises(ValueError):
        discard(tmp_path, 1401)
    assert target.is_dir()


@pytest.mark.parametrize("uid", [0, -1, 999, 60000, True])
def test_non_domain_user_refused(tmp_path: Path, uid: int):
    with pytest.raises(ValueError):
        discard(tmp_path, uid)


def test_stale_runtime_state_never_follows_inner_links(tmp_path: Path):
    uid = os.geteuid()
    if not 1000 <= uid < 60000:
        pytest.skip("Requires an unprivileged fixture UID")
    home = tmp_path / "home"
    home.mkdir()
    (home / "state").write_text("persistent")
    runtime = tmp_path / "runtime"
    target = runtime / str(uid)
    target.mkdir(parents=True)
    (target / "link").symlink_to(home, target_is_directory=True)
    (target / "stale").write_text("temporary")
    user = User("00000000-0000-4000-8000-000000000001", "former", uid, "retired", False)
    recover(runtime, Directory((user,), ()))
    assert not target.exists()
    assert (home / "state").read_text() == "persistent"
    discard(runtime, uid)
