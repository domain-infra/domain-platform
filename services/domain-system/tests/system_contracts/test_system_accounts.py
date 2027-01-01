"""Executable identity invariants for fresh boot, rename, suspension and replacement."""

import grp
import json
import pwd
from dataclasses import asdict, replace
from pathlib import Path
from uuid import UUID

import pytest

from domain_system.accounts import Directory, Group, ImageConflict, User, read_directory
from domain_system.initialize import Limits, remember_directory, require_storage


def identity(value: int) -> str:
    return str(UUID(int=value))


FIRST = User(identity(1), "first", 1401, "active", True)
SECOND = User(identity(2), "second", 1402, "active", False)
GROUP = Group(identity(3), "builders", 1600, "active", (FIRST.identity,))
INITIAL = Directory((FIRST, SECOND), (GROUP,))


def encode(data: Directory) -> bytes:
    return json.dumps(asdict(data)).encode()


def test_roles_survive_rename_and_exclude_suspension():
    renamed = replace(FIRST, name="again")
    new = Directory((renamed, SECOND), (GROUP,))
    new.check_successor(INITIAL)
    assert new.membership(GROUP) == ("again",)
    assert renamed.home == FIRST.home
    suspended = Directory((replace(renamed, state="suspended"), SECOND), (GROUP,))
    suspended.check_successor(new)
    assert not suspended.membership(GROUP)
    assert suspended.active_users() == (SECOND,)


def test_reuse_of_retired_name_does_not_convey_privileges(tmp_path: Path):
    retired = replace(FIRST, state="retired")
    replacement = User(identity(4), FIRST.name, 1403, "active", False)
    next_directory = Directory((retired, SECOND, replacement), (GROUP,))
    for revision in INITIAL, next_directory:
        source = encode(revision)
        remember_directory(source, read_directory(source), tmp_path)
    assert not next_directory.membership(GROUP)
    assert replacement.home != FIRST.home
    assert (tmp_path / ".identities").stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError):
        remember_directory(encode(INITIAL), INITIAL, tmp_path)
    assert (tmp_path / ".identities").read_bytes() == encode(next_directory)


@pytest.mark.parametrize(
    "name", ["", "../escape", "x\ny", "Upper", "-option", "x,guest", "a" * 32]
)
def test_invalid_login_names(name: str):
    with pytest.raises(ValueError):
        replace(FIRST, name=name)


@pytest.mark.parametrize("uid", [0, 999, 60000, True])
def test_account_number_range(uid: int):
    with pytest.raises(ValueError):
        replace(FIRST, uid=uid)


def test_directory_checks_duplicates_before_provisioning():
    for user in (
        replace(SECOND, uid=FIRST.uid),
        replace(SECOND, name=FIRST.name),
        replace(SECOND, identity=FIRST.identity),
    ):
        with pytest.raises(ValueError):
            Directory((FIRST, user), ())
    with pytest.raises(ValueError):
        Directory((FIRST,), (replace(GROUP, gid=FIRST.uid),))
    with pytest.raises(ValueError):
        Directory((SECOND,), (GROUP,))
    with pytest.raises(ValueError):
        read_directory(b'{"groups":[],"users":[],"groups":[]}')


@pytest.mark.parametrize(
    "candidate",
    [
        Directory((FIRST,), (GROUP,)),
        Directory((FIRST, replace(SECOND, uid=1500)), (GROUP,)),
        Directory((FIRST, SECOND), (replace(GROUP, gid=1610),)),
        Directory((FIRST, SECOND), ()),
    ],
)
def test_identity_and_number_reservations_are_durable(candidate: Directory):
    with pytest.raises(ValueError):
        candidate.check_successor(INITIAL)


def test_retired_identity_cannot_be_reactivated():
    old = Directory((replace(FIRST, state="retired"), SECOND), (GROUP,))
    with pytest.raises(ValueError, match="reactivated"):
        INITIAL.check_successor(old)


def test_limits_cannot_be_disabled_by_zero_or_boolean():
    limits = Limits(50, 134217728, 48)
    assert set(limits.slice_config().splitlines()) == {
        "[Slice]",
        "CPUQuota=50%",
        "MemoryMax=134217728",
        "MemorySwapMax=0",
        "TasksMax=48",
    }
    for change in (
        replace(limits, tasks=0),
        replace(limits, memory_bytes=-1),
        replace(limits, cpu_percent=True),
    ):
        with pytest.raises(ValueError):
            change.slice_config()


def test_storage_must_be_host_provided(tmp_path: Path):
    with pytest.raises(ValueError):
        require_storage([tmp_path])


def test_address_resolution_and_delivery_use_different_clocks():
    target = INITIAL.resolve("user:first")
    group = INITIAL.resolve("group:builders")
    assert INITIAL.recipients(target) == INITIAL.recipients(group) == (FIRST.identity,)
    replacement = User(identity(4), FIRST.name, 1403, "active", False)
    revised = Directory(
        (replace(FIRST, state="retired"), SECOND, replacement),
        (replace(GROUP, name="maintainers", members=(SECOND.identity,)),),
    )
    revised.check_successor(INITIAL)
    assert revised.resolve("user:first") == replacement.identity
    assert not revised.recipients(target)
    assert revised.resolve("group:maintainers") == group
    assert revised.recipients(group) == (SECOND.identity,)


@pytest.mark.parametrize(
    "address",
    [
        "first",
        "first:user",
        "user:builders",
        "group:first",
        "user:first:",
        "user: first",
        "user:second",
    ],
)
def test_address_must_select_an_active_account_of_the_correct_kind(address: str):
    directory = Directory((FIRST, replace(SECOND, state="suspended")), (GROUP,))
    with pytest.raises(ValueError):
        directory.resolve(address)


def test_populated_homes_need_a_trusted_identity_record(tmp_path: Path):
    (tmp_path / FIRST.identity).mkdir()
    with pytest.raises(ValueError, match="Missing"):
        remember_directory(encode(INITIAL), INITIAL, tmp_path)
    record = tmp_path / ".identities"
    record.write_bytes(encode(INITIAL))
    record.chmod(0o644)
    with pytest.raises(ValueError, match="Unprotected"):
        remember_directory(encode(INITIAL), INITIAL, tmp_path)


@pytest.mark.parametrize(
    ("login", "uid", "name", "gid"),
    [
        ("first", 50, "system", 50),
        ("daemon", 1401, "system", 50),
        ("daemon", 50, "first", 50),
        ("daemon", 50, "system", 1401),
        ("daemon", 50, "builders", 50),
        ("daemon", 50, "system", 1600),
        ("daemon", 50, "domain-input", 50),
        ("domain-claim", 50, "system", 50),
        ("domain-contact", 50, "system", 50),
        ("daemon", 891, "system", 50),
        ("daemon", 890, "system", 50),
    ],
)
def test_image_conflict(
    monkeypatch: pytest.MonkeyPatch, login: str, uid: int, name: str, gid: int
):
    monkeypatch.setattr(
        pwd, "getpwall", lambda: [pwd.struct_passwd((login, "x", uid, 50, "", "/", ""))]
    )
    monkeypatch.setattr(grp, "getgrall", lambda: [grp.struct_group((name, "x", gid, []))])
    with pytest.raises(ImageConflict):
        INITIAL.check_image()


def test_image_allows_independent_accounts(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(
        pwd, "getpwall", lambda: [pwd.struct_passwd(("daemon", "x", 50, 50, "", "/", ""))]
    )
    monkeypatch.setattr(grp, "getgrall", lambda: [grp.struct_group(("system", "x", 50, []))])
    INITIAL.check_image()
    with pytest.raises(ValueError):
        INITIAL.check_image({50})
    for reserved in ("domain-claim", "domain-input", "domain-contact"):
        with pytest.raises(ValueError, match="Reserved service"):
            Directory((replace(FIRST, name=reserved),), ())
