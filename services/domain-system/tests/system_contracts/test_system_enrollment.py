"""Only the selected user's SSH enrollment can change during a live update."""

import json
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest

from domain_system import claims
from domain_system.account_registry import Publication, ThreadAccess
from domain_system.accounts import Directory, Group, User
from domain_system.enrollment import rotate, rotation_target, verify_peers
from domain_system.initialize import visible_users

ONE = User(str(UUID(int=1)), "first", 1401, "active", False)
TWO = User(str(UUID(int=2)), "second", 1402, "active", True)
GROUP = Group(str(UUID(int=3)), "reviewers", 1601, "active", (TWO.identity,))
BEFORE = Directory((TWO,), (GROUP,))
BOTH = Directory((TWO, ONE), (GROUP,))
HELD = Directory((TWO, replace(ONE, state="suspended")), (GROUP,))
FINAL = Directory((TWO, replace(ONE, state="retired")), (GROUP,))


def test_rotation_requires_the_reviewed_active_identity():
    assert rotation_target(BOTH, BOTH, TWO.identity) == TWO
    assert rotation_target(BOTH, BOTH, ONE.identity) == ONE
    for old, new in ((BEFORE, BOTH), (BOTH, HELD), (HELD, BOTH), (BOTH, FINAL), (HELD, FINAL)):
        with pytest.raises(ValueError, match="Directory changed"):
            rotation_target(old, new, ONE.identity)
        assert visible_users(old)[str(TWO.uid)] == visible_users(new)[str(TWO.uid)]
    assert str(ONE.uid) not in visible_users(HELD)
    assert str(ONE.uid) not in visible_users(FINAL)
    assert visible_users(BOTH)[str(TWO.uid)]["groups"] == {GROUP.name: GROUP.identity}


@pytest.mark.parametrize(
    ("old", "new", "target"),
    [
        (BEFORE, BOTH, TWO.identity),
        (BEFORE, HELD, ONE.identity),
        (BEFORE, FINAL, ONE.identity),
        (HELD, HELD, ONE.identity),
        (FINAL, FINAL, ONE.identity),
        (BOTH, BEFORE, ONE.identity),
        (FINAL, BOTH, ONE.identity),
        (
            BOTH,
            Directory((TWO, replace(ONE, state="suspended", name="other")), (GROUP,)),
            ONE.identity,
        ),
        (
            BOTH,
            Directory((TWO, replace(ONE, state="suspended", uid=1555)), (GROUP,)),
            ONE.identity,
        ),
        (
            BOTH,
            Directory((TWO, replace(ONE, state="suspended", linger=True)), (GROUP,)),
            ONE.identity,
        ),
        (BOTH, Directory((replace(TWO, state="suspended"), ONE), (GROUP,)), TWO.identity),
        (
            BOTH,
            Directory(
                (replace(TWO, state="suspended"), replace(ONE, state="suspended")), (GROUP,)
            ),
            ONE.identity,
        ),
        (BEFORE, Directory((TWO, ONE), ()), ONE.identity),
    ],
)
def test_no_incidental_changes(old: Directory, new: Directory, target: str):
    with pytest.raises(ValueError):
        rotation_target(old, new, target)


def test_peer_must_match_live_enrollment_and_membership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    public = tmp_path / "directory"
    keys = tmp_path / "authorized"
    keys.mkdir()
    public.write_text(json.dumps(visible_users(BOTH)))
    for user in BOTH.active_users():
        (keys / user.name).write_bytes(b"fixture")

    state = Publication(BOTH, BOTH, {}, {})

    def enrolled(user: User, thread: ThreadAccess | None) -> bytes:
        assert thread is None
        assert user == TWO
        return b"fixture"

    monkeypatch.setattr("domain_system.enrollment.enrollment", enrolled)
    monkeypatch.setattr("domain_system.enrollment.PUBLIC", public)
    monkeypatch.setattr("domain_system.enrollment.AUTHORIZED", keys)
    verify_peers(state, ONE.identity)
    (keys / TWO.name).write_bytes(b"changed")
    with pytest.raises(ValueError, match="Unrelated"):
        verify_peers(state, ONE.identity)
    (keys / TWO.name).unlink()
    with pytest.raises(ValueError, match="Unexpected"):
        verify_peers(state, ONE.identity)
    public.write_text("{}")
    with pytest.raises(ValueError, match="Inconsistent"):
        verify_peers(state, ONE.identity)


def test_rotate_grouped_key_drains_only_selected_user(tmp_path: Path):
    from domain_system import enrollment as module

    state = Publication(BOTH, BOTH, {}, {})
    (tmp_path / TWO.name).write_bytes(b"old")
    with (
        patch.object(module, "AUTHORIZED", tmp_path),
        patch.object(claims, "published", return_value=set()),
        patch.object(module, "account_present", return_value=True),
        patch.object(module, "verify_peers") as peers,
        patch.object(os, "getgrouplist", return_value=[TWO.uid, GROUP.gid]) as groups,
        patch.object(module, "enrollment", return_value=b"old") as keys,
        patch.object(module, "deactivate") as drain,
        patch.object(module, "run"),
        patch.object(module, "authorize") as authorize,
    ):
        with pytest.raises(ValueError, match="changed key"):
            rotate(state, TWO)
        keys.return_value = b"new"
        groups.return_value = [TWO.uid]
        with pytest.raises(ValueError, match="membership"):
            rotate(state, TWO)
        drain.assert_not_called()
        groups.return_value = [TWO.uid, GROUP.gid]
        rotate(state, TWO)
        drain.assert_called_once_with(TWO)
        authorize.assert_called_once_with(TWO, b"new")
        peers.assert_called_with(state, "")
