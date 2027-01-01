"""System membership stays bounded by the current directory and one verified grant."""

import json
from dataclasses import asdict, replace
from uuid import UUID

import pytest

from domain_system.accounts import Delegation, Directory, Group, User, read_directory
from domain_system.enrollment import rotation_target
from domain_system.initialize import visible_users
from domain_system.membership import WINDOW, Change, inspect


def identifier(n: int) -> str:
    return str(UUID(int=n))


ADMIN = User(identifier(1), "owner", 1401, "active", False)
MEMBER = User(identifier(2), "member", 1402, "active", True)
ANOTHER = User(identifier(3), "other", 1403, "active", False)
AUTHORITY = Delegation(identifier(4), ADMIN.identity, 1)
GROUP = Group(identifier(5), "team", 1600, "active", (ANOTHER.identity,), AUTHORITY)
OTHER = Group(identifier(6), "peers", 1601, "active", ())
BASE = Directory((ADMIN, MEMBER, ANOTHER), (GROUP, OTHER))
ADD = Change(GROUP.identity, ADMIN.identity, AUTHORITY.grant, 1, "add", MEMBER.identity, 100)


def encode(directory: Directory) -> bytes:
    return json.dumps(asdict(directory)).encode()


def test_add_remove_rename_and_recheck():
    initial = read_directory(encode(BASE))
    revised = ADD.apply(initial, GROUP, 100)
    team = revised.groups[0]
    assert team == replace(
        GROUP,
        members=(ANOTHER.identity, MEMBER.identity),
        administration=replace(AUTHORITY, revision=2),
    )
    assert revised.membership(team) == ("member", "other")
    assert visible_users(revised)[str(MEMBER.uid)]["groups"] == {"team": team.identity}
    assert revised.groups[1] == OTHER and revised.users == BASE.users
    with pytest.raises(ValueError):
        rotation_target(initial, revised, MEMBER.identity)
    with pytest.raises(ValueError):
        ADD.apply(revised, team, 101)
    with pytest.raises(ValueError):
        initial.check_successor(revised)
    renamed = replace(team, name="renamed")
    updated = Directory((ADMIN, replace(MEMBER, name="new"), ANOTHER), (renamed, OTHER))
    updated.check_successor(revised)
    assert updated.membership(renamed) == ("new", "other")
    removed = replace(ADD, action="remove", revision=2).apply(updated, renamed, 102)
    assert removed.groups[0] == replace(
        GROUP, name="renamed", administration=replace(AUTHORITY, revision=3)
    )
    assert visible_users(removed)[str(MEMBER.uid)]["groups"] == {}
    with pytest.raises(ValueError):
        ADD.apply(removed, removed.groups[0], 103)


@pytest.mark.parametrize("now", [99, 100 + WINDOW])
def test_invalid_time(now: int):
    with pytest.raises(ValueError):
        ADD.apply(BASE, GROUP, now)


@pytest.mark.parametrize(
    "case",
    [
        "wrong-member",
        "wrong-group",
        "wrong-actor",
        "wrong-grant",
        "repeated",
        "missing",
        "withdrawn",
        "stale",
        "suspended",
        "retired",
        "closed",
    ],
)
def test_require_current_grant_and_active_identities(case: str):
    target = GROUP
    users = BASE.users
    item = ADD
    if case == "wrong-member":
        item = replace(ADD, member=identifier(100))
    if case == "wrong-group":
        item = replace(ADD, group=OTHER.identity)
    if case == "wrong-actor":
        item = replace(ADD, administrator=ANOTHER.identity)
    if case == "wrong-grant":
        item = replace(ADD, grant=identifier(100))
    if case == "repeated":
        item = replace(ADD, member=ANOTHER.identity)
    if case == "missing":
        item = replace(ADD, action="remove")
    if case == "withdrawn":
        target = replace(GROUP, administration=None)
    if case == "stale":
        target = replace(GROUP, administration=replace(AUTHORITY, revision=2))
    if case == "suspended":
        users = (replace(ADMIN, state="suspended"), MEMBER, ANOTHER)
    if case == "retired":
        users = (ADMIN, replace(MEMBER, state="retired"), ANOTHER)
    if case == "closed":
        target = replace(GROUP, state="suspended")
    with pytest.raises(ValueError):
        item.apply(Directory(users, (target, OTHER)), target, 100)


def test_no_implicit_or_reassigned_authority():
    with pytest.raises(ValueError):
        replace(ADD, member=ADMIN.identity)
    with pytest.raises(ValueError):
        replace(ADD, action="replace")
    with pytest.raises(ValueError):
        replace(BASE, groups=(GROUP, replace(OTHER, administration=AUTHORITY)))
    with pytest.raises(ValueError):
        replace(BASE, users=(MEMBER, ANOTHER))
    with pytest.raises(ValueError):
        replace(
            BASE,
            groups=(replace(GROUP, administration=None), replace(OTHER, administration=AUTHORITY)),
        ).check_successor(BASE)
    with pytest.raises(ValueError):
        replace(BASE, groups=(replace(GROUP, members=()), OTHER)).check_successor(BASE)
    with pytest.raises(ValueError):
        replace(
            BASE,
            groups=(
                replace(GROUP, administration=replace(AUTHORITY, administrator=ANOTHER.identity)),
                OTHER,
            ),
        ).check_successor(BASE)


def request() -> dict[str, object]:
    return {
        "version": 1,
        "action": "add",
        "group": ADD.group,
        "grant": ADD.grant,
        "revision": 1,
        "member": ADD.member,
    }


@pytest.mark.parametrize(
    "extra",
    [
        {"revision": True},
        {"revision": 0},
        {"revision": 1.0},
        {"action": "replace"},
        {"grant": None},
        {"group": GROUP.name},
        {"member": "user:member"},
        {"administrator": ADMIN.identity},
        {"uid": ADMIN.uid},
        {"issued": 0},
    ],
)
def test_exact_peer_request_fields(extra: dict[str, object]):
    assert Change.requested(ADMIN, request(), 100) == ADD
    with pytest.raises(ValueError):
        Change.requested(ADMIN, request() | extra, 100)


def test_inspect_names_once_and_keep_stable_target_after_name_reuse():
    lookup: dict[str, object] = {
        "version": 1,
        "action": "show",
        "group": "group:team",
        "member": "user:member",
    }
    result = inspect(BASE, ADMIN, lookup)
    assert result == {k: v for k, v in request().items() if k != "action"} | {"included": False}
    changed = replace(
        BASE, users=(ADMIN, replace(MEMBER, name="new"), replace(ANOTHER, name="member"))
    )
    assert inspect(changed, ADMIN, lookup)["member"] == ANOTHER.identity
    assert ADD.propose(changed, ADMIN, 100).groups[0].members == (
        ANOTHER.identity,
        MEMBER.identity,
    )
    for user in (ANOTHER, MEMBER, replace(ADMIN, name="stale")):
        with pytest.raises(ValueError):
            inspect(BASE, user, lookup)
    for fields in ({"member": "user:owner"}, {"member": "group:team"}, {"group": "group:peers"}):
        with pytest.raises(ValueError):
            inspect(BASE, ADMIN, lookup | fields)
