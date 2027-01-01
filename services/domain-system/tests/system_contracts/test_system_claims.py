"""Only a verified identity can claim an administrator's standing offer."""

import base64
import json
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest

from domain_system import claims
from domain_system.accounts import CLAIM_LOGIN as LOGIN
from domain_system.accounts import Directory, User
from domain_system.claims import PREFIX, Offer, declarations, keys, reconcile, request


def public(value: int) -> str:
    wire = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([value]) * 32
    return "ssh-ed25519 " + base64.b64encode(wire).decode()


FIRST = User(str(UUID(int=21)), "one", 1401, "active", False)
SECOND = User(str(UUID(int=22)), "two", 1402, "active", False)
DIRECTORY = Directory((FIRST, SECOND), ())
A = Offer(FIRST.identity, str(UUID(int=31)), "build", public(1))
B = Offer(SECOND.identity, str(UUID(int=32)), "review", public(2))
OFFERS = {FIRST.name: A, SECOND.name: B}


@pytest.fixture
def policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(claims, "STATE", tmp_path / "state")
    monkeypatch.setattr(claims, "UID", os.getegid())
    (tmp_path / "authorized").mkdir()
    return tmp_path / "claims.json"


def write(path: Path, *offers: Offer) -> None:
    path.write_text(
        json.dumps(
            {o.identity: {"grant": o.grant, "purpose": o.purpose, "key": o.key} for o in offers}
        )
    )


def test_declaration_requires_one_live_identity_and_no_direct_key(policy: Path):
    assert declarations(policy, DIRECTORY) == {}
    write(policy, A, B)
    assert declarations(policy, DIRECTORY) == OFFERS
    with pytest.raises(ValueError):
        declarations(policy, Directory((FIRST, replace(SECOND, state="suspended")), ()))
    (policy.parent / "authorized" / A.identity).touch()
    with pytest.raises(ValueError):
        declarations(policy, DIRECTORY)


@pytest.mark.parametrize("peer", [replace(B, key=A.key), replace(B, grant=A.grant)])
def test_ambiguous_grant_is_refused(policy: Path, peer: Offer):
    write(policy, A, peer)
    with pytest.raises(ValueError):
        declarations(policy, DIRECTORY)


@pytest.mark.parametrize(
    "value",
    [
        "invalid",
        "restrict " + public(1),
        public(1) + "\n" + public(2),
        public(1) + " comment",
        "ssh-ed25519 " + "A" * 68,
    ],
)
def test_only_plain_single_keys(value: str):
    with pytest.raises(ValueError):
        replace(A, key=value)


def test_login_only_publishes_forced_commands_and_activated_accounts(policy: Path):
    write(policy, A, B)
    offers = declarations(policy, DIRECTORY)
    reconcile(offers)
    assert keys(offers, LOGIN) == [
        f'restrict,command="{claims.PROGRAM} offer {o.grant}" {o.key}' for o in (A, B)
    ]
    assert keys(offers, FIRST.name) == keys(offers, "other") == []
    assert request(offers, A.grant, PREFIX + " status") == {
        "version": 1,
        "identity": FIRST.identity,
        "name": FIRST.name,
        "purpose": "build",
        "claimed": False,
    }

    def claim(_: int) -> bool:
        return request(offers, A.grant, PREFIX + " claim build")["claimed"] is True

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert all(pool.map(claim, range(8)))
    reconcile(offers)
    assert keys(offers, FIRST.name) == [A.key]
    assert keys(offers, SECOND.name) == []
    renamed = {"renamed": A, SECOND.name: B}
    reconcile(renamed)
    assert keys(renamed, FIRST.name) == []
    assert keys(renamed, "renamed") == [A.key]


@pytest.mark.parametrize(
    "command",
    [
        "",
        "id",
        "domain --require-version 2 account status",
        PREFIX + " claim review",
        PREFIX + " claim build\n",
        PREFIX + " claim build; id",
    ],
)
def test_command_is_never_shell_input(policy: Path, command: str):
    reconcile(OFFERS)
    with pytest.raises(ValueError):
        request(OFFERS, A.grant, command)
    assert keys(OFFERS, FIRST.name) == keys(OFFERS, SECOND.name) == []


@pytest.mark.parametrize(
    "new",
    [replace(A, key=public(8)), replace(A, identity=B.identity), replace(A, purpose="other")],
)
def test_cannot_retarget_a_grant(policy: Path, new: Offer):
    reconcile(OFFERS)
    with pytest.raises(ValueError):
        reconcile({FIRST.name: new})


def test_revoke_then_reissue_needs_fresh_claim(policy: Path):
    reconcile(OFFERS)
    request(OFFERS, A.grant, PREFIX + " claim build")
    reconcile({})
    with pytest.raises(ValueError):
        reconcile(OFFERS)
    fresh = {FIRST.name: replace(A, grant=str(UUID(int=80)))}
    reconcile(fresh)
    assert keys(fresh, FIRST.name) == []


def test_wrong_claimant_cannot_use_local_handler(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(os, "getuid", lambda: 1401)
    with pytest.raises(ValueError):
        claims.main()
