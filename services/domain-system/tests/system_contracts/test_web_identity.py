"""The private verifier channel can use but never issue an entitlement."""

import base64
import secrets
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest

from domain_system import admission, contact_ssh, online, passkeys, web_identity
from domain_system.accounts import Directory
from domain_system.contact_setup import Message
from domain_system.contacts import Refused
from system_contracts.credentials import sample


@pytest.fixture
def pair(initial: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Message:
    who = initial.designation.subject
    policy = initial.contact_plan()[who]
    code = secrets.token_bytes(32)
    passkeys.pair(initial.registry.book, who, policy.generation, code)
    monkeypatch.setattr(contact_ssh, "LOCKS", tmp_path)
    monkeypatch.setattr(online, "running", Mock(return_value=initial))
    return {"version": 1, "subject": str(who), "pairing": code.hex()}


def test_independent_bootstrap_and_replay(initial: online.Owner, pair: Message):
    state = web_identity.dispatch(pair | {"action": "setup"})
    assert state["initial"] and state["credentials"] == {}
    key = sample()
    change = pair | {
        "action": "change",
        "revision": state["revision"],
        "witness": None,
        "handle": key.handle.hex(),
        "public": base64.b64encode(key.public).decode(),
    }
    assert web_identity.dispatch(change) == {"status": "changed"}
    with pytest.raises(Refused):
        web_identity.dispatch(change)
    assert not initial.publication().admitted.active_users()
    current = web_identity.dispatch(pair | {"action": "setup"})
    assert current["credentials"] == {key.handle.hex(): change["public"]}
    assert current["revision"] != state["revision"]
    device = pair | {
        "action": "device",
        "revision": current["revision"],
        "witness": key.handle.hex(),
        "operation": "status",
    }
    with patch.object(contact_ssh, "activate") as activate:
        assert web_identity.dispatch(device)["verified"] == []
        activate.assert_not_called()
    for bad in [
        {"operation": "pair"},
        {"witness": "0" * 64},
        {"identity": str(uuid4())},
        {"revision": state["revision"]},
    ]:
        with pytest.raises(Refused):
            web_identity.dispatch(device | bad)
    with pytest.raises(Refused):
        web_identity.reviewer(initial, initial.designation.subject)


def test_no_bearer_or_identity_substitution(pair: Message, tmp_path: Path):
    unknown = uuid4()
    for edit in [
        {"action": "pair"},
        {"action": "commission"},
        {"version": True},
        {"pairing": "0" * 64},
        {"subject": str(unknown)},
        {"extra": True},
    ]:
        with pytest.raises(Refused):
            web_identity.dispatch(pair | {"action": "setup"} | edit)
    assert not (tmp_path / f"domain-setup-{unknown}.lock").exists()


def test_reviewer_loses_access_on_linux_hold_and_emergency(owner: online.Owner):
    subject = owner.designation.subject
    with (
        patch.object(admission, "effective", return_value=owner.seed.restrict(set())),
        pytest.raises(Refused),
    ):
        web_identity.reviewer(owner, subject)

    def effective(state: Directory) -> Directory:
        return state

    with patch.object(admission, "effective", side_effect=effective):
        assert web_identity.reviewer(owner, subject)["credentials"]
        owner.registry.book.revoke(owner.contact_plan()[subject].scope)
        with pytest.raises(Refused):
            web_identity.reviewer(owner, subject)
