"""A private System seed with a human administrator and an allocated hosting app."""

import json
import os
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from domain_system import (
    claims,
    contact_ssh,
    hosting,
    initialize,
    online,
)
from domain_system.accounts import Delegation, Directory, Group, PublisherAccount, User
from domain_system.contacts import Contacts
from domain_system.contacts import initialize as create
from system_contracts.human import claim, confirm, issue, order, policy
from system_contracts.synthetic import key


def designate(path: Path, subject: UUID) -> Group:
    team = Group(
        str(uuid4()),
        "domain-administrators",
        1655,
        "active",
        (str(subject),),
        Delegation(str(uuid4()), str(subject), 1),
    )
    binding = path / "bootstrap.json"
    binding.write_text(
        json.dumps({"subject": str(subject), "group": team.identity, "setup_key": key()})
    )
    binding.chmod(0o600)
    return team


@pytest.fixture
def owner(initial: online.Owner) -> online.Owner:
    first = initial.designation
    confirm(initial, first.subject)
    with initial.registry.book.write() as (db, now):
        first.commission(db, initial.seed, initial.seed.users[0].uid, now)
    return initial


@pytest.fixture
def initial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> online.Owner:
    who, app = uuid4(), uuid4()
    pub = PublisherAccount(str(app), 60008, str(who), 1, "active")
    seed = Directory(
        (User(str(who), "person", 1500, "active", True),), (designate(tmp_path, who),), (pub,)
    )
    tmp_path.chmod(0o700)
    path = tmp_path / "registry.sqlite3"
    create(path)
    book = Contacts(path, lambda: 100)
    book.reconcile(seed, {who: None})
    data = json.dumps({str(who): {"key": key()}}).encode()
    (tmp_path / "contacts.json").write_bytes(data)
    (tmp_path / "directory.json").write_bytes(seed.encode())
    (tmp_path / ".identities").write_bytes(seed.encode())
    authorized = tmp_path / "authorized"
    authorized.mkdir(mode=0o700)
    (authorized / str(who)).write_text(key() + " comment\n")
    (authorized / str(who)).chmod(0o600)
    policy = tmp_path / "hosting.json"
    policy.write_text(
        json.dumps(
            {
                str(app): {
                    "generation": str(pub.generation),
                    "uids": [1420, 1421],
                    "capacity": 2,
                    "setup_seconds": 10,
                    "until": 1000,
                }
            }
        )
    )
    policy.chmod(0o600)
    frozen = tmp_path / "policy"
    frozen.write_bytes(data)
    monkeypatch.setattr(contact_ssh, "POLICY", frozen)
    monkeypatch.setattr(hosting, "FROZEN", tmp_path / "frozen")
    monkeypatch.setattr(initialize, "CONFIG", tmp_path)
    monkeypatch.setattr(contact_ssh, "registry", lambda: book)
    hosting.FROZEN.write_bytes(hosting.load(tmp_path, seed).digest)
    online.load(tmp_path, book, seed, data).registry.initialize(seed, {who: None})
    return online.running(tmp_path, tmp_path)


@pytest.fixture
def issuer(owner: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> online.Owner:
    path = tmp_path / "invitations.json"
    path.write_bytes(policy(owner))
    path.chmod(0o600)
    hosting.FROZEN.write_bytes(hosting.load(tmp_path, owner.seed).digest)
    monkeypatch.setattr(claims, "STATE", tmp_path / "grants")
    monkeypatch.setattr(claims, "POLICY", tmp_path / "claims-live")
    monkeypatch.setattr(claims, "UID", os.getegid())
    return online.running(tmp_path, tmp_path)


@pytest.fixture
def enrolled(
    issuer: online.Owner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> online.Owner:
    monkeypatch.setattr(contact_ssh, "LOCKS", tmp_path)
    who = UUID(issue(issuer, order()).identity)
    claim(issuer, who)
    confirm(issuer, who)
    confirm(issuer, UUID(issuer.seed.users[0].identity))
    return issuer
