"""Unverified accounts reserve identity without publishing shell, groups, keys or linger."""

import base64
import json
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from domain_notifications.event import Channel

from domain_system import admission, claims, contact_ssh, enrollment, initialize, wakes
from domain_system.account_registry import Publication, Registry
from domain_system.accounts import Delegation, Directory, Group, User
from domain_system.contact_ssh import Enrollment
from domain_system.contacts import Challenge, Contacts, Refused, Scope
from domain_system.contacts import initialize as create
from domain_system.initialize import visible_users
from system_contracts.credentials import enroll_key

ONE = User(str(uuid4()), "applicant", 1410, "active", True)
TWO = User(str(uuid4()), "existing", 1411, "active", False)
TEAM = Group(str(uuid4()), "operators", 1600, "active", (ONE.identity, TWO.identity))
BOTH = Directory((ONE, TWO), (TEAM,))
ONLY = Directory((replace(ONE, state="suspended"), TWO), (replace(TEAM, members=(TWO.identity,)),))
PERSON = Scope(UUID(ONE.identity))
PEER = Scope(UUID(TWO.identity))
ROLES = {PERSON.subject: None, PEER.subject: None}


@pytest.fixture
def book(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Contacts:
    tmp_path.chmod(0o700)
    registry = tmp_path / "registry"
    create(registry)
    contacts = Contacts(registry, lambda: 1000)
    contacts.reconcile(BOTH, ROLES)
    monkeypatch.setattr(admission, "IDENTITIES", tmp_path / "visible")

    def marker(_: User) -> Path:
        return tmp_path / "held"

    monkeypatch.setattr(admission, "pending", marker)
    monkeypatch.setattr(enrollment, "AUTHORIZED", tmp_path)
    admission.publish(visible_users(ONLY))
    return contacts


def verify(book: Contacts, who: Scope, channel: Channel = Channel.NTFY) -> None:
    arrivals: list[Challenge] = []
    version = book.begin(who, channel, uuid4(), arrivals.append)
    book.confirm(who, version, arrivals[0].answer)
    enroll_key(book, who)


def setup_plan() -> contact_ssh.Plan:
    return {
        who.subject: Enrollment(
            who,
            "ssh-ed25519 "
            + base64.b64encode(
                b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + who.subject.bytes * 2
            ).decode(),
        )
        for who in (PERSON, PEER)
    }


def test_cold_access_uses_only_verified_users(
    book: Contacts, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    verify(book, PEER)
    assert book.admitted(BOTH, ROLES) == ONLY
    monkeypatch.setattr(initialize, "CONFIG", tmp_path)
    (tmp_path / "contacts.json").write_bytes(b"{}")
    registry = Registry(book, BOTH)
    registry.initialize(BOTH, ROLES)
    with (
        patch.object(claims, "install", return_value="lookup"),
        patch.object(wakes, "install") as install_wakes,
        patch.object(initialize, "ensure_home") as reserve,
        patch.object(initialize, "provision") as grant,
        patch.object(initialize, "provision_groups") as groups,
        patch.object(initialize, "Path") as dest,
    ):
        assert initialize.install_access(registry.publication(), "limits") == "lookup"
        reserve.assert_called_once_with(ONE)
        install_wakes.assert_called_once_with(ONLY, tmp_path / "wakes.json", online={})
        grant.assert_called_once_with(TWO, "limits", None)
        groups.assert_called_once_with(ONLY)
        dest.return_value.write_text.assert_called_once_with(json.dumps(visible_users(ONLY)))


def test_failed_admission_retries_only_selected_user(book: Contacts, tmp_path: Path):
    with pytest.raises(Refused):
        admission.admit(ONE, Publication(BOTH, ONLY, {}, {}))
    assert admission.published() == visible_users(ONLY)
    with (
        patch.object(admission, "enrollment_keys", return_value=b"fixture"),
        patch.object(enrollment, "account_present", side_effect=[False, True, True]),
        patch.object(admission, "add_user") as create_account,
        patch.object(admission, "limits_config", return_value="limits"),
        patch.object(admission, "configure_user"),
        patch.object(admission, "set_members") as set_groups,
        patch.object(wakes, "declared", return_value={}),
        patch.object(admission, "authorize"),
        patch.object(enrollment, "deactivate") as drain,
        patch.object(enrollment, "run", side_effect=[OSError(), "", ""]),
        patch.object(os, "getgrouplist", return_value=[ONE.uid, TEAM.gid]),
    ):
        with pytest.raises(OSError):
            admission.admit(ONE, Publication(BOTH, BOTH, {}, {}))
        create_account.assert_called_once_with(ONE, held=True)
        drain.assert_called_once_with(ONE)
        assert admission.pending(ONE).exists()
        assert admission.published() == visible_users(ONLY)
        admission.publish(visible_users(BOTH))
        admission.admit(ONE, Publication(BOTH, BOTH, {}, {}))
        assert not admission.pending(ONE).exists()
        assert admission.published() == visible_users(BOTH)
        assert drain.call_count == 2
        (tmp_path / ONE.name).touch()
        admission.admit(ONE, Publication(BOTH, BOTH, {}, {}))
        assert drain.call_count == 2 and set_groups.call_count == 2
        set_groups.assert_called_with(ONE, (TEAM.gid,))


def test_emergency_revocation_drops_all_proofs_and_preserves_peers(book: Contacts, tmp_path: Path):
    verify(book, PERSON)
    verify(book, PERSON, Channel.NTFY)
    verify(book, PEER)
    notices: list[Challenge] = []
    version = book.begin(PERSON, Channel.NTFY, uuid4(), notices.append)
    admission.publish(visible_users(BOTH))
    (tmp_path / ONE.name).touch()
    (tmp_path / TWO.name).touch()
    book.revoke(PERSON)
    assert book.admitted(BOTH, ROLES) == ONLY
    with pytest.raises(Refused):
        book.confirm(PERSON, version, notices[0].answer)
    with (
        patch.object(enrollment, "account_present", return_value=True),
        patch.object(enrollment, "deactivate") as drain,
        patch.object(wakes, "withdraw") as wake,
        patch.object(admission, "set_members") as groups,
    ):
        admission.suspend(ONE)
        assert admission.published() == visible_users(ONLY)
        assert not (tmp_path / ONE.name).exists() and (tmp_path / TWO.name).is_file()
        drain.assert_called_once_with(ONE)
        wake.assert_called_once_with(ONE.identity)
        groups.assert_called_once_with(ONE, ())


def test_missing_registry_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / ".contacts" / "registry.sqlite3"
    monkeypatch.setattr(contact_ssh, "BOOK", path)
    with pytest.raises(FileNotFoundError):
        contact_ssh.bootstrap(False).reconcile(BOTH, ROLES)
    contact_ssh.bootstrap(True).reconcile(BOTH, ROLES)
    assert contact_ssh.health_store().is_file()
    contact_ssh.health_store().unlink()
    contact_ssh.bootstrap(False)
    assert not contact_ssh.health_store().exists()
    path.unlink()
    with pytest.raises(FileNotFoundError):
        contact_ssh.bootstrap(False).reconcile(BOTH, ROLES)
    assert not path.exists()


@pytest.mark.parametrize(
    "fault",
    [
        "none",
        "unverified",
        "withdrawn",
        "pending",
        "hold",
        "absent",
        "stale",
        "linux",
        "supplementary",
    ],
)
def test_effective_authority_requires_current_published_user(
    book: Contacts, tmp_path: Path, fault: str
):
    plan = setup_plan()
    authority = Delegation(str(uuid4()), ONE.identity, 1)
    directory = replace(BOTH, groups=(replace(TEAM, administration=authority),))
    if fault != "unverified":
        verify(book, PERSON)
    verify(book, PEER)
    visible = visible_users(directory)
    if fault == "withdrawn":
        book.revoke(PERSON)
    if fault == "absent":
        visible.pop(str(ONE.uid))
    if fault == "stale":
        visible[str(ONE.uid)]["identity"] = TWO.identity
    admission.publish(visible)
    if fault in ("pending", "hold"):
        (tmp_path / fault).touch(mode=0o600)

    def marker(user: User) -> Path:
        return tmp_path / ("pending" if user == ONE else "unused")

    def hold(subject: UUID) -> Path:
        return tmp_path / ("hold" if subject == PERSON.subject else "unused")

    def present(user: User) -> bool:
        return user != ONE or fault != "linux"

    def groups(name: str, gid: int) -> list[int]:
        if fault == "supplementary" and name == ONE.name:
            return [gid, TEAM.gid, 1630]
        return [gid, TEAM.gid]

    with (
        patch.object(contact_ssh, "hold", side_effect=hold),
        patch.object(admission, "pending", side_effect=marker),
        patch.object(
            enrollment,
            "account_present",
            side_effect=present,
        ),
        patch.object(os, "getgrouplist", side_effect=groups),
    ):
        effective = admission.effective(
            book.admitted(directory, contact_ssh.assignments(plan, directory))
        )
    assert effective.recipients(TEAM.identity) == (
        TEAM.members if fault == "none" else (TWO.identity,)
    )
    assert effective.groups[0].administration == (authority if fault == "none" else None)
    assert directory.groups[0].administration == authority
