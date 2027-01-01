"""Only an authenticated, current System observation can inform the owner."""

import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

import pytest
from domain_approvals import Refused, canonical
from domain_approvals.eligibility import LIMIT, Scope

from domain_system.accounts import Directory, Group, User
from domain_system.reviewers import members

SCOPE = Scope(UUID(int=1), UUID(int=2))
REVIEWER = UUID(int=3)
USER = User(str(REVIEWER), "member", 1401, "active", False)
OTHER = User(str(UUID(int=4)), "other", 1402, "active", False)
GROUP = Group(str(SCOPE.group), "review", 1651, "active", (USER.identity,))
DIRECTORY = Directory((OTHER, USER), (GROUP,))
CHALLENGE = UUID(int=5).bytes


def test_active_group_only():
    with (
        patch("grp.getgrgid", return_value=SimpleNamespace(gr_name=GROUP.name)),
        patch("grp.getgrnam", return_value=SimpleNamespace(gr_gid=GROUP.gid)),
        patch("pwd.getpwuid", return_value=SimpleNamespace(pw_name=USER.name)),
    ):
        assert members(DIRECTORY, SCOPE) == {REVIEWER: USER.uid}
        assert members(DIRECTORY.restrict({OTHER.identity}), SCOPE) == {}
        for group in (
            replace(GROUP, state="suspended"),
            replace(GROUP, state="retired"),
            replace(GROUP, gid=1800),
            replace(GROUP, name="renamed"),
        ):
            with pytest.raises(ValueError):
                members(replace(DIRECTORY, groups=(group,)), SCOPE)
        with pytest.raises(ValueError):
            members(DIRECTORY, replace(SCOPE, group=REVIEWER))
        with pytest.raises(ValueError):
            members(replace(DIRECTORY, users=(replace(USER, name="different"),)), SCOPE)


@pytest.mark.parametrize(
    "field",
    [
        "owner",
        "group",
        "challenge",
        "version",
        "metadata",
        "duplicate",
        "extra",
        "alias",
        "length",
        "malformed",
        "uid",
        "same-uid",
        "group-as-user",
        "shape",
    ],
)
def test_response_refuses_substitution(field: str):
    packet = SCOPE.encode(CHALLENGE, {REVIEWER: USER.uid})
    data: dict[str, object] = json.loads(packet)
    if field == "duplicate":
        packet = b'{"version":1,' + packet[1:]
    elif field == "extra":
        packet += b"\n"
    elif field == "alias":
        packet = packet.replace(str(REVIEWER).encode(), REVIEWER.hex.encode())
    elif field == "length":
        packet = b" " * (LIMIT + 1)
    elif field == "malformed":
        packet = b"\xff"
    else:
        if field == "uid":
            data["members"] = {USER.identity: True}
        elif field == "same-uid":
            data["members"] = {USER.identity: USER.uid, OTHER.identity: USER.uid}
        elif field == "group-as-user":
            data["members"] = {GROUP.identity: USER.uid}
        elif field == "shape":
            data["members"] = []
        else:
            data[field] = str(UUID(int=7))
        packet = canonical(data).encode()
    with pytest.raises(Refused):
        SCOPE.decode(CHALLENGE, packet)


@pytest.mark.parametrize("bad", [b"", bytes(16), b"x" * 15, b"x" * 17])
def test_only_one_nonzero_nonce(bad: bytes):
    with pytest.raises(Refused):
        SCOPE.encode(bad, {})


def test_private_channel_requires_live_issuer_and_unique_observation():
    with TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
        path = Path(directory) / "private"
        with pytest.raises(Refused):
            SCOPE.current(path, issuer_uid=os.getuid())
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(5)
        with ThreadPoolExecutor(1) as worker:

            def client(uid: int) -> dict[UUID, int]:
                return SCOPE.current(path, issuer_uid=uid)

            future = worker.submit(client, os.getuid() + 1)
            with listener.accept()[0] as peer:
                peer.settimeout(5)
                assert not peer.recv(1)
            with pytest.raises(Refused):
                future.result()

            previous = b""
            for mode in ("active", "replay", "withdrawn", "unavailable"):
                future = worker.submit(client, os.getuid())
                with listener.accept()[0] as peer:
                    peer.settimeout(5)
                    with peer.makefile("rb") as incoming:
                        nonce = incoming.read(17)
                    assert len(nonce) == 16
                    if mode == "active":
                        previous = SCOPE.encode(nonce, {REVIEWER: USER.uid})
                        assert set(json.loads(previous)) == {
                            "version",
                            "owner",
                            "group",
                            "challenge",
                            "members",
                        }
                        peer.sendall(previous[:3])
                        peer.sendall(previous[3:])
                    elif mode == "replay":
                        peer.sendall(previous)
                    elif mode == "withdrawn":
                        peer.sendall(SCOPE.encode(nonce, {}))
                if mode in ("active", "withdrawn"):
                    assert future.result() == ({REVIEWER: USER.uid} if mode == "active" else {})
                else:
                    with pytest.raises(Refused):
                        future.result()
