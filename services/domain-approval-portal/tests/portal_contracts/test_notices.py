"""Exercise the private notification interface without a browser session."""

import asyncio
import json
import os
import socket
from contextlib import suppress
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import UUID

import pytest

from domain_approval_portal import notices
from domain_approval_portal.__main__ import application
from portal_contracts.test_portal import ITEM, ORIGIN, REVIEWER, Trial
from portal_contracts.test_portal_http import invoke


def test_minimal_current_notice_and_independent_browser():
    t = Trial()
    expected = {
        "version": 1,
        "owner": str(ITEM.owner),
        "individual": str(REVIEWER),
        "pending": {
            "id": str(ITEM.identifier),
            "created": 10,
            "expires": 900,
            "link": ORIGIN + "/",
        },
    }
    assert t.portal.notice("repository", REVIEWER) == expected
    assert not t.portal.pending and not t.replies
    decision = t.choose()
    assert t.portal.notice("repository", REVIEWER) == expected
    assert t.complete(t.answer(decision)) == {"status": "approved"}
    assert t.portal.notice("repository", REVIEWER) == {**expected, "pending": None}
    for method in ("GET", "POST"):
        assert invoke(t, method=method, path="/notice").status == 403


@pytest.mark.parametrize("which", ["owner", "self", "early", "late", "id"])
def test_refuse_stale_or_substituted_notice(which: str):
    t = Trial()
    if which == "early":
        t.now = 9
    elif which == "late":
        t.now = 900
    elif which == "self":
        t.pending = replace(ITEM, requester=REVIEWER)
    elif which == "owner":
        t.pending = replace(ITEM, owner=UUID(int=8))
    else:
        wrong = replace(ITEM, identifier=UUID(int=8))
        t.portal.duties["repository"] = replace(
            t.duties["repository"],
            exchange=Mock(side_effect=[{"pending": [str(ITEM.identifier)]}, wrong.inspection()]),
        )
    with pytest.raises(ValueError):
        t.portal.notice("repository", REVIEWER)
    assert not t.portal.pending and not t.replies


def test_socket_identity_location_and_mode(tmp_path: Path):
    path = tmp_path / "in"
    with socket.socket(socket.AF_UNIX) as stream:
        stream.bind(str(path))
        stream.listen(1)
        path.chmod(0o600)
        with pytest.raises(ValueError):
            notices.validate(stream, path)
        with patch.object(os, "getuid", return_value=os.getuid() + 1):
            if path.stat().st_uid != 0:
                assert notices.validate(stream, path).user == path.stat().st_uid
            alias = tmp_path / "alias"
            alias.symlink_to(path)
            with pytest.raises(ValueError):
                notices.validate(stream, alias)
            path.chmod(0o660)
            with pytest.raises(ValueError):
                notices.validate(stream, path)


@pytest.mark.parametrize("wrong_peer", [False, True])
def test_private_channel_refuses_input_and_rechecks_every_poll(tmp_path: Path, wrong_peer: bool):
    async def run():
        t = Trial()
        path = tmp_path / "s"

        async def poll(body: bytes = REVIEWER.bytes) -> bytes:
            reader, writer = await asyncio.open_unix_connection(path)
            writer.write(body)
            writer.write_eof()
            try:
                return await reader.read(2048)
            finally:
                writer.close()
                await writer.wait_closed()

        app = application(t.portal)
        with socket.socket(socket.AF_UNIX) as stream:
            stream.bind(str(path))
            stream.listen(4)
            notices.install(
                app,
                notices.Listener(stream, os.geteuid() + int(wrong_peer)),
                t.portal,
                "repository",
            )
            app.freeze()
            await app.startup()
            try:
                if wrong_peer:
                    with suppress(ConnectionResetError):
                        assert not await poll()
                    assert t.calls == 0
                else:
                    for invalid in (
                        b"",
                        b"x",
                        bytes(16),
                        REVIEWER.bytes + b"x",
                        UUID(int=8).bytes,
                    ):
                        assert not await poll(invalid) and t.calls == 0
                    assert json.loads(await poll())["pending"]["link"] == ORIGIN + "/"
                    with patch.dict(
                        t.portal.duties,
                        repository=replace(
                            t.portal.duties["repository"], exchange=Mock(side_effect=OSError)
                        ),
                    ):
                        assert not await poll()
                    t.pending = None
                    assert json.loads(await poll())["pending"] is None
                    assert t.calls == 3
                assert not t.portal.pending and not t.replies
            finally:
                await app.cleanup()

    asyncio.run(run())


@pytest.mark.parametrize("field", ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"])
def test_refuse_wrong_activation(field: str, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("LISTEN_FDS", raising=False)
    assert notices.inherited({"repository"}) == {}
    monkeypatch.setenv("LISTEN_FDS", "1")
    monkeypatch.setenv("LISTEN_FDNAMES", "notices")
    monkeypatch.setenv("LISTEN_PID", str(os.getpid()))
    monkeypatch.setenv(field, "wrong")
    with pytest.raises(ValueError):
        notices.inherited({"repository"})
