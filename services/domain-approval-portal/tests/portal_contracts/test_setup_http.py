"""The enrollment origin is independently usable before there is a decision collector."""

import asyncio
import json
import ssl
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request
from domain_approvals.client import Message

from domain_approval_portal.__main__ import COOKIE, application, configuration
from domain_approval_portal.identity import Party
from domain_approval_portal.setup import Guide
from portal_contracts.test_portal import ORIGIN


def test_setup_without_duties_uses_a_private_session():
    subject = str(uuid4())

    def offline(_: Message) -> Message:
        raise ConnectionError

    guide = Guide(Party(ORIGIN), offline)

    async def run():
        app = application(None, guide)
        app.freeze()
        await app.startup()

        async def send(
            path: str, *, body: Message | None = None, cookie: str = "", origin: str = ORIGIN
        ) -> web.Response:
            raw = json.dumps(body).encode()
            headers = {
                "Host": "localhost:24443",
                "Origin": origin,
                "Content-Length": str(len(raw)),
                "Content-Type": "application/json",
            }
            if cookie:
                headers["Cookie"] = COOKIE + "=" + cookie
            req = make_mocked_request(
                "GET" if body is None else "POST",
                path,
                headers,
                app=app,
                sslcontext=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
            )
            match = await app.router.resolve(req)
            with patch.object(web.Request, "read", AsyncMock(return_value=raw)):
                result = await match.handler(req)
            assert isinstance(result, web.Response)
            assert result.headers["Cache-Control"] == "no-store"
            return result

        try:
            for path in ["/setup", "/setup.css", "/setup.js"]:
                assert (await send(path)).status == 200
            assert (await send("/begin", body={})).status == 403
            start: Message = {"subject": subject}
            assert (
                await send("/setup/start", body=start, origin="https://other.test")
            ).status == 403
            assert (await send("/setup/start", body=start | {"role": "admin"})).status == 403
            assert not guide.sessions
            first = await send("/setup/start", body=start)
            value = first.cookies[COOKIE]
            assert (
                value["secure"]
                and value["httponly"]
                and value["samesite"] == "Strict"
                and value["path"] == "/"
            )
            assert first.text and value.value not in first.text
            assert json.loads(first.text)["pairing"] == guide.sessions[value.value].pairing
            assert (
                await send("/setup/step", body={"action": "connect"}, cookie=value.value)
            ).status == 403
            assert (await send("/setup/step", body={"action": "connect"})).status == 403
            second = await send("/setup/start", body=start, cookie=value.value)
            assert value.value not in guide.sessions
            end = await send("/setup/end", body={}, cookie=second.cookies[COOKIE].value)
            assert end.status == 200 and not guide.sessions
        finally:
            await app.cleanup()

    asyncio.run(run())


def test_no_static_credential_or_authority_from_setup():
    config: Message = {"origin": ORIGIN, "port": 24443, "duties": {}}
    party, duties, port = configuration(config)
    assert party == Party(ORIGIN) and not duties and port == 24443
    duty = {"owner": str(uuid4()), "individual": str(uuid4())}
    assert len(configuration(config | {"duties": {"storage": duty}})[1]) == 1
    group = {"owner": duty["owner"], "reviewers": "assigned"}
    assert configuration(config | {"duties": {"storage": group}})[1]["storage"].individual is None
    for fields in (
        {"credential": "x"},
        {"port": 443},
        {"duties": {"invalid/name": duty}},
        {"duties": {"storage": duty | {"credential": "x"}}},
        {"duties": {"storage": group | {"reviewers": "anyone"}}},
        {"duties": {"storage": group | {"individual": duty["individual"]}}},
        {"duties": {"storage": {"owner": duty["owner"]}}},
    ):
        with pytest.raises(ValueError):
            configuration(config | fields)
