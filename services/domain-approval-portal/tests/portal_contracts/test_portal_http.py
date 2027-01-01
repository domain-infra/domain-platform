"""The collector accepts only a small, same-origin HTTPS surface."""

import asyncio
import json
import ssl
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from domain_approval_portal.__main__ import MAX_BODY, REVIEW_COOKIE, application, protected
from portal_contracts.test_portal import ORIGIN, Trial


def invoke(
    t: Trial,
    *,
    method: str = "POST",
    path: str = "/begin",
    tls: bool = True,
    raw: bytes = b"{}",
    extra: tuple[str, str] | None = None,
) -> web.Response:
    async def run() -> web.Response:
        app = application(t.portal)
        app.freeze()
        headers = {
            "Host": "localhost:24443",
            "Origin": ORIGIN,
            "Content-Type": "application/json",
            "Content-Length": str(len(raw)),
        }
        if t.http_cookie:
            headers["Cookie"] = t.http_cookie
        if extra:
            headers[extra[0]] = extra[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) if tls else None
        req = make_mocked_request(method, path, headers, app=app, sslcontext=ctx)
        match = await app.router.resolve(req)
        with patch.object(web.Request, "read", AsyncMock(return_value=raw)):
            result = await match.handler(req)
        assert isinstance(result, web.Response)
        assert result.headers["Cache-Control"] == "no-store"
        assert "frame-ancestors 'none'" in result.headers["Content-Security-Policy"]
        assert "Access-Control-Allow-Origin" not in result.headers
        if result.cookies:
            assert path == "/begin" and raw == b"{}"
            item = result.cookies[REVIEW_COOKIE]
            assert item["secure"] and item["httponly"] and item["samesite"] == "Strict"
            t.http_cookie = REVIEW_COOKIE + "=" + item.value
        return result

    return asyncio.run(run())


@pytest.mark.parametrize("path", ["/", "/review.css", "/review.js"])
def test_assets_are_public_and_static(path: str):
    t = Trial()
    page = invoke(t, method="GET", path=path)
    assert page.status == 200 and page.text and not t.calls and not t.portal.pending


def test_review_requires_one_unambiguous_cookie():
    t = Trial()
    packet = invoke(t)
    assert packet.text and t.http_cookie
    answer = json.dumps(t.answer(json.loads(packet.text))).encode()
    for other in ("", t.http_cookie + "; " + t.http_cookie):
        assert invoke(t, path="/complete", raw=answer, extra=("Cookie", other)).status == 403
        assert not t.calls
    assert invoke(t, path="/complete", raw=answer).status == 200


def test_login_before_disclosure():
    t = Trial()
    packet = invoke(t)
    assert packet.status == 200 and packet.text and not t.calls
    data = json.loads(packet.text)
    assert data.keys() == {"options", "token"}
    answer = json.dumps(t.answer(data)).encode()
    reply = invoke(t, path="/complete", raw=answer)
    assert reply.status == 200 and reply.text and t.calls == 2
    assert json.loads(reply.text)["status"] == "pending"
    assert invoke(t, path="/complete", raw=answer).status == 403
    assert t.calls == 2 and not t.replies


@pytest.mark.parametrize(
    "bad",
    [
        ("Host", "other.test"),
        ("Origin", "https://localhost"),
        ("Content-Encoding", "gzip"),
        ("Content-Type", "text/plain"),
        ("Content-Length", str(MAX_BODY + 1)),
    ],
)
def test_refuse_context(bad: tuple[str, str]):
    t = Trial()
    assert invoke(t, extra=bad).status == 403
    assert not t.calls and not t.portal.pending


def test_refuse_unsupported_requests():
    t = Trial()
    for r in [
        invoke(t, tls=False),
        invoke(t, path="/begin?approve"),
        invoke(t, method="GET", path="/begin"),
        invoke(t, method="OPTIONS"),
        invoke(t, method="GET", path="/__main__.py"),
        invoke(t, raw=b'{"token":1,"token":2}'),
        invoke(t, raw=b"[]"),
        invoke(t, raw=b" " * MAX_BODY + b"{}"),
    ]:
        assert r.status == 403 and r.text and json.loads(r.text) == {"error": "unavailable"}
    assert not t.calls and not t.portal.pending


def test_protected_enrollment_input(tmp_path: Path):
    path = tmp_path / "config"
    path.write_text("fixture")
    path.chmod(0o600)
    assert protected(tmp_path, "config") == path
    (tmp_path / "link").symlink_to(path)
    with pytest.raises(ValueError):
        protected(tmp_path, "link")
    path.chmod(0o640)
    with pytest.raises(ValueError):
        protected(tmp_path, "config")
    path.chmod(0o600)
    (tmp_path / "extra").hardlink_to(path)
    with pytest.raises(ValueError):
        protected(tmp_path, "config")
