"""Loopback HTTPS entry point for a separately delegated review collector."""

import asyncio
import json
import os
import re
import ssl
import stat
import sys
from collections.abc import AsyncGenerator
from contextlib import suppress
from functools import partial
from pathlib import Path
from secrets import token_urlsafe
from urllib.parse import urlsplit

from aiohttp import web
from domain_approvals.client import Message, fields, key
from domain_approvals.transport import LOCAL, exchange

from domain_approval_portal import notices
from domain_approval_portal.identity import Party, mapping, require
from domain_approval_portal.review import Duty, Portal
from domain_approval_portal.setup import LIFETIME, Guide

REVIEW_COOKIE = "__Host-domain-review"
COOKIE = "__Host-domain-setup"
ASSETS = {
    "/setup": ("setup.html", "text/html"),
    "/setup.js": ("setup.js", "text/javascript"),
    "/setup.css": ("setup.css", "text/css"),
    "/": ("review.html", "text/html"),
    "/review.css": ("review.css", "text/css"),
    "/review.js": ("review.js", "text/javascript"),
}
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
}
MAX_BODY = 16384


def parse(data: bytes) -> Message:
    require(0 < len(data) <= MAX_BODY)
    result: Message = json.loads(data.decode("utf-8"), object_pairs_hook=fields)
    require(type(result) is dict)
    return result


def application(portal: Portal | None, guide: Guide | None = None) -> web.Application:
    if guide is None:
        if portal is None:
            raise ValueError
        guide = Guide(portal.party)
    enrollment = guide
    origin = enrollment.party.origin
    require(portal is None or portal.party.origin == origin)
    host = urlsplit(origin).netloc
    assets = {
        path: ((Path(__file__).parent / name).read_bytes(), content)
        for path, (name, content) in ASSETS.items()
    }
    serial = asyncio.Lock()
    setup = asyncio.Lock()

    async def collect() -> None:
        while True:
            await asyncio.sleep(5)
            async with setup:
                enrollment.collect()

    async def lifetime(_: web.Application) -> AsyncGenerator[None, None]:
        task = asyncio.create_task(collect())
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task

    def session(request: web.Request, name: str) -> str:
        require(len(request.headers.getall("Cookie", [])) <= 1)
        raw = request.headers.get("Cookie", "")
        require(sum(part.strip().startswith(name + "=") for part in raw.split(";")) <= 1)
        return request.cookies.get(name, "")

    async def guided(request: web.Request, data: Message) -> web.Response:
        require(not setup.locked())
        cookie = session(request, COOKIE)
        async with setup:
            if request.raw_path == "/setup/start":
                token, packet = enrollment.start(data, cookie)
                reply = web.json_response(packet, headers=HEADERS)
                reply.set_cookie(
                    COOKIE,
                    token,
                    path="/",
                    max_age=LIFETIME,
                    secure=True,
                    httponly=True,
                    samesite="Strict",
                )
                return reply
            if request.raw_path == "/setup/end":
                require(not data)
                enrollment.sessions.pop(cookie, None)
                reply = web.json_response({}, headers=HEADERS)
                reply.set_cookie(
                    COOKIE, "", path="/", max_age=0, secure=True, httponly=True, samesite="Strict"
                )
                return reply
            require(request.raw_path == "/setup/step" and bool(cookie))
            result = await asyncio.to_thread(enrollment.step, cookie, data)
            return web.json_response(result, headers=HEADERS)

    async def handle(request: web.Request) -> web.Response:
        try:
            require(request.secure and request.headers.getall("Host", []) == [host])
            if request.method == "GET":
                body, kind = assets[request.raw_path]
                return web.Response(body=body, content_type=kind, charset="utf-8", headers=HEADERS)
            require(
                request.method == "POST"
                and request.raw_path
                in ("/begin", "/complete", "/setup/start", "/setup/step", "/setup/end")
            )
            require(request.headers.getall("Origin", []) == [origin])
            require(request.headers.getall("Content-Type", []) == ["application/json"])
            require(
                "Content-Encoding" not in request.headers
                and request.content_length is not None
                and request.content_length <= MAX_BODY
            )
            data = parse(await asyncio.wait_for(request.read(), 5))
            if request.raw_path.startswith("/setup/"):
                return await guided(request, data)
            if portal is None:
                raise ValueError
            require(not serial.locked())
            async with serial:
                # A session cookie alone conveys no authority.
                fresh = request.raw_path == "/begin" and not data
                browser = token_urlsafe(32) if fresh else session(request, REVIEW_COOKIE)
                require(bool(browser))
                op = portal.begin if request.raw_path == "/begin" else portal.complete
                result = await asyncio.to_thread(op, data, browser)
                reply = web.json_response(result, headers=HEADERS)
                if fresh:
                    reply.set_cookie(
                        REVIEW_COOKIE,
                        browser,
                        path="/",
                        max_age=600,
                        secure=True,
                        httponly=True,
                        samesite="Strict",
                    )
                return reply
        except Exception:
            return web.json_response({"error": "unavailable"}, status=403, headers=HEADERS)

    app = web.Application(client_max_size=MAX_BODY + 1, handler_args={"auto_decompress": False})
    app.cleanup_ctx.append(lifetime)
    app.router.add_route("*", "/{path:.*}", handle)
    return app


def protected(root: Path, name: str) -> Path:
    path = root / name
    info = path.lstat()
    require(
        info.st_uid == os.getuid()
        and info.st_mode == stat.S_IFREG | 0o600
        and info.st_nlink == 1
        and 0 < info.st_size <= MAX_BODY
    )
    return path


def configuration(settings: Message) -> tuple[Party, dict[str, Duty], int]:
    require(settings.keys() == {"origin", "port", "duties"})
    origin, port = settings["origin"], settings["port"]
    if type(origin) is not str or type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError
    duties: dict[str, Duty] = {}
    for name, value in mapping(settings["duties"]).items():
        require(re.fullmatch("[a-z][a-z0-9-]{0,47}", name) is not None)
        data = mapping(value)
        if data.keys() == {"owner", "individual"}:
            individual = key(data["individual"])
        else:
            require(data.keys() == {"owner", "reviewers"} and data["reviewers"] == "assigned")
            individual = None
        duties[name] = Duty(key(data["owner"]), individual, partial(exchange, LOCAL, name))
    return Party(origin), duties, port


def load(root: Path) -> tuple[Guide, Portal | None, ssl.SSLContext, int]:
    info = root.lstat()
    require(
        root.is_absolute()
        and root.resolve(strict=True) == root
        and info.st_mode == stat.S_IFDIR | 0o700
        and info.st_uid == os.getuid()
    )
    settings = parse(protected(root, "enrollment.json").read_bytes())
    party, duties, port = configuration(settings)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(protected(root, "chain.pem"), protected(root, "key.pem"))
    return Guide(party), Portal(party, duties) if duties else None, tls, port


def main() -> None:
    os.umask(0o077)
    require(os.getuid() != 0 and len(sys.argv) == 2)
    guide, portal, tls, port = load(Path(sys.argv[1]))
    app = application(portal, guide)
    if portal is not None:
        for resource, listener in notices.inherited(set(portal.duties)).items():
            notices.install(app, listener, portal, resource)
    web.run_app(
        app,
        host="127.0.0.1",
        port=port,
        ssl_context=tls,
        access_log=None,
        print=None,
        handler_cancellation=False,
        backlog=16,
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Collector unavailable") from None
