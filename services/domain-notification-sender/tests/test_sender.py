"""A local service accepts only the System peer and the enrolled provider."""

import os
import socket
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from domain_config import Invalid
from domain_notifications.delivery import Notice
from domain_notifications.event import Channel, Kind, Severity
from domain_notifications.handoff import LIMIT, Dispatch, Reference
from domain_notifications.transport import Endpoint, Identity

from domain_notification_sender.sender import DIRECTORY, Routes, forward

ACCOUNT = "example-delivery"
ROUTES = Routes(ACCOUNT, ACCOUNT + "-wake", 30111, 30112)
ITEM = Notice(UUID(int=1), UUID(int=2), UUID(int=3), Kind.UNHEALTHY, Severity.WARNING, 20)
REQUEST = Dispatch(ITEM, Channel.NTFY, UUID(int=4), 10)
ENDPOINT = Endpoint(
    Channel.NTFY,
    "127.0.0.1",
    30111,
    Identity(Path("missing"), Path("missing"), Path("missing")),
    lambda: 11,
)


@pytest.mark.parametrize(
    "case", ["different-owner", "trailing", "oversized", "expired", "wake", "missing"]
)
def test_refuse_before_connecting(case: str):
    owner = os.getuid()
    body = REQUEST.encode()
    match case:
        case "different-owner":
            owner += 1
        case "trailing":
            body += b"\n"
        case "oversized":
            body = b"x" * (LIMIT + 1)
        case "expired":
            body = replace(REQUEST, notice=replace(ITEM, expires=11)).encode()
        case "wake":
            body = replace(
                REQUEST, provider=Channel.WAKE, reference=Reference(UUID(int=5), UUID(int=6))
            ).encode()
        case "missing":
            body = b""
        case _:
            raise AssertionError(case)
    left, right = socket.socketpair()
    with left, right:
        left.sendall(body)
        left.shutdown(socket.SHUT_WR)
        with pytest.raises(Invalid):
            forward(right, owner, ENDPOINT)


def test_sender_identity_must_match_its_private_socket():
    device = DIRECTORY / "notifications.delivery"
    app = uuid4()
    wake = DIRECTORY / f"notifications.wake-{app}"
    assert ROUTES.enrollment(ACCOUNT, device) == (Channel.NTFY, 30111)
    assert ROUTES.enrollment(ACCOUNT + "-wake", wake) == (Channel.WAKE, 30112)
    for account, name in (
        (ACCOUNT, wake),
        (ACCOUNT + "-wake", device),
        ("other", wake),
        (ACCOUNT + "-wake", Path("/tmp") / wake.name),
        (ACCOUNT + "-wake", DIRECTORY / "notifications.wake-invalid"),
        (ACCOUNT + "-wake", DIRECTORY / f"notifications.wake-{app.hex}"),
        (ACCOUNT + "-wake", DIRECTORY / f"notifications.wake-{UUID(int=0)}"),
    ):
        with pytest.raises(ValueError):
            ROUTES.enrollment(account, name)


def test_wrong_channel_never_reaches_the_provider():
    wake = replace(REQUEST, provider=Channel.WAKE, reference=Reference(uuid4(), uuid4()))
    left, right = socket.socketpair()
    with left, right:
        left.sendall(REQUEST.encode())
        left.shutdown(socket.SHUT_WR)
        with pytest.raises(Invalid):
            forward(right, os.getuid(), replace(ENDPOINT, provider=wake.provider, port=30112))


def test_owner_selection_does_not_propagate_between_sites():
    other = Routes("second-phone", "second-wake", 32101, 32102)
    socket_path = DIRECTORY / "notifications.delivery"
    assert other.enrollment("second-phone", socket_path) == (Channel.NTFY, 32101)
    with pytest.raises(Invalid):
        ROUTES.enrollment("second-phone", socket_path)
    with pytest.raises(Invalid):
        other.enrollment(ACCOUNT, socket_path)


@pytest.mark.parametrize(
    ("device", "wake", "port"),
    [
        ("same", "same", 32100),
        ("root", "other", 32100),
        ("one", "two", 443),
        ("one", "two", 65536),
        ("one", "two", 32101),
    ],
)
def test_refuse_ambiguous_or_unsafe_routes(device: str, wake: str, port: int):
    with pytest.raises(Invalid):
        Routes(device, wake, port, 32101)
