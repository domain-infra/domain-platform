"""Exercise enrollment and adapter identity using real local sockets."""

import os
import socket
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
from uuid import UUID

import pytest
from domain_delegation import Route
from domain_delegation.enrollment import Enrollment, assignments
from domain_delegation.transport import Publisher

from domain_system import resources, review_adapters

ENTRY = Publisher(Route(UUID(int=1), UUID(int=2), "repository", "git"), 60001)
PACKET: resources.Message = {
    "command": "check-coverage",
    "resource": "repository",
    "target": "git",
}


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[socket.socket]:
    with (
        TemporaryDirectory() as tmp,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
    ):
        root = Path(tmp) / "authorities"
        root.mkdir(mode=0o755)
        enrollment = Enrollment(root, os.getuid())
        enrollment.record.write_bytes(assignments((ENTRY,)))
        enrollment.record.chmod(0o644)
        directory = Path(tmp) / "adapters"
        directory.mkdir()
        directory.chmod(0o755)
        monkeypatch.setattr(review_adapters, "ENROLLMENT", enrollment)
        monkeypatch.setattr(review_adapters, "readonly", Mock(return_value=True))
        monkeypatch.setattr(resources, "DIRECTORY", directory)
        listener.bind(str(directory / "repository.sock"))
        listener.settimeout(3)
        listener.listen()
        yield listener


def rotate() -> None:
    replacement = replace(ENTRY, route=replace(ENTRY.route, generation=UUID(int=3)))
    review_adapters.ENROLLMENT.record.write_bytes(assignments((replacement,)))


def test_only_enrolled_matching_sockets_can_serve_reviews(server: socket.socket):
    directory = resources.DIRECTORY
    (directory / "targets.json").write_text("not a route")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as other:
        other.bind(str(directory / "extra.sock"))
        assert review_adapters.routes() == {"git": ENTRY.route.envelope() | {"uid": ENTRY.uid}}
        review_adapters.ENROLLMENT.record.write_bytes(assignments(()))
        assert review_adapters.routes() == {}


@pytest.mark.parametrize("fault", ["mount", "directory", "socket", "link", "assignments"])
def test_untrusted_routes_fail_closed(
    server: socket.socket, monkeypatch: pytest.MonkeyPatch, fault: str
):
    directory = resources.DIRECTORY
    endpoint = directory / "repository.sock"
    if fault == "mount":
        monkeypatch.setattr(review_adapters, "readonly", Mock(return_value=False))
    elif fault == "directory":
        directory.chmod(0o777)
    elif fault == "assignments":
        review_adapters.ENROLLMENT.record.chmod(0o666)
    else:
        endpoint.rename(directory / "other")
        if fault == "socket":
            endpoint.touch()
        else:
            endpoint.symlink_to("other")
    with pytest.raises(ValueError):
        review_adapters.routes()


def test_missing_adapter_is_not_a_review_route(server: socket.socket):
    (resources.DIRECTORY / "repository.sock").unlink()
    assert review_adapters.routes() == {}


def test_stale_assignment_never_connects(server: socket.socket):
    route = review_adapters.routes()["git"]
    rotate()
    with pytest.raises(ValueError):
        review_adapters.exchange(route, PACKET, limit=4096)
    server.setblocking(False)
    with pytest.raises(BlockingIOError):
        server.accept()


@pytest.mark.parametrize("change", ["none", "generation", "socket"])
def test_reply_bound_to_live_assignment_and_endpoint(server: socket.socket, change: str):
    route = review_adapters.routes()["git"]
    with (
        ThreadPoolExecutor(1) as pool,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as replacement,
    ):
        result = pool.submit(review_adapters.exchange, route, PACKET, limit=4096)
        with server.accept()[0] as peer:
            peer.settimeout(3)
            assert peer.recv(4096)
            if change == "generation":
                rotate()
            elif change == "socket":
                path = resources.DIRECTORY / "repository.sock"
                path.unlink()
                replacement.bind(str(path))
            peer.sendall(b"reply")
        if change == "none":
            assert result.result() == b"reply"
        else:
            with pytest.raises(ValueError):
                result.result()
