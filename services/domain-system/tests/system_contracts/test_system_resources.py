"""Run the public CLI against a real private packet socket without host privileges."""

import json
import socket
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

import pytest

from domain_system import cli, interface, resources

ID = str(UUID(int=5))
KEY = str(UUID(int=123))
TARGET = ["--resource", "fixture"]
TICKET = [*TARGET, "--id", KEY]
WHO = interface.Identity(identity=ID, name="fixture", groups={})


@pytest.fixture
def endpoint(monkeypatch: pytest.MonkeyPatch) -> Iterator[socket.socket]:
    with (
        TemporaryDirectory() as directory,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server,
    ):
        base = Path(directory)
        monkeypatch.setattr(resources, "DIRECTORY", base)

        def identify(uid: int) -> interface.Identity:
            return WHO

        monkeypatch.setattr(cli, "identity_for", identify)
        server.bind(str(base / "fixture.sock"))
        server.listen(1)
        server.settimeout(2)
        (base / "fake.sock").touch()
        (base / "link.sock").symlink_to(base / "fixture.sock")
        yield server


def respond(server: socket.socket, reply: bytes) -> resources.Message:
    peer, _ = server.accept()
    with peer:
        message: resources.Message = json.loads(peer.recv(1024))
        peer.send(reply)
        return message


@pytest.mark.parametrize(
    ("options", "expected", "answer"),
    [
        (
            ["binding", "status", *TARGET],
            {},
            {"approval": False, "operations": ["read"], "grant": KEY},
        ),
        (
            ["lease", "request", *TICKET, "--seconds", "300", "--auto-claim"],
            {"seconds": 300, "automatic": True},
            {"state": "queued"},
        ),
        (
            ["lease", "request", *TICKET, "--seconds", "60"],
            {"seconds": 60, "automatic": False},
            {"state": "offered"},
        ),
        (["lease", "status", *TICKET], {}, {"state": "pending"}),
        (["lease", "claim", *TICKET], {}, {"state": "provisioning"}),
        (["lease", "renew", *TICKET, "--until", "540"], {"until": 540}, {"state": "active"}),
        (["lease", "cancel", *TICKET], {}, {"state": "cancelled"}),
        (["lease", "release", *TICKET], {}, {"state": "reclaiming"}),
        (
            ["admin", "run", *TICKET, "--operation", "read"],
            {"operation": "read"},
            {"operation": "read", "result": False},
        ),
    ],
)
def test_command_round_trip(
    options: list[str],
    expected: resources.Message,
    answer: resources.Message,
    endpoint: socket.socket,
    capsys: pytest.CaptureFixture[str],
):
    common: resources.Message = {
        "resource": "fixture",
        "version": 1,
        "identity": ID,
        "command": options[0],
        "action": options[1],
    }
    if options[0] != "binding":
        common["id"] = KEY
    if options[0] == "lease":
        answer = {**answer, "position": 1, "deadline": 540}
    response = {**common, **answer}
    with ThreadPoolExecutor(1) as worker:
        future = worker.submit(respond, endpoint, json.dumps(response).encode())
        cli.main(["--require-version", "1", *options])
        assert future.result() == common | expected
    assert json.loads(capsys.readouterr().out) == response


def test_discover_only_socket_names(endpoint: socket.socket, capsys: pytest.CaptureFixture[str]):
    cli.main(["binding", "list"])
    assert json.loads(capsys.readouterr().out) == {"version": 1, "resources": ["fixture"]}
    resources.DIRECTORY.chmod(0o777)
    try:
        with pytest.raises(SystemExit):
            cli.main(["binding", "list"])
    finally:
        resources.DIRECTORY.chmod(0o700)
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    "bad",
    [
        {"version": True},
        {"version": 2},
        {"identity": KEY},
        {"resource": "foreign"},
        {"id": ID},
        {"command": "other"},
        {"action": "renew"},
        {"position": True},
        {"deadline": -1},
        {"state": "unknown"},
        {"private": "test-value"},
        {"state": []},
    ],
)
def test_do_not_forward_private_or_mismatched_results(
    endpoint: socket.socket, bad: resources.Message, capsys: pytest.CaptureFixture[str]
):
    response: resources.Message = {
        "resource": "fixture",
        "version": 1,
        "identity": ID,
        "id": KEY,
        "command": "lease",
        "action": "status",
        "position": 0,
        "state": "active",
        "deadline": 100,
    }
    with ThreadPoolExecutor(1) as worker:
        future = worker.submit(respond, endpoint, json.dumps(response | bad).encode())
        with pytest.raises(SystemExit):
            cli.main(["lease", "status", *TICKET])
        future.result()
    out = capsys.readouterr()
    assert not out.out and json.loads(out.err) == {"version": 1, "error": "owner_unavailable"}


@pytest.mark.parametrize(
    "body", [b'{"version":1,"error":"refused"}', b'{"version":1,"version":1}', b"x" * 4100, b""]
)
def test_single_attempt_and_bounded_diagnostics(
    endpoint: socket.socket, body: bytes, capsys: pytest.CaptureFixture[str]
):
    with ThreadPoolExecutor(1) as worker:
        future = worker.submit(respond, endpoint, body)
        with pytest.raises(SystemExit):
            cli.main(["lease", "claim", *TICKET])
        future.result()
    endpoint.setblocking(False)
    with pytest.raises(BlockingIOError):
        endpoint.accept()
    out = capsys.readouterr()
    code = "owner_refused" if b"refused" in body else "owner_unavailable"
    assert not out.out and json.loads(out.err) == {"version": 1, "error": code}
