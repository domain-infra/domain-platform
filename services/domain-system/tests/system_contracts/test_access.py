"""The first request must be possible before an account owns any binding."""

import json
import os
import socket
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from uuid import UUID

import pytest
from domain_delegation import Route, encode, validate
from domain_delegation.enrollment import Enrollment, assignments
from domain_delegation.schema import validate_offer, validate_result
from domain_delegation.transport import Publisher

from domain_system import access, cli, discovery, interface, resources

ACTOR, OWNER, POLICY, REQUEST, CONSUMER, REVIEWERS, GRANT = (str(UUID(int=i)) for i in range(1, 8))
ROUTE = {"target": "git", "owner": OWNER, "resource": "forgejo"}
GENERATION = str(UUID(int=9))
ENTRY = Publisher(Route(UUID(OWNER), UUID(GENERATION), "forgejo", "git"), os.getuid())
OFFER: resources.Message = {
    "operation": "create-repo",
    "revision": POLICY,
    "description": "Reserve a private app repository",
    "responsible": {"kind": "group", "id": REVIEWERS},
    "eligibility": "requestable",
    "approval": "required",
    "lifetime": "once",
    "renewable": False,
    "inputs": {"app": {"type": "name"}, "role": {"type": "choice", "options": ["maintainer"]}},
    "requires": [{"target": "domain", "operation": "enroll"}],
}
RESULT: resources.Message = {
    "operation": "create-repo",
    "revision": POLICY,
    "consumer": CONSUMER,
    "state": "pending",
    "deadline": 100,
    "reference": None,
    "use": None,
}
TICKET = ["--target", "git", "--generation", GENERATION, "--owner", OWNER, "--id", REQUEST]
REQUEST_OPTIONS = [
    "request",
    *TICKET,
    "--operation",
    "create-repo",
    "--consumer",
    CONSUMER,
    "--revision",
    POLICY,
    "--terms",
    '{"app":"immich","role":"maintainer"}',
]


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[socket.socket]:
    with (
        TemporaryDirectory() as tmp,
        socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener,
    ):
        root = Path(tmp) / "authorities"
        root.mkdir(mode=0o755)
        enrollment = Enrollment(root, os.getuid())
        monkeypatch.setattr(access, "ENROLLMENT", enrollment)
        enrollment.record.write_bytes(assignments((ENTRY,)))
        enrollment.record.chmod(0o644)
        directory = root / OWNER
        directory.mkdir(mode=0o711)
        (Path(tmp) / "targets.json").write_text("not authoritative")
        who = interface.Identity(identity=ACTOR, name="thread", groups={})

        def current(uid: int) -> interface.Identity:
            return who

        monkeypatch.setattr(cli, "identity_for", current)
        monkeypatch.setenv("DOMAIN_CONFIG", str(root / "attacker"))
        listener.bind(str(directory / "operations.sock"))
        listener.settimeout(2)
        listener.listen()
        yield listener


def respond(listener: socket.socket, result: object) -> resources.Message:
    peer, _ = listener.accept()
    with peer:
        request = cast(resources.Message, json.loads(peer.recv(4096)))
        if request["action"] == "show" and isinstance(result, dict):
            peer.send(encode(request | {"result": [OFFER]}))
            return respond(listener, cast(resources.Message, result))
        reply = {
            k: v
            for k, v in request.items()
            if k not in ("consumer", "terms", "operation", "revision")
        }
        peer.send(encode({**reply, "result": result}))
        return request


def test_fresh_actor_discovers_and_requests_without_a_binding(
    server: socket.socket, capsys: pytest.CaptureFixture[str]
):
    with ThreadPoolExecutor(1) as worker:
        response = worker.submit(respond, server, [OFFER])
        cli.main(["--require-version", "1", "access", "list"])
        response.result()
    assert json.loads(capsys.readouterr().out) == {
        "version": 1,
        "targets": [
            ENTRY.route.envelope()
            | {
                "availability": "available",
                "operations": [{"operation": "create-repo", "eligibility": "requestable"}],
            }
        ],
    }
    for options, result in [
        (["show", "--target", "git", "--operation", "create-repo"], [OFFER]),
        (REQUEST_OPTIONS, RESULT),
        (
            ["status", *TICKET],
            RESULT | {"state": "active", "reference": GRANT, "use": "repository"},
        ),
        (["cancel", *TICKET], RESULT | {"state": "cancelled"}),
    ]:
        with ThreadPoolExecutor(1) as worker:
            response = worker.submit(respond, server, result)
            cli.main(["access", *options])
            message = response.result()
        assert (
            message["identity"] == ACTOR and message["owner"] == OWNER and "grant" not in message
        )
        if options[0] == "request":
            assert message["terms"] == {"app": "immich", "role": "maintainer"}
            assert message["consumer"] == CONSUMER and message["revision"] == POLICY
        assert json.loads(capsys.readouterr().out)["result"] == result


@pytest.mark.parametrize(
    "fault",
    [
        "writable",
        "group-writable",
        "ambiguous",
        "version",
        "symlink",
        "stale",
        "conflict",
        "socket",
        "duplicate",
        "substitution",
        "unknown",
        "missing",
        "override",
        "terms",
    ],
)
def test_refuse_before_contact(
    server: socket.socket,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    fault: str,
):
    root = access.ENROLLMENT.root
    routes = access.ENROLLMENT.record
    data = json.loads(routes.read_bytes())
    options = REQUEST_OPTIONS.copy()
    path = root / OWNER / "operations.sock"
    if fault == "writable":
        root.chmod(0o777)
    elif fault == "group-writable":
        routes.chmod(0o664)
    elif fault == "ambiguous":
        data["targets"].append(data["targets"][0])
    elif fault == "version":
        data["version"] = True
    elif fault == "symlink":
        routes.rename(root / "file")
        routes.symlink_to(root / "file")
    elif fault == "stale":
        data["targets"][0]["generation"] = REQUEST
    elif fault == "conflict":
        data["targets"].append(data["targets"][0] | {"target": "other", "owner": ACTOR})
    elif fault == "socket":
        path.rename(root / "owner.sock")
        path.symlink_to(root / "owner.sock")
    elif fault == "duplicate":
        options.extend(["--target", "other"])
    elif fault == "substitution":
        options[options.index(OWNER)] = CONSUMER
    elif fault == "unknown":
        options[options.index("git")] = "hidden"
    elif fault == "missing":
        path.unlink()
    elif fault == "override":
        monkeypatch.setenv("DOMAIN_CONFIG", str(routes))
        routes.rename(root / "attacker")
    elif fault == "terms":
        options[-1] = '{"app":"x","app":"y"}'
    if fault != "override":
        routes.write_bytes(encode(data))
    with pytest.raises(SystemExit):
        cli.main(["access", *options])
    server.setblocking(False)
    with pytest.raises(BlockingIOError):
        server.accept()
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    "bad",
    [
        {"reference": GRANT},
        {"state": "active"},
        {"consumer": ACTOR},
        {"operation": "push"},
        {"revision": GRANT},
        {"deadline": True},
        {"state": "invented"},
        {"secret": "must-not-escape"},
    ],
)
def test_bound_request_and_closed_result_schema(
    server: socket.socket, capsys: pytest.CaptureFixture[str], bad: resources.Message
):
    with ThreadPoolExecutor(1) as worker:
        response = worker.submit(respond, server, RESULT | bad)
        with pytest.raises(SystemExit):
            cli.main(["access", *REQUEST_OPTIONS])
        response.result()
    output = capsys.readouterr()
    assert not output.out and json.loads(output.err) == {
        "version": 1,
        "error": "outcome_unknown",
    }


@pytest.mark.parametrize(
    "bad",
    [
        {"operation": "other"},
        {"description": "untrusted\ntext"},
        {"eligibility": "all"},
        {"lifetime": "lease"},
        {"renewable": True},
        {"inputs": {"slot": {"type": "integer", "min": 40, "max": 3}}},
        {"requires": [{"target": "domain", "operation": "enroll", "destination": "private"}]},
        {"responsible": {"kind": "group", "id": ACTOR, "email": "private"}},
        {"token": "must-not-escape"},
    ],
)
def test_closed_discovery_schema(
    server: socket.socket, capsys: pytest.CaptureFixture[str], bad: resources.Message
):
    with ThreadPoolExecutor(1) as worker:
        response = worker.submit(respond, server, [OFFER | bad])
        with pytest.raises(SystemExit):
            cli.main(["access", "show", "--target", "git", "--operation", "create-repo"])
        response.result()
    assert not capsys.readouterr().out


@pytest.mark.parametrize(
    "field",
    [
        "owner",
        "identity",
        "consumer",
        "operation",
        "target",
        "revision",
        "action",
        "resource",
        "id",
        "command",
        "version",
    ],
)
def test_reserved_envelope_fields_cannot_be_nested_in_request_terms(field: str):
    with pytest.raises(ValueError):
        access.terms(json.dumps({field: ACTOR}))


def test_lease_uses_positive_bounded_seconds_and_expires():
    offer = OFFER | {
        "lifetime": "lease",
        "renewable": True,
        "inputs": {"seconds": {"type": "integer", "min": 1, "max": 300}},
    }
    assert validate_offer(offer) == "create-repo"
    with pytest.raises(ValueError):
        validate_result(
            RESULT | {"state": "active", "reference": GRANT, "use": "lease", "deadline": None}
        )
    with pytest.raises(ValueError):
        validate_result(RESULT | {"state": "blocked", "deadline": None})


def test_unchanged_form_cannot_mask_a_new_authority():
    request: resources.Message = {
        "version": 1,
        "generation": GENERATION,
        "action": "show",
        "identity": ACTOR,
        **ROUTE,
    }
    for changed in (
        {"version": True},
        {"owner": ACTOR},
        {"identity": CONSUMER},
        {"target": "spoof"},
        {"result": [OFFER, OFFER]},
    ):
        with pytest.raises(ValueError):
            validate(request, encode({**request, "result": [OFFER], **changed}))


def test_discovery_distinguishes_absent_unavailable_private_and_ineligible(
    server: socket.socket, capsys: pytest.CaptureFixture[str]
):
    with ThreadPoolExecutor(1) as worker:
        result = worker.submit(respond, server, [])
        cli.main(["access", "list"])
        assert json.loads(capsys.readouterr().out)["targets"] == []
        result.result()
        result = worker.submit(respond, server, [OFFER | {"eligibility": "ineligible"}])
        cli.main(["access", "list"])
        target = json.loads(capsys.readouterr().out)["targets"][0]
        assert target["operations"] == [{"operation": "create-repo", "eligibility": "ineligible"}]
        assert "description" not in target
        result.result()
        result = worker.submit(respond, server, [OFFER])
        with pytest.raises(SystemExit):
            cli.main(["access", "show", "--target", "git", "--operation", "absent"])
        assert json.loads(capsys.readouterr().err)["error"] == "operation_absent"
        result.result()
    (access.ENROLLMENT.root / OWNER / "operations.sock").unlink()
    cli.main(["access", "list"])
    assert json.loads(capsys.readouterr().out)["targets"] == [
        ENTRY.route.envelope() | {"availability": "unavailable"}
    ]


@pytest.mark.parametrize(
    "change",
    [
        {"owner": ACTOR},
        {"target": "unassigned"},
        {"generation": GRANT},
        {"version": 2},
        {"identity": CONSUMER},
        {"resource": "different"},
    ],
)
def test_untrusted_publisher_reply_is_never_listed(
    server: socket.socket, capsys: pytest.CaptureFixture[str], change: resources.Message
):
    def wrong() -> None:
        with server.accept()[0] as peer:
            packet: resources.Message = json.loads(peer.recv(4096))
            peer.send(encode(packet | change | {"result": [OFFER]}))

    with ThreadPoolExecutor(1) as worker:
        result = worker.submit(wrong)
        cli.main(["access", "list"])
        result.result()
    assert json.loads(capsys.readouterr().out)["targets"] == [
        ENTRY.route.envelope() | {"availability": "unverified"}
    ]


def test_only_current_enrolled_account_can_serve_a_target(server: socket.socket):
    enrollment = access.ENROLLMENT
    assert enrollment.lookup("git") == ENTRY
    changed = replace(ENTRY, uid=ENTRY.uid + 1)
    enrollment.record.write_bytes(assignments((changed,)))
    with pytest.raises(ValueError):
        access.inspect(ENTRY, UUID(ACTOR))
    with pytest.raises(ValueError):
        access.inspect(changed, UUID(ACTOR))
    enrollment.record.write_bytes(assignments(()))
    other = enrollment.root / CONSUMER
    other.mkdir(mode=0o700)
    (other / "operations.sock").symlink_to(enrollment.root / OWNER / "operations.sock")
    assert access.discover(UUID(ACTOR)) == {"targets": []}
    server.setblocking(False)
    with pytest.raises(BlockingIOError):
        server.accept()


def test_authority_target_and_generation_cannot_conflict():
    alias = replace(ENTRY, route=replace(ENTRY.route, target="second"))
    assignments((ENTRY, alias))
    for duplicate in (
        ENTRY,
        replace(alias, uid=ENTRY.uid + 1),
        replace(alias, route=replace(alias.route, generation=UUID(ACTOR))),
        replace(alias, route=replace(alias.route, owner=UUID(ACTOR))),
        replace(alias, route=replace(alias.route, owner=UUID(ACTOR)), uid=ENTRY.uid + 1),
    ):
        with pytest.raises(ValueError):
            assignments((ENTRY, duplicate))


def test_each_mutation_is_bound_to_the_reviewed_generation(server: socket.socket):
    for operation in ("status", "cancel", "request"):
        options = REQUEST_OPTIONS.copy() if operation == "request" else [operation, *TICKET]
        options[options.index(GENERATION)] = GRANT
        with pytest.raises(SystemExit):
            cli.main(["access", *options])
    server.setblocking(False)
    with pytest.raises(BlockingIOError):
        server.accept()


def targets(count: int) -> tuple[Publisher, ...]:
    return tuple(
        replace(ENTRY, route=replace(ENTRY.route, target=f"service-{i:04}"))
        for i in reversed(range(count))
    )


def test_paged_cli_crosses_the_old_record_and_output_limits(
    server: socket.socket, capsys: pytest.CaptureFixture[str]
):
    count = 403
    raw = assignments(targets(count))
    assert len(raw) > 65536
    access.ENROLLMENT.record.write_bytes(raw)
    offers = [OFFER | {"operation": f"op-{i}"} for i in reversed(range(8))]

    def answer():
        for _ in range(count):
            respond(server, offers)

    labels: list[str] = []
    total = 0
    with ThreadPoolExecutor(1) as worker:
        background = worker.submit(answer)
        cursor: list[str] = []
        for _ in range(count):
            cli.main(["access", "list", *cursor])
            data = capsys.readouterr().out
            assert len(data.encode()) <= 65536
            total += len(data)
            body = json.loads(data)
            assert "incomplete" not in body
            for row in body["targets"]:
                assert [o["operation"] for o in row["operations"]] == [f"op-{i}" for i in range(8)]
                labels.append(row["target"])
            if "next" not in body:
                break
            cursor = ["--cursor", body["next"]]
        background.result()
    assert labels == [f"service-{i:04}" for i in range(count)] and total > 65536
    with ThreadPoolExecutor(1) as worker:
        direct = worker.submit(respond, server, offers)
        cli.main(["access", "show", "--target", labels[-1], "--operation", "op-6"])
        assert direct.result()["target"] == labels[-1]
        assert json.loads(capsys.readouterr().out)["result"] == [offers[1]]


def test_empty_page_still_advances_but_changed_actor_or_registration_does_not(
    server: socket.socket, capsys: pytest.CaptureFixture[str]
):
    access.ENROLLMENT.record.write_bytes(assignments(targets(discovery.PAGE_SIZE + 1)))

    def hidden():
        for _ in range(discovery.PAGE_SIZE):
            respond(server, [])

    with ThreadPoolExecutor(1) as worker:
        hidden_page = worker.submit(hidden)
        cli.main(["access", "list"])
        hidden_page.result()
    result = json.loads(capsys.readouterr().out)
    assert result["targets"] == []
    cursor = str(result["next"])
    with pytest.raises(SystemExit):
        access.discover(UUID(CONSUMER), cursor)
    assert json.loads(capsys.readouterr().err)["error"] == "catalog_changed"
    access.ENROLLMENT.record.write_bytes(assignments(targets(discovery.PAGE_SIZE + 2)))
    with pytest.raises(SystemExit):
        cli.main(["access", "list", "--cursor", cursor])
    assert json.loads(capsys.readouterr().err)["error"] == "catalog_changed"
    server.setblocking(False)
    with pytest.raises(BlockingIOError):
        server.accept()


def test_changed_generation_during_introspection_discards_the_page(
    server: socket.socket, capsys: pytest.CaptureFixture[str]
):
    def supersede():
        with server.accept()[0] as peer:
            query: resources.Message = json.loads(peer.recv(4096))
            replacement = replace(ENTRY, route=replace(ENTRY.route, generation=UUID(GRANT)))
            access.ENROLLMENT.record.write_bytes(assignments((replacement,)))
            peer.send(encode(query | {"result": [OFFER]}))

    with ThreadPoolExecutor(1) as worker:
        changed = worker.submit(supersede)
        with pytest.raises(SystemExit):
            cli.main(["access", "list"])
        changed.result()
    sent = capsys.readouterr()
    assert not sent.out and json.loads(sent.err)["error"] == "catalog_changed"


def test_slow_publisher_uses_one_shared_budget_for_its_targets(
    server: socket.socket, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    access.ENROLLMENT.record.write_bytes(assignments(targets(10)))
    monkeypatch.setattr(discovery, "OWNER_SECONDS", 0.15)
    cli.main(["access", "list"])
    data = json.loads(capsys.readouterr().out)
    assert data["incomplete"] and len(data["targets"]) == 10
    assert all(item["availability"] != "available" for item in data["targets"])
    server.setblocking(False)
    with server.accept()[0] as peer:
        assert peer.recv(4096)
    with pytest.raises(BlockingIOError):
        server.accept()


def test_largest_summaries_fit_cli_page(server: socket.socket, capsys: pytest.CaptureFixture[str]):
    entries = tuple(
        replace(ENTRY, route=replace(ENTRY.route, target="t" * 46 + f"{i:02}", resource="r" * 48))
        for i in range(discovery.PAGE_SIZE)
    )
    access.ENROLLMENT.record.write_bytes(assignments(entries))
    offers = [
        OFFER
        | {
            "operation": "o" * 46 + f"{i:02}",
            "inputs": dict[str, object](),
            "requires": list[object](),
        }
        for i in range(32)
    ]

    def serve_page():
        for _ in entries:
            respond(server, offers)

    with ThreadPoolExecutor(1) as worker:
        listing = worker.submit(serve_page)
        cli.main(["access", "list"])
        listing.result()
    raw = capsys.readouterr().out
    assert len(raw.encode()) <= 65536
    assert [len(row["operations"]) for row in json.loads(raw)["targets"]] == [
        32
    ] * discovery.PAGE_SIZE
