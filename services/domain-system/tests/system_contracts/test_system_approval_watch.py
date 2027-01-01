"""A review wake contains an authenticated reference and no request content."""

import json
import time
from dataclasses import replace
from unittest.mock import call, patch
from uuid import UUID

import pytest
from domain_approvals import Request, transport
from domain_approvals.client import Denied, query

from domain_system import cli, review_adapters
from domain_system.interface import Identity

PERSON = str(UUID(int=30))
OWNER = str(UUID(int=31))
KEYS = [str(UUID(int=i)) for i in (70, 71)]
WATCH = ["approval-watch", "--resource", "example"]
CHECK = [*WATCH, "--owner", OWNER, "--id", KEYS[0]]
REQUEST = Request(
    UUID(KEYS[0]),
    UUID(OWNER),
    UUID(int=90),
    "use",
    1,
    30,
    (("seconds", 10),),
    "private synthetic text",
)
ROUTE = {
    "uid": 60001,
    "generation": str(UUID(int=42)),
    "target": "lab",
    "resource": "example",
    "owner": OWNER,
}


@pytest.fixture(autouse=True)
def account(monkeypatch: pytest.MonkeyPatch) -> None:
    def lookup(_uid: int) -> Identity:
        return {"identity": PERSON, "name": "example", "groups": {}}

    monkeypatch.setattr(cli, "identity_for", lookup)
    monkeypatch.setattr(review_adapters, "routes", lambda: {"lab": ROUTE})
    monkeypatch.setattr(time, "time", lambda: 10)


def test_signed_in_reviewer(capsys: pytest.CaptureFixture[str]):
    with patch.object(transport, "exchange", return_value={"version": 1, "pending": KEYS}) as send:
        cli.main(["approvals", "list", "--resource", "example"])
        send.assert_called_once_with(transport.SYSTEM, "example", query("list", individual=PERSON))
        assert json.loads(capsys.readouterr().out)["pending"] == KEYS
    for command in (["approvals", "list", "--resource", "example"], WATCH, CHECK):
        with (
            patch.object(cli, "identity_for", side_effect=KeyError),
            patch.object(transport, "exchange") as send,
            pytest.raises(SystemExit),
        ):
            cli.main(command)
        assert json.loads(capsys.readouterr().err)["error"] == "identity_unavailable"
        send.assert_not_called()


def test_read_only_poll_is_scoped_and_deduplicates_aliases(capsys: pytest.CaptureFixture[str]):
    routes = {"lab": ROUTE, "alias": dict(ROUTE, target="alias")}
    for command in (WATCH, ["approval-watch"]):
        with (
            patch.object(review_adapters, "routes", return_value=routes),
            patch.object(transport, "exchange", return_value={"pending": KEYS[::-1]}) as send,
        ):
            cli.main(command)
        send.assert_called_once_with(transport.SYSTEM, "example", query("list", individual=PERSON))
        assert json.loads(capsys.readouterr().out) == {
            "version": 1,
            "identity": PERSON,
            "pending": [{"owner": OWNER, "resource": "example", "ids": KEYS}],
            "unavailable": [],
        }


def test_isolate_unavailable_and_unauthorized_adapters(capsys: pytest.CaptureFixture[str]):
    names = ["absent", "closed", "empty", "example"]
    routes = {name: dict(ROUTE, target=name, resource=name) for name in names}
    with (
        patch.object(review_adapters, "routes", return_value=routes),
        patch.object(
            transport,
            "exchange",
            side_effect=[OSError(), Denied(), {"pending": []}, {"pending": KEYS}],
        ) as send,
    ):
        cli.main(["approval-watch"])
    assert send.call_args_list == [
        call(transport.SYSTEM, name, query("list", individual=PERSON)) for name in names
    ]
    assert json.loads(capsys.readouterr().out) == {
        "version": 1,
        "identity": PERSON,
        "pending": [{"owner": OWNER, "resource": "example", "ids": KEYS}],
        "unavailable": ["absent"],
    }


def test_confirm_discards_terms_and_never_decides(capsys: pytest.CaptureFixture[str]):
    with patch.object(transport, "exchange", return_value=REQUEST.inspection()) as send:
        cli.main(CHECK)
    send.assert_called_once_with(
        transport.SYSTEM, "example", query("show", KEYS[0], individual=PERSON)
    )
    assert json.loads(capsys.readouterr().out) == {
        "version": 1,
        "identity": PERSON,
        "owner": OWNER,
        "resource": "example",
        "id": KEYS[0],
    }


@pytest.mark.parametrize(
    "request_value",
    [
        replace(REQUEST, owner=UUID(int=84)),
        replace(REQUEST, identifier=UUID(int=85)),
        replace(REQUEST, requester=UUID(PERSON)),
        replace(REQUEST, expires=10),
        replace(REQUEST, created=11),
    ],
)
def test_wrong_or_stale_inspection_is_not_a_notice(
    request_value: Request, capsys: pytest.CaptureFixture[str]
):
    with (
        patch.object(transport, "exchange", return_value=request_value.inspection()),
        pytest.raises(SystemExit),
    ):
        cli.main(CHECK)
    out = capsys.readouterr()
    assert not out.out and json.loads(out.err)["error"] in {"owner_unavailable", "owner_refused"}


def test_change_during_read_blocks_handoff(capsys: pytest.CaptureFixture[str]):
    with (
        patch.object(review_adapters, "routes", side_effect=[{"lab": ROUTE}, {}]),
        patch.object(transport, "exchange", return_value=REQUEST.inspection()),
        pytest.raises(SystemExit),
    ):
        cli.main(CHECK)
    out = capsys.readouterr()
    assert not out.out and json.loads(out.err)["error"] == "owner_refused"


@pytest.mark.parametrize(
    "error,code",
    [
        (Denied(), "owner_refused"),
        (OSError(), "owner_unavailable"),
        (ValueError(), "owner_unavailable"),
    ],
)
def test_unavailable_or_withdrawn_review(
    capsys: pytest.CaptureFixture[str], error: Exception, code: str
):
    for command in (WATCH, CHECK):
        with patch.object(transport, "exchange", side_effect=error), pytest.raises(SystemExit):
            cli.main(command)
        out = capsys.readouterr()
        assert not out.out and json.loads(out.err)["error"] == code


def test_no_caller_routing_or_partial_check(capsys: pytest.CaptureFixture[str]):
    commands = [
        [*WATCH, field, KEYS[0]]
        for field in (
            "--identity",
            "--binding",
            "--user",
            "--thread",
            "--message",
            "--command",
            "--owner",
            "--id",
            "--resource",
        )
    ]
    commands.extend(
        [
            [*WATCH[:-1], "../test"],
            [*WATCH[:-1], "missing"],
            CHECK[:1] + CHECK[3:],
            [*CHECK[:-1], "invalid"],
            [*WATCH, "--owner", KEYS[1], "--id", KEYS[0]],
        ]
    )
    for command in commands:
        with patch.object(transport, "exchange") as send, pytest.raises(SystemExit):
            cli.main(command)
        send.assert_not_called()
        out = capsys.readouterr()
        assert not out.out and json.loads(out.err)["error"] in {"invalid_request", "owner_refused"}


@pytest.mark.parametrize("command", [WATCH, CHECK])
@pytest.mark.parametrize("field", ["generation", "uid"])
def test_same_owner_cannot_replace_publisher_during_poll(
    command: list[str], field: str, capsys: pytest.CaptureFixture[str]
):
    rotated = dict(ROUTE)
    rotated[field] = str(UUID(int=43)) if field == "generation" else 60002
    with (
        patch.object(review_adapters, "routes", side_effect=[{"lab": ROUTE}, {"lab": rotated}]),
        patch.object(
            transport,
            "exchange",
            return_value=REQUEST.inspection() if command == CHECK else {"pending": KEYS},
        ),
        pytest.raises(SystemExit),
    ):
        cli.main(command)
    out = capsys.readouterr()
    assert not out.out and json.loads(out.err)["error"] in {"owner_unavailable", "owner_refused"}
