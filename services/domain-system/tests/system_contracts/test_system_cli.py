"""Exercise discovery and errors without a running System, account or socket."""

import json
import os
import pwd
from pathlib import Path

import pytest

from domain_system import cli, inputs, interface, wakes

IDENTITY = "00000000-0000-4000-8000-000000000001"
GROUP = "00000000-0000-4000-8000-000000000002"


@pytest.fixture
def active(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "identities"
    path.write_text(
        json.dumps(
            {"1401": {"name": "example", "identity": IDENTITY, "groups": {"builders": GROUP}}}
        )
    )

    def account(uid: int) -> pwd.struct_passwd:
        assert uid == 1401
        return pwd.struct_passwd(("example", "x", uid, uid, "", "/home/" + IDENTITY, "/bin/sh"))

    monkeypatch.setattr(interface, "IDENTITIES", path)
    monkeypatch.setattr(pwd, "getpwuid", account)
    monkeypatch.setattr(os, "getuid", lambda: 1401)
    return path


def test_command_registry_and_version(capsys: pytest.CaptureFixture[str]):
    cli.main(["--require-version", "1", "discover"])
    result = json.loads(capsys.readouterr().out)
    assert result["version"] == 1
    commands = result["commands"]
    assert set(commands) == {
        "access",
        "whoami",
        "account",
        "publisher",
        "group",
        "input",
        "discover",
        "archive",
        "wake",
        "wait",
        "lease",
        "binding",
        "admin",
        "config",
        "health",
        "monitor",
        "notification",
        "approvals",
        "approval-watch",
        "workspace",
    }
    for name, command in commands.items():
        assert command["requires_user"] == (
            name not in {"discover", "archive", "config", "health", "monitor", "notification"}
        )
        assert command["protocol"] == ("input" if name == "input" else "json")
        with pytest.raises(SystemExit) as done:
            cli.main([name, "--help"])
        assert done.value.code == 0
        assert command["summary"] in " ".join(capsys.readouterr().out.split())


def test_self_wake_defaults_and_refusal(
    active: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
):
    def capture(
        identity: str, action: str, request: str, delay: int, ttl: int, expected: str | None
    ) -> None:
        assert (identity, action, request, delay, ttl, expected) == (
            IDENTITY,
            "request",
            GROUP,
            0,
            3600,
            None,
        )
        raise ValueError

    monkeypatch.setattr(wakes, "run", capture)
    with pytest.raises(SystemExit) as done:
        cli.main(["wake", "request", "--id", GROUP])
    out = capsys.readouterr()
    assert done.value.code == 1 and not out.out
    assert json.loads(out.err) == {"version": 1, "error": "wake_refused"}


def test_domain_user_and_groups(active: Path, capsys: pytest.CaptureFixture[str]):
    cli.main(["--require-version", "1", "whoami"])
    assert json.loads(capsys.readouterr().out) == {
        "version": 1,
        "user": json.loads(active.read_text())["1401"],
    }


@pytest.mark.parametrize(
    "options,code",
    [
        (["--require-version", "2", "input"], "unsupported_version"),
        (["--require-version", "01", "whoami"], "unsupported_version"),
        (["--require-version", "0", "--require-version", "1", "input"], "unsupported_version"),
        (["--require", "1", "discover"], "invalid_request"),
        (["input", "unused"], "invalid_request"),
        (["unknown"], "invalid_request"),
        ([], "invalid_request"),
    ],
)
def test_error_before_access(
    options: list[str],
    code: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
):
    def unexpected(uid: int) -> None:
        pytest.fail("unexpected access")

    monkeypatch.setattr(cli, "identity_for", unexpected)
    monkeypatch.setattr(inputs, "deliver", lambda: pytest.fail("unexpected input"))
    with pytest.raises(SystemExit) as done:
        cli.main(options)
    output = capsys.readouterr()
    assert done.value.code == 2 and not output.out
    assert json.loads(output.err) == {"version": 1, "error": code}


@pytest.mark.parametrize(
    "source",
    [
        "{}",
        "[]",
        "null",
        "invalid",
        "renamed",
        "duplicate",
        "malformed_group",
        "invalid_uuid_type",
    ],
)
def test_unavailable_identity_never_reaches_service(
    source: str, active: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    current = active.read_text()
    invalid = {
        "renamed": current.replace("example", "other"),
        "duplicate": current.replace('"name":', '"name":"other","name":'),
        "malformed_group": current.replace(GROUP, "invalid"),
        "invalid_uuid_type": current.replace(json.dumps(IDENTITY), "1"),
    }
    active.write_text(invalid.get(source, source))
    monkeypatch.setattr(inputs, "deliver", lambda: pytest.fail("unexpected input"))
    with pytest.raises(SystemExit) as done:
        cli.main(["input"])
    output = capsys.readouterr()
    assert done.value.code == 1 and not output.out
    assert json.loads(output.err) == {"version": 1, "error": "identity_unavailable"}


def test_input_protocol_stays_separate(
    active: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    def unavailable() -> None:
        raise OSError("fixture detail")

    monkeypatch.setattr(inputs, "deliver", unavailable)
    with pytest.raises(SystemExit) as done:
        cli.main(["--require-version", "1", "input"])
    output = capsys.readouterr()
    assert done.value.code == 1 and not output.out
    assert json.loads(output.err) == {"version": 1, "error": "input_unavailable"}
    monkeypatch.setattr(inputs, "deliver", lambda: print("stream"))
    cli.main(["input"])
    assert capsys.readouterr().out == "stream\n"


def test_configuration_read_does_not_acquire_a_system_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    def unexpected(uid: int) -> None:
        pytest.fail("unexpected identity lookup")

    monkeypatch.setattr(cli, "identity_for", unexpected)
    with pytest.raises(SystemExit) as done:
        cli.main(
            [
                "config",
                "verify",
                "--config",
                str(tmp_path / "missing"),
                "--domain",
                "example",
                "--trust",
                str(tmp_path / "public"),
                "--minimum",
                "1",
            ]
        )
    out = capsys.readouterr()
    assert done.value.code == 1 and not out.out
    assert json.loads(out.err) == {"version": 1, "error": "config_unavailable"}


def test_account_rename_only_submits_the_current_name_and_requested_login(
    active: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    from domain_system import account_service

    def request(previous: str, login: str) -> dict[str, object]:
        assert (previous, login) == ("example", "next-login")
        return {"status": "pending", "login": login}

    monkeypatch.setattr(account_service, "rename", request)
    cli.main(["account", "rename", "next-login"])
    assert json.loads(capsys.readouterr().out) == {
        "status": "pending",
        "version": 1,
        "login": "next-login",
    }
    with pytest.raises(SystemExit):
        cli.main(["account", "rename", "--uid", "1401", "name"])
    assert json.loads(capsys.readouterr().err)["error"] == "invalid_request"


@pytest.mark.parametrize("action", ["show", "add", "remove"])
def test_group_operations_carry_no_actor(
    action: str, active: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    from uuid import uuid4

    from domain_system import account_service

    grant = str(uuid4())
    args = ["group", action, GROUP, IDENTITY]
    expected: dict[str, object] = {
        "version": 1,
        "action": action,
        "group": GROUP,
        "member": IDENTITY,
    }
    if action != "show":
        args.extend(["--grant", grant, "--revision", "3"])
        expected.update(grant=grant, revision=3)

    def submit(request: dict[str, object]) -> dict[str, object]:
        assert request == expected
        raise ValueError

    monkeypatch.setattr(account_service, "exchange", submit)
    with pytest.raises(SystemExit):
        cli.main(args)
    assert json.loads(capsys.readouterr().err)["error"] == "owner_refused"
    with pytest.raises(SystemExit):
        cli.main([*args, "--uid", "1401"])
    assert json.loads(capsys.readouterr().err)["error"] == "invalid_request"
