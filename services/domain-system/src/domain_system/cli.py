"""Add authenticated Linux account operations to the independent Domain CLI."""

import argparse
import json
import os
import sqlite3
import subprocess
import sys
from functools import partial

import domain_cli
from domain_cli import Command, refuse
from domain_cli.interface import Response
from domain_delegation import Indeterminate
from domain_delegation.schema import Refused as DelegationRefused
from domain_delegation.schema import mapping

from domain_system import (
    access,
    approval_watch,
    human_changes,
    inputs,
    resources,
    user_manager,
    waits,
    wakes,
    workspace,
)
from domain_system.accounts import unique_fields
from domain_system.interface import VERSION, identity_for


def publisher_arguments(cmd: argparse.ArgumentParser) -> None:
    from domain_system.publisher_changes import ACTIONS

    actions = cmd.add_subparsers(dest="action", required=True)
    actions.add_parser("show", allow_abbrev=False).add_argument("publisher")
    for command in ACTIONS:
        actions.add_parser(
            command, allow_abbrev=False, help="Read one private publisher order on standard input"
        )


def fields_from_stdin(limit: int) -> dict[str, object]:
    raw = sys.stdin.buffer.read(limit + 1)
    if len(raw) > limit:
        raise ValueError
    fields = mapping(json.loads(raw, object_pairs_hook=unique_fields))
    if {"version", "action", "operation"} & fields.keys():
        raise ValueError
    return fields


def account_arguments(cmd: argparse.ArgumentParser) -> None:
    actions = cmd.add_subparsers(dest="action", required=True)
    actions.add_parser(
        "commission",
        allow_abbrev=False,
        help="Confirm first administrator login and retire the initial setup key",
    )
    actions.add_parser(
        "invite", allow_abbrev=False, help="Read one private invitation from standard input"
    )
    credentials = actions.add_parser(
        "credentials",
        allow_abbrev=False,
        help="Show state, publication status and current account revision",
    )
    credentials.add_argument("--subject")
    credentials.add_argument("--authority")
    for command in human_changes.ACTIONS:
        actions.add_parser(
            command,
            allow_abbrev=False,
            help="Read one private account change from standard input",
        )
    actions.add_parser("rename", allow_abbrev=False).add_argument("login", metavar="LOGIN")


def group_arguments(cmd: argparse.ArgumentParser) -> None:
    actions = cmd.add_subparsers(dest="action", required=True)
    for action in ("show", "add", "remove"):
        verb = actions.add_parser(action, allow_abbrev=False)
        verb.add_argument("group", metavar="group:NAME|ID" if action == "show" else "GROUP_ID")
        verb.add_argument("member", metavar="user:LOGIN|ID" if action == "show" else "USER_ID")
        if action != "show":
            verb.add_argument("--grant", required=True)
            verb.add_argument("--revision", required=True, type=int)


def wake_arguments(cmd: argparse.ArgumentParser) -> None:
    actions = cmd.add_subparsers(dest="action", required=True)
    for action in ("request", "cancel", "status", "capacity", "next", "claim", "ack"):
        verb = actions.add_parser(action, allow_abbrev=False)
        verb.set_defaults(request=None, after=0, ttl=3600, binding=None)
        if action not in ("next", "capacity"):
            verb.add_argument("--id", dest="request", required=True)
        if action == "request":
            verb.add_argument("--after", type=int, metavar="SECONDS")
            verb.add_argument("--ttl", type=int, metavar="SECONDS")
        if action in ("next", "claim", "ack"):
            verb.add_argument("--binding", required=True)


def authenticated(args: argparse.Namespace) -> Response | None:
    try:
        user = identity_for(os.getuid())
    except (KeyError, ValueError, TypeError, OSError, RecursionError):
        refuse("identity_unavailable")
    if args.command in ("account", "group", "publisher"):
        from domain_system.account_service import LIMIT, exchange, rename

        try:
            if args.command == "publisher":
                fields: dict[str, object] = (
                    {"publisher": args.publisher}
                    if args.action == "show"
                    else fields_from_stdin(LIMIT)
                )
                return exchange(
                    dict(fields, action="publisher", operation=args.action, version=VERSION)
                )
            if args.command == "account":
                if args.action == "commission":
                    return exchange({"version": VERSION, "action": "commission"})
                if args.action == "credentials":
                    query: dict[str, object] = {"version": VERSION, "action": "credentials"}
                    if args.subject is not None or args.authority is not None:
                        query.update(subject=args.subject, authority=args.authority)
                    return exchange(query)
                if args.action in ("invite", *human_changes.ACTIONS):
                    return exchange(
                        dict(fields_from_stdin(LIMIT), action=args.action, version=VERSION)
                    )
                return rename(user["name"], args.login)
            request: dict[str, object] = {
                "version": VERSION,
                "action": args.action,
                "group": args.group,
                "member": args.member,
            }
            if args.action != "show":
                request.update(grant=args.grant, revision=args.revision)
            return exchange(request)
        except Indeterminate:
            refuse("outcome_unknown")
        except (ValueError, KeyError, TypeError, RecursionError):
            refuse("owner_refused")
        except OSError:
            refuse("owner_unavailable")
    if args.command == "whoami":
        return {"user": user}
    if args.command in resources.COMMANDS or args.command in ("access", "approval-watch"):
        try:
            if args.command == "access":
                return access.run(args, user["identity"])
            if args.command == "approval-watch":
                return approval_watch.observe(user["identity"], args)
            return resources.run(args, user["identity"])
        except Indeterminate:
            refuse("owner_unavailable")
        except resources.ConnectionMismatch:
            refuse("config_refused")
        except (resources.Refused, DelegationRefused):
            refuse("owner_refused")
        except (ValueError, KeyError, TypeError, RecursionError, OSError):
            refuse("owner_unavailable")
    if args.command == "workspace":
        try:
            return workspace.run(args, user["identity"])
        except user_manager.LingerRequired:
            refuse("workspace_requires_linger")
        except Indeterminate:
            refuse("outcome_unknown")
        except (resources.Refused, DelegationRefused):
            refuse("owner_refused")
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            RecursionError,
            subprocess.SubprocessError,
        ):
            refuse("owner_unavailable")
    if args.command == "wait":
        try:
            return waits.run(args, user["identity"])
        except user_manager.LingerRequired:
            refuse("wait_requires_linger")
        except (
            Indeterminate,
            resources.Refused,
            ValueError,
            TypeError,
            KeyError,
            RecursionError,
            OSError,
            sqlite3.Error,
            subprocess.SubprocessError,
        ):
            refuse("wake_refused")
    if args.command == "wake":
        try:
            return wakes.run(
                user["identity"], args.action, args.request, args.after, args.ttl, args.binding
            )
        except (ValueError, TypeError, OSError, sqlite3.Error):
            refuse("wake_refused")
    if args.command == "input":
        try:
            inputs.deliver()
        except OSError:
            refuse("input_unavailable")
        return None
    refuse("invalid_request", 2)


def main(argv: list[str] | None = None) -> None:
    if domain_cli.VERSION != VERSION:
        refuse("unsupported_version", 2)
    commands = {
        name: Command(
            summary, partial(resources.arguments, name=name), authenticated, requires_user=True
        )
        for name, summary in resources.COMMANDS.items()
    }
    commands["access"] = Command(
        "Discover owner terms and request access before holding a binding",
        access.arguments,
        authenticated,
        requires_user=True,
    )
    commands["approval-watch"] = Command(
        "List or recheck current approval references for the signed-in reviewer",
        approval_watch.arguments,
        authenticated,
        requires_user=True,
    )
    commands["workspace"] = Command(
        "Claim, connect to or release a personal Development Workspace",
        workspace.arguments,
        authenticated,
        requires_user=True,
    )
    commands["wait"] = Command(
        "Wake once when your access or lease request needs attention",
        waits.arguments,
        authenticated,
        requires_user=True,
    )
    commands["wake"] = Command(
        "Schedule or inspect a self-wake on this user's binding",
        wake_arguments,
        authenticated,
        requires_user=True,
    )
    commands["publisher"] = Command(
        "Administer a delegated publisher assignment",
        publisher_arguments,
        authenticated,
        requires_user=True,
    )
    commands["account"] = Command(
        "Manage your login, credentials and delegated human accounts",
        account_arguments,
        authenticated,
        requires_user=True,
    )
    commands["group"] = Command(
        "Inspect or change one membership under your current group delegation",
        group_arguments,
        authenticated,
        requires_user=True,
    )
    commands["whoami"] = Command(
        "Show the active domain user and domain groups",
        lambda _: None,
        authenticated,
        requires_user=True,
    )
    commands["input"] = Command(
        "Hold one private read-only batch for this connection",
        lambda _: None,
        authenticated,
        requires_user=True,
        protocol="input",
    )
    domain_cli.main(
        argv, additional=commands, reviewer=lambda: identity_for(os.getuid())["identity"]
    )


if __name__ == "__main__":
    main()
