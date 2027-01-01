"""Use a local owner adapter through the versioned Domain System CLI."""

import argparse
import json
import re
import socket
import stat
from pathlib import Path
from typing import cast
from uuid import UUID

from domain_cli.interface import Once
from domain_config.ssh import Destination, public_key

from domain_system.accounts import canonical, unique_fields
from domain_system.interface import VERSION
from domain_system.ssh import WorkspaceProfile, read_public

DIRECTORY = Path("/opt/domain-owners")
NAME = re.compile(r"[a-z][a-z0-9-]{0,47}")
STATES = frozenset(
    {
        "queued",
        "pending",
        "blocked",
        "approved",
        "offered",
        "provisioning",
        "active",
        "reclaiming",
        "released",
        "cancelled",
        "expired",
        "denied",
        "revoked",
    }
)
COMMANDS = {
    "binding": "Inspect an owner's durable authorization and access requirements",
    "lease": "Request and manage time-limited access to an owner's resource",
    "admin": "Request a named administrative operation under an active lease",
}
type Message = dict[str, object]


class Refused(Exception):
    """The selected owner refused the request."""


class ConnectionMismatch(Exception):
    """The original workspace connection cannot be confirmed."""


def arguments(cmd: argparse.ArgumentParser, name: str) -> None:
    actions = cmd.add_subparsers(dest="action", required=True)
    choices = {
        "binding": ("list", "status"),
        "lease": ("request", "status", "claim", "renew", "cancel", "release", "ssh"),
        "admin": ("run",),
    }
    for action in choices[name]:
        verb = actions.add_parser(action, allow_abbrev=False)
        if action != "list":
            verb.add_argument("--resource", required=True, help="Owner adapter from binding list")
        if name != "binding":
            verb.add_argument("--id", required=True, help="Immutable request UUID")
        if action == "request":
            verb.add_argument("--seconds", required=True, type=int)
            verb.add_argument("--auto-claim", action="store_true")
        elif action == "claim":
            verb.add_argument("--offer", action=Once, help="Exact offer UUID from lease status")
            verb.add_argument(
                "--public-key",
                action=Once,
                type=Path,
                help="Fresh OpenSSH Ed25519 .pub file for this workspace offer",
            )
        elif action == "ssh":
            verb.add_argument(
                "--directory",
                required=True,
                action=Once,
                type=Path,
                help="Directory for the workspace OpenSSH config and host pin",
            )
            verb.add_argument(
                "--check-generation",
                action=Once,
                type=offer,
                metavar="UUID",
                help="Verify the existing directory against the original generation without writing",
            )
        elif action == "renew":
            verb.add_argument(
                "--until", required=True, type=int, help="Absolute UTC deadline in seconds"
            )
        elif action == "run":
            verb.add_argument(
                "--operation", required=True, help="Named operation from binding status"
            )


def check(ok: bool) -> None:
    if not ok:
        raise ValueError


def names() -> list[str]:
    try:
        info = DIRECTORY.lstat()
    except FileNotFoundError:
        return []
    check(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022)
    return sorted(
        p.stem
        for p in DIRECTORY.iterdir()
        if p.suffix == ".sock" and NAME.fullmatch(p.stem) and stat.S_ISSOCK(p.lstat().st_mode)
    )


def uuid(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError
    return canonical(value)


def offer(value: object) -> str:
    token = uuid(value)
    check(UUID(token).version == 4)
    return token


def request(args: argparse.Namespace, identity: str) -> Message:
    request: Message = {
        "version": VERSION,
        "identity": identity,
        "resource": args.resource,
        "command": args.command,
        "action": args.action,
    }
    if args.command != "binding":
        request["id"] = uuid(args.id)
    if args.action == "request":
        check(args.seconds > 0)
        request.update(seconds=args.seconds, automatic=args.auto_claim)
    elif args.action == "claim":
        if args.offer is not None:
            request["offer"] = offer(args.offer)
        if args.public_key is not None:
            check(args.offer is not None)
            request["client_key"] = read_public(args.public_key)
    elif args.action == "renew":
        check(args.until > 0)
        request["until"] = args.until
    elif args.command == "admin":
        check(bool(NAME.fullmatch(args.operation)))
        request["operation"] = args.operation
    return request


def validate(query: Message, data: bytes) -> Message:
    reply: Message = json.loads(data.decode("ascii"), object_pairs_hook=unique_fields)
    check(
        type(reply) is dict and type(reply.get("version")) is int and reply["version"] == VERSION
    )
    if reply == {"version": VERSION, "error": "refused"}:
        raise Refused
    common = {"version", "identity", "resource", "command", "action"}
    check(all(reply[k] == query[k] for k in common))
    if query["command"] == "binding":
        check(reply.keys() == common | {"grant", "approval", "operations"})
        uuid(reply["grant"])
        check(type(reply["approval"]) is bool)
        operations = reply["operations"]
        check(type(operations) is list)
        verbs = cast(list[object], operations)
        check(len(verbs) <= 32 and all(type(v) is str and bool(NAME.fullmatch(v)) for v in verbs))
        check(len(set(verbs)) == len(verbs))
    elif query["command"] == "lease" and query["action"] == "ssh":
        check(
            reply.keys()
            == common | {"id", "generation", "deadline", "address", "port", "host_key"}
        )
        check(reply["id"] == query["id"])
        offer(reply["generation"])
        deadline = reply["deadline"]
        check(type(deadline) is int and 0 < deadline < 2**63)
        Destination.parse(reply["address"], reply["port"])
        public_key(reply["host_key"])
    elif query["command"] == "lease":
        fields = common | {"id", "state", "deadline", "position"}
        if "offer" in reply:
            check(query["action"] == "status" and reply["state"] == "offered")
            offer(reply["offer"])
            fields.add("offer")
        check(reply.keys() == fields)
        check(reply["id"] == query["id"] and reply["state"] in STATES)
        for field in ("deadline", "position"):
            number = reply[field]
            check(type(number) is int and 0 <= number < 2**63)
    else:
        check(reply.keys() == common | {"id", "operation", "result"})
        check(reply["id"] == query["id"] and reply["operation"] == query["operation"])
        check(type(reply["result"]) is bool)
    return reply


def run(args: argparse.Namespace, identity: str) -> Message:
    resources = names()
    if args.command == "binding" and args.action == "list":
        return {"version": VERSION, "resources": resources}
    check(args.resource in resources)
    query = request(args, identity)
    encoded = json.dumps(query).encode("ascii")
    check(len(encoded) <= 1024)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(5)
        peer.connect(str(DIRECTORY / (args.resource + ".sock")))
        check(peer.send(encoded) == len(encoded))
        data = peer.recv(4097)
    check(0 < len(data) <= 4096)
    reply = validate(query, data)
    if args.action == "ssh":
        profile = WorkspaceProfile(Destination.parse(reply["address"], reply["port"]))
        generation = UUID(offer(reply["generation"]))
        host_key = public_key(reply.pop("host_key"))
        if args.check_generation is None:
            profile.install(args.directory, generation, host_key)
        else:
            if args.check_generation != str(generation):
                raise ConnectionMismatch
            try:
                profile.verify(args.directory, generation, host_key)
            except (OSError, ValueError):
                raise ConnectionMismatch from None
            del reply["address"], reply["port"]
            reply["verified"] = True
    return reply
