"""Claim a personal offer once and use its temporary OpenSSH signer."""

import argparse
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid5

from domain_cli.interface import Once
from domain_config.ssh import Destination, public_key
from domain_delegation import Caller, Indeterminate, Ticket
from domain_delegation.schema import Message, check, key, mapping, name, natural
from domain_delegation.transport import Publisher

from domain_system import access, resources, review_adapters, user_manager
from domain_system.interface import VERSION
from domain_system.ssh import WorkspaceProfile


def arguments(cmd: argparse.ArgumentParser) -> None:
    actions = cmd.add_subparsers(dest="action", required=True)
    for action in ("claim", "connect", "release"):
        verb = actions.add_parser(action, allow_abbrev=False)
        if action == "claim":
            verb.description = (
                "A managed signer needs a user manager that survives logout. "
                "On workspace_requires_linger, check the offer with domain lease status "
                "and use domain lease claim with --public-key for direct SSH."
            )
        for field in ("target", "owner", "generation", "id", "offer"):
            verb.add_argument("--" + field, action=Once, required=True)


@dataclass(frozen=True, slots=True)
class Session:
    publisher: Publisher
    ticket: Ticket
    offer: UUID

    @classmethod
    def resolve(
        cls, identity: str, target: str, owner: str, generation: str, request: str, offer: str
    ) -> "Session":
        entry = access.ENROLLMENT.lookup(name(target))
        check(entry.route.owner == key(owner) and entry.route.generation == key(generation))
        caller = Caller(entry.route, key(identity))
        return cls(entry, Ticket(caller, key(request)), UUID(resources.offer(offer)))

    @property
    def label(self) -> str:
        # Different users, requests or issuer revisions must never stop each other's agents.
        return "ws-" + uuid5(self.offer, "/".join(self.fields())).hex

    def fields(self) -> tuple[str, ...]:
        caller = self.ticket.caller
        route = caller.route
        return (
            str(caller.identity),
            route.target,
            str(route.owner),
            str(route.generation),
            str(self.ticket.identifier),
            str(self.offer),
        )

    @property
    def folder(self) -> Path:
        return Path("/home") / str(self.ticket.caller.identity) / self.label

    def access(self) -> Message:
        caller = self.ticket.caller
        packet = caller.query("status", self.ticket.identifier)
        result = mapping(access.ENROLLMENT.contact(self.publisher, packet)["result"])
        check(result["consumer"] == str(caller.identity))
        return result

    def lease(self, action: str, **extra: object) -> Message:
        caller = self.ticket.caller
        route = caller.route.envelope() | {"uid": self.publisher.uid}
        query: Message = dict(
            version=VERSION,
            command="lease",
            action=action,
            resource=caller.route.resource,
            identity=str(caller.identity),
            id=str(self.ticket.identifier),
            **extra,
        )
        data = review_adapters.exchange(route, query, limit=4096)
        check(len(data) <= 4096)
        return resources.validate(query, data)

    def preflight_claim(self) -> None:
        """Check in the CLI before startup and in the signer before consuming the offer."""
        decision = self.access()
        check(decision["state"] == "approved")
        receipt = self.lease("status")
        check(
            receipt.get("offer") == str(self.offer) and natural(receipt["deadline"]) > time.time()
        )
        check(self.access() == decision)
        user_manager.require_linger()

    def claim(self, client: str) -> int:
        self.preflight_claim()
        reply = self.lease("claim", offer=str(self.offer), client_key=public_key(client))
        check(reply["state"] in ("provisioning", "active"))
        deadline = natural(reply["deadline"])
        check(deadline > time.time())
        return deadline

    def verify_signer(self) -> None:
        folder = self.folder
        check(folder.resolve(strict=True) == folder and folder.stat().st_uid == os.getuid())
        check(folder.is_dir() and not folder.stat().st_mode & 0o077)
        check((folder / "agent").is_socket())
        self.command("/usr/bin/ssh-add", "-T", str(folder / "client.pub"))

    def connect(self) -> Message:
        decision = self.access()
        check(decision["state"] == "active" and decision["use"] == "lease")
        self.verify_signer()
        receipt = self.lease("ssh")
        check(
            receipt["generation"] == str(self.offer)
            and receipt["deadline"] == decision["deadline"]
        )
        pin = public_key(receipt["host_key"])
        profile = WorkspaceProfile(Destination.parse(receipt["address"], receipt["port"]))
        directory = self.folder / "access"
        if not directory.exists():
            profile.install(directory, self.offer, pin)
        profile.verify(directory, self.offer, pin)
        check(self.access() == decision and self.lease("ssh") == receipt)
        check(natural(receipt["deadline"]) > time.time())
        return {"state": "active", "deadline": receipt["deadline"], "directory": self.label}

    def command(self, *args: str) -> None:
        runtime = f"/run/user/{os.getuid()}"
        subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=30,
            env={
                "PATH": "/usr/bin:/bin",
                "XDG_RUNTIME_DIR": runtime,
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
                "SSH_AUTH_SOCK": str(self.folder / "agent"),
            },
        )

    def start(self) -> Message:
        self.preflight_claim()
        try:
            self.command(
                "/usr/bin/systemd-run",
                "--user",
                "--collect",
                "--quiet",
                "--service-type=notify",
                "--unit=" + self.label + ".service",
                "-p",
                "TimeoutStartSec=25",
                "-p",
                "TimeoutStopSec=5",
                "-p",
                "UMask=0077",
                "-p",
                "LimitCORE=0",
                "-p",
                "NoNewPrivileges=yes",
                "-p",
                "StandardOutput=null",
                "-p",
                "StandardError=null",
                "-p",
                "RuntimeDirectory=" + self.label,
                "-p",
                "RuntimeDirectoryMode=0700",
                "/usr/bin/python3",
                "-IB",
                "-m",
                "domain_system.workspace_signer",
                *self.fields(),
            )
            self.verify_signer()
            reply = self.lease("status")
            check(
                reply["state"] in ("provisioning", "active")
                and natural(reply["deadline"]) > time.time()
            )
            return {"state": reply["state"], "deadline": reply["deadline"]}
        except (
            OSError,
            subprocess.SubprocessError,
            TypeError,
            ValueError,
            KeyError,
            resources.Refused,
        ):
            # The service may already have submitted its one claim. Never start another.
            raise Indeterminate from None

    def release(self) -> Message:
        self.access()
        try:
            reply = self.lease("release", offer=str(self.offer))
            check(reply["state"] in ("reclaiming", "released"))
            if self.folder.exists():
                self.command("/usr/bin/systemctl", "--user", "stop", self.label + ".service")
                check(not self.folder.exists())
            return {"state": reply["state"], "deadline": 0}
        except (OSError, subprocess.SubprocessError, TypeError, ValueError, KeyError):
            raise Indeterminate from None


def run(args: argparse.Namespace, identity: str) -> Message:
    session = Session.resolve(
        identity, args.target, args.owner, args.generation, args.id, args.offer
    )
    action = args.action
    if action == "claim":
        result = session.start()
    elif action == "connect":
        result = session.connect()
    else:
        check(action == "release")
        result = session.release()
    return session.ticket.caller.query("status", session.ticket.identifier) | {
        "command": "workspace",
        "action": action,
        "offer": str(session.offer),
        **result,
    }
