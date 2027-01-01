"""Read current approval references under the signed-in reviewer's authority."""

import argparse
import time
from dataclasses import dataclass
from typing import cast

from domain_approvals import transport
from domain_approvals.client import Denied, inspection, key, query
from domain_cli.interface import Once, refuse

from domain_system import resources, review_adapters
from domain_system.resources import Message


def arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--resource", action=Once, help="Limit polling to one registered adapter")
    parser.add_argument("--owner", action=Once, help="Recheck the grantor UUID before handoff")
    parser.add_argument("--id", action=Once, help="Recheck this pending request UUID")


@dataclass(frozen=True, slots=True)
class Assignment:
    owner: str
    generation: str
    uid: int


def adapters() -> dict[str, Assignment]:
    """Enrollment binds resource aliases to one publisher and generation."""
    return {
        cast(str, route["resource"]): Assignment(
            cast(str, route["owner"]), cast(str, route["generation"]), cast(int, route["uid"])
        )
        for route in review_adapters.routes().values()
    }


def confirm(identity: str, resource: str, assignment: Assignment, identifier: str) -> Message:
    """Discard the inspected terms. Only a reference can cross the wake boundary."""
    sent = query("show", identifier, individual=identity)
    try:
        request = inspection(transport.exchange(transport.SYSTEM, resource, sent))
    except Denied:
        raise resources.Refused from None
    request.current(int(time.time()))
    if (
        str(request.owner) != assignment.owner
        or str(request.identifier) != identifier
        or str(request.requester) == identity
        or adapters().get(resource) != assignment
    ):
        raise resources.Refused
    return {
        "identity": identity,
        "resource": resource,
        "owner": assignment.owner,
        "id": identifier,
    }


def observe(identity: str, args: argparse.Namespace) -> Message:
    resource, owner, identifier = args.resource, args.owner, args.id
    if resource is not None and not resources.NAME.fullmatch(resource):
        refuse("invalid_request", 2)
    reference: tuple[str, str] | None = None
    if owner is not None or identifier is not None:
        if resource is None:
            refuse("invalid_request", 2)
        try:
            reference = str(key(owner)), str(key(identifier))
        except ValueError:
            refuse("invalid_request", 2)

    registered = adapters()
    if resource is not None:
        if resource not in registered:
            raise resources.Refused
        if reference is not None:
            if registered[resource].owner != reference[0]:
                raise resources.Refused
            return confirm(identity, resource, registered[resource], reference[1])
        registered = {resource: registered[resource]}

    packet = query("list", individual=identity)
    pending: list[Message] = []
    unavailable: list[str] = []
    for name, grantor in sorted(registered.items()):
        try:
            reply = transport.exchange(transport.SYSTEM, name, packet)
            resources.check(adapters().get(name) == grantor)
        except Denied:
            # Most users have no duty at most grantors. Never infer authority locally.
            if resource is not None:
                raise resources.Refused from None
            continue
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            if resource is not None:
                raise
            unavailable.append(name)
            continue
        ids = sorted(cast(list[str], reply["pending"]))
        if ids:
            pending.append({"resource": name, "owner": grantor.owner, "ids": ids})
    return {"identity": identity, "pending": pending, "unavailable": unavailable}
