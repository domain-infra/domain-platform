"""Discover live grantors and request access before the first binding exists."""

import argparse
import json
from uuid import UUID

from domain_approvals.client import fields
from domain_cli.interface import Once, refuse
from domain_delegation import Caller, Indeterminate, Operation
from domain_delegation.enrollment import Enrollment
from domain_delegation.schema import (
    RESERVED,
    Message,
    check,
    key,
    mapping,
    name,
    natural,
    sequence,
)
from domain_delegation.transport import Publisher

from domain_system import discovery

ENROLLMENT = Enrollment()


def arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    listing = actions.add_parser(
        "list", allow_abbrev=False, help="List a page of enrolled service targets"
    )
    listing.add_argument(
        "--cursor", action=Once, help="Continue with the previous page's next value"
    )
    for action in ("show", "request", "status", "cancel"):
        cmd = actions.add_parser(action, allow_abbrev=False)
        cmd.add_argument("--target", action=Once, required=True)
        if action == "show":
            cmd.add_argument("--operation", action=Once)
            continue
        cmd.add_argument("--owner", required=True, action=Once, help="Expected grantor UUID")
        cmd.add_argument(
            "--generation", required=True, action=Once, help="Current enrollment UUID"
        )
        cmd.add_argument("--id", required=True, action=Once, help="Immutable request UUID")
        if action == "request":
            cmd.add_argument("--operation", action=Once, required=True)
            cmd.add_argument("--revision", action=Once, required=True, help="Current policy UUID")
            cmd.add_argument("--consumer", action=Once, help="Consumer UUID, defaults to caller")
            cmd.add_argument("--terms", action=Once, help="JSON object of non-secret inputs")


def terms(raw: str | None) -> Message:
    if raw is None:
        return {}
    check(len(raw) <= 2048)
    values = mapping(json.loads(raw, object_pairs_hook=fields))
    check(len(values) <= 16)
    for field, value in values.items():
        name(field)
        check(field not in RESERVED)
        if type(value) is int:
            natural(value)
        else:
            check(
                type(value) is str
                and value.isascii()
                and value.isprintable()
                and 0 < len(value) <= 128
            )
    return values


def inspect(entry: Publisher, actor: UUID) -> list[Message]:
    caller = Caller(entry.route, actor)
    response = ENROLLMENT.contact(entry, caller.query())
    return [mapping(item) for item in sequence(response["result"], 32)]


def discover(actor: UUID, cursor: str | None = None) -> Message:
    return discovery.page(ENROLLMENT, actor, cursor)


def run(args: argparse.Namespace, identity: str) -> Message:
    actor = key(identity)
    if args.action == "list":
        return discover(actor, args.cursor)
    entry = ENROLLMENT.lookup(args.target)
    caller = Caller(entry.route, actor)
    if args.action == "show":
        offers = inspect(entry, actor)
        if args.operation is not None:
            selected = name(args.operation)
            offers = [item for item in offers if item["operation"] == selected]
        if not offers:
            refuse("operation_absent")
        return caller.query() | {"result": offers}
    check(key(args.owner) == entry.route.owner and key(args.generation) == entry.route.generation)
    request_id = key(args.id)
    if args.action == "request":
        inputs = terms(args.terms)
        consumer = actor if args.consumer is None else key(args.consumer)
        revision = key(args.revision)
        operation = name(args.operation)
        offers = inspect(entry, actor)
        selected_offer = next((o for o in offers if o["operation"] == operation), None)
        if selected_offer is None:
            refuse("operation_absent")
        offer = Operation(selected_offer)
        check(offer.revision == revision)
        packet = caller.request(request_id, offer, consumer, inputs)
    else:
        packet = caller.query(args.action, request_id)
    try:
        return ENROLLMENT.contact(entry, packet)
    except Indeterminate:
        if args.action in ("request", "cancel"):
            refuse("outcome_unknown")
        raise
