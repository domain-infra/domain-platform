"""Ask each affected grantor about a proposed change. No membership or policy cache."""

import hashlib
import json
import os
from uuid import UUID, uuid4

from domain_approvals import Group, canonical
from domain_approvals.eligibility import LIMIT, Scope
from domain_delegation import Route
from domain_delegation.roster import Duties, Roster
from domain_delegation.schema import key, name

from domain_system import contact_ssh, review_adapters
from domain_system.accounts import Directory, Review, unique_fields
from domain_system.contacts import Contacts, require, verified_agent
from domain_system.interface import VERSION
from domain_system.resources import Message


def confirm(
    duty: Review, group: str, reviewers: dict[UUID, int], targets: dict[str, Message]
) -> None:
    """An authenticated route and a fresh scope-bound result are both required."""
    require(duty.target in targets)
    route = targets[duty.target]
    require(route["target"] == duty.target and route["owner"] == duty.owner)
    scope = Scope(UUID(duty.owner), UUID(group))
    nonce = uuid4().bytes
    projection = json.loads(scope.encode(nonce, reviewers))
    packet: Message = {
        "version": VERSION,
        "command": "check-coverage",
        "resource": route["resource"],
        "target": duty.target,
        "projection": projection,
    }
    raw = review_adapters.exchange(route, packet, limit=LIMIT)
    reply: object = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields)
    require(
        canonical(reply)
        == canonical(
            {
                "version": VERSION,
                "owner": duty.owner,
                "group": group,
                "challenge": nonce.hex(),
                "covered": True,
            }
        )
    )


def responsibilities(directory: Directory) -> set[tuple[Review, str]]:
    return {
        (duty, subject)
        for duty, subjects in directory.review_assignments().items()
        for subject in subjects
    }


def assignments(
    directory: Directory, verified: set[str] | None = None
) -> dict[Review, dict[str, dict[UUID, int]]]:
    """Resolve the whole enrollment against one admitted or proposed publication."""
    people = {
        u.identity: u.uid
        for u in directory.active_users()
        if verified is None or u.identity in verified
    }
    return {
        duty: {
            subject: {
                UUID(person): people[person]
                for person in directory.recipients(subject)
                if person in people
            }
            for subject in subjects
        }
        for duty, subjects in directory.review_assignments().items()
    }


def observation(
    duty: Review,
    route: Message,
    subjects: dict[str, dict[UUID, int]],
    users: dict[str, str],
    book: Contacts,
    *,
    proposed: bool,
) -> Roster:
    require(route.get("target") == duty.target and route.get("owner") == duty.owner)
    enrollment = Route(
        UUID(duty.owner), key(route["generation"]), name(route["resource"]), duty.target
    )
    groups = frozenset(
        Group(UUID(group), frozenset(members))
        for group, members in subjects.items()
        if group not in users
    )
    duties = Duties(
        enrollment,
        frozenset(UUID(k) for k in subjects.keys() & users.keys()),
        frozenset(g.identifier for g in groups),
    )
    active = frozenset(pair for members in subjects.values() for pair in members.items())
    people = frozenset(who for who, _ in active)
    with book.write() as (db, _):
        agents = frozenset(who for who in people if verified_agent(db, who, users[str(who)]))
    return Roster(duties, active, groups, people, proposed=proposed, agents=agents)


def confirm_roster(route: Message, proposal: Roster) -> None:
    """Bind the owner's answer to the whole proposed enrollment and fresh challenge."""
    require(proposal.proposed)
    challenge = uuid4().bytes
    wire = proposal.encode(challenge)
    packet: Message = {
        "version": VERSION,
        "command": "check-reviewers",
        "projection": json.loads(wire),
    }
    raw = review_adapters.exchange(route, packet, limit=LIMIT)
    reply: object = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields)
    require(
        canonical(reply)
        == canonical(
            {
                "version": VERSION,
                "covered": True,
                "projection_sha256": hashlib.sha256(wire).hexdigest(),
            }
        )
    )


def check(
    before: Directory,
    after: Directory,
    *,
    verified: set[str] | None = None,
    retained: set[str] | None = None,
    book: Contacts | None = None,
) -> None:
    """Ask once per changed target. Never combine replies to partial membership changes."""
    original = assignments(before, verified)
    proposed = assignments(after, retained)
    users = {u.identity: u.name for u in (*before.users, *after.users)}
    targets: dict[str, Message] | None = None
    for duty in original.keys() | proposed.keys():
        earlier, later = original.get(duty, {}), proposed.get(duty, {})
        if earlier == later:
            continue
        if targets is None:
            require(os.getuid() == os.geteuid() == 0)
            targets = review_adapters.routes()
        require(duty.target in targets)
        subjects = earlier.keys() | later.keys()
        if duty.projection == "membership":
            require(len(subjects) == 1 and subjects.isdisjoint(users))
            (group,) = subjects
            confirm(duty, group, later.get(group, {}), targets)
        else:
            projected = later or {subject: {} for subject in earlier}
            route = targets[duty.target]
            proposal = observation(
                duty, route, projected, users, book or contact_ssh.registry(), proposed=True
            )
            confirm_roster(route, proposal)


def replacement(
    before: Directory, after: Directory, book: Contacts, plan: contact_ssh.Plan
) -> None:
    verified, retained = book.continuity(after, contact_ssh.assignments(plan, after))
    # Interrupted emergency containment must finish even when no owner is online.
    withdrawn = {who for who in verified if contact_ssh.hold(UUID(who)).exists()}
    check(before, after, verified=verified - withdrawn, retained=retained - withdrawn, book=book)
