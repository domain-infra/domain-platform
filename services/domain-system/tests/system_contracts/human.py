"""Synthetic authority and private enrollment requests."""

import json
from uuid import UUID, uuid4

from domain_delegation.schema import Message
from domain_notifications.event import Channel

from domain_system import claims, human_changes, invitations, online
from domain_system.accounts import User
from domain_system.contacts import Challenge
from system_contracts.credentials import enroll_key
from system_contracts.synthetic import key

AUTH = uuid4()


def order(login: str = "guest") -> Message:
    return {
        "version": 1,
        "action": "invite",
        "login": login,
        "request": str(uuid4()),
        "authority": str(AUTH),
        "purpose": "development",
        "setup_key": key(),
        "login_key": key(),
    }


def policy(owner: online.Owner, **overrides: object) -> bytes:
    entry: Message = {
        "administrator": owner.seed.users[0].identity,
        "purpose": "development",
        "uids": [1701, 1702],
        "until": 200,
    }
    return json.dumps({str(AUTH): entry | overrides}).encode()


def issue(owner: online.Owner, msg: Message) -> User:
    return invitations.reserve(owner, owner.seed, owner.seed.users[0], msg, lambda _: None)


def confirm(owner: online.Owner, subject: UUID, *, repair: bool = False) -> None:
    setup = owner.contact_plan()[subject]
    book = owner.registry.book
    enroll_key(book, setup.scope, repair=repair)
    sent: list[Challenge] = []
    version = book.begin(setup.scope, Channel.NTFY, uuid4(), sent.append)
    book.confirm(setup.scope, version, sent[0].answer)


def claim(owner: online.Owner, subject: UUID) -> None:
    item = owner.publication().humans[subject]
    claims.issue("guest", item.offer())
    claims.request(claims.published(), str(item.grant), claims.PREFIX + " claim development")


def plan(owner: online.Owner, msg: Message, *, admin: bool = False) -> human_changes.Plan:
    state = owner.publication()
    actor = state.requested.users[0 if admin else -1]
    return human_changes.inspect(owner, state.admitted, actor, msg)
