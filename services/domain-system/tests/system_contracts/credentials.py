"""Synthetic verifier results for System policy tests. Browser trials use real WebAuthn."""

from uuid import uuid4

from domain_system import passkeys
from domain_system.contacts import Contacts, Scope


def sample() -> passkeys.Credential:
    return passkeys.Credential(passkeys.identify(uuid4().bytes), uuid4().bytes + uuid4().bytes)


def enroll_key(book: Contacts, scope: Scope, *, repair: bool = False) -> None:
    if scope.agent is not None:
        return
    with book.write() as (db, _):
        if passkeys.available(db, scope.subject):
            return
    pair = uuid4().bytes + uuid4().bytes
    generation = "a" * 64
    who = scope.subject
    passkeys.pair(book, who, generation, pair)
    if repair:
        passkeys.authorize_repair(book, who, generation, pair)
    with book.write() as (db, _):
        session = passkeys.current(db, who, generation, pair)
    passkeys.change(book, session, None, add=sample())
