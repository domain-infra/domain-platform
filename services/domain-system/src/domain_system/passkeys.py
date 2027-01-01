"""System custody of public WebAuthn credentials and restricted setup sessions.

The private verifier checks registration and fresh assertions. Only that
verifier may present the resulting credential and witness to this boundary.
"""

import hashlib
import re
import secrets
import sqlite3
from dataclasses import dataclass
from uuid import UUID

from domain_system.contacts import TTL, Contacts, Scope, check_scope, require


@dataclass(frozen=True, slots=True, repr=False)
class Credential:
    """Opaque attested public data, indexed by the RP-wide credential identifier."""

    handle: bytes
    public: bytes

    def __post_init__(self) -> None:
        require(type(self.handle) is bytes and len(self.handle) == 32)
        require(type(self.public) is bytes and 20 <= len(self.public) <= 4096)


@dataclass(frozen=True, slots=True, repr=False)
class Session:
    subject: UUID
    generation: str
    pairing: bytes
    revision: bytes
    expires: int
    keys: tuple[Credential, ...]


def identify(raw_id: bytes) -> bytes:
    require(type(raw_id) is bytes and 1 <= len(raw_id) <= 1023)
    return hashlib.sha256(raw_id).digest()


def available(db: sqlite3.Connection, subject: UUID) -> tuple[Credential, ...]:
    check_scope(db, Scope(subject))
    return tuple(
        Credential(*row)
        for row in db.execute(
            "SELECT handle,public FROM passkeys WHERE subject=? AND withdrawn IS NULL ORDER BY handle",
            (str(subject),),
        )
    )


def entitled(db: sqlite3.Connection, subject: UUID, generation: str, pairing: bytes) -> None:
    """The caller also holds the subject lock and checks the live SSH enrollment."""
    check_scope(db, Scope(subject))
    require(re.fullmatch("[0-9a-f]{64}", generation) is not None)
    require(type(pairing) is bytes and len(pairing) == 32)
    require(
        not db.execute(
            "SELECT 1 FROM account_changes WHERE subject=? AND completed IS NULL", (str(subject),)
        ).fetchone()
    )
    require(
        not db.execute(
            "SELECT 1 FROM designation WHERE closed IS NULL AND subject<>?", (str(subject),)
        ).fetchone()
    )


def pair(book: Contacts, subject: UUID, generation: str, pairing: bytes) -> int:
    """Restricted SSH only. Replace an earlier session without extending a retry."""
    with book.write() as (db, now):
        entitled(db, subject, generation, pairing)
        who = str(subject)
        current = db.execute(
            "SELECT subject,generation,expires FROM browser_setup WHERE pairing=?", (pairing,)
        ).fetchone()
        if current:
            require(current[0] == who and current[1] == generation)
            return int(current[2])
        db.execute("DELETE FROM browser_setup WHERE subject=?", (who,))
        expires = now + TTL
        db.execute(
            "INSERT INTO browser_setup VALUES (?,?,?,?,?,0)",
            (who, pairing, generation, secrets.token_bytes(32), expires),
        )
        return expires


def authorize_repair(book: Contacts, subject: UUID, generation: str, pairing: bytes) -> None:
    """Independent owner only. Release one exact pair for fresh proof after loss."""
    with book.write() as (db, _):
        entitled(db, subject, generation, pairing)
        who = str(subject)
        require(
            db.execute("SELECT 1 FROM passkey_repair WHERE subject=?", (who,)).fetchone()
            is not None
        )
        require(
            db.execute(
                "UPDATE browser_setup SET repaired=1 WHERE subject=? AND generation=? AND pairing=?",
                (who, generation, pairing),
            ).rowcount
            == 1
        )


def current(db: sqlite3.Connection, subject: UUID, generation: str, pairing: bytes) -> Session:
    """Only inside Contacts.write, which expires sessions before each transition."""
    entitled(db, subject, generation, pairing)
    row = db.execute(
        """
        SELECT session,expires FROM browser_setup s
        WHERE s.subject=? AND s.generation=? AND s.pairing=?
        AND (s.repaired=1 OR NOT EXISTS(SELECT 1 FROM passkey_repair p WHERE p.subject=s.subject))
        """,
        (str(subject), generation, pairing),
    ).fetchone()
    require(row is not None)
    return Session(subject, generation, pairing, row[0], row[1], available(db, subject))


def change(
    book: Contacts,
    session: Session,
    witness: bytes | None,
    *,
    add: Credential | None = None,
    remove: bytes | None = None,
) -> None:
    """Commit a verified new key or a verified withdrawal against the exact observed set."""
    require((add is None) != (remove is None))
    with book.write() as (db, now):
        require(session == current(db, session.subject, session.generation, session.pairing))
        who = str(session.subject)
        prior = {key.handle for key in session.keys}
        require(witness in prior if prior else witness is None)
        if add:
            # A withdrawn handle stays reserved even if its former user has retired.
            require(
                db.execute(
                    "INSERT INTO passkeys VALUES(?,?,?,?,NULL) ON CONFLICT(handle) DO NOTHING",
                    (add.handle, who, add.public, now),
                ).rowcount
                == 1
            )
            db.execute("DELETE FROM passkey_repair WHERE subject=?", (who,))
        else:
            require(len(prior) > 1 and remove in prior)
            require(
                db.execute(
                    "UPDATE passkeys SET withdrawn=?,public=NULL WHERE subject=? AND handle=? AND withdrawn IS NULL",
                    (now, who, remove),
                ).rowcount
                == 1
            )
        db.execute(
            "UPDATE browser_setup SET session=? WHERE subject=?", (secrets.token_bytes(32), who)
        )
