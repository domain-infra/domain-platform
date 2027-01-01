"""Single-use public credentials for System-managed accounts."""

import sqlite3
from dataclasses import dataclass
from uuid import UUID

from domain_config.ssh import public_key

from domain_system.contacts import require


@dataclass(frozen=True, slots=True, repr=False)
class AccountKeys:
    """The recipient or hosting app keeps both private keys. Never reuse either key."""

    setup: str
    login: str

    def __post_init__(self) -> None:
        public_key(self.setup)
        public_key(self.login)
        require(self.setup != self.login)

    def check_available(self, reserved: frozenset[str]) -> None:
        require(self.setup not in reserved and self.login not in reserved)

    def store(self, db: sqlite3.Connection, enrollment: UUID, revision: int = 0) -> None:
        for purpose, public in (("setup", self.setup), ("login", self.login)):
            changed = db.execute(
                "INSERT INTO account_keys VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
                (str(enrollment), purpose, public, revision),
            )
            require(changed.rowcount == 1)


def keys_for(db: sqlite3.Connection, enrollment: UUID) -> AccountKeys:
    values = dict(
        db.execute(
            """SELECT purpose,public FROM account_keys WHERE enrollment=:enrollment
                    AND revision=(SELECT max(revision) FROM account_keys WHERE enrollment=:enrollment)""",
            {"enrollment": str(enrollment)},
        )
    )
    require(values.keys() == {"setup", "login"})
    return AccountKeys(values["setup"], values["login"])
