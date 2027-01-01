"""Project handoffs between two independently authorized workspace requests."""

import re
import sqlite3
from dataclasses import dataclass
from uuid import UUID

from domain_approvals import identity


def digest(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("Invalid project inventory")
    return value


@dataclass(frozen=True, slots=True)
class Transfer:
    """The source generation and recipient request each identify one immutable grant."""

    approval: UUID
    source: UUID
    recipient: UUID
    inventory: str

    def __post_init__(self) -> None:
        for key in (self.approval, self.source, self.recipient):
            identity(key)
        digest(self.inventory)

    @classmethod
    def incoming(cls, row: sqlite3.Row) -> "Transfer | None":
        if row["transfer"] is None:
            return None
        return cls(
            UUID(row["transfer"]), UUID(row["predecessor"]), UUID(row["request"]), row["inventory"]
        )


@dataclass(frozen=True, slots=True)
class Project:
    """Data to restore. No access credentials or storage paths cross the channel."""

    approval: UUID
    predecessor: UUID
    custody: UUID
    inventory: str

    def __post_init__(self) -> None:
        for key in (self.approval, self.predecessor, self.custody):
            identity(key)
        digest(self.inventory)

    @classmethod
    def assigned(cls, row: sqlite3.Row) -> "Project | None":
        plan = Transfer.incoming(row)
        if plan is None:
            return None
        return cls(plan.approval, plan.source, UUID(row["custody"]), plan.inventory)
