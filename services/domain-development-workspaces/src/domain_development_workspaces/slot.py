"""Durable local exclusion for a host-authorized Development System."""

import sqlite3
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID, uuid4

from domain_approvals import identity, instant
from domain_config.statements import canonical
from domain_records.state import transaction

from .archive import Archive
from .channel import Channel, decode, encode
from .scheduler import Assignment, Refused, State, require

ROLE = 0x44534831
TABLES = (
    """CREATE TABLE enrollment(
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding BLOB NOT NULL,
        observed INTEGER NOT NULL
    ) STRICT""",
    """CREATE TABLE generations(
        generation TEXT PRIMARY KEY, request TEXT UNIQUE NOT NULL, statement BLOB NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('provisioning','active','reclaiming','released')),
        invocation TEXT UNIQUE, retirement TEXT UNIQUE, host_key TEXT UNIQUE,
        archive TEXT UNIQUE, proof TEXT, retain_until INTEGER,
        CHECK((archive IS NULL)=(retain_until IS NULL)),
        CHECK((archive IS NULL)=(proof IS NULL)),
        CHECK(archive IS NULL OR state IN ('reclaiming','released')),
        CHECK(state!='released' OR invocation IS NULL OR archive IS NOT NULL),
        CHECK((retirement IS NOT NULL)=(state='released')),
        CHECK(state!='active' OR (invocation IS NOT NULL AND host_key IS NOT NULL))
    ) STRICT""",
    """CREATE UNIQUE INDEX one_tenancy ON generations((1)) WHERE state!='released'""",
)


@dataclass(frozen=True, slots=True)
class Reservation:
    assignment: Assignment
    state: State
    invocation: UUID | None
    retirement: UUID | None
    host_key: str | None


def reservation(row: sqlite3.Row) -> Reservation:
    return Reservation(
        decode(row["statement"]),
        State(row["state"]),
        UUID(row["invocation"]) if row["invocation"] else None,
        UUID(row["retirement"]) if row["retirement"] else None,
        row["host_key"],
    )


def lookup(db: sqlite3.Connection, item: Assignment) -> Reservation | None:
    row = db.execute(
        "SELECT * FROM generations WHERE generation=?", (str(item.generation),)
    ).fetchone()
    if row is None:
        return None
    require(row["statement"] == encode(item))
    return reservation(row)


@dataclass(frozen=True, slots=True)
class Slot:
    """One protected ledger per host allocation, outside the guest and service."""

    path: Path
    channel: Channel
    expires: int
    maximum: int
    clock: Callable[[], int]
    retention: int = 90 * 86400

    def binding(self) -> bytes:
        instant(self.expires)
        instant(self.maximum)
        instant(self.retention)
        require(self.maximum > 0 and self.retention > 0)
        return canonical(
            {
                **self.channel.binding(),
                "expires": self.expires,
                "maximum": self.maximum,
                "retention": self.retention,
            }
        )

    def initialize(self) -> None:
        with transaction(self.path, ROLE, create=True) as db:
            for statement in TABLES:
                db.execute(statement)
            db.execute("INSERT INTO enrollment VALUES(1,?,0)", (self.binding(),))

    @contextmanager
    def write(self) -> Generator[tuple[sqlite3.Connection, int]]:
        with transaction(self.path, ROLE) as db:
            now = self.clock()
            instant(now)
            row = db.execute(
                "SELECT binding,observed FROM enrollment WHERE singleton=1"
            ).fetchone()
            require(
                row is not None and row["binding"] == self.binding() and now >= row["observed"]
            )
            db.execute("UPDATE enrollment SET observed=?", (now,))
            # The independent host supervisor enforces the actual shutdown.
            yield db, now

    def check(self, item: Assignment, now: int) -> None:
        self.channel.check(item)
        require(item.permission.seconds <= self.maximum)
        require(now < item.deadline <= min(now + item.permission.seconds, self.expires))

    def current(self) -> Reservation | None:
        with self.write() as (db, now):
            row = db.execute("SELECT * FROM generations WHERE state!='released'").fetchone()
            if row is None:
                return None
            held = reservation(row)
            if held.state != State.RECLAIMING and now >= held.assignment.deadline:
                db.execute("UPDATE generations SET state='reclaiming' WHERE state!='released'")
                return Reservation(
                    held.assignment, State.RECLAIMING, held.invocation, None, held.host_key
                )
            return held

    def reserve(self, item: Assignment) -> bool:
        """Only the first commit allows a launch. A retry must inspect the held generation."""
        with self.write() as (db, now):
            self.check(item, now)
            old = lookup(db, item)
            if old is not None:
                require(old.state in (State.PROVISIONING, State.ACTIVE))
                return False
            require(
                db.execute(
                    "SELECT 1 FROM generations WHERE state!='released' OR request=?",
                    (str(item.permission.request),),
                ).fetchone()
                is None
            )
            db.execute(
                "INSERT INTO generations(generation,request,statement,state) VALUES(?,?,?,'provisioning')",
                (str(item.generation), str(item.permission.request), encode(item)),
            )
            return True

    def running(
        self,
        item: Assignment,
        invocation: UUID,
        host_key: str,
        *,
        installed: Callable[[Assignment, UUID], bool] | None = None,
    ) -> bytes:
        """Record the host supervisor's readback before acknowledging SSH readiness."""
        identity(invocation)
        require(host_key != item.client_key)
        message = self.channel.message("started", item, host_key=host_key)
        with self.write() as (db, now):
            self.check(item, now)
            held = lookup(db, item)
            if held is None:
                raise Refused("Unknown generation")
            require(
                held.state == State.PROVISIONING
                or (
                    held.state == State.ACTIVE
                    and held.invocation == invocation
                    and held.host_key == host_key
                )
            )
            if held.state == State.PROVISIONING:
                if item.project is not None:
                    require(installed is not None and installed(item, invocation) is True)
                require(
                    db.execute(
                        "SELECT 1 FROM generations WHERE host_key=?", (host_key,)
                    ).fetchone()
                    is None
                )
            db.execute(
                "UPDATE generations SET state='active',invocation=?,host_key=? WHERE generation=?",
                (str(invocation), host_key, str(item.generation)),
            )
            return message

    def withdraw(self, item: Assignment) -> Reservation:
        """Fence a late start even when withdrawal arrived before the original order."""
        self.channel.check(item)
        with self.write() as (db, _):
            old = lookup(db, item)
            if old is None:
                require(
                    db.execute(
                        "SELECT 1 FROM generations WHERE state!='released' OR request=?",
                        (str(item.permission.request),),
                    ).fetchone()
                    is None
                )
                db.execute(
                    "INSERT INTO generations(generation,request,statement,state) VALUES(?,?,?,'reclaiming')",
                    (str(item.generation), str(item.permission.request), encode(item)),
                )
                return Reservation(item, State.RECLAIMING, None, None, None)
            if old.state in (State.RECLAIMING, State.RELEASED):
                return old
            db.execute(
                "UPDATE generations SET state='reclaiming' WHERE generation=?",
                (str(item.generation),),
            )
            return Reservation(item, State.RECLAIMING, old.invocation, None, old.host_key)

    def preserve(
        self,
        held: Reservation,
        evidence: Archive,
        verified: Callable[[Reservation, Archive], bool],
    ) -> UUID:
        """Checkpoint authenticated local readback before releasing any project bytes."""
        item = held.assignment
        self.channel.check(item)
        ref = evidence.record.description.archive
        pin = evidence.fingerprint()
        with self.write() as (db, now):
            require(held.state == State.RECLAIMING and lookup(db, item) == held)
            evidence.check(item.generation, now, self.retention)
            row = db.execute(
                "SELECT archive,proof,retain_until FROM generations WHERE generation=?",
                (str(item.generation),),
            ).fetchone()
            if row["archive"] is not None:
                if now < row["retain_until"]:
                    require(row["archive"] == str(ref) and row["proof"] == pin)
                    return ref
                require(row["archive"] != str(ref))
            require(verified(held, evidence) is True)
            db.execute(
                "UPDATE generations SET archive=?,proof=?,retain_until=? WHERE generation=?",
                (str(ref), pin, evidence.record.description.retain_until, str(item.generation)),
            )
            return ref

    def retire(
        self,
        held: Reservation,
        verify: Callable[[Reservation], bool],
        *,
        unprovisioned: Callable[[Reservation], bool] | None = None,
    ) -> bytes:
        """Commit local reclamation only after custody or verified absence of a workspace."""
        item = held.assignment
        self.channel.check(item)
        with self.write() as (db, now):
            current = lookup(db, item)
            if current is None:
                raise Refused("Unknown generation")
            row = db.execute(
                "SELECT archive,retain_until FROM generations WHERE generation=?",
                (str(item.generation),),
            ).fetchone()
            archive = UUID(row["archive"]) if row["archive"] else None
            if current.state == State.RELEASED:
                require(current.retirement is not None)
                return self.channel.message("retired", item, current.retirement, archive=archive)
            require(current == held and held.state == State.RECLAIMING)
            if archive is None:
                require(
                    held.invocation is None
                    and unprovisioned is not None
                    and unprovisioned(held) is True
                )
            else:
                require(now < row["retain_until"])
            require(verify(held) is True)
            receipt = uuid4()
            db.execute(
                "UPDATE generations SET state='released',retirement=? WHERE generation=?",
                (str(receipt), str(item.generation)),
            )
            return self.channel.message("retired", item, receipt, archive=archive)
