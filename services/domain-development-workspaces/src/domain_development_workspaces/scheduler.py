"""Service-owned scheduling across independently enforced Development Systems."""

import sqlite3
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from uuid import UUID, uuid4

from domain_approvals import identity, instant
from domain_config.ssh import Destination, public_key
from domain_delegation import ledger
from domain_delegation.ledger import Ledger
from domain_delegation.schema import Refused as GrantRefused
from domain_records.state import transaction

from .project import Project, Transfer

TABLES = (
    """CREATE TABLE jobs(
        sequence INTEGER PRIMARY KEY, request TEXT UNIQUE NOT NULL, consumer TEXT NOT NULL,
        permission TEXT UNIQUE NOT NULL, profile TEXT NOT NULL, seconds INTEGER NOT NULL,
        valid_until INTEGER NOT NULL, state TEXT NOT NULL, system TEXT, allocation TEXT,
        generation TEXT UNIQUE, claim_before INTEGER, deadline INTEGER, retirement TEXT UNIQUE, lease TEXT UNIQUE,
        address TEXT, port INTEGER, client_key TEXT UNIQUE, host_key TEXT UNIQUE,
        transfer TEXT UNIQUE, predecessor TEXT UNIQUE REFERENCES jobs(generation),
        inventory TEXT, custody TEXT UNIQUE, archive TEXT UNIQUE,
        CHECK (state!='released' OR host_key IS NULL OR archive IS NOT NULL),
        CHECK ((transfer IS NOT NULL) = (predecessor IS NOT NULL)),
        CHECK ((transfer IS NOT NULL) = (inventory IS NOT NULL)),
        CHECK (custody IS NULL OR transfer IS NOT NULL),
        CHECK (transfer IS NULL OR generation IS NULL OR custody IS NOT NULL),
        CHECK ((deadline IS NOT NULL) = (client_key IS NOT NULL)),
        CHECK (state != 'active' OR host_key IS NOT NULL)
    ) STRICT""",
    """CREATE UNIQUE INDEX exclusive_system ON jobs(system)
        WHERE state IN ('offered','provisioning','active','reclaiming')""",
    """CREATE UNIQUE INDEX exclusive_allocation ON jobs(allocation)
        WHERE state IN ('offered','provisioning','active','reclaiming')""",
    """CREATE INDEX waiting ON jobs(state,sequence)""",
    """CREATE INDEX unclaimed ON requests(state)""",
    """CREATE INDEX decisions ON transitions(request_id, state)""",
)


class Refused(ValueError):
    """No cross-user state in refusals."""


def require(condition: bool) -> None:
    if not condition:
        raise Refused("Workspace unavailable")


class State(StrEnum):
    QUEUED = "queued"
    OFFERED = "offered"
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    RECLAIMING = "reclaiming"
    RELEASED = "released"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class Permission:
    """A single approved request resolved by the owner from its current policy."""

    request: UUID
    consumer: UUID
    reference: UUID
    profile: UUID
    seconds: int
    valid_until: int

    def __post_init__(self) -> None:
        for value in (self.request, self.consumer, self.reference, self.profile):
            identity(value)
        instant(self.seconds)
        instant(self.valid_until)
        require(0 < self.seconds <= self.valid_until)


type TransferPolicy = Callable[[Ledger, Transfer, Permission, Permission], bool]


@dataclass(frozen=True, slots=True)
class Capacity:
    """One host reservation. Identifiers survive a change of machine name."""

    system: UUID
    allocation: UUID
    profile: UUID
    valid_until: int
    fresh_until: int
    available: bool
    destination: Destination

    def __post_init__(self) -> None:
        for value in (self.system, self.allocation, self.profile):
            identity(value)
        instant(self.valid_until)
        instant(self.fresh_until)
        require(type(self.available) is bool and type(self.destination) is Destination)


@dataclass(frozen=True, slots=True)
class Assignment:
    """An immutable order. Retries must reconcile this generation on the same host."""

    permission: Permission
    system: UUID
    allocation: UUID
    generation: UUID
    deadline: int
    destination: Destination
    client_key: str
    project: Project | None = None

    def __post_init__(self) -> None:
        for value in (self.system, self.allocation, self.generation):
            identity(value)
        instant(self.deadline)
        require(type(self.destination) is Destination)
        public_key(self.client_key)
        require(
            self.project is None
            or (type(self.project) is Project and self.project.predecessor != self.generation)
        )
        require(self.generation.version == 4 and self.deadline <= self.permission.valid_until)


@dataclass(frozen=True, slots=True)
class Status:
    request: UUID
    state: State
    generation: UUID | None
    claim_before: int | None
    deadline: int | None


def permission(row: sqlite3.Row) -> Permission:
    return Permission(
        UUID(row["request"]),
        UUID(row["consumer"]),
        UUID(row["permission"]),
        UUID(row["profile"]),
        row["seconds"],
        row["valid_until"],
    )


def order(row: sqlite3.Row) -> Assignment:
    require(row["deadline"] is not None)
    return Assignment(
        permission(row),
        UUID(row["system"]),
        UUID(row["allocation"]),
        UUID(row["generation"]),
        row["deadline"],
        Destination(row["address"], row["port"]),
        row["client_key"],
        Project.assigned(row),
    )


def lookup(db: sqlite3.Connection, consumer: UUID, request: UUID) -> sqlite3.Row:
    identity(consumer)
    identity(request)
    row = db.execute(
        "SELECT * FROM jobs WHERE request=? AND consumer=?", (str(request), str(consumer))
    ).fetchone()
    if row is None:
        raise Refused("Workspace unavailable")
    return row


@dataclass(frozen=True, slots=True)
class Scheduler:
    """All callbacks are trusted local views. Never wait on a host in a transaction."""

    path: Path
    owner: UUID
    clock: Callable[[], int]
    window: int
    resolve: Callable[[Ledger, UUID], Permission | None]
    record: Callable[[Ledger, Permission, State], None]
    inventory: Callable[[], tuple[Capacity, ...]]
    allow_transfer: TransferPolicy | None = None

    def __post_init__(self) -> None:
        identity(self.owner)
        instant(self.window)
        require(self.window > 0)

    def initialize(self) -> None:
        with transaction(self.path, ledger.ROLE, create=True) as db:
            for statement in (*ledger.SCHEMA, *TABLES):
                db.execute(statement)
            db.execute("INSERT INTO authority VALUES(1,?,0)", (str(self.owner),))

    @contextmanager
    def write(self) -> Generator[Ledger]:
        try:
            with ledger.write(self.path, self.owner, self.clock) as tx:
                yield tx
        except GrantRefused:
            raise Refused("Workspace unavailable") from None

    def transition(self, tx: Ledger, row: sqlite3.Row, new: State) -> None:
        self.record(tx, permission(row), new)
        tx.db.execute("UPDATE jobs SET state=? WHERE sequence=?", (new, row["sequence"]))

    def submit(self, consumer: UUID, request: UUID) -> None:
        """Queue only exact current approvals. Same-request retry preserves position."""
        identity(consumer)
        identity(request)
        with self.write() as tx:
            db, now = tx.db, tx.now
            self.admit(tx)
            grant = self.resolve(tx, request)
            if grant is None:
                raise Refused("Workspace unavailable")
            require(grant.consumer == consumer and grant.request == request)
            require(now + grant.seconds <= grant.valid_until)
            self.enqueue(tx, grant)
            require(permission(lookup(db, consumer, request)) == grant)

    @staticmethod
    def enqueue(tx: Ledger, grant: Permission) -> None:
        tx.db.execute(
            """INSERT INTO jobs(request,consumer,permission,profile,seconds,valid_until,state)
               VALUES(?,?,?,?,?,?,'queued') ON CONFLICT(request) DO NOTHING""",
            (
                str(grant.request),
                str(grant.consumer),
                str(grant.reference),
                str(grant.profile),
                grant.seconds,
                grant.valid_until,
            ),
        )

    def admit(self, tx: Ledger) -> None:
        """Recover approvals after interruption in the order they became eligible."""
        decisions = tx.db.execute(
            """SELECT r.id FROM requests r
               JOIN transitions t ON t.request_id=r.id AND t.state='approved'
               WHERE r.state='approved' AND NOT EXISTS
                 (SELECT 1 FROM jobs j WHERE j.request=r.id)
               ORDER BY t.sequence"""
        ).fetchall()
        for row in decisions:
            grant = self.resolve(tx, UUID(row[0]))
            if grant is not None:
                require(
                    str(grant.request) == row[0] and tx.now + grant.seconds <= grant.valid_until
                )
                self.enqueue(tx, grant)

    def status(self, consumer: UUID, request: UUID) -> Status:
        """Only the consumer's receipt. This readback never grants SSH access."""
        with self.write() as tx:
            db = tx.db
            row = lookup(db, consumer, request)
            generation = UUID(row["generation"]) if row["generation"] else None
            return Status(
                request, State(row["state"]), generation, row["claim_before"], row["deadline"]
            )

    def authorized(self, tx: Ledger, row: sqlite3.Row) -> bool:
        """Revalidate a pending import. Completed imports require only the live lease."""
        plan = Transfer.incoming(row)
        if plan is None or row["state"] == State.ACTIVE:
            return True
        source = tx.db.execute(
            "SELECT * FROM jobs WHERE generation=?", (str(plan.source),)
        ).fetchone()
        require(source is not None)
        return (
            self.allow_transfer is not None
            and self.allow_transfer(tx, plan, permission(source), permission(row)) is True
        )

    def transfer(self, plan: Transfer) -> None:
        """Commit withdrawal and reserve a queued recipient in one owner transaction."""
        with self.write() as tx:
            db = tx.db
            dest = db.execute(
                "SELECT * FROM jobs WHERE request=?", (str(plan.recipient),)
            ).fetchone()
            require(dest is not None)
            if dest["transfer"] is not None:
                require(Transfer.incoming(dest) == plan)
                return
            src = db.execute(
                "SELECT * FROM jobs WHERE generation=?", (str(plan.source),)
            ).fetchone()
            if src is None or src["state"] != State.ACTIVE:
                raise Refused("Unavailable source")
            require(dest["state"] in (State.QUEUED, State.OFFERED))
            require(dest["state"] != State.OFFERED or tx.now < dest["claim_before"])
            self.check_host(order(src), tx.now)
            before, after = permission(src), permission(dest)
            require(
                before.consumer != after.consumer and tx.now + after.seconds <= after.valid_until
            )
            require(
                self.resolve(tx, before.request) == before
                and self.resolve(tx, after.request) == after
            )
            require(
                not db.execute(
                    "SELECT 1 FROM jobs WHERE transfer=?", (str(plan.approval),)
                ).fetchone()
            )
            require(
                self.allow_transfer is not None
                and self.allow_transfer(tx, plan, before, after) is True
            )
            self.transition(tx, src, State.RECLAIMING)
            # An unclaimed offer has never reached a host. Invalidate its generation.
            db.execute(
                """UPDATE jobs SET transfer=?,predecessor=?,inventory=?,state='queued',
                   generation=NULL,system=NULL,allocation=NULL,claim_before=NULL WHERE request=?""",
                (str(plan.approval), str(plan.source), plan.inventory, str(plan.recipient)),
            )

    def preservation(self, item: Assignment) -> tuple[Transfer, UUID | None] | None:
        """Owner-only recovery view after withdrawal, including an interrupted release."""
        with self.write() as tx:
            source = lookup(tx.db, item.permission.consumer, item.permission.request)
            require(
                source["state"] in (State.RECLAIMING, State.RELEASED) and order(source) == item
            )
            dest = tx.db.execute(
                "SELECT * FROM jobs WHERE predecessor=?", (str(item.generation),)
            ).fetchone()
            if dest is None:
                return None
            plan = Transfer.incoming(dest)
            if plan is None:
                raise Refused("Missing transfer")
            return plan, UUID(dest["custody"]) if dest["custody"] else None

    def preserved(
        self, plan: Transfer, custody: UUID, verify: Callable[[Transfer, UUID], bool]
    ) -> None:
        """Commit a trusted local check of fenced, independently retrieved project data."""
        identity(custody)
        with self.write() as tx:
            row = tx.db.execute(
                "SELECT * FROM jobs WHERE predecessor=?", (str(plan.source),)
            ).fetchone()
            if row is None or Transfer.incoming(row) != plan:
                raise Refused("Unavailable transfer")
            if row["custody"] is not None:
                require(row["custody"] == str(custody))
                return
            require(verify(plan, custody) is True)
            tx.db.execute(
                "UPDATE jobs SET custody=? WHERE predecessor=?", (str(custody), str(plan.source))
            )

    def systems(self, now: int) -> dict[UUID, Capacity]:
        result: dict[UUID, Capacity] = {}
        allocations: set[UUID] = set()
        endpoints: set[Destination] = set()
        for item in self.inventory():
            require(item.system not in result and item.allocation not in allocations)
            require(item.destination not in endpoints)
            endpoints.add(item.destination)
            allocations.add(item.allocation)
            result[item.system] = item
        return {k: s for k, s in result.items() if now < s.fresh_until}

    def reconcile(self) -> None:
        """Expire offers and queue withdrawal before assigning free systems in FIFO order."""
        with self.write() as tx:
            db, now = tx.db, tx.now
            self.admit(tx)
            systems = self.systems(now)
            for row in db.execute(
                "SELECT * FROM jobs WHERE state IN ('offered','provisioning','active')"
            ).fetchall():
                grant = permission(row)
                current = self.resolve(tx, grant.request) == grant and self.authorized(tx, row)
                system = systems.get(UUID(row["system"]))
                changed = system is not None and (
                    str(system.allocation) != row["allocation"] or system.profile != grant.profile
                )
                if row["state"] == State.OFFERED:
                    if not current:
                        self.transition(tx, row, State.REVOKED)
                    elif now >= row["claim_before"]:
                        self.transition(tx, row, State.EXPIRED)
                    elif (
                        changed
                        or system is None
                        or not system.available
                        or now + grant.seconds > system.valid_until
                    ):
                        # No host order was issued. Keep the original FIFO position.
                        db.execute(
                            """UPDATE jobs SET state='queued',generation=NULL,system=NULL,
                               allocation=NULL,claim_before=NULL WHERE sequence=?""",
                            (row["sequence"],),
                        )
                elif (
                    not current
                    or changed
                    or now >= row["deadline"]
                    or (
                        system is not None
                        and (
                            system.valid_until < row["deadline"]
                            or order(row).destination != system.destination
                        )
                    )
                ):
                    self.transition(tx, row, State.RECLAIMING)

            held = db.execute(
                "SELECT system,allocation FROM jobs WHERE state IN ('offered','provisioning','active','reclaiming')"
            ).fetchall()
            busy_systems = {UUID(r[0]) for r in held}
            busy_allocations = {UUID(r[1]) for r in held}
            free = sorted(
                (
                    s
                    for s in systems.values()
                    if s.available
                    and s.system not in busy_systems
                    and s.allocation not in busy_allocations
                ),
                key=lambda s: (s.valid_until, s.system),
            )
            for row in db.execute(
                "SELECT * FROM jobs WHERE state='queued' ORDER BY sequence"
            ).fetchall():
                grant = permission(row)
                if now + grant.seconds > grant.valid_until:
                    self.transition(tx, row, State.EXPIRED)
                    continue
                if self.resolve(tx, grant.request) != grant or not self.authorized(tx, row):
                    self.transition(tx, row, State.REVOKED)
                    continue
                if row["transfer"] is not None and (
                    row["custody"] is None
                    or not db.execute(
                        "SELECT 1 FROM jobs WHERE generation=? AND state='released' AND retirement IS NOT NULL",
                        (row["predecessor"],),
                    ).fetchone()
                ):
                    continue
                match = next(
                    (
                        s
                        for s in free
                        if s.profile == grant.profile and now + grant.seconds <= s.valid_until
                    ),
                    None,
                )
                if match is None:
                    continue
                free.remove(match)
                latest = min(grant.valid_until, match.valid_until) - grant.seconds
                db.execute(
                    """UPDATE jobs SET state='offered',system=?,allocation=?,generation=?,
                       claim_before=? WHERE sequence=?""",
                    (
                        str(match.system),
                        str(match.allocation),
                        str(uuid4()),
                        min(now + self.window, latest + 1),
                        row["sequence"],
                    ),
                )

    @staticmethod
    def fresh_key(db: sqlite3.Connection, value: str) -> None:
        public_key(value)
        require(
            db.execute(
                "SELECT 1 FROM jobs WHERE client_key=? OR host_key=?", (value, value)
            ).fetchone()
            is None
        )

    def claim(
        self, consumer: UUID, request: UUID, generation: UUID, client_key: str
    ) -> Assignment:
        """Commit before contacting a host. Failure to hear back never frees the slot."""
        identity(generation)
        with self.write() as tx:
            db, now = tx.db, tx.now
            row = lookup(db, consumer, request)
            require(row["generation"] == str(generation))
            grant = permission(row)
            require(self.resolve(tx, request) == grant and self.authorized(tx, row))
            if row["state"] in (State.PROVISIONING, State.ACTIVE):
                existing = order(row)
                require(existing.client_key == client_key)
                self.check_host(existing, now)
                return existing
            require(row["state"] == State.OFFERED and now < row["claim_before"])
            system = self.systems(now).get(UUID(row["system"]))
            deadline = now + grant.seconds
            if system is None:
                raise Refused("Missing host")
            require(
                system.available
                and system.profile == grant.profile
                and str(system.allocation) == row["allocation"]
                and deadline <= min(grant.valid_until, system.valid_until)
            )
            self.fresh_key(db, client_key)
            self.record(tx, grant, State.PROVISIONING)
            db.execute(
                """UPDATE jobs SET state='provisioning',deadline=?,address=?,port=?,client_key=?
                WHERE request=?""",
                (
                    deadline,
                    system.destination.address,
                    system.destination.port,
                    client_key,
                    str(request),
                ),
            )
            return order(lookup(db, consumer, request))

    def check_host(self, item: Assignment, now: int) -> None:
        system = self.systems(now).get(item.system)
        require(
            system is not None
            and system.allocation == item.allocation
            and system.destination == item.destination
            and system.profile == item.permission.profile
            and now < item.deadline <= system.valid_until
        )

    def started(self, item: Assignment, host_key: str) -> None:
        """Accept a checked host readback only for the current, still authorized order."""
        with self.write() as tx:
            db, now = tx.db, tx.now
            grant = item.permission
            row = lookup(db, grant.consumer, grant.request)
            require(row["state"] in (State.PROVISIONING, State.ACTIVE) and order(row) == item)
            self.check_host(item, now)
            require(self.resolve(tx, grant.request) == grant and self.authorized(tx, row))
            if row["state"] == State.ACTIVE:
                require(row["host_key"] == host_key)
                return
            self.fresh_key(db, host_key)
            db.execute("UPDATE jobs SET host_key=? WHERE sequence=?", (host_key, row["sequence"]))
            self.transition(tx, row, State.ACTIVE)

    def connection(self, consumer: UUID, request: UUID) -> tuple[Assignment, str]:
        """Recheck current authority and host enrollment before returning a public pin."""
        with self.write() as tx:
            row = lookup(tx.db, consumer, request)
            require(row["state"] == State.ACTIVE)
            item = order(row)
            require(self.resolve(tx, request) == item.permission)
            self.check_host(item, tx.now)
            return item, public_key(row["host_key"])

    def cancel(
        self,
        consumer: UUID,
        request: UUID,
        *,
        claimed_only: bool = False,
        generation: UUID | None = None,
    ) -> None:
        """Withdrawal remains possible after loss of authority or inventory."""
        with self.write() as tx:
            db = tx.db
            row = lookup(db, consumer, request)
            if generation is not None:
                require(claimed_only and row["generation"] == str(generation))
            if claimed_only:
                require(
                    row["state"]
                    in (State.PROVISIONING, State.ACTIVE, State.RECLAIMING, State.RELEASED)
                )
            if row["state"] in (State.QUEUED, State.OFFERED):
                self.transition(tx, row, State.CANCELLED)
            elif row["state"] in (State.PROVISIONING, State.ACTIVE):
                self.transition(tx, row, State.RECLAIMING)

    def dispatch(self, system: UUID) -> tuple[State, Assignment] | None:
        """Recheck the exact order at dispatch, including a poll after a lost reply."""
        identity(system)
        with self.write() as tx:
            row = tx.db.execute(
                "SELECT * FROM jobs WHERE system=? AND state IN ('provisioning','reclaiming')",
                (str(system),),
            ).fetchone()
            if row is None:
                return None
            item = order(row)
            if row["state"] == State.PROVISIONING:
                self.check_host(item, tx.now)
                require(
                    self.resolve(tx, item.permission.request) == item.permission
                    and self.authorized(tx, row)
                )
            return State(row["state"]), item

    def pending(self) -> tuple[tuple[State, Assignment], ...]:
        """Owner-only recovery inventory. Inspect a generation before retrying any effect."""
        with self.write() as tx:
            db = tx.db
            return tuple(
                (State(r["state"]), order(r))
                for r in db.execute(
                    "SELECT * FROM jobs WHERE state IN ('provisioning','reclaiming') ORDER BY sequence"
                )
            )

    def retired(self, item: Assignment, receipt: UUID, *, archive: UUID | None) -> None:
        """For the trusted retirement adapter after fencing, custody and cleanup checks."""
        identity(receipt)
        if archive is not None:
            identity(archive)
            require(archive not in (receipt, item.generation))
        ref = str(archive) if archive is not None else None
        with self.write() as tx:
            db = tx.db
            row = lookup(db, item.permission.consumer, item.permission.request)
            require(order(row) == item)
            if row["state"] == State.RELEASED:
                require(row["retirement"] == str(receipt) and row["archive"] == ref)
                return
            require(row["state"] == State.RECLAIMING)
            require(row["host_key"] is None or ref is not None)
            if ref is not None:
                require(
                    db.execute("SELECT 1 FROM jobs WHERE archive=?", (ref,)).fetchone() is None
                )
            require(
                not db.execute(
                    "SELECT 1 FROM jobs WHERE predecessor=? AND custody IS NULL",
                    (str(item.generation),),
                ).fetchone()
            )
            db.execute(
                "UPDATE jobs SET state='released',retirement=?,archive=? WHERE sequence=?",
                (str(receipt), ref, row["sequence"]),
            )
