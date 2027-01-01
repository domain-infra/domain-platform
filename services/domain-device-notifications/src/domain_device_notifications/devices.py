"""Private device allocations beneath the System's authoritative contact registry."""

import secrets
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from uuid import UUID, uuid4

from domain_config import Invalid
from domain_config.statements import check
from domain_notifications.enrollment import SETUP_SECONDS, Subscription
from domain_notifications.event import Channel, clock, valid
from domain_notifications.handoff import Dispatch
from domain_records.state import transaction

from .admin import Unavailable

ROLE = 0x4E544632


class Backend(Protocol):
    def install(self, setup: Subscription) -> None: ...
    def withdraw(self, route: UUID) -> None: ...


def initialize(path: Path) -> None:
    with transaction(path, ROLE, create=True) as db:
        db.execute("""CREATE TABLE devices(
          request TEXT PRIMARY KEY, subject TEXT NOT NULL, route TEXT UNIQUE NOT NULL,
          issued INTEGER NOT NULL, deadline INTEGER NOT NULL,
          challenge TEXT UNIQUE, state TEXT NOT NULL CHECK(state IN ('creating','pending','active','closing','closed'))
        ) STRICT""")
        db.execute("CREATE INDEX due ON devices(state,deadline)")
        db.execute("CREATE INDEX by_subject ON devices(subject,state)")


def _now() -> int:
    return int(time.time())


@contextmanager
def _hold(
    path: Path,
    subject: UUID,
    route: UUID,
    now: Callable[[], int],
    *,
    setup: bool = False,
    version: UUID | None = None,
) -> Generator[None]:
    """Serialize a bounded handoff with retirement, never with a long-lived stream."""
    valid(subject)
    valid(route)
    with transaction(path, ROLE) as db:
        row = db.execute(
            "SELECT state,issued,deadline,challenge FROM devices WHERE subject=? AND route=?",
            (str(subject), str(route)),
        ).fetchone()
        if row is None:
            raise Invalid("Unregistered device")
        check(row["state"] == ("pending" if setup else "active"))
        if version is not None:
            valid(version)
            check(not setup and row["challenge"] == str(version))
        if setup:
            check(row["issued"] <= now() < row["deadline"])

        yield


@contextmanager
def active(path: Path, request: Dispatch, now: Callable[[], int] = _now) -> Generator[None]:
    with _hold(path, request.notice.recipient, request.binding, now, version=request.notice.route):
        request.require_current(Channel.NTFY, now())
        yield


@dataclass(frozen=True)
class Devices:
    """Accept typed calls from the trusted registration owner only."""

    path: Path
    backend: Backend
    now: Callable[[], int] = _now

    def issue(self, subject: UUID, request: UUID, issued: int) -> Subscription:
        """A lost setup reply is recoverable by withdrawal and fresh enrollment only."""
        valid(subject)
        valid(request)
        clock(issued)
        expires = issued + SETUP_SECONDS
        route = uuid4()
        with transaction(self.path, ROLE) as db:
            check(issued <= self.now() < expires)
            check(
                db.execute("SELECT 1 FROM devices WHERE request=?", (str(request),)).fetchone()
                is None
            )
            db.execute(
                "INSERT INTO devices VALUES(?,?,?,?,?,NULL,'creating')",
                (str(request), str(subject), str(route), issued, expires),
            )
        # Commit the intent before creating credentials. A crash leaves a collectible
        # allocation. No fresh credential may be issued by a repeated request.
        with transaction(self.path, ROLE) as db:
            row = db.execute("SELECT state FROM devices WHERE route=?", (str(route),)).fetchone()
            check(row is not None and row["state"] == "creating" and self.now() < expires)
            setup = Subscription(route, secrets.token_urlsafe(32))
            self.backend.install(setup)
            check(self.now() < expires)
            db.execute("UPDATE devices SET state='pending' WHERE route=?", (str(route),))
            return setup

    def claim_challenge(self, subject: UUID, route: UUID, version: UUID, expires: int) -> None:
        """Commit a single publication attempt even if the HTTPS reply is lost."""
        valid(subject)
        valid(route)
        valid(version)
        clock(expires)
        with transaction(self.path, ROLE) as db:
            now = self.now()
            claimed = db.execute(
                """UPDATE devices SET challenge=?
                WHERE subject=? AND route=? AND state='pending' AND challenge IS NULL
                AND issued<=? AND ?<? AND ?<=deadline
                AND NOT EXISTS(SELECT 1 FROM devices WHERE challenge=?)""",
                (str(version), str(subject), str(route), now, now, expires, expires, str(version)),
            )
            check(claimed.rowcount == 1)

    def activate(self, subject: UUID, route: UUID) -> None:
        """Called by the owner after its separate single-use contact verification."""
        valid(subject)
        valid(route)
        with transaction(self.path, ROLE) as db:
            now = self.now()
            updated = db.execute(
                """UPDATE devices SET state='active' WHERE subject=? AND route=?
               AND (state='active' OR (state='pending' AND issued<=? AND ?<deadline))""",
                (str(subject), str(route), now, now),
            )
            check(updated.rowcount == 1)

    @contextmanager
    def handoff(self, subject: UUID, route: UUID, *, setup: bool = False) -> Generator[None]:
        with _hold(self.path, subject, route, self.now, setup=setup):
            yield

    @contextmanager
    def admit(self, request: Dispatch) -> Generator[None]:
        with active(self.path, request, self.now):
            yield

    def require(self, subject: UUID, route: UUID, *, setup: bool = False) -> None:
        with self.handoff(subject, route, setup=setup):
            pass

    def revoke(self, subject: UUID, route: UUID) -> None:
        valid(subject)
        valid(route)
        with transaction(self.path, ROLE) as db:
            row = db.execute(
                "SELECT state,subject FROM devices WHERE route=?", (str(route),)
            ).fetchone()
            # An expired allocation may have been swept before the owner retries.
            if row is None:
                return
            check(row["subject"] == str(subject))
            if row["state"] == "closed":
                return
            db.execute("UPDATE devices SET state='closing' WHERE route=?", (str(route),))
        self._finish(route)

    def _finish(self, route: UUID) -> None:
        with transaction(self.path, ROLE) as db:
            if db.execute(
                "SELECT 1 FROM devices WHERE route=? AND state='closing'", (str(route),)
            ).fetchone():
                self.backend.withdraw(route)
                db.execute("UPDATE devices SET state='closed' WHERE route=?", (str(route),))

    def retire(self, subject: UUID) -> None:
        """Fence all devices in one commit before any external work."""
        valid(subject)
        with transaction(self.path, ROLE) as db:
            db.execute(
                "UPDATE devices SET state='closing' WHERE subject=? AND state!='closed'",
                (str(subject),),
            )
            routes = [
                UUID(row[0])
                for row in db.execute(
                    "SELECT route FROM devices WHERE subject=? AND state='closing'",
                    (str(subject),),
                )
            ]
        self._reconcile(routes)

    def _reconcile(self, routes: list[UUID]) -> None:
        outstanding = False
        for route in routes:
            try:
                self._finish(route)
            except Unavailable:
                outstanding = True
        if outstanding:
            raise Unavailable("Provider cleanup remains pending")

    def reconcile_restored(self, current: frozenset[tuple[UUID, UUID, UUID]]) -> None:
        """Fence pending and withdrawn devices on a private, unpublished recovery copy."""
        keep: set[tuple[UUID, UUID, UUID]] = set()
        remove: list[UUID] = []
        with transaction(self.path, ROLE) as db:
            check(db.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok")
            for row in db.execute("SELECT * FROM devices WHERE state!='closed'"):
                route = UUID(row["route"])
                if row["state"] == "active" and row["challenge"] is not None:
                    binding = (UUID(row["subject"]), UUID(row["challenge"]), route)
                    if binding in current:
                        keep.add(binding)
                        continue
                remove.append(route)
            # A current credential absent from this generation needs owner repair.
            check(frozenset(keep) == current)
            db.executemany(
                "UPDATE devices SET state='closing' WHERE route=?",
                ((str(route),) for route in remove),
            )
        self._reconcile(remove)

    def sweep(self) -> int:
        """Reconcile torn allocation and retirement before collecting spent requests."""
        now = self.now()
        clock(now)
        with transaction(self.path, ROLE) as db:
            db.execute(
                """UPDATE devices SET state='closing' WHERE state IN ('creating','pending')
                          AND deadline<=?""",
                (now,),
            )
            routes = [
                UUID(row[0])
                for row in db.execute("SELECT route FROM devices WHERE state='closing'")
            ]
        self._reconcile(routes)
        with transaction(self.path, ROLE) as db:
            db.execute("DELETE FROM devices WHERE state='closed' AND deadline<=?", (now,))
        return len(routes)
