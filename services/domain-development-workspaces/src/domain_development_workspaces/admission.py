"""Development Workspaces as the grantor of a single, explicitly claimed lease."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from uuid import UUID, uuid5

from domain_approvals import identity, instant
from domain_delegation import Caller, Invocation, Operation, Route, Ticket
from domain_delegation.fulfillment import Grantor, Reviewers
from domain_delegation.ledger import Effect, Ledger, Record
from domain_delegation.ledger import State as Access
from domain_delegation.schema import Message, natural

from .inventory import Inventory
from .scheduler import Permission, Refused, Scheduler, State, TransferPolicy, permission, require


class ClockUnavailable(OSError):
    """The service cannot establish time within the operator's tolerance."""


@dataclass(frozen=True, slots=True)
class ServiceClock:
    """Compare wall time with a trusted reference that advances across VM suspension."""

    wall: Callable[[], int]
    reference: Callable[[], int]
    tolerance: int

    def __post_init__(self) -> None:
        instant(self.tolerance)

    def __call__(self) -> int:
        try:
            wall, reference = self.wall(), self.reference()
            instant(wall)
            instant(reference)
        except (OSError, ValueError, TypeError):
            raise ClockUnavailable from None
        if abs(wall - reference) > self.tolerance:
            raise ClockUnavailable
        return max(wall, reference)


@dataclass(frozen=True, slots=True)
class WorkspacePolicy:
    """Local owner views. Callers and group members must be current domain users."""

    route: Route
    revision: UUID
    team: UUID
    inventory: Inventory
    eligible: Callable[[UUID], bool]
    members: Callable[[], frozenset[UUID]]
    resolve_review: Callable[[Invocation], Reviewers]
    tx: Ledger | None = None
    allow_transfer: TransferPolicy | None = None

    def __post_init__(self) -> None:
        identity(self.revision)
        identity(self.team)
        require(self.inventory.owner == self.route.owner)

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        if caller.route != self.route or not self.eligible(caller.identity):
            return ()
        return tuple(p.offer(self.revision, self.team) for p in self.inventory.profiles)

    def authorize(self, invocation: Invocation) -> bool:
        # Grantor.authorize also matches the complete current offer and binds its inputs.
        return invocation.consumer == invocation.ticket.caller.identity

    def reviewers(self, invocation: Invocation) -> Reviewers:
        """The owner resolves current duties and verified contacts for this offer."""
        require(invocation.offer in self.describe(invocation.ticket.caller))
        return self.resolve_review(invocation)

    def administrator(self, actor: UUID, invocation: Invocation) -> bool:
        return actor in self.members() and actor != invocation.consumer

    def purpose(self, invocation: Invocation) -> str:
        return "lease"

    def provision(self, invocation: Invocation, effect: Effect) -> None:
        raise Refused("Claim a workspace offer through the scheduler")

    def observe(self, reference: UUID) -> Effect | None:
        # Only an authenticated host acknowledgment can make this row active.
        if self.tx is None:
            return None
        row = self.tx.db.execute(
            "SELECT * FROM jobs WHERE lease=? AND state='active' AND deadline>?",
            (str(reference), self.tx.now),
        ).fetchone()
        if row is None:
            return None
        grant = permission(row)
        item = self.tx.lookup(grant.request)
        if item is None or grant != self.permission(item):
            return None
        return Effect(
            reference, item.request.fingerprint, grant.consumer, row["deadline"], "lease"
        )

    def permission(self, item: Record) -> Permission:
        if item.valid_until is None:
            raise Refused("Missing decision deadline")
        inv = item.invocation
        profile = next(p for p in self.inventory.profiles if p.operation == inv.offer.operation)
        seconds = natural(dict(inv.terms)["seconds"])
        # A decision is consumable strictly before valid_until. After claim only
        # the committed assignment deadline limits the term, even on a retry.
        return Permission(
            item.request.identifier,
            inv.consumer,
            uuid5(item.request.identifier, item.request.fingerprint),
            profile.identifier,
            seconds,
            item.valid_until - 1 + seconds,
        )


@dataclass(frozen=True, slots=True)
class Admission(Grantor):
    """The queue, decision journal and access records share the same owner transaction."""

    authority: WorkspacePolicy

    def scheduler(self, window: int) -> Scheduler:
        require(self.authority.route.owner == self.owner)
        return Scheduler(
            self.path,
            self.owner,
            self.clock,
            window,
            self.resolve,
            self.record,
            self.authority.inventory.capacity,
            self.authority.allow_transfer,
        )

    def fulfill(self, ticket: Ticket) -> Message:
        # The unscheduled grantor path must never consume a workspace decision.
        raise Refused("Claim a workspace offer through the scheduler")

    def refresh(self, tx: Ledger, item: Record) -> Record:
        bound = replace(self, authority=replace(self.authority, tx=tx))
        return Grantor.refresh(bound, tx, item)

    def resolve(self, tx: Ledger, request: UUID) -> Permission | None:
        item = tx.lookup(request)
        if item is None:
            return None
        item = self.refresh(tx, item)
        if item.state == Access.APPROVED:
            job = tx.db.execute(
                "SELECT state, lease FROM jobs WHERE request=?", (str(request),)
            ).fetchone()
            if job is not None and (
                job["lease"] or job["state"] not in (State.QUEUED, State.OFFERED)
            ):
                return None
            return self.authority.permission(item)
        if item.state not in (Access.RECONCILE, Access.ACTIVE) or item.effect is None:
            return None
        # A consumed decision can authorize only its original order.
        state = State.PROVISIONING if item.state == Access.RECONCILE else State.ACTIVE
        row = tx.db.execute(
            "SELECT * FROM jobs WHERE request=? AND state=? AND lease=? AND deadline=?",
            (str(request), state, str(item.effect.reference), item.effect.deadline),
        ).fetchone()
        grant = self.authority.permission(item)
        return grant if row is not None and permission(row) == grant else None

    def record(self, tx: Ledger, grant: Permission, state: State) -> None:
        item = tx.lookup(grant.request)
        if item is None:
            raise Refused("Missing workspace decision")
        if state == State.PROVISIONING:
            reserved = self.reserve(tx, item)
            effect = reserved.effect
            if effect is None or effect.deadline != tx.now + grant.seconds:
                raise Refused("Inconsistent lease")
            changed = tx.db.execute(
                "UPDATE jobs SET lease=? WHERE request=? AND state='offered' AND lease IS NULL",
                (str(effect.reference), str(grant.request)),
            )
            require(changed.rowcount == 1)
        elif state == State.ACTIVE:
            require(item.state == Access.RECONCILE)
            tx.transition(item, Access.ACTIVE)
        elif item.state in (Access.APPROVED, Access.ACTIVE, Access.RECONCILE):
            end = {State.CANCELLED: Access.CANCELLED, State.EXPIRED: Access.EXPIRED}
            tx.transition(item, end.get(state, Access.REVOKED))
