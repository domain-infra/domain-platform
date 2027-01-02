"""One revision chain per hosted identity, bound to the current hosting authority."""

import sqlite3
from dataclasses import dataclass, replace
from uuid import UUID

from domain_delegation.schema import Message, key

from domain_system.account_changes import Change
from domain_system.account_keys import AccountKeys, keys_for
from domain_system.account_lifecycle import successor, transition
from domain_system.accounts import Directory, User
from domain_system.contacts import Assignment, Refused, Scope, check_scope, require, selected
from domain_system.thread_accounts import ThreadAccounts

ACTIONS = ("rotate", "suspend", "repair", "retire")


@dataclass(frozen=True, slots=True, repr=False)
class Request:
    request: UUID
    previous: UUID
    generation: UUID
    thread: UUID
    binding: UUID
    keys: AccountKeys | None
    action: str

    def __post_init__(self) -> None:
        require(self.action in ACTIONS)
        require((self.keys is not None) == (self.action in ("rotate", "repair")))

    @classmethod
    def parse(cls, request: Message) -> "Request":
        fields = {"version", "action", "request", "previous", "generation", "thread", "binding"}
        action = request["action"]
        if type(action) is not str:
            raise Refused
        keys = None
        if action in ("rotate", "repair"):
            fields.update(("setup_key", "login_key"))
            setup, login = request["setup_key"], request["login_key"]
            if type(setup) is not str or type(login) is not str:
                raise Refused
            keys = AccountKeys(setup, login)
        require(request.keys() == fields)
        return cls(
            key(request["request"]),
            key(request["previous"]),
            key(request["generation"]),
            key(request["thread"]),
            key(request["binding"]),
            keys,
            action,
        )


@dataclass(frozen=True, slots=True)
class Plan:
    directory: Directory
    user: User
    scope: Scope
    order: Request
    revision: int | None
    pending: Change | None

    @property
    def retry(self) -> bool:
        return self.revision is not None

    def recheck_admission(self, before: Directory, current: Directory) -> "Plan":
        if current == before:
            return self
        # Only the rotating account may regain admission between checks.
        # Require the transaction to confirm completion of this exact job.
        require(self.order.action == "rotate" and self.retry and self.pending is not None)
        require(self.user in current.active_users() and self.user not in before.active_users())
        peers = {u.identity for u in current.active_users() if u != self.user}
        require(current.restrict(peers) == before)
        return replace(self, pending=None)

    def matches(self, checked: "Plan | None") -> bool:
        if self == checked:
            return True
        # A worker may finish this same revision while the caller drops the lock.
        if self.revision is None or self.pending is not None:
            return False
        job = Change(self.revision, self.user, self.user, self.order.action)
        return checked == replace(self, pending=job)


def authorize(db: sqlite3.Connection, now: int, accounts: ThreadAccounts, order: Request) -> Plan:
    require(order.request != order.previous)
    directory = accounts.registry.current(db)
    grant = accounts.grant(directory)
    require(now < grant.until)
    if order.action != "rotate":
        require(grant.manage_lifecycle)
    if order.keys is not None:
        require(grant.rotate_keys)
        order.keys.check_available(accounts.reserved_keys)
    (publisher,) = (p for p in directory.publishers if p.identity == str(grant.app))
    require(publisher.state == "active" and publisher.generation == order.generation)
    row = db.execute(
        """SELECT a.subject,r.request,r.deadline FROM assigned a
        JOIN thread_requests r ON a.binding=r.binding
        WHERE a.app=? AND a.binding=? AND a.thread=?""",
        (publisher.identity, str(order.binding), str(order.thread)),
    ).fetchone()
    if row is None or row[2] is not None:
        raise Refused
    (user,) = (u for u in directory.users if u.identity == row[0])
    require(user.uid in grant.uids)
    scope = Scope(UUID(user.identity), Assignment(grant.app, order.thread, order.binding))
    if user.state == "active":
        check_scope(db, scope)
        if order.action == "rotate":
            require(bool(selected(db, scope)))
    binding = str(order.binding)
    latest = db.execute(
        """SELECT r.request,r.previous,r.generation,r.revision,a.completed,a.action
        FROM thread_changes r JOIN account_changes a ON a.revision=r.revision
        WHERE r.binding=? AND a.subject=? AND a.actor=? ORDER BY r.revision DESC LIMIT 1""",
        (binding, user.identity, publisher.identity),
    ).fetchone()
    if latest is not None and latest[0] == str(order.request):
        require(
            latest[1] == str(order.previous)
            and latest[2] == str(order.generation)
            and latest[5] == order.action
        )
        if order.keys is not None:
            require(keys_for(db, order.binding) == order.keys)
        job = Change(latest[3], user, user, order.action) if latest[4] is None else None
        return Plan(directory, user, scope, order, latest[3], job)

    require(str(order.previous) == (row[1] if latest is None else latest[0]))
    require(
        not db.execute(
            "SELECT 1 FROM account_changes WHERE subject=? AND completed IS NULL", (user.identity,)
        ).fetchone()
    )
    require(
        not db.execute(
            "SELECT 1 FROM thread_requests WHERE request=?", (str(order.request),)
        ).fetchone()
    )
    require(
        not db.execute(
            "SELECT 1 FROM thread_changes WHERE request=?", (str(order.request),)
        ).fetchone()
    )
    successor(directory, user, order.action)
    return Plan(directory, user, scope, order, None, None)


def prepare(accounts: ThreadAccounts, order: Request) -> Plan:
    with accounts.registry.book.write() as (db, now):
        return authorize(db, now, accounts, order)


def retirement_status(accounts: ThreadAccounts, order: Request) -> str:
    """Observe a single authorized operation without scheduling or committing work."""
    require(order.action == "retire")
    plan = prepare(accounts, order)
    if not plan.retry:
        return "unknown"
    require(plan.user.state == "retired")
    return "applied" if plan.pending is None else "pending"


def commit(
    accounts: ThreadAccounts, order: Request, active: Directory, *, checked: Plan | None = None
) -> Change | None:
    """Commit one approved transition, key history, contact eligibility and Linux job."""
    with accounts.registry.book.write() as (db, now):
        plan = authorize(db, now, accounts, order)
        if checked is not None or order.action != "rotate":
            require(plan.matches(checked))
        user = plan.user
        if order.action == "rotate" and plan.pending is None:
            require(user in active.active_users())
        if plan.retry:
            return plan.pending

        agent = plan.scope.agent
        if agent is None:
            raise Refused
        updated, revision = transition(
            db, plan.directory, user, order.action, plan.scope, str(agent.app), now
        )
        if order.keys is not None:
            order.keys.store(db, order.binding, revision)
        db.execute(
            "INSERT INTO thread_changes VALUES(?,?,?,?,?)",
            (
                str(order.request),
                str(order.previous),
                str(order.binding),
                str(order.generation),
                revision,
            ),
        )
        return Change(revision, updated, updated, order.action)
