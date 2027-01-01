"""Authenticated changes to issued human accounts, including withdrawal and repair."""

from dataclasses import dataclass
from uuid import UUID, uuid4

from domain_delegation.schema import Message, key, natural

from domain_system import invitations, online
from domain_system.account_changes import Change
from domain_system.account_keys import AccountKeys
from domain_system.account_lifecycle import successor, transition
from domain_system.accounts import Directory, User
from domain_system.contacts import Refused, Scope, profile, recovery_cutoff, require, selected
from domain_system.interface import VERSION

WITH_KEYS = ("rotate", "repair", "reactivate")
LIFECYCLE = ("suspend", "reactivate", "retire")
ACTIONS = (*WITH_KEYS, "suspend", "retire")


@dataclass(frozen=True, slots=True, repr=False)
class Plan:
    actor: User
    user: User
    invitation: invitations.Invitation
    action: str
    request: UUID | None
    keys: AccountKeys | None
    retry: bool = False

    def status(self, *, pending: bool) -> Message:
        return {
            "version": VERSION,
            "subject": self.user.identity,
            "revision": self.invitation.revision,
            "state": self.user.state,
            "status": "pending" if pending else "applied",
        }


def authorize(
    owner: online.Owner,
    directory: Directory,
    active: Directory,
    actor: User,
    target: User,
    item: invitations.Invitation,
    action: str,
    authority: UUID,
    now: int,
) -> None:
    require(item.order.authority == authority and actor.identity != target.identity)
    grant = owner.policy.invitations[authority]
    require(
        now < grant.until
        and target.uid in grant.uids
        and grant.purpose == item.order.purpose
        and actor.identity in active.recipients(grant.administrator)
        and actor.identity in directory.recipients(grant.administrator)
    )
    if action == "credentials":
        require(grant.repair_credentials or grant.manage_lifecycle)
    if action in LIFECYCLE:
        require(grant.manage_lifecycle)
    if action in ("repair", "reactivate"):
        require(grant.repair_credentials)


def inspect(owner: online.Owner, active: Directory, actor: User, message: Message) -> Plan:
    """A delegate needs independent authority even to replay an earlier order."""
    action = message["action"]
    require(message["version"] == VERSION and type(message["version"]) is int)
    if type(action) is not str or action not in ("credentials", *ACTIONS):
        raise Refused
    delegate = action not in ("rotate", "credentials") or (
        action == "credentials" and "subject" in message
    )
    fields = {"action", "version"}
    if delegate:
        fields.update(("subject", "authority"))
    if action != "credentials":
        fields.update(("request", "revision"))
    keys = None
    if action in WITH_KEYS:
        fields.update(("setup_key", "login_key"))
        setup, login = message.get("setup_key"), message.get("login_key")
        if type(setup) is not str or type(login) is not str:
            raise Refused
        keys = AccountKeys(setup, login)
        keys.check_available(owner.reserved_keys)
    require(message.keys() == fields and actor in active.active_users())
    subject = key(message["subject"]) if delegate else UUID(actor.identity)
    with owner.registry.book.write() as (db, now):
        directory = owner.registry.current(db)
        (target,) = (u for u in directory.users if u.identity == str(subject))
        item = invitations.issued(db, history=delegate).get(subject)
        if item is None:
            raise Refused
        require(
            actor in directory.active_users()
            and bool(selected(db, profile(db, UUID(actor.identity))))
        )
        if delegate:
            authorize(
                owner,
                directory,
                active,
                actor,
                target,
                item,
                action,
                key(message["authority"]),
                now,
            )
        if action == "credentials":
            return Plan(actor, target, item, action, None, None)
        request = key(message["request"])
        revision = natural(message["revision"])
        row = db.execute(
            """SELECT c.revision,c.previous_revision,c.subject,a.actor,a.action,a.requested
            FROM human_changes c JOIN account_changes a USING(revision) WHERE c.request=?""",
            (str(request),),
        ).fetchone()
        if row is not None:
            require(
                tuple(row[:5])
                == (item.revision, revision, target.identity, actor.identity, action)
                and row[5] > recovery_cutoff(db)
                and (keys is None or keys == item.order.keys)
            )
            return Plan(actor, target, item, action, request, keys, True)
        require(
            revision == item.revision
            and not db.execute(
                "SELECT 1 FROM invitations WHERE request=?", (str(request),)
            ).fetchone()
        )
        if action in LIFECYCLE:
            successor(directory, target, action)
        else:
            require(target.state == "active")
        return Plan(actor, target, item, action, request, keys)


def commit(owner: online.Owner, plan: Plan) -> Change:
    """Called under both locks after comparing current admission and grant policy."""
    target = plan.user
    if plan.request is None or plan.retry or plan.action not in ACTIONS:
        raise Refused
    require((plan.keys is not None) == (plan.action in WITH_KEYS))
    with owner.registry.book.write() as (db, now):
        before = owner.registry.current(db)
        require(now > recovery_cutoff(db) and target in before.users)
        subject = UUID(target.identity)
        require(invitations.issued(db, history=True)[subject] == plan.invitation)
        require(
            not db.execute(
                "SELECT 1 FROM account_changes WHERE subject IN (?,?) AND completed IS NULL",
                (target.identity, plan.actor.identity),
            ).fetchone()
        )
        if plan.action != "rotate":
            require(now < owner.policy.invitations[plan.invitation.order.authority].until)
        updated, revision = transition(
            db, before, target, plan.action, Scope(subject), plan.actor.identity, now
        )
        new_grant = None
        if plan.keys is not None:
            grant = uuid4()
            plan.keys.store(db, grant, revision)
            new_grant = str(grant)
        previous = str(plan.invitation.grant)
        db.execute(
            "INSERT INTO human_changes VALUES(?,?,?,?,?,?)",
            (
                str(plan.request),
                target.identity,
                plan.invitation.revision,
                previous,
                new_grant,
                revision,
            ),
        )
        return Change(revision, updated, updated, plan.action, previous)
