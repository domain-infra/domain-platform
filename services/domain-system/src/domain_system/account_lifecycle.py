"""Shared identity transitions for issued humans and hosted threads."""

import sqlite3
from dataclasses import replace

from domain_system.account_registry import save
from domain_system.accounts import Directory, Group, User
from domain_system.contacts import Scope, require, retire_passkeys


def without(group: Group, subject: str) -> Group:
    """Removing a member also invalidates outstanding proposals for this group."""
    if subject not in group.members:
        return group
    grant = group.administration
    if grant is not None:
        grant = replace(grant, revision=grant.revision + 1)
    return replace(
        group, members=tuple(m for m in group.members if m != subject), administration=grant
    )


def successor(before: Directory, user: User, action: str) -> Directory:
    if action == "rotate":
        require(user.state == "active")
        return before
    subject = user.identity
    # Hand off direct administrative duties explicitly before changing lifecycle.
    require(
        all(
            p.responsible != subject and p.deployer != subject
            for p in before.publishers
            if p.state == "active"
        )
    )
    require(
        all(
            not g.administration or g.administration.administrator != subject
            for g in before.groups
        )
    )
    if action == "suspend":
        require(user.state == "active")
        revised = replace(user, state="suspended")
    else:
        require(user.state == "suspended" and action in ("repair", "reactivate", "retire"))
        revised = replace(user, state="retired" if action == "retire" else "active")
    after = replace(
        before,
        users=tuple(revised if u == user else u for u in before.users),
        groups=tuple(without(g, subject) for g in before.groups),
    )
    after.check_successor(before)
    return after


def transition(
    db: sqlite3.Connection,
    before: Directory,
    user: User,
    action: str,
    scope: Scope,
    actor: str,
    now: int,
) -> tuple[User, int]:
    """The directory, proof eligibility and Linux publication job change together."""
    # An active human can repair lost credentials without changing membership.
    if action == "repair" and scope.agent is None:
        require(user.state == "active")
        after = before
    else:
        after = successor(before, user, action)
    (updated,) = (u for u in after.users if u.identity == user.identity)
    save(db, before, after, draining=user.identity)
    revision: int = db.execute("SELECT revision FROM directory WHERE slot=1").fetchone()[0]
    if scope.agent is None:
        db.execute("DELETE FROM browser_setup WHERE subject=?", (user.identity,))
        if action in ("repair", "suspend"):
            retire_passkeys(db, user.identity, now)
        if action in ("repair", "reactivate"):
            # This transition already requires an independent delegate and fresh SSH keys.
            db.execute("DELETE FROM passkey_repair WHERE subject=?", (user.identity,))
    if user.state == "active":
        db.execute("DELETE FROM challenges WHERE subject=?", (user.identity,))
        if action in ("suspend", "repair"):
            db.execute("DELETE FROM routes WHERE subject=?", (user.identity,))
        if action == "suspend":
            require(
                db.execute("DELETE FROM profiles WHERE subject=?", (user.identity,)).rowcount == 1
            )
    elif updated.state == "active":
        db.execute("INSERT INTO profiles VALUES(?,?,?,?)", scope.columns())
    db.execute(
        "INSERT INTO account_changes VALUES(?,?,?,?,?,?,NULL,?,?,NULL,NULL,NULL)",
        (revision, user.identity, user.uid, user.name, user.name, now, actor, action),
    )
    return updated, revision
