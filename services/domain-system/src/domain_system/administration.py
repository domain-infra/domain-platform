"""Independent first-human designation and transactional administrator coverage."""

import hashlib
import json
import os
import sqlite3
import stat
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from domain_config.ssh import public_key

from domain_system import claims, contact_ssh
from domain_system.accounts import Directory, canonical, unique_fields
from domain_system.contacts import require


@dataclass(frozen=True, slots=True)
class Designation:
    subject: UUID
    group: UUID
    setup_key: str = field(repr=False)

    @property
    def binding(self) -> tuple[str, str, bytes]:
        return (
            str(self.subject),
            str(self.group),
            hashlib.sha256(self.setup_key.encode("ascii")).digest(),
        )

    def install(self, db: sqlite3.Connection) -> None:
        """Only inside first allocation, in the directory creation transaction."""
        require(not db.execute("SELECT 1 FROM designation").fetchone())
        require(
            db.execute(
                "SELECT 1 FROM profiles WHERE subject=? AND app IS NULL", (str(self.subject),)
            ).fetchone()
            is not None
        )
        require(
            not db.execute("SELECT 1 FROM routes UNION ALL SELECT 1 FROM challenges").fetchone()
        )
        db.execute("INSERT INTO designation VALUES(1,?,?,?,NULL)", self.binding)

    def closed(self, db: sqlite3.Connection) -> bool:
        row = db.execute(
            "SELECT subject,team,key_digest,closed FROM designation WHERE slot=1"
        ).fetchone()
        if row is None or tuple(row[:3]) != self.binding:
            raise ValueError("First administrator binding mismatch")
        return row[3] is not None

    def commission(self, db: sqlite3.Connection, active: Directory, uid: int, now: int) -> None:
        """The account service checks the effective Linux login and holds its publication lock."""
        who = str(self.subject)
        require(any(u.uid == uid and u.identity == who for u in active.active_users()))
        require(who in active.recipients(str(self.group)))
        require(who in eligible(db, active, str(self.group)))
        if not self.closed(db):
            db.execute("DELETE FROM challenges WHERE subject=?", (who,))
            db.execute("DELETE FROM browser_setup WHERE subject=?", (who,))
            changed = db.execute(
                "UPDATE designation SET closed=? WHERE slot=1 AND closed IS NULL", (now,)
            )
            require(changed.rowcount == 1)


def reserved(config: Path, seed: Directory, plan: contact_ssh.Plan) -> frozenset[str]:
    """Keep setup, direct login and claim keys distinct across all identities."""
    public = [item.public for item in plan.values()]
    offers = claims.declarations(config / "claims.json", seed)
    public.extend(o.key for o in offers.values())
    for user in seed.active_users():
        if user.name in offers:
            continue
        path = config / "authorized" / user.identity
        info = path.lstat()
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
            and not info.st_mode & 0o022
        )
        lines = path.read_text("ascii").splitlines()
        require(bool(lines))
        for line in lines:
            fields = line.split()
            require(len(fields) >= 2)
            key = " ".join(fields[:2])
            public_key(key)
            public.append(key)
    require(len(set(public)) == len(public))
    return frozenset(public)


def enrollment(
    config: Path, seed: Directory, plan: contact_ssh.Plan
) -> tuple[Designation, frozenset[str]]:
    """Use the same custody and key separation checks at boot and before cold installation."""
    contact_ssh.assignments(plan, seed)
    keys = reserved(config, seed, plan)
    humans = {who for who, entry in plan.items() if entry.scope.agent is None}
    primary = read(config, seed, humans, keys)
    return primary, keys | {primary.setup_key}


def read(config: Path, seed: Directory, human: set[UUID], reserved: frozenset[str]) -> Designation:
    path = config / "bootstrap.json"
    info = path.lstat()
    require(
        info.st_mode == stat.S_IFREG | 0o600 and info.st_nlink == 1 and info.st_uid == os.geteuid()
    )
    data: dict[str, object] = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == {"subject", "group", "setup_key"})
    who, group, public = data["subject"], data["group"], data["setup_key"]
    if type(who) is not str or type(group) is not str or type(public) is not str:
        raise ValueError
    subject = UUID(canonical(who))
    team = UUID(canonical(group))
    require(subject.int != 0 and team.int != 0 and subject in human)
    public_key(public)
    require(public not in reserved and seed.recipients(group) == (who,))
    require(
        any(
            g.identity == group
            and g.members == (who,)
            and g.administration is not None
            and g.administration.administrator == who
            for g in seed.groups
        )
    )
    return Designation(subject, team, public)


def eligible(db: sqlite3.Connection, active: Directory, team: str) -> set[str]:
    """Exclude agents and incomplete account changes even if a previous proof remains."""
    verified = {
        row[0]
        for row in db.execute("""
        SELECT p.subject FROM profiles p JOIN eligible_profiles e ON e.subject=p.subject
        WHERE p.app IS NULL
        AND NOT EXISTS(SELECT 1 FROM account_changes a WHERE a.subject=p.subject AND a.completed IS NULL)
    """)
    }
    return verified.intersection(active.recipients(team))


def coverage(
    db: sqlite3.Connection, first: Designation, requested: Directory, effective: Directory
) -> dict[str, object]:
    """Report local gaps under owner custody, even if every external service is down."""
    pending = {
        row[0] for row in db.execute("SELECT subject FROM account_changes WHERE completed IS NULL")
    }
    current = effective.restrict({user.identity for user in effective.active_users()} - pending)
    administrators = eligible(db, current, str(first.group))
    groups = [g for g in requested.groups if g.state == "active"]
    publishers = [p for p in requested.publishers if p.state == "active"]
    return {
        "version": 1,
        "commissioned": first.closed(db),
        "verified_human_administrators": len(administrators),
        "uncovered_reviews": sorted(
            duty.target
            for duty, subjects in requested.review_assignments().items()
            if not any(current.recipients(subject) for subject in subjects)
        ),
        "uncovered_group_administration": sorted(
            g.identity
            for g in groups
            if g.administration and not current.recipients(g.administration.administrator)
        ),
        "uncovered_publishers": sorted(
            p.identity
            for p in publishers
            if not current.recipients(p.responsible)
            or (p.deployer is not None and not current.recipients(p.deployer))
        ),
        "pending_device_withdrawals": db.execute("SELECT count(*) FROM withdrawals").fetchone()[0],
    }


def preserve(
    db: sqlite3.Connection, before: Directory, after: Directory, *, unavailable: str | None = None
) -> None:
    """Guard authority loss in the same transaction as the proposed directory change."""
    row = db.execute("SELECT team,closed FROM designation WHERE slot=1").fetchone()
    if row is None:
        # Bare directory stores have no System authority. A running System always
        # checks its independent designation against the stored binding.
        return
    team = row[0]
    require(row[1] is not None)
    original = set(before.recipients(team))
    if original.difference(after.recipients(team)) or unavailable in original:
        remaining = eligible(db, after, team)
        if unavailable is not None:
            remaining.discard(unavailable)
        require(bool(remaining))
