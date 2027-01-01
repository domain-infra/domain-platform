"""Private contact registrations. Only the System owner accesses the database."""

import hashlib
import hmac
import secrets
import sqlite3
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from domain_notifications.enrollment import SETUP_SECONDS
from domain_notifications.event import Channel, clock, valid
from domain_records.state import transaction

from domain_system.accounts import Directory, read_directory

if TYPE_CHECKING:
    from domain_system.administration import Designation

ROLE = 0x43544B33
TTL = SETUP_SECONDS
SCHEMA = (
    """CREATE TABLE designation(
        slot INTEGER PRIMARY KEY CHECK(slot=1), subject TEXT NOT NULL, team TEXT NOT NULL,
        key_digest BLOB NOT NULL CHECK(length(key_digest)=32),closed INTEGER CHECK(closed>0)
    ) STRICT""",
    """CREATE TABLE directory(
        slot INTEGER PRIMARY KEY CHECK(slot=1), revision INTEGER NOT NULL CHECK(revision>0),
        bootstrap BLOB NOT NULL,snapshot BLOB NOT NULL
    ) STRICT""",
    """CREATE TABLE publisher_changes(
        request TEXT PRIMARY KEY, actor TEXT NOT NULL, publisher TEXT NOT NULL,
        operation TEXT NOT NULL, proposal BLOB NOT NULL, revision INTEGER NOT NULL,
        job INTEGER UNIQUE NOT NULL, requested INTEGER NOT NULL, completed INTEGER,
        UNIQUE(publisher,revision)
    ) STRICT""",
    "CREATE UNIQUE INDEX pending_publisher ON publisher_changes(publisher) WHERE completed IS NULL",
    """CREATE TABLE account_changes(
        revision INTEGER PRIMARY KEY, subject TEXT NOT NULL, uid INTEGER NOT NULL,
        previous TEXT NOT NULL, login TEXT NOT NULL, requested INTEGER NOT NULL,
        completed INTEGER, actor TEXT NOT NULL, action TEXT NOT NULL, group_id TEXT,
        grant_id TEXT, grant_revision INTEGER,
        CHECK((action='rename' AND previous<>login AND actor=subject AND group_id IS NULL
          AND grant_id IS NULL AND grant_revision IS NULL) OR
          (action IN ('rotate','suspend','repair','reactivate','retire') AND previous=login AND (action='rotate' OR actor<>subject) AND group_id IS NULL
          AND grant_id IS NULL AND grant_revision IS NULL) OR
          (action IN ('add','remove') AND previous=login AND actor<>subject
          AND group_id IS NOT NULL AND grant_id IS NOT NULL AND grant_revision IS NOT NULL))
    ) STRICT""",
    "CREATE UNIQUE INDEX pending_account ON account_changes(subject) WHERE completed IS NULL",
    """CREATE TABLE invitations(
        request TEXT PRIMARY KEY, actor TEXT NOT NULL, authority TEXT NOT NULL,
        subject TEXT UNIQUE NOT NULL, login TEXT NOT NULL, purpose TEXT NOT NULL,
        grant_id TEXT UNIQUE NOT NULL, issued INTEGER NOT NULL
    ) STRICT""",
    """CREATE TABLE human_changes(
        request TEXT PRIMARY KEY, subject TEXT NOT NULL REFERENCES invitations(subject),
        previous_revision INTEGER NOT NULL, previous_grant TEXT NOT NULL,
        grant_id TEXT UNIQUE, revision INTEGER UNIQUE NOT NULL REFERENCES account_changes(revision),
        UNIQUE(subject,previous_revision)
    ) STRICT""",
    "CREATE INDEX current_human_change ON human_changes(subject,revision)",
    """CREATE TABLE account_keys(
        enrollment TEXT NOT NULL, purpose TEXT NOT NULL CHECK(purpose IN ('setup','login')),
        public TEXT UNIQUE NOT NULL, revision INTEGER NOT NULL,
        PRIMARY KEY(enrollment,revision,purpose)
    ) STRICT""",
    """CREATE TABLE thread_changes(
        request TEXT PRIMARY KEY, previous TEXT NOT NULL UNIQUE, binding TEXT NOT NULL,
        generation TEXT NOT NULL, revision INTEGER UNIQUE NOT NULL REFERENCES account_changes(revision)
    ) STRICT""",
    "CREATE INDEX change_binding ON thread_changes(binding,revision)",
    """CREATE TABLE thread_requests(
        request TEXT PRIMARY KEY, binding TEXT UNIQUE NOT NULL, parent TEXT, deadline INTEGER
    ) STRICT""",
    "CREATE INDEX pending_setup ON thread_requests(deadline) WHERE deadline IS NOT NULL",
    "CREATE TABLE watermark(slot INTEGER PRIMARY KEY CHECK(slot=1), observed INTEGER NOT NULL) STRICT",
    "CREATE TABLE recovery(slot INTEGER PRIMARY KEY CHECK(slot=1), through INTEGER NOT NULL CHECK(through>=0)) STRICT",
    "INSERT INTO recovery VALUES(1,0)",
    """CREATE TABLE profiles(
        subject TEXT PRIMARY KEY, app TEXT, thread TEXT, binding TEXT UNIQUE,
        UNIQUE(app,thread),
        CHECK((app IS NULL AND thread IS NULL AND binding IS NULL) OR
              (app IS NOT NULL AND binding IS NOT NULL))
    ) STRICT""",
    """CREATE TABLE assigned(
        binding TEXT PRIMARY KEY, subject TEXT NOT NULL, app TEXT NOT NULL, thread TEXT NOT NULL,
        UNIQUE(app,thread)
    ) STRICT""",
    """CREATE TABLE reissued(
        binding TEXT PRIMARY KEY, subject TEXT NOT NULL UNIQUE, successor TEXT NOT NULL UNIQUE
    ) STRICT""",
    "CREATE TABLE known_users(subject TEXT PRIMARY KEY) STRICT",
    """CREATE TABLE acknowledgments(
        app TEXT NOT NULL, thread TEXT NOT NULL, turn TEXT NOT NULL, version TEXT NOT NULL UNIQUE,
        PRIMARY KEY(app,thread,turn)
    ) STRICT""",
    """CREATE TABLE routes(
        subject TEXT NOT NULL, channel TEXT NOT NULL CHECK(channel IN ('ntfy','wake')),
        version TEXT PRIMARY KEY, destination TEXT UNIQUE NOT NULL, priority INTEGER NOT NULL
    ) STRICT""",
    "CREATE INDEX ordered_routes ON routes(subject,priority)",
    """CREATE TABLE passkeys(
        handle BLOB PRIMARY KEY CHECK(length(handle)=32), subject TEXT NOT NULL,
        public BLOB, verified INTEGER NOT NULL, withdrawn INTEGER,
        CHECK((withdrawn IS NULL AND public IS NOT NULL AND length(public) BETWEEN 20 AND 4096)
            OR (withdrawn IS NOT NULL AND public IS NULL AND withdrawn>=verified))
    ) STRICT""",
    "CREATE INDEX live_passkeys ON passkeys(subject) WHERE withdrawn IS NULL",
    """CREATE TABLE browser_setup(
        subject TEXT PRIMARY KEY, pairing BLOB UNIQUE NOT NULL CHECK(length(pairing)=32),
        generation TEXT NOT NULL CHECK(length(generation)=64),
        session BLOB UNIQUE NOT NULL CHECK(length(session)=32),
        expires INTEGER NOT NULL, repaired INTEGER NOT NULL CHECK(repaired IN (0,1))
    ) STRICT""",
    "CREATE TABLE passkey_repair(subject TEXT PRIMARY KEY) STRICT",
    """CREATE VIEW eligible_profiles AS
        SELECT p.subject FROM profiles p
        WHERE EXISTS(SELECT 1 FROM routes r WHERE r.subject=p.subject
            AND r.channel=CASE WHEN p.app IS NULL THEN 'ntfy' ELSE 'wake' END)
        AND (p.app IS NOT NULL OR EXISTS(SELECT 1 FROM passkeys k
            WHERE k.subject=p.subject AND k.withdrawn IS NULL))""",
    """CREATE TABLE challenges(
        subject TEXT NOT NULL, channel TEXT NOT NULL CHECK(channel IN ('ntfy','wake')),
        version TEXT PRIMARY KEY, destination TEXT UNIQUE NOT NULL, digest BLOB,
        expires INTEGER NOT NULL, replaces TEXT UNIQUE
    ) STRICT""",
    "CREATE INDEX pending_by_expiry ON challenges(expires)",
    """CREATE TABLE withdrawals(
        destination TEXT PRIMARY KEY, subject TEXT NOT NULL
    ) STRICT""",
    """CREATE TRIGGER remove_verified AFTER DELETE ON routes WHEN OLD.channel='ntfy'
        BEGIN INSERT INTO withdrawals VALUES(OLD.destination, OLD.subject); END""",
    """CREATE TRIGGER remove_pending AFTER DELETE ON challenges WHEN OLD.channel='ntfy'
        BEGIN INSERT INTO withdrawals VALUES(OLD.destination, OLD.subject); END""",
)


class Refused(ValueError):
    """Return one fixed classification to untrusted clients."""


def require(ok: bool) -> None:
    if not ok:
        raise Refused


@dataclass(frozen=True, slots=True, repr=False)
class Assignment:
    app: UUID
    thread: UUID | None
    binding: UUID

    def __post_init__(self) -> None:
        valid(self.app)
        valid(self.binding)
        if self.thread is not None:
            valid(self.thread)


@dataclass(frozen=True, slots=True)
class Scope:
    """Construct only from an authenticated recipient or hosting app and its current assignment."""

    subject: UUID
    agent: Assignment | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        valid(self.subject)
        require(self.agent is None or type(self.agent) is Assignment)

    def columns(self) -> tuple[str, str | None, str | None, str | None]:
        if self.agent is None:
            return str(self.subject), None, None, None
        return (
            str(self.subject),
            str(self.agent.app),
            str(self.agent.thread) if self.agent.thread else None,
            str(self.agent.binding),
        )


@dataclass(frozen=True, slots=True)
class Route:
    scope: Scope
    channel: Channel
    version: UUID
    destination: UUID = field(repr=False)

    def __post_init__(self) -> None:
        valid(self.version)
        valid(self.destination)
        require(type(self.channel) is Channel)
        if self.scope.agent:
            require(self.scope.agent.thread is not None)
            require(self.channel == Channel.WAKE and self.destination == self.scope.agent.binding)
        else:
            require(self.channel == Channel.NTFY)


@dataclass(frozen=True, slots=True, repr=False)
class Challenge:
    """Deliver privately to exactly this endpoint. Never return the answer to the initiator."""

    route: Route
    answer: bytes
    expires: int


def initialize(path: Path) -> None:
    with transaction(path, ROLE, create=True) as db:
        for sql in SCHEMA:
            db.execute(sql)


def owner_directory(db: sqlite3.Connection, seed: Directory | None = None) -> Directory:
    row = db.execute("SELECT bootstrap,snapshot FROM directory WHERE slot=1").fetchone()
    require(row is not None)
    directory = read_directory(row[1])
    if seed is not None:
        require(row[0] == hashlib.sha256(seed.encode()).digest())
        directory.check_successor(seed)
    return directory


class AssignmentMismatch(Refused):
    """An enrolled identity does not match the durable account registry."""


def check_enrollments(db: sqlite3.Connection, enrolled: tuple[Scope, ...]) -> None:
    """Match every seed identity to its assignment, keeping any claimed thread."""
    for scope in enrolled:
        try:
            check_scope(db, resolved(db, scope))
        except Refused as exc:
            raise AssignmentMismatch from exc


def snapshot_directory(
    path: Path,
    seed: Directory,
    *,
    enrolled: tuple[Scope, ...] = (),
    designation: "Designation | None" = None,
) -> Directory:
    """Inspect only a drained, already validated store. Never mutate a signed snapshot."""
    try:
        db = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            require(db.execute("PRAGMA application_id").fetchone()[0] == ROLE)
            require(db.execute("PRAGMA user_version").fetchone()[0] == 1)
            require(db.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok")
            directory = owner_directory(db, seed)
            check_enrollments(db, enrolled)
            if designation is not None:
                try:
                    require(designation.closed(db))
                except ValueError as exc:
                    raise AssignmentMismatch from exc
            require(
                {u.identity for u in directory.users}
                == {r[0] for r in db.execute("SELECT subject FROM known_users")}
            )
            require(
                {u.identity for u in directory.active_users()}
                == {r[0] for r in db.execute("SELECT subject FROM profiles")}
            )
            return directory
        finally:
            db.close()
    except sqlite3.Error:
        raise Refused from None


def recovery_cutoff(db: sqlite3.Connection) -> int:
    row = db.execute("SELECT through FROM recovery WHERE slot=1").fetchone()
    if row is None or row[0] < 0:
        raise Refused
    return int(row[0])


def require_current_notice(db: sqlite3.Connection, created: int) -> None:
    """Never forward a pending approval from the old System to a recovered route."""
    clock(created)
    require(created > recovery_cutoff(db))


def scopes(
    directory: Directory, assignments: Mapping[UUID, Assignment | None]
) -> tuple[Scope, ...]:
    """One trusted assignment per dedicated agent. No independent membership directory."""
    active = {UUID(user.identity) for user in directory.active_users()}
    require(set(assignments) == active)
    agents = [item for item in assignments.values() if item is not None]
    require(len({item.binding for item in agents}) == len(agents))
    claimed = [(item.app, item.thread) for item in agents if item.thread]
    require(len(set(claimed)) == len(claimed))
    return tuple(Scope(subject, assignments[subject]) for subject in sorted(active))


def resolved(db: sqlite3.Connection, requested: Scope) -> Scope:
    """A host's unassigned slot keeps the thread claimed under this exact enrollment."""
    grant = requested.agent
    if grant is None or grant.thread is not None:
        return requested
    row = db.execute(
        "SELECT thread FROM profiles WHERE subject=? AND app=? AND binding=?",
        (str(requested.subject), str(grant.app), str(grant.binding)),
    ).fetchone()
    if row is None or row[0] is None:
        return requested
    return Scope(requested.subject, replace(grant, thread=UUID(row[0])))


def profile(db: sqlite3.Connection, subject: UUID) -> Scope:
    row = db.execute(
        "SELECT app,thread,binding FROM profiles WHERE subject=?", (str(subject),)
    ).fetchone()
    require(row is not None)
    if row[0] is None:
        return Scope(subject)
    return Scope(subject, Assignment(UUID(row[0]), UUID(row[1]) if row[1] else None, UUID(row[2])))


def verified_agent(db: sqlite3.Connection, subject: UUID, login: str) -> bool:
    """Classify a current reviewer only after verifying a settled, reachable profile."""
    require(
        not db.execute(
            "SELECT 1 FROM account_changes WHERE completed IS NULL AND (subject=? OR previous=?)",
            (str(subject), login),
        ).fetchone()
    )
    scope = profile(db, subject)
    require(bool(selected(db, scope)))
    require(scope.agent is None or scope.agent.thread is not None)
    return scope.agent is not None


def check_scope(db: sqlite3.Connection, scope: Scope) -> None:
    row = db.execute(
        "SELECT subject,app,thread,binding FROM profiles WHERE subject=?", (str(scope.subject),)
    ).fetchone()
    require(row is not None and tuple(row) == scope.columns())


def selected(db: sqlite3.Connection, scope: Scope) -> tuple[Route, ...]:
    """Only fully enrolled identities may exercise authority or receive notices."""
    routes = registered(db, scope)
    if not db.execute(
        "SELECT 1 FROM eligible_profiles WHERE subject=?", (str(scope.subject),)
    ).fetchone():
        return ()
    return routes


def registered(db: sqlite3.Connection, scope: Scope) -> tuple[Route, ...]:
    """Device management remains available while enrollment is incomplete."""
    check_scope(db, scope)
    return tuple(
        Route(scope, Channel(channel), UUID(version), UUID(destination))
        for channel, version, destination in db.execute(
            "SELECT channel,version,destination FROM routes WHERE subject=? ORDER BY priority,channel",
            (str(scope.subject),),
        )
    )


def retire_passkeys(
    db: sqlite3.Connection, subject: str, now: int, *, emergency: bool = False
) -> None:
    """Cancel unfinished setup and keep only non-reusable identifiers after loss."""
    db.execute("DELETE FROM browser_setup WHERE subject=?", (subject,))
    db.execute(
        "UPDATE passkeys SET public=NULL,withdrawn=? WHERE subject=? AND withdrawn IS NULL",
        (now, subject),
    )
    if emergency:
        db.execute("INSERT OR IGNORE INTO passkey_repair VALUES(?)", (subject,))


def record_turn(db: sqlite3.Connection, scope: Scope, version: UUID, turn: UUID | None) -> bool:
    """A refused receipt still consumes the challenge in the same transaction."""
    if scope.agent is None:
        return turn is None
    if type(turn) is not UUID or turn.int == 0:
        return False
    inserted = db.execute(
        "INSERT INTO acknowledgments VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
        (str(scope.agent.app), str(scope.agent.thread), str(turn), str(version)),
    )
    return inserted.rowcount == 1


def reissue(db: sqlite3.Connection, directory: Directory, scope: Scope, previous: UUID) -> Scope:
    """Apply a drained owner plan exactly once. The old binding determines the thread."""
    valid(previous)
    agent = scope.agent
    if agent is None or agent.thread is not None or agent.binding == previous:
        raise Refused
    old = str(previous)
    binding = str(agent.binding)
    subject = str(scope.subject)
    app = str(agent.app)
    spent = db.execute("SELECT successor FROM reissued WHERE binding=?", (old,)).fetchone()
    if spent is not None:
        require(spent[0] == binding)
        saved = db.execute(
            "SELECT thread FROM assigned WHERE binding=? AND subject=? AND app=?",
            (binding, subject, app),
        ).fetchone()
        require(saved is not None)
        return Scope(scope.subject, replace(agent, thread=UUID(saved[0])))
    prior = db.execute(
        "SELECT subject,thread FROM assigned WHERE binding=? AND app=?", (old, app)
    ).fetchone()
    require(prior is not None)
    require(not db.execute("SELECT 1 FROM known_users WHERE subject=?", (subject,)).fetchone())
    require(not db.execute("SELECT 1 FROM assigned WHERE binding=?", (binding,)).fetchone())
    require(not db.execute("SELECT 1 FROM reissued WHERE binding=?", (binding,)).fetchone())
    require(
        all(
            subject not in g.members
            and (not g.administration or g.administration.administrator != subject)
            for g in directory.groups
        )
    )
    require(all(u.identity != subject or not u.linger for u in directory.users))
    require(any(u.identity == prior[0] and u.state == "retired" for u in directory.users))
    db.execute("INSERT INTO reissued VALUES(?,?,?)", (old, prior[0], binding))
    db.execute("UPDATE assigned SET binding=?,subject=? WHERE binding=?", (binding, subject, old))
    return Scope(scope.subject, replace(agent, thread=UUID(prior[1])))


@dataclass(frozen=True, slots=True)
class Contacts:
    path: Path
    now: Callable[[], int]

    @contextmanager
    def write(self) -> Generator[tuple[sqlite3.Connection, int]]:
        with transaction(self.path, ROLE) as db:
            now = self.now()
            clock(now)
            last = db.execute("SELECT observed FROM watermark WHERE slot=1").fetchone()
            require(last is None or now >= last[0])
            require(recovery_cutoff(db) <= now)
            db.execute("INSERT OR REPLACE INTO watermark VALUES(1,?)", (now,))
            db.execute("DELETE FROM challenges WHERE expires<=?", (now,))
            db.execute("DELETE FROM browser_setup WHERE expires<=?", (now,))
            yield db, now

    def recover_devices(self) -> frozenset[tuple[UUID, UUID, UUID]]:
        """Only under owner drain. Cancel interrupted ntfy proofs and select current readers."""
        with self.write() as (db, _):
            require(db.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok")
            db.execute("DELETE FROM challenges WHERE channel='ntfy'")
            return frozenset(
                (UUID(row["subject"]), UUID(row["version"]), UUID(row["destination"]))
                for row in db.execute("SELECT * FROM routes WHERE channel='ntfy'")
            )

    def fence_restored(self) -> None:
        """Invalidate proofs only on a verified, unpublished copy of the registry."""
        with self.write() as (db, now):
            require(db.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok")
            changed = db.execute(
                "UPDATE recovery SET through=? WHERE slot=1 AND through<=?", (now, now)
            )
            require(changed.rowcount == 1)
            db.execute("DELETE FROM challenges")
            db.execute("DELETE FROM routes")
            db.execute("DELETE FROM browser_setup")
            db.execute(
                "UPDATE passkeys SET public=NULL,withdrawn=? WHERE withdrawn IS NULL", (now,)
            )
            db.execute(
                "INSERT OR IGNORE INTO passkey_repair SELECT subject FROM profiles WHERE app IS NULL"
            )

    def reconcile(
        self,
        directory: Directory,
        assignments: Mapping[UUID, Assignment | None],
        *,
        replacements: Mapping[UUID, UUID] | None = None,
    ) -> None:
        """In a drained System, invalidate proofs before changing the directory or assignments."""
        requested = scopes(directory, assignments)
        transfers = dict(replacements or {})
        require(transfers.keys() <= assignments.keys())
        require(len(set(transfers.values())) == len(transfers))
        with self.write() as (db, now):
            db.execute("DELETE FROM browser_setup")
            retired = {u.identity for u in directory.users if u.state == "retired"}
            require(all(row[0] in retired for row in db.execute("SELECT subject FROM reissued")))
            desired = {
                (
                    reissue(db, directory, item, transfers[item.subject])
                    if item.subject in transfers
                    else resolved(db, item)
                ).columns()
                for item in requested
            }
            require(
                len({(app, thread) for _, app, thread, _ in desired if thread})
                == sum(1 for _, _, thread, _ in desired if thread)
            )
            db.executemany(
                "INSERT OR IGNORE INTO known_users VALUES(?)",
                ((user.identity,) for user in directory.users),
            )
            prior = {
                tuple(row) for row in db.execute("SELECT subject,app,thread,binding FROM profiles")
            }
            online = db.execute("SELECT snapshot FROM directory WHERE slot=1").fetchone()
            if online is not None:
                require(online[0] == directory.encode() and desired == prior)
            for subject, *_rest in prior - desired:
                retire_passkeys(db, subject, now)
                db.execute("DELETE FROM challenges WHERE subject=?", (subject,))
                db.execute("DELETE FROM routes WHERE subject=?", (subject,))
                db.execute("DELETE FROM profiles WHERE subject=?", (subject,))
            for subject, app, thread, binding in desired - prior:
                if binding is None:
                    continue
                require(
                    not db.execute("SELECT 1 FROM reissued WHERE binding=?", (binding,)).fetchone()
                )
                spent = db.execute(
                    "SELECT subject,app,thread FROM assigned WHERE binding=?", (binding,)
                ).fetchone()
                if spent is not None:
                    require(tuple(spent) == (subject, app, thread))
                elif thread is not None:
                    inserted = db.execute(
                        "INSERT INTO assigned VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
                        (binding, subject, app, thread),
                    )
                    require(inserted.rowcount == 1)
            db.executemany("INSERT INTO profiles VALUES(?,?,?,?)", desired - prior)

    def claim(self, reservation: Scope, thread: UUID) -> Scope:
        """Pin a fresh app slot once, before sending any verification challenge."""
        valid(thread)
        agent = reservation.agent
        if agent is None:
            raise Refused
        with self.write() as (db, _):
            current = resolved(db, reservation)
            check_scope(db, current)
            if current != reservation or agent.thread is not None:
                require(current.agent is not None and current.agent.thread == thread)
                return current
            try:
                db.execute(
                    "INSERT INTO assigned VALUES(?,?,?,?)",
                    (str(agent.binding), str(reservation.subject), str(agent.app), str(thread)),
                )
                changed = db.execute(
                    "UPDATE profiles SET thread=? WHERE subject=? AND app=? AND binding=? AND thread IS NULL",
                    (str(thread), str(reservation.subject), str(agent.app), str(agent.binding)),
                )
            except sqlite3.IntegrityError:
                raise Refused from None
            require(changed.rowcount == 1)
            return Scope(reservation.subject, replace(agent, thread=thread))

    def replacement(self, current: Scope, previous: UUID) -> None:
        """Confirm a pending owner-issued successor before the app resumes the private thread."""
        valid(previous)
        agent = current.agent
        if agent is None or agent.thread is None:
            raise Refused
        with self.write() as (db, _):
            require(not selected(db, current))
            require(
                db.execute(
                    "SELECT 1 FROM reissued WHERE binding=? AND successor=?",
                    (str(previous), str(agent.binding)),
                ).fetchone()
                is not None
            )

    def current(self, reservation: Scope) -> Scope:
        with self.write() as (db, _):
            current = resolved(db, reservation)
            check_scope(db, current)
            return current

    def continuity(
        self, directory: Directory, assignments: Mapping[UUID, Assignment | None]
    ) -> tuple[set[str], set[str]]:
        """Which verified subjects retain the same profile across this drained restart?"""
        requested = scopes(directory, assignments)
        with self.write() as (db, _):
            verified = {str(row[0]) for row in db.execute("SELECT subject FROM eligible_profiles")}
            existing = {
                tuple(row) for row in db.execute("SELECT subject,app,thread,binding FROM profiles")
            }
            retained = {
                str(item.subject) for item in requested if resolved(db, item).columns() in existing
            }
            return verified, verified & retained

    def admitted(
        self, directory: Directory, assignments: Mapping[UUID, Assignment | None]
    ) -> Directory:
        """Project one consistent view for login, groups and delegations without changing intent."""
        expected = scopes(directory, assignments)
        with self.write() as (db, _):
            require(db.execute("SELECT count(*) FROM profiles").fetchone()[0] == len(expected))
            allowed = {str(item.subject) for item in expected if selected(db, resolved(db, item))}
        return directory.restrict(allowed)

    def ready(self, directory: Directory, assignments: Mapping[UUID, Assignment | None]) -> bool:
        return self.admitted(directory, assignments).active_users() == directory.active_users()

    def routes(self, scope: Scope) -> tuple[Route, ...]:
        with self.write() as (db, _):
            return registered(db, scope)

    def eligible(self, scope: Scope) -> bool:
        with self.write() as (db, _):
            return bool(selected(db, scope))

    def begin(
        self,
        scope: Scope,
        channel: Channel,
        destination: UUID,
        deliver: Callable[[Challenge], None] | None,
        *,
        replaces: UUID | None = None,
        deadline: int | None = None,
    ) -> UUID:
        """Bind one challenge to an authenticated assignment or a fresh provider allocation."""
        route = Route(scope, channel, uuid4(), destination)
        subject = str(scope.subject)
        with self.write() as (db, now):
            check_scope(db, scope)
            expires = now + TTL
            if scope.agent:
                require(deliver is not None and replaces is None and deadline is None)
                row = db.execute(
                    "SELECT deadline FROM thread_requests WHERE binding=?",
                    (str(scope.agent.binding),),
                ).fetchone()
                if row is not None and row[0] is not None:
                    expires = min(expires, row[0])
                db.execute("DELETE FROM challenges WHERE subject=?", (subject,))
            else:
                if deadline is not None:
                    clock(deadline)
                    expires = min(expires, deadline)
                if replaces is not None:
                    valid(replaces)
                    require(any(r.version == replaces for r in registered(db, scope)))
                require(
                    db.execute(
                        """SELECT destination FROM routes WHERE destination=?
                    UNION ALL SELECT destination FROM challenges WHERE destination=?
                    UNION ALL SELECT destination FROM withdrawals WHERE destination=?""",
                        (str(destination),) * 3,
                    ).fetchone()
                    is None
                )
                if replaces is not None:
                    db.execute("DELETE FROM challenges WHERE replaces=?", (str(replaces),))
            require(now < expires)
            db.execute(
                "INSERT INTO challenges VALUES(?,?,?,?,?,?,?)",
                (
                    subject,
                    channel.value,
                    str(route.version),
                    str(destination),
                    None,
                    expires,
                    str(replaces) if replaces else None,
                ),
            )
        if deliver is not None:
            self.challenge(scope, route.version, deliver)
        return route.version

    def challenge(self, scope: Scope, version: UUID, deliver: Callable[[Challenge], None]) -> None:
        """Publish once after the device subscribes, without extending the original deadline."""
        valid(version)
        answer = secrets.token_bytes(32)
        with self.write() as (db, _):
            check_scope(db, scope)
            row = db.execute(
                """UPDATE challenges SET digest=?
                WHERE subject=? AND version=? AND digest IS NULL
                RETURNING channel,destination,expires""",
                (hashlib.sha256(answer).digest(), str(scope.subject), str(version)),
            ).fetchone()
            if row is None:
                raise Refused
            route = Route(scope, Channel(row["channel"]), version, UUID(row["destination"]))
        deliver(Challenge(route, answer, row["expires"]))

    def confirm(
        self,
        scope: Scope,
        version: UUID,
        answer: bytes,
        *,
        turn: UUID | None = None,
        activate: Callable[[Route], None] | None = None,
    ) -> Route:
        """Consume one proof. Keep a former route until its replacement succeeds."""
        valid(version)
        subject = str(scope.subject)
        with self.write() as (db, _):
            check_scope(db, scope)
            row = db.execute(
                """DELETE FROM challenges WHERE subject=? AND version=? AND digest IS NOT NULL
                RETURNING channel,destination,digest,replaces,expires""",
                (subject, str(version)),
            ).fetchone()
            if (
                row is not None
                and type(answer) is bytes
                and len(answer) == 32
                and hmac.compare_digest(hashlib.sha256(answer).digest(), row["digest"])
                and record_turn(db, scope, version, turn)
            ):
                route = Route(scope, Channel(row["channel"]), version, UUID(row["destination"]))
                current = registered(db, scope)
                if scope.agent:
                    require(activate is None)
                    db.execute("DELETE FROM routes WHERE subject=?", (subject,))
                    db.execute(
                        "UPDATE thread_requests SET deadline=NULL WHERE binding=?",
                        (str(scope.agent.binding),),
                    )
                    rank = 0
                else:
                    rank = len(current)
                    if row["replaces"]:
                        rank = next(
                            (
                                i
                                for i, r in enumerate(current)
                                if str(r.version) == row["replaces"]
                            ),
                            -1,
                        )
                        require(rank >= 0)
                    if activate is not None:
                        activate(route)
                        require(self.now() < row["expires"])
                    # A failed proof, expired request or abandoned setup stays queued for
                    # withdrawal. Only committed verification preserves the allocation.
                    db.execute(
                        "DELETE FROM withdrawals WHERE destination=? AND subject=?",
                        (str(route.destination), subject),
                    )
                    if row["replaces"]:
                        db.execute(
                            "DELETE FROM routes WHERE subject=? AND version=?",
                            (subject, row["replaces"]),
                        )
                db.execute(
                    "INSERT INTO routes VALUES(?,?,?,?,?)",
                    (subject, route.channel.value, str(version), str(route.destination), rank),
                )
                return route
        raise Refused

    def drain_withdrawals(
        self, remove: Callable[[UUID, UUID], None], *, subject: UUID | None = None
    ) -> int:
        """Retry outside the registry transaction. Provider withdrawal must be idempotent."""
        who = None if subject is None else str(subject)
        with self.write() as (db, _):
            batch = db.execute(
                """SELECT rowid,subject,destination FROM withdrawals
                 WHERE ? IS NULL OR subject=? ORDER BY rowid LIMIT 16""",
                (who, who),
            ).fetchall()
        cleared = 0
        for row, owner, destination in batch:
            try:
                remove(UUID(owner), UUID(destination))
            except (OSError, ValueError):
                # Move a failed withdrawal behind unrelated devices for the next pass.
                with self.write() as (db, _):
                    db.execute(
                        """UPDATE withdrawals SET rowid=(SELECT max(rowid)+1 FROM withdrawals)
                        WHERE rowid=? AND subject=? AND destination=?""",
                        (row, owner, destination),
                    )
                continue
            with self.write() as (db, _):
                cleared += db.execute(
                    "DELETE FROM withdrawals WHERE subject=? AND destination=?",
                    (owner, destination),
                ).rowcount
        return cleared

    def prefer(self, scope: Scope, versions: tuple[UUID, ...]) -> None:
        with self.write() as (db, _):
            current = registered(db, scope)
            require(
                bool(current)
                and len(versions) == len(current)
                and set(versions) == {route.version for route in current}
            )
            db.executemany(
                "UPDATE routes SET priority=? WHERE subject=? AND version=?",
                (
                    (rank, str(scope.subject), str(version))
                    for rank, version in enumerate(versions)
                ),
            )

    def revoke(self, scope: Scope) -> None:
        """Emergency owner action. Clear all routes and in-flight confirmations atomically."""
        with self.write() as (db, now):
            check_scope(db, scope)
            if scope.agent is None:
                retire_passkeys(db, str(scope.subject), now, emergency=True)
            db.execute("DELETE FROM challenges WHERE subject=?", (str(scope.subject),))
            db.execute("DELETE FROM routes WHERE subject=?", (str(scope.subject),))

    def withdraw(self, scope: Scope, version: UUID, *, emergency: bool = False) -> None:
        valid(version)
        require(type(emergency) is bool)
        with self.write() as (db, now):
            current = registered(db, scope)
            require(emergency or len(current) > 1)
            if emergency and scope.agent is None:
                db.execute("DELETE FROM browser_setup WHERE subject=?", (str(scope.subject),))
                if len(current) == 1:
                    retire_passkeys(db, str(scope.subject), now, emergency=True)
            changed = db.execute(
                "DELETE FROM routes WHERE subject=? AND version=?",
                (str(scope.subject), str(version)),
            )
            require(changed.rowcount == 1)
            db.execute(
                "DELETE FROM challenges WHERE subject=? AND (replaces=? OR ?)",
                (str(scope.subject), str(version), int(scope.agent is not None or emergency)),
            )
            for rank, route in enumerate(registered(db, scope)):
                db.execute(
                    "UPDATE routes SET priority=? WHERE version=?", (rank, str(route.version))
                )

    def resolve(self, scope: Scope, version: UUID) -> Route:
        """Recheck the current assignment and verified destination at handoff."""
        for route in self.routes(scope):
            if route.version == version:
                return route
        raise Refused
