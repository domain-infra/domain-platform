"""An unprivileged user's bounded self-wake requests. Delivery belongs to the bound app."""

import json
import os
import sqlite3
import stat
import time
from collections.abc import Generator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import TypedDict

from domain_system.accounts import Directory, canonical, unique_fields
from domain_system.authority import private_parent
from domain_system.interface import VERSION

ROOT = Path("/home/.wakes")
GRANTS = Path("/etc/domain-wakes")
CAPACITY = 2**20
PENDING = 32
DAY = 86400


def declared(config: Path, directory: Directory) -> dict[str, str]:
    """The System administrator delegates eligibility. IDs are public references."""
    try:
        info = config.lstat()
    except FileNotFoundError:
        return {}
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError
    grants: dict[str, str] = json.loads(config.read_bytes(), object_pairs_hook=unique_fields)
    if type(grants) is not dict or not grants.keys() <= {u.identity for u in directory.users}:
        raise ValueError
    if len({canonical(g) for g in grants.values()}) != len(grants):
        raise ValueError
    return grants


def withdraw(identity: str) -> None:
    entry = GRANTS / canonical(identity)
    if entry.exists():
        grant = canonical(entry.read_text())
        (ROOT / grant / "closed").touch(mode=0o600)
        entry.unlink()


def install(directory: Directory, config: Path, *, online: dict[str, str] | None = None) -> None:
    """Initialize on cold boot before admitting users. Never reuse a withdrawn grant."""
    grants = declared(config, directory)
    if online:
        if not grants.keys().isdisjoint(online) or not set(grants.values()).isdisjoint(
            online.values()
        ):
            raise ValueError("Conflicting wake grants")
        grants.update(online)
    active = {u.identity: u.uid for u in directory.active_users()}
    private_parent(ROOT)
    private_parent(GRANTS)
    for path in ROOT.iterdir():
        grant = canonical(path.name)
        private_parent(path, 0o710)
        owner = canonical((path / "owner").read_text())
        if owner not in active or grants.get(owner) != grant:
            (path / "closed").touch(mode=0o600)
    for identity, grant in grants.items():
        uid = active.get(identity)
        if uid is not None:
            enroll(identity, grant, uid)


def enroll(identity: str, grant: str, uid: int) -> None:
    path = ROOT / canonical(grant)
    canonical(identity)
    if (path / "closed").exists():
        return
    private_parent(path, 0o710)
    owner = path / "owner"
    if owner.exists():
        if owner.read_text() != identity:
            raise ValueError
    else:
        owner.write_text(identity)
    os.chown(path, -1, uid)
    queue = path / "queue"
    if not queue.exists():
        queue.mkdir(mode=0o700)
        os.chown(queue, uid, uid)
    info = queue.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
        raise ValueError
    # The user can change the mode on its own directory. Repair it on cold boot.
    queue.chmod(0o700)
    entry = GRANTS / identity
    entry.write_text(grant)
    os.chown(entry, -1, uid)
    entry.chmod(0o440)


def secure(path: Path, uid: int) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError


class Wake(TypedDict):
    request: str
    due: int
    expires: int
    state: str


@contextmanager
def store(root: Path) -> Generator[sqlite3.Connection, None, None]:
    secure(root, os.geteuid())
    path = root / "requests.sqlite3"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
        ):
            raise ValueError
    finally:
        os.close(fd)
    with closing(sqlite3.connect(path, timeout=2, isolation_level=None)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            raise ValueError
        db.execute("PRAGMA synchronous=FULL")
        pages = CAPACITY // int(db.execute("PRAGMA page_size").fetchone()[0])
        if db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] != pages:
            raise ValueError
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS requests(
           request TEXT NOT NULL UNIQUE, delay INTEGER NOT NULL,
           due INTEGER NOT NULL, expires INTEGER NOT NULL,
           state TEXT NOT NULL CHECK(state IN ('queued','claimed','cancelled','expired','acknowledged'))
        ) STRICT""")
        db.execute("""CREATE TABLE IF NOT EXISTS waits(
            wake TEXT NOT NULL UNIQUE, kind TEXT NOT NULL, target TEXT NOT NULL, owner TEXT NOT NULL,
            generation TEXT NOT NULL, ticket TEXT NOT NULL, until INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('waiting','signaled','cancelled','expired')),
            checked INTEGER NOT NULL
        ) STRICT""")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS pending_wait
            ON waits(kind,owner,generation,ticket) WHERE state='waiting'""")
        yield db
        db.execute("COMMIT")


def expire(db: sqlite3.Connection, now: int) -> None:
    """Both queues share the same byte budget and can outlive each other's poller."""
    db.execute("DELETE FROM requests WHERE expires<=?", (now - DAY,))
    db.execute(
        "UPDATE requests SET state='expired' WHERE expires<=? AND state IN ('queued','claimed')",
        (now,),
    )
    db.execute("DELETE FROM waits WHERE until<=?", (now - DAY,))
    db.execute("UPDATE waits SET state='expired' WHERE state='waiting' AND until<=?", (now,))


def pending_wakes(db: sqlite3.Connection) -> int:
    return int(
        db.execute("SELECT count(*) FROM requests WHERE state IN ('queued','claimed')").fetchone()[
            0
        ]
    )


def pending_waits(db: sqlite3.Connection) -> int:
    return int(db.execute("SELECT count(*) FROM waits WHERE state='waiting'").fetchone()[0])


def capacity(db: sqlite3.Connection) -> dict[str, object]:
    size = int(db.execute("PRAGMA page_size").fetchone()[0])
    pages = int(db.execute("PRAGMA page_count").fetchone()[0])
    free = int(db.execute("PRAGMA freelist_count").fetchone()[0])
    used = (pages - free) * size
    limit = int(db.execute("PRAGMA max_page_count").fetchone()[0]) * size
    pending, waiting = pending_wakes(db), pending_waits(db)
    return {
        "used_bytes": used,
        "limit_bytes": limit,
        "pending_wakes": pending,
        "pending_waits": waiting,
        "limit_each": PENDING,
        "pressure": used * 4 >= limit * 3 or max(pending, waiting) * 4 >= PENDING * 3,
    }


def change(
    db: sqlite3.Connection,
    now: int,
    action: str,
    request: str | None = None,
    delay: int = 0,
    ttl: int = 3600,
    *,
    notification: bool = False,
) -> Wake | None:
    expire(db, now)
    if action in ("next", "claim"):
        first = db.execute(
            """SELECT request FROM requests WHERE
           state='claimed' OR (state='queued' AND due<=?)
           ORDER BY state='claimed' DESC,due,rowid LIMIT 1""",
            (now,),
        ).fetchone()
        if action == "next":
            if request is not None:
                raise ValueError
            if not first:
                return None
            request = first[0]
        elif not first or request != first[0]:
            raise ValueError
    if request is None:
        raise ValueError
    canonical(request)
    if action == "request":
        if (
            not notification
            and db.execute("SELECT 1 FROM waits WHERE wake=?", (request,)).fetchone()
        ):
            raise ValueError("Reserved notification ID")
        if (
            type(delay) is not int
            or type(ttl) is not int
            or not 0 <= delay <= 7 * DAY
            or not 1 <= ttl <= DAY
        ):
            raise ValueError
        row = db.execute(
            "SELECT delay,expires-due FROM requests WHERE request=?", (request,)
        ).fetchone()
        if row is None:
            if pending_wakes(db) >= PENDING:
                raise ValueError
            db.execute(
                "INSERT INTO requests VALUES(?,?,?,?,'queued')",
                (request, delay, now + delay, now + delay + ttl),
            )
        elif row != (delay, ttl):
            raise ValueError
    elif action in ("cancel", "claim", "ack"):
        before, after = {
            "cancel": ("queued", "cancelled"),
            "claim": ("queued", "claimed"),
            "ack": ("claimed", "acknowledged"),
        }[action]
        count = db.execute(
            "UPDATE requests SET state=? WHERE request=? AND state IN (?,?)",
            (after, request, before, after),
        ).rowcount
        if count != 1:
            raise ValueError
    elif action not in ("next", "status"):
        raise ValueError
    result = db.execute(
        "SELECT due,expires,state FROM requests WHERE request=?", (request,)
    ).fetchone()
    if (
        not result
        or type(result[0]) is not int
        or type(result[1]) is not int
        or result[2] not in ("queued", "claimed", "cancelled", "expired", "acknowledged")
    ):
        raise ValueError
    return Wake(request=request, due=result[0], expires=result[1], state=result[2])


def run(
    identity: str, action: str, request: str | None, delay: int, ttl: int, expected: str | None
) -> dict[str, object]:
    entry = GRANTS / canonical(identity)
    grant = canonical(entry.read_text())
    if action in ("next", "claim", "ack") and expected != grant:
        raise ValueError
    with store(ROOT / grant / "queue") as db:
        now = int(time.time())
        response: dict[str, object] = {"version": VERSION}
        if action == "capacity":
            expire(db, now)
            response["capacity"] = capacity(db)
        else:
            record = change(db, now, action, request, delay, ttl)
            response.update(identity=identity, binding=grant, wake=record)
        if entry.read_text() != grant:
            raise ValueError
    return response
