"""Wait for a signed-in requester's next actionable state without running a model."""

import argparse
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_cli.interface import Once
from domain_delegation import Caller, Indeterminate
from domain_delegation.schema import Message, check, key, mapping, name, natural

from domain_system import access, resources, review_adapters, user_manager, wakes

UNITS = Path("/run/systemd/user")
TIMER = "domain-wait.timer"
PENDING = {"pending", "approved", "queued", "provisioning", "reclaiming"}
BATCH = 4


def install() -> None:
    """Publish user units. Only a subscriber starts the timer."""
    UNITS.mkdir(parents=True, exist_ok=True)
    (UNITS / TIMER).write_text("""[Timer]
OnActiveSec=3s
OnUnitInactiveSec=15s
AccuracySec=1s
[Install]
WantedBy=timers.target
""")
    (UNITS / "domain-wait.service").write_text("""[Service]
Type=oneshot
ExecStart=/usr/local/bin/domain --require-version 1 wait poll
NoNewPrivileges=yes
UMask=0077
TimeoutStartSec=50
LimitCORE=0
StandardOutput=null
StandardError=null
""")


def timer(enable: bool) -> None:
    subprocess.run(
        [
            "/usr/bin/systemctl",
            "--user",
            "--no-block",
            "enable" if enable else "disable",
            "--now",
            TIMER,
        ],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=5,
    )


def arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    for verb in ("start", "status", "cancel", "poll"):
        sub = actions.add_parser(verb, allow_abbrev=False)
        if verb != "poll":
            sub.add_argument("--wake", action=Once, required=True, help="Unique self-wake UUID")
        if verb == "start":
            sub.description = (
                "Waiting for a pending result requires a user manager that survives logout."
            )
            for field in ("target", "owner", "generation", "id"):
                sub.add_argument("--" + field, action=Once, required=True)
            sub.add_argument("--kind", choices=("access", "lease"), action=Once, required=True)
            sub.add_argument(
                "--until",
                type=int,
                action=Once,
                required=True,
                help="Absolute UTC deadline in seconds",
            )


@dataclass(frozen=True, slots=True)
class Watch:
    wake: str
    kind: str
    target: str
    owner: str
    generation: str
    request: str
    until: int

    def __post_init__(self) -> None:
        key(self.wake)
        check(self.kind in ("access", "lease"))
        name(self.target)
        key(self.owner)
        key(self.generation)
        key(self.request)
        natural(self.until)

    def columns(self) -> tuple[str, str, str, str, str, str, int]:
        return (
            self.wake,
            self.kind,
            self.target,
            self.owner,
            self.generation,
            self.request,
            self.until,
        )

    def observe(self, identity: str) -> str:
        """Use the original request route. The grantor verifies the peer on every read."""
        entry = access.ENROLLMENT.lookup(self.target)
        check(
            entry.route.owner == key(self.owner) and entry.route.generation == key(self.generation)
        )
        if self.kind == "access":
            query = Caller(entry.route, key(identity)).query("status", UUID(self.request))
            reply = access.ENROLLMENT.contact(entry, query)
            result = mapping(reply["result"])
        else:
            route = entry.route.envelope() | {"uid": entry.uid}
            query: Message = {
                "version": 1,
                "command": "lease",
                "action": "status",
                "resource": entry.route.resource,
                "identity": identity,
                "id": self.request,
            }
            data = review_adapters.exchange(route, query, limit=4096)
            result = resources.validate(query, data)
        return name(result["state"])


def current(db: sqlite3.Connection, token: str) -> tuple[Watch, str] | None:
    row = db.execute(
        "SELECT wake,kind,target,owner,generation,ticket,until,state FROM waits WHERE wake=?",
        (token,),
    ).fetchone()
    if row is None:
        return None
    return Watch(*row[:7]), row[7]


def notify(db: sqlite3.Connection, item: Watch, now: int) -> None:
    check(now < item.until)
    check(
        db.execute(
            "UPDATE waits SET state='signaled' WHERE wake=? AND state='waiting'", (item.wake,)
        ).rowcount
        == 1
    )
    wakes.change(db, now, "request", item.wake, ttl=wakes.DAY, notification=True)


@dataclass(frozen=True, slots=True)
class Queue:
    identity: str
    grant: str

    @property
    def root(self) -> Path:
        return wakes.ROOT / self.grant / "queue"

    def verify(self) -> None:
        check((wakes.GRANTS / self.identity).read_text() == self.grant)

    def start(self, item: Watch) -> None:
        with wakes.store(self.root) as db:
            wakes.expire(db, int(time.time()))
            known = current(db, item.wake)
            if known is not None:
                check(known[0] == item)
            self.verify()
        # Keep both the logind and remote owner checks outside the queue lock.
        if known is not None:
            if known[1] == "waiting":
                user_manager.require_linger()
            return
        state = item.observe(self.identity)
        if state in PENDING:
            user_manager.require_linger()
        with wakes.store(self.root) as db:
            now = int(time.time())
            wakes.expire(db, now)
            known = current(db, item.wake)
            if known is not None:
                check(known[0] == item)
            else:
                check(now < item.until <= now + 7 * wakes.DAY)
                check(
                    not db.execute(
                        "SELECT 1 FROM requests WHERE request=?", (item.wake,)
                    ).fetchone()
                )
                check(wakes.pending_waits(db) < wakes.PENDING)
                db.execute("INSERT INTO waits VALUES(?,?,?,?,?,?,?,'waiting',0)", item.columns())
                if state in PENDING:
                    timer(True)
                else:
                    notify(db, item, now)
            self.verify()

    def poll(self) -> int:
        with wakes.store(self.root) as db:
            wakes.expire(db, int(time.time()))
            batch = [
                row[0]
                for row in db.execute(
                    "SELECT wake FROM waits WHERE state='waiting' ORDER BY checked,rowid LIMIT ?",
                    (BATCH,),
                )
            ]
            if not batch:
                timer(False)
            self.verify()
        count = 0
        for token in batch:
            with wakes.store(self.root) as db:
                known = current(db, token)
                if known is None or known[1] != "waiting":
                    continue
                item = known[0]
                db.execute("UPDATE waits SET checked=? WHERE wake=?", (time.time_ns(), token))
                self.verify()
            try:
                result = item.observe(self.identity)
            except (
                Indeterminate,
                resources.Refused,
                OSError,
                ValueError,
                KeyError,
                TypeError,
                RecursionError,
            ):
                continue
            if result in PENDING:
                continue
            with wakes.store(self.root) as db:
                now = int(time.time())
                wakes.expire(db, now)
                if current(db, token) != (item, "waiting"):
                    continue
                notify(db, item, now)
                self.verify()
                count += 1
        return count

    def status(self, token: str, *, cancel: bool) -> Message:
        with wakes.store(self.root) as db:
            now = int(time.time())
            wakes.expire(db, now)
            found = current(db, token)
            if found is None:
                raise ValueError
            item, state = found
            if cancel and state in ("signaled", "waiting"):
                if state == "signaled":
                    wakes.change(db, now, "cancel", token)
                db.execute("UPDATE waits SET state='cancelled' WHERE wake=?", (token,))
                state = "cancelled"
            self.verify()
            return {
                "wake": token,
                "state": state,
                "kind": item.kind,
                "target": item.target,
                "owner": item.owner,
                "generation": item.generation,
                "id": item.request,
                "until": item.until,
            }


def run(args: argparse.Namespace, identity: str) -> Message:
    who = str(key(identity))
    grant = str(key((wakes.GRANTS / who).read_text()))
    queue = Queue(who, grant)
    if args.action == "poll":
        return {"signaled": queue.poll()}
    token = str(key(args.wake))
    if args.action == "start":
        queue.start(
            Watch(token, args.kind, args.target, args.owner, args.generation, args.id, args.until)
        )
    return {"wait": queue.status(token, cancel=args.action == "cancel")}
