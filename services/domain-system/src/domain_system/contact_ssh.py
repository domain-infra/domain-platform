"""Bounded contact setup for one preauthorized SSH key. No general domain login."""

import fcntl
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_config.ssh import public_key
from domain_notifications import delivery
from domain_notifications.enrollment import Client, Message

from domain_system.accounts import CONTACT_LOGIN as LOGIN
from domain_system.accounts import CONTACT_UID as UID
from domain_system.accounts import HOMES, Directory, unique_fields
from domain_system.authority import setup_login
from domain_system.contact_setup import Reader, Setup, Writer, key, read, send
from domain_system.contacts import (
    TTL,
    Assignment,
    Contacts,
    Scope,
    initialize,
    require,
    scopes,
)
from domain_system.interface import VERSION

PROGRAM = "/usr/bin/python3 -IB -m domain_system.contact_ssh"
COMMAND = f"domain --require-version {VERSION} contact"
POLICY = Path("/run/domain-contact.json")
BOOK = HOMES / ".contacts" / "registry.sqlite3"
SOCKET = "/run/domain-contact.sock"
DEVICES = Path("/opt/domain-owners/notifications.devices")
DELIVERY = Path("/opt/domain-owners/notifications.delivery")
UNITS = Path("/run/systemd/system")
LIMIT = TTL + 15
LOCKS = Path("/run")


@contextmanager
def setup_lock(subject: UUID, *, exclusive: bool) -> Generator[None]:
    """A live setup holds a shared lock. Rotation can decline without blocking peers."""
    with (LOCKS / f"domain-setup-{subject}.lock").open("a") as stream:
        fcntl.flock(stream, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        yield


@dataclass(frozen=True, slots=True, repr=False)
class Enrollment:
    scope: Scope
    public: str

    def __post_init__(self) -> None:
        public_key(self.public)

    @property
    def generation(self) -> str:
        return hashlib.sha256(self.public.encode("ascii")).hexdigest()

    def forced(self) -> str:
        return f'restrict,command="{PROGRAM} relay {self.scope.subject} {self.generation}" {self.public}'


type Plan = dict[UUID, Enrollment]


def declarations(source: bytes) -> Plan:
    raw: dict[str, dict[str, object]] = json.loads(source, object_pairs_hook=unique_fields)
    require(type(raw) is dict)
    plan: Plan = {}
    for who, record in raw.items():
        subject = key(who)
        require(type(record) is dict)
        public = record.get("key")
        if type(public) is not str:
            raise ValueError
        if set(record) == {"app", "binding", "key"}:
            slot = Assignment(key(record["app"]), None, key(record["binding"]))
            plan[subject] = Enrollment(
                Scope(subject, slot),
                public,
            )
        else:
            require(set(record) == {"key"})
            plan[subject] = Enrollment(Scope(subject), public)
    require(len({p.public for p in plan.values()}) == len(plan))
    return plan


def assignments(plan: Plan, directory: Directory) -> dict[UUID, Assignment | None]:
    expected = {who: p.scope.agent for who, p in plan.items()}
    scopes(directory, expected)
    return expected


def peer(connection: socket.socket, uid: int) -> None:
    require(connection.family == socket.AF_UNIX)
    creds = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, actual, _ = struct.unpack("3i", creds)
    require(pid > 0 and actual == uid)


@contextmanager
def owner_socket(path: Path) -> Generator[socket.socket]:
    """Use the rootless System owner's private socket on the read-only host mount."""
    info = path.lstat()
    require(
        path.resolve(strict=True) == path
        and info.st_mode == stat.S_IFSOCK | 0o600
        and info.st_uid == os.geteuid() == 0
        and info.st_nlink == 1
        and bool(os.statvfs(path.parent).f_flag & os.ST_RDONLY)
    )
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(15)
        client.connect(str(path))
        require(os.path.samestat(info, path.lstat()))
        yield client
        require(os.path.samestat(info, path.lstat()))


def exchange(packet: Message) -> Message:
    with owner_socket(DEVICES) as client, client.makefile("rwb") as stream:
        send(stream, packet)
        client.shutdown(socket.SHUT_WR)
        result = read(stream)
        require(stream.read(1) == b"")
        return result


def collect(book: Contacts) -> None:
    """Expire abandoned setup and retry pending withdrawals even without another login."""
    book.drain_withdrawals(Client(exchange).withdraw)
    with book.write() as (db, _):
        require(db.execute("SELECT 1 FROM withdrawals LIMIT 1").fetchone() is None)


def hold(who: UUID) -> Path:
    return BOOK.parent / ("hold-" + str(who))


def registry() -> Contacts:
    return Contacts(BOOK, lambda: int(time.time()))


def activate(who: UUID) -> None:
    """A fixed owner operation rereads the current account and registry under lock."""
    subprocess.run(
        ["/usr/bin/systemctl", "start", f"domain-admit@{who}.service"],
        check=True,
        capture_output=True,
        timeout=45,
    )


def receive(
    connection: socket.socket,
    book: Contacts,
    current_plan: Callable[[], Plan],
) -> None:
    """Authorize only the forced-command relay. Reject all domain logins."""
    peer(connection, UID)
    connection.settimeout(LIMIT)
    with connection.makefile("rwb") as stream:
        header = read(stream)
        who = key(header.get("subject"))
        with setup_lock(who, exclusive=False):
            policy = current_plan()[who]
            require(
                header
                == {"version": VERSION, "subject": str(who), "generation": policy.generation}
            )
            require(not hold(who).exists())
            # A freshly published repair key cannot confirm a route until Linux
            # cleanup and the durable account job have both completed.
            with book.write() as (db, _):
                require(
                    not db.execute(
                        "SELECT 1 FROM account_changes WHERE subject=? AND completed IS NULL",
                        (str(who),),
                    ).fetchone()
                )
            setup = Setup(book, policy.scope, activate)
            if policy.scope.agent:
                setup.agent(stream, stream)
            else:
                setup.human(stream, stream, Client(exchange), generation=policy.generation)


def relay(subject: UUID, generation: str, source: Reader, sink: Writer) -> None:
    """The trusted header comes only from sshd's forced argv, never from stdin."""
    require(
        os.getuid() == os.geteuid() == UID and os.environ.get("SSH_ORIGINAL_COMMAND") == COMMAND
    )
    request = read(source)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(LIMIT)
        client.connect(SOCKET)
        peer(client, 0)
        with client.makefile("rwb") as stream:
            send(stream, {"version": VERSION, "subject": str(subject), "generation": generation})
            send(stream, request)
            reply = read(stream)
            send(sink, reply)
            if reply.get("action") == "verify":
                send(stream, read(source))
                send(sink, read(stream))


def health_store() -> Path:
    return BOOK.parent / "publisher-health.sqlite3"


def bootstrap(fresh: bool) -> Contacts:
    """Only a genuinely empty first allocation can create state."""
    if fresh:
        BOOK.parent.mkdir(mode=0o700)
        initialize(BOOK)
        delivery.initialize(health_store())
    return registry()


def publish(plan: Plan) -> None:
    """Replace only the forced setup keys. OpenSSH never reads a partially written list."""
    auth = Path("/etc/ssh/domain-users") / LOGIN
    stage = auth.with_suffix(".new")
    stage.unlink(missing_ok=True)
    with stage.open("x") as keys:
        os.fchown(keys.fileno(), -1, UID)
        os.fchmod(keys.fileno(), 0o640)
        for entry in plan.values():
            keys.write(entry.forced() + "\n")
    stage.replace(auth)


def install(plan: Plan, source: bytes, limits: str) -> None:
    """Before sshd starts, freeze only the reviewed bootstrap setup policy for this boot."""
    with POLICY.open("xb") as policy:
        os.fchmod(policy.fileno(), 0o600)
        policy.write(source)
    setup_login(LOGIN, UID, limits)
    publish(plan)
    (UNITS / "domain-contact.socket").write_text(f"""[Socket]
ListenStream={SOCKET}
SocketMode=0660
SocketGroup={LOGIN}
Accept=yes
MaxConnections=16
TriggerLimitIntervalSec=0
""")
    (UNITS / "domain-contact@.service").write_text(f"""[Service]
StandardInput=socket
StandardOutput=null
StandardError=null
ExecStart={PROGRAM} receive
NoNewPrivileges=yes
CapabilityBoundingSet=
UMask=0077
LimitCORE=0
TasksMax=4
MemoryMax=48M
MemorySwapMax=0
SuccessExitStatus=SIGALRM
RuntimeMaxSec={LIMIT + 5}
TimeoutStopSec=5
""")
    (UNITS / "domain-admit@.service").write_text("""[Unit]
CollectMode=inactive-or-failed
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB -m domain_system.admission admit %i
StandardOutput=null
StandardError=null
NoNewPrivileges=yes
LimitCORE=0
MemoryMax=128M
TasksMax=16
TimeoutStartSec=40
""")
    (UNITS / "domain-contact-cleanup.service").write_text(f"""[Service]
Type=oneshot
ExecStart={PROGRAM} collect
NoNewPrivileges=yes
CapabilityBoundingSet=
UMask=0077
LimitCORE=0
TasksMax=4
MemoryMax=48M
MemorySwapMax=0
TimeoutStartSec=260
StandardOutput=null
StandardError=null
""")
    (UNITS / "domain-contact-cleanup.timer").write_text("""[Timer]
OnBootSec=30
OnUnitInactiveSec=30
AccuracySec=5
""")
    timers = UNITS / "timers.target.wants"
    timers.mkdir(exist_ok=True)
    (timers / "domain-contact-cleanup.timer").symlink_to("../domain-contact-cleanup.timer")
    wants = UNITS / "sockets.target.wants"
    wants.mkdir(exist_ok=True)
    (wants / "domain-contact.socket").symlink_to("../domain-contact.socket")


def main() -> None:
    signal.alarm(LIMIT)
    match sys.argv[1:]:
        case ["collect"] if os.getuid() == os.geteuid() == 0:
            collect(registry())
        case ["receive"] if os.getuid() == os.geteuid() == 0:
            from domain_system.online import running

            owner = running(Path("/etc/domain-system"), HOMES)
            book = owner.registry.book
            with socket.socket(fileno=0) as connection:
                try:
                    receive(connection, book, owner.contact_plan)
                except (
                    OSError,
                    ValueError,
                    TypeError,
                    KeyError,
                    RecursionError,
                    subprocess.SubprocessError,
                ):
                    # A denied, interrupted or undelivered exchange closes without a reply.
                    # The forced command still fails. Keep the listener ready for repair.
                    return
        case ["relay", who, generation]:
            relay(key(who), generation, sys.stdin.buffer, sys.stdout.buffer)
        case _:
            raise ValueError


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
