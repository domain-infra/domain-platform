"""Bounded owner alerts. The read side also runs on the host without System imports."""

import fcntl
import json
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import UUID

FAULTS = frozenset(
    {
        "delivery-unconfirmed",
        "delivery-exhausted",
        "delivery-revoked",
        "delivery-expired",
        "notice-unavailable",
    }
)
STATES = FAULTS | {"clear", "recovering", "recovered", "retrying", "stale", "unknown"}
LIMIT = 1024


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("Invalid notice alert")


def path(parent: Path, resource: str) -> Path:
    require(bool(re.fullmatch("[a-z][a-z0-9-]{0,47}", resource)))
    info = parent.lstat()
    require(
        parent.is_absolute()
        and parent.resolve(strict=True) == parent
        and info.st_mode == stat.S_IFDIR | 0o700
        and info.st_uid == os.geteuid()
    )
    return parent / f"notices-{resource}.alert"


@dataclass(frozen=True)
class Alert:
    """Keep one current or most recent incident, with no contacts or approval contents."""

    entity: str
    revision: str
    checked: int
    deadline: int
    retrying: bool
    fault: str = ""
    opened: int = 0
    resolved: int = 0

    def __post_init__(self) -> None:
        require(
            type(self.entity) is str
            and str(UUID(self.entity)) == self.entity
            and UUID(self.entity).int > 0
        )
        require(type(self.revision) is str and bool(re.fullmatch("[0-9a-f]{40}", self.revision)))
        require(
            all(
                type(n) is int and 0 <= n <= 253402300799
                for n in (self.checked, self.deadline, self.opened, self.resolved)
            )
        )
        require(
            0 < self.checked < self.deadline <= self.checked + 300 and type(self.retrying) is bool
        )
        if self.fault:
            require(self.fault in FAULTS and 0 < self.opened <= self.checked)
            require(self.resolved == 0 or self.opened <= self.resolved <= self.checked)
        else:
            require(self.fault == "" and self.opened == self.resolved == 0)

    def state(self, now: int) -> str:
        if now < self.checked:
            return "unknown"
        if now > self.deadline:
            return "stale"
        if self.fault and not self.resolved:
            return "recovering" if self.retrying else self.fault
        if self.retrying:
            return "retrying"
        return "recovered" if self.resolved else "clear"

    def encode(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("ascii")


def read(target: Path) -> Alert:
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(
            info.st_uid == os.geteuid()
            and info.st_mode == stat.S_IFREG | 0o600
            and info.st_nlink <= 1
            and 0 < info.st_size <= LIMIT
        )
        raw = stream.read(LIMIT + 1)
    alert = Alert(**json.loads(raw))
    require(alert.encode() == raw)
    return alert


def record(
    parent: Path,
    resource: str,
    entity: UUID,
    revision: str,
    when: int,
    ttl: int,
    *,
    fault: str,
    retrying: bool,
    accepted: bool,
) -> None:
    """Coalesce repeated failures. Only a confirmed healthy observation resolves one."""
    require(not (accepted and (retrying or fault)))
    require(not (retrying and fault))
    target = path(parent, resource)
    lock = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Independent timers can finish together. Wait for the short local
        # update under the worker deadline. Provider calls finish before this lock.
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            old = read(target)
        except FileNotFoundError:
            old = None
        opened = when if fault else 0
        resolved = 0
        if old:
            require(old.entity == str(entity) and old.checked <= when)
            if old.fault and not old.resolved:
                opened = old.opened
                # An unavailable collector or an empty inbox says nothing
                # about recovery of a previously failed contact.
                if old.fault.startswith("delivery-") and not accepted:
                    fault = old.fault
                elif not fault:
                    fault = old.fault
                    resolved = 0 if retrying else when
            elif old.retrying and not (accepted or retrying or fault):
                fault = "delivery-unconfirmed"
                opened = when
            elif old.resolved and not fault:
                opened, fault, resolved = old.opened, old.fault, old.resolved
        new = Alert(str(entity), revision, when, when + ttl, retrying, fault, opened, resolved)
        with tempfile.NamedTemporaryFile(dir=parent, delete=False) as temporary:
            try:
                temporary.write(new.encode())
                temporary.flush()
                os.fsync(temporary.fileno())
                os.replace(temporary.name, target)
                os.fsync(lock)
            finally:
                Path(temporary.name).unlink(missing_ok=True)
    finally:
        os.close(lock)


def observe(home: Path, resource: str, revision: str, now: int) -> str:
    pool = (home / ".local/share/domain-system").resolve(strict=True)
    target = path(pool / "home/.contacts", resource)
    alert = read(target)
    plan = home / ".config/domain-system/config/notices.json"
    info = plan.lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o022
        and info.st_size <= 16384
    )
    enrollment: dict[str, dict[str, dict[str, str]]] = json.loads(plan.read_bytes())
    require(
        alert.revision == revision and enrollment["schedules"][resource]["entity"] == alert.entity
    )
    return alert.state(now)


if __name__ == "__main__":
    try:
        require(os.getuid() == os.geteuid() > 0)
        request: dict[str, str] = json.load(sys.stdin)
        require(request.keys() == {"resource", "revision"})
        print(observe(Path.home(), request["resource"], request["revision"], int(time.time())))
    except Exception:
        raise SystemExit("Notice alert unavailable") from None
