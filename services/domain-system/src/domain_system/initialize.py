"""Construct the volatile system state before handing PID 1 to systemd."""

import json
import os
import pwd
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from domain_system import (
    claims,
    contact_ssh,
    coverage,
    hosting,
    inputs,
    online,
    publishers,
    runtime,
    wakes,
)
from domain_system.account_registry import Publication, ThreadAccess
from domain_system.accounts import HOMES, Directory, User, read_directory, unique_fields
from domain_system.contact_setup import key, notification_origin
from domain_system.contacts import require
from domain_system.interface import Identity

CONFIG = Path("/etc/domain-system")
SYSTEMD = "/usr/lib/systemd/systemd"


@dataclass(frozen=True)
class Limits:
    cpu_percent: int
    memory_bytes: int
    tasks: int

    def slice_config(self) -> str:
        for value in (self.cpu_percent, self.memory_bytes, self.tasks):
            if type(value) is not int or value <= 0:
                raise ValueError("Limits must be positive")
        return (
            "[Slice]\n"
            f"CPUQuota={self.cpu_percent}%\n"
            f"MemoryMax={self.memory_bytes}\n"
            "MemorySwapMax=0\n"
            f"TasksMax={self.tasks}\n"
        )


def require_storage(paths: list[Path]) -> None:
    """Require mounts from one allocation with active kernel user quotas."""
    mounts = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
    expected = paths[0].stat().st_dev
    for path in paths:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_dev != expected:
            raise ValueError("Untrusted storage")
        matches = [fields for fields in mounts if fields[4] == str(path)]
        if len(matches) != 1 or "usrquota" not in matches[0][-1].split(","):
            raise ValueError("Missing quota allocation")
        if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            raise ValueError("Unprotected shared storage")
    if paths[0].stat().st_mode & 0o022:
        raise ValueError("Writable home root")


def remember_directory(source: bytes, directory: Directory, parent: Path) -> None:
    """Validate and preserve UID reservations before opening any session."""
    record = parent / ".identities"
    if record.is_symlink():
        raise ValueError("Invalid identity record")
    if record.exists():
        if (
            not record.is_file()
            or record.stat().st_uid != os.geteuid()
            or record.stat().st_mode & 0o077
        ):
            raise ValueError("Unprotected identity record")
        before = read_directory(record.read_bytes())
        directory.check_successor(before)
        if coverage.responsibilities(before) or coverage.responsibilities(directory):
            plan = contact_ssh.declarations((CONFIG / "contacts.json").read_bytes())
            coverage.replacement(before, directory, contact_ssh.registry(), plan)
    elif any(parent.iterdir()):
        raise ValueError("Missing identity record on populated storage")
    temp = parent / ".identities.new"
    with temp.open("wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(source)
        stream.flush()
        os.fsync(stream.fileno())
    temp.replace(record)
    fd = os.open(parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def visible_users(directory: Directory) -> dict[str, Identity]:
    visible: dict[str, Identity] = {
        str(user.uid): Identity(identity=user.identity, name=user.name, groups={})
        for user in directory.active_users()
    }
    for group in directory.groups:
        if group.state != "active":
            continue
        members = directory.membership(group)
        for user in visible.values():
            if user["name"] in members:
                user["groups"][group.name] = group.identity
    return visible


def provision_groups(directory: Directory) -> None:
    for group in directory.groups:
        if group.state != "active":
            continue
        members = directory.membership(group)
        command = ["/usr/sbin/groupadd", "--gid", str(group.gid)]
        if members:
            command.extend(["--users", ",".join(members)])
        subprocess.run([*command, group.name], capture_output=True, check=True)


def ensure_home(user: User) -> None:
    try:
        user.home.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        os.chown(user.home, user.uid, user.uid, follow_symlinks=False)
    info = user.home.lstat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != (user.uid, user.uid):
        raise ValueError("Home ownership mismatch")
    user.home.chmod(0o700)


def enrollment(user: User, thread: ThreadAccess | None = None) -> bytes:
    public = CONFIG / "authorized" / user.identity
    if thread is not None:
        require(
            thread.scope.subject == UUID(user.identity)
            and not public.exists()
            and user.name not in claims.published()
        )
        if thread.login is None:
            raise ValueError("Login requires verified contact")
        return (thread.login + "\n").encode("ascii")
    if user.name in claims.published():
        if public.exists():
            raise ValueError("Conflicting enrollment")
        return b""
    info = public.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022 or not info.st_size:
        raise ValueError("Invalid key enrollment")
    return public.read_bytes()


def add_user(user: User, *, held: bool = False) -> None:
    subprocess.run(
        [
            "/usr/sbin/useradd",
            "--uid",
            str(user.uid),
            "--user-group",
            "--no-create-home",
            "--no-log-init",
            *(["--expiredate", "1970-01-02"] if held else []),
            "--home-dir",
            str(user.home),
            "--shell",
            "/bin/bash",
            user.name,
        ],
        capture_output=True,
        check=True,
    )


def configure_user(user: User, slice_config: str) -> None:
    account = pwd.getpwnam(user.name)
    if (account.pw_uid, account.pw_gid, account.pw_dir) != (user.uid, user.uid, str(user.home)):
        raise ValueError("User numbering mismatch")
    ensure_home(user)
    inputs.prepare(user)
    policy = Path(f"/run/systemd/system/user-{user.uid}.slice.d")
    policy.mkdir(parents=True, exist_ok=True)
    (policy / "50-domain.conf").write_text(slice_config)


def authorize(user: User, keys: bytes) -> None:
    authorized = Path("/etc/ssh/domain-users")
    authorized.mkdir(mode=0o755, exist_ok=True)
    entry = authorized / user.name
    candidate = authorized / ".new"
    candidate.write_bytes(keys)
    candidate.chmod(0o644)
    candidate.replace(entry)


def limits_config() -> str:
    return Limits(
        **json.loads((CONFIG / "limits.json").read_bytes(), object_pairs_hook=unique_fields)
    ).slice_config()


def provision(user: User, limits: str, thread: ThreadAccess | None = None) -> None:
    keys = enrollment(user, thread)
    add_user(user)
    configure_user(user, limits)
    authorize(user, keys)
    if user.linger or (thread is not None and thread.login is not None):
        linger = Path("/var/lib/systemd/linger")
        linger.mkdir(parents=True, exist_ok=True)
        (linger / user.name).touch()


def prepare_accounts(source: bytes, directory: Directory, limits: str, *, fresh: bool) -> str:
    """Only first enrollment populates the durable registry from deployment inputs."""
    if fresh:
        directory.check_image(hosting.load(CONFIG, directory).allocated)
        remember_directory(source, directory, HOMES)
    else:
        require(read_directory((HOMES / ".identities").read_bytes()) == directory)
    book = contact_ssh.bootstrap(fresh)
    seed = (CONFIG / "contacts.json").read_bytes()
    owner = online.load(CONFIG, book, directory, seed)
    if fresh:
        assignments = contact_ssh.assignments(owner.plan, directory)
        book.reconcile(directory, assignments)
        owner.registry.initialize(directory, assignments)
    owner.registry.reap()
    state = owner.publication()
    plan = owner.setup(state)
    holds = list(book.path.parent.glob("hold-*"))
    for marker in holds:
        who = key(marker.name.removeprefix("hold-"))
        if who in plan:
            book.revoke(book.current(plan[who].scope))
        marker.unlink()
    # A drained restart finishes any interrupted contact withdrawal before publication.
    if holds:
        state = owner.publication()
    state.requested.check_image(owner.policy.allocated)
    publishers.install(state.requested)
    runtime.prepare(state.requested)
    with hosting.FROZEN.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(owner.policy.digest)
    inputs.install()
    Path("/etc/ssh/domain-users").mkdir(mode=0o755, exist_ok=True)
    contact_ssh.install(owner.setup(state), seed, limits)
    from domain_system import account_service, placement, thread_service, waits

    waits.install()
    thread_service.install(state.requested, owner.policy)
    lookup = install_access(state, limits, allow_invitations=bool(owner.policy.invitations))
    placement.install(state.requested, online=owner.policy.publishing is not None)
    account_service.install(owner.registry, state)
    return lookup


def install_access(state: Publication, limits: str, *, allow_invitations: bool = False) -> str:
    """Construct the volatile Linux view only from current verified contact proofs."""
    directory = state.requested
    current = state.admitted
    lookup = claims.install(
        directory, CONFIG / "claims.json", limits, state.offers(), allow_invitations
    )
    wakes.install(current, CONFIG / "wakes.json", online=state.wakes)
    admitted = {u.identity for u in current.active_users()}
    for user in directory.active_users():
        if user.identity in admitted:
            provision(user, limits, state.threads.get(UUID(user.identity)))
        else:
            ensure_home(user)
    provision_groups(current)
    Path("/etc/domain-identities.json").write_text(json.dumps(visible_users(current)))
    return lookup


def initialize() -> None:
    if os.getpid() != 1 or os.geteuid() != 0:
        raise RuntimeError("Container initialization only")
    os.umask(0o022)
    config = CONFIG.lstat()
    if not stat.S_ISDIR(config.st_mode) or config.st_uid or config.st_mode & 0o077:
        raise ValueError("Unprotected System configuration")
    notification_origin(CONFIG / "notification-origin")
    source = (CONFIG / "directory.json").read_bytes()
    directory = read_directory(source)
    limits = limits_config()
    require_storage(
        [
            HOMES,
            Path("/tmp"),
            Path("/var/tmp"),
            runtime.RUNTIME,
            Path("/run/lock"),
            Path("/dev/shm"),
        ]
    )
    from domain_system import notice_service

    (revision,) = sys.argv[1:]
    fresh = not any(HOMES.iterdir())
    lookup = prepare_accounts(source, directory, limits, fresh=fresh)
    notice_service.install(revision, fresh=fresh)
    settings = Path("/etc/ssh/sshd_config.d/00-domain.conf")
    settings.write_text(
        "PermitRootLogin no\n"
        "DenyUsers domain-pub-*\n"
        "PasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\n"
        "AuthenticationMethods publickey\n"
        "DisableForwarding yes\n"
        "PermitUserRC no\n"
        f"HostKey {CONFIG}/ssh_host_ed25519_key\n"
        "AuthorizedKeysFile /etc/ssh/domain-users/%u\n" + lookup
    )
    os.execv(SYSTEMD, [SYSTEMD])


if __name__ == "__main__":
    try:
        initialize()
    except Exception:
        raise SystemExit("System initialization refused") from None
