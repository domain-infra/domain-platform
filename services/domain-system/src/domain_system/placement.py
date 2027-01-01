"""Install participant code under an enrolled service UID on the Domain System."""

import base64
import hashlib
import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import zipfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from domain_delegation import decode
from domain_delegation.schema import check, key, mapping
from domain_delegation.transport import ROOT, credentials, receive

from domain_system import admission, publisher_storage, publishers
from domain_system.accounts import HOMES, Directory, PublisherAccount
from domain_system.authority import locked, private_parent
from domain_system.interface import identity_for
from domain_system.publisher_storage import LIMIT

UNITS = Path("/run/systemd/system")
SOCKET = ROOT.parent / "placement.sock"
STORE = HOMES / publisher_storage.STORE_NAME
OUTCOMES = (b"ready", b"healthy", b"unchanged", b"activated")


def verify_manifest(data: bytes, owner: str, generation: str) -> None:
    revision = mapping(json.loads(data)).get("revision")
    check(type(revision) is str and bool(re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", revision)))
    release = {"revision": revision, "owner": owner, "generation": generation}
    check(data == json.dumps(release, sort_keys=True).encode())


def verify_artifact(data: bytes, owner: str, generation: str) -> None:
    """Verify the version 1 publisher format without importing or extracting its code."""
    check(0 < len(data) <= 95 * 1024)
    expected = io.BytesIO()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive, zipfile.ZipFile(expected, "w") as copy:
            *modules, manifest = archive.namelist()
            check(manifest == "release.json" and "__main__.py" in modules)
            check(modules == sorted(set(modules)) and manifest not in modules)
            check(sum(entry.file_size for entry in archive.infolist()) <= len(data))
            for entry in archive.infolist():
                check(entry.compress_type == zipfile.ZIP_STORED and entry.flag_bits == 0)
                check(entry.compress_size == entry.file_size)
                name = entry.filename
                payload = archive.read(entry)
                if name == manifest:
                    check(len(payload) <= 256)
                    verify_manifest(payload, owner, generation)
                else:
                    check(bool(re.fullmatch(r"(?:[a-z_][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", name)))
                copy.writestr(zipfile.ZipInfo(name), payload)
    except (zipfile.BadZipFile, RuntimeError):
        raise ValueError("Invalid publisher archive") from None
    # Require a single unambiguous archive including its local headers and end record.
    check(expected.getvalue() == data)


@dataclass(frozen=True, slots=True)
class Request:
    action: str
    owner: str
    generation: str
    digest: str
    previous: str | None
    artifact: bytes

    @classmethod
    def read(cls, data: bytes) -> "Request":
        item = decode(data, LIMIT)
        check(
            item.keys()
            == {"version", "action", "owner", "generation", "digest", "previous", "artifact"}
        )
        check(type(item["version"]) is int and item["version"] == 1)
        action = item["action"]
        digest = item["digest"]
        previous = item["previous"]
        code = item["artifact"]
        if type(action) is not str or action not in ("preflight", "deploy", "live"):
            raise ValueError
        if type(digest) is not str or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError
        if previous is not None and (
            type(previous) is not str or not re.fullmatch("[0-9a-f]{64}", previous)
        ):
            raise ValueError
        if type(code) is not str:
            raise ValueError
        owner = str(key(item["owner"]))
        generation = str(key(item["generation"]))
        artifact = base64.b64decode(code, validate=True)
        if action == "deploy":
            check(hashlib.sha256(artifact).hexdigest() == digest)
            verify_artifact(artifact, owner, generation)
        else:
            check(not artifact)
        return cls(
            action,
            owner,
            generation,
            digest,
            previous,
            artifact,
        )


def assignment(directory: Directory, actor: str, request: Request) -> PublisherAccount:
    (account,) = (p for p in directory.publishers if p.identity == request.owner)
    if account.state != "active" or account.deployer is None:
        raise ValueError
    check(str(account.generation) == request.generation)
    check(actor in directory.recipients(account.deployer))
    return account


def service(account: PublisherAccount) -> str:
    return f"domain-publisher-{account.uid}.service"


def release(account: PublisherAccount) -> Path:
    return STORE / account.identity / f"{account.generation}.pyz"


def provision(account: PublisherAccount) -> None:
    """PID 1 owns the release directory. The service owns only its private state."""
    parent = release(account).parent
    private_parent(parent)
    state = parent / "state"
    try:
        state.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        state.chmod(0o700)
        os.chown(state, account.uid, account.uid)
    publisher_storage.verify_state(state.lstat(), account)
    name = service(account)
    (UNITS / name).write_text(f"""[Unit]
Description=Domain publisher {account.identity}
ConditionPathExists={release(account)}
StartLimitIntervalSec=60
StartLimitBurst=4
[Service]
Type=notify
NotifyAccess=main
User={account.name}
Group={account.name}
WorkingDirectory={state}
ExecStart=/usr/bin/python3 -IB {release(account)} {account.identity} {account.generation}
NoNewPrivileges=yes
CapabilityBoundingSet=
UMask=0077
TasksMax=16
CPUQuota=25%
MemoryMax=96M
MemorySwapMax=0
LimitCORE=0
TimeoutStartSec=12
TimeoutStopSec=5
Restart=on-failure
RestartSec=3
StandardOutput=null
StandardError=null
""")
    enable("multi-user", name)


def enable(target: str, name: str) -> None:
    wants = UNITS / (target + ".target.wants")
    wants.mkdir(exist_ok=True)
    (wants / name).symlink_to("../" + name)


def install(directory: Directory, *, online: bool = False) -> None:
    assigned = [p for p in directory.publishers if p.state == "active" and p.deployer is not None]
    if not assigned and not online:
        return
    check(os.geteuid() == 0)
    if assigned:
        private_parent(STORE)
    for account in assigned:
        provision(account)
    (UNITS / "domain-placement.socket").write_text(f"""[Socket]
ListenSequentialPacket={SOCKET}
SocketMode=0666
PassCredentials=true
Backlog=8
""")
    (UNITS / "domain-placement.service").write_text("""[Unit]
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/python3 -IB -m domain_system.placement serve
NoNewPrivileges=yes
UMask=0077
LimitCORE=0
MemoryMax=96M
TasksMax=8
StandardOutput=null
StandardError=null
""")
    enable("sockets", "domain-placement.socket")


def installed(account: PublisherAccount) -> str | None:
    path = release(account)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    publisher_storage.verify_program(info, account)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def publish(account: PublisherAccount, data: bytes) -> None:
    """Stop before atomic replacement so an old process cannot attest to new code."""
    path = release(account)
    stage = path.parent / ".incoming"
    stage.unlink(missing_ok=True)
    with stage.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fchown(stream.fileno(), 0, account.uid)
        os.fchmod(stream.fileno(), 0o640)
        os.fsync(stream.fileno())
    stage.replace(path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def control(account: PublisherAccount, command: str) -> bool:
    check(command in {"is-active", "stop", "start"})
    proc = subprocess.run(
        ["/usr/bin/systemctl", command, service(account)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=19,
    )
    if command == "is-active":
        return proc.returncode == 0 and proc.stdout.strip() == b"active"
    check(proc.returncode == 0)
    return True


def healthy(account: PublisherAccount) -> bool:
    if not control(account, "is-active"):
        return False
    try:
        info = (ROOT / account.identity / "operations.sock").lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISSOCK(info.st_mode) and info.st_uid == account.uid and info.st_nlink == 1


def authorized(uid: int, request: Request) -> PublisherAccount:
    with locked():
        actor = identity_for(uid)["identity"]
        account = assignment(admission.current()[1], actor, request)
        publishers.verify(account)
        return account


def apply(uid: int, request: Request) -> bytes:
    account = authorized(uid, request)
    current = installed(account)
    same = current == request.digest
    if request.action == "live":
        check(same and healthy(account))
        return b"healthy"
    check(same or current == request.previous)
    if request.action == "preflight":
        return b"ready"
    if same and healthy(account):
        return b"unchanged"
    control(account, "stop")
    check(account == authorized(uid, request) and installed(account) == current)
    if not same:
        publish(account, request.artifact)
    check(installed(account) == request.digest)
    control(account, "start")
    check(healthy(account))
    return b"activated"


def serve() -> None:
    check(os.geteuid() == 0)
    with socket.socket(fileno=3) as listener:
        check(listener.getsockname() == str(SOCKET))
        listener.settimeout(3)
        while True:
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                return
            with peer:
                peer.settimeout(2)
                try:
                    uid = credentials(peer)[1]
                    check(1000 <= uid < 60000)
                    request = Request.read(receive(peer, LIMIT, server=True))
                    with publishers.gate(authorized(uid, request).uid):
                        response = apply(uid, request)
                except Exception:
                    response = b"refused"
                with suppress(OSError):
                    peer.send(response)


def client() -> None:
    data = sys.stdin.buffer.read(LIMIT + 1)
    Request.read(data)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(45)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        peer.connect(str(SOCKET))
        check(credentials(peer)[1] == 0)
        check(peer.send(data) == len(data))
        reply = receive(peer, 32, server=False)
        check(reply in OUTCOMES)
        print(reply.decode("ascii"))


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["serve"]:
            serve()
        elif len(sys.argv) == 1:
            client()
        else:
            raise ValueError
    except Exception:
        raise SystemExit("Placement refused") from None
