"""OpenSSH self-service for preauthorized human domain users."""

import hashlib
import json
import os
import pwd
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from domain_config.ssh import public_key

from domain_system.accounts import CLAIM_LOGIN as LOGIN
from domain_system.accounts import CLAIM_UID as UID
from domain_system.accounts import (
    HOMES,
    Directory,
    canonical,
    check_purpose,
    unique_fields,
)
from domain_system.authority import private_parent, setup_login
from domain_system.interface import VERSION, identity_for

STATE = HOMES / ".claims"
POLICY = Path("/etc/domain-claims.json")
PROGRAM = "/usr/bin/python3 -IB -m domain_system.claims"
SSH = f"AuthorizedKeysCommand {PROGRAM} keys %u\nAuthorizedKeysCommandUser {LOGIN}\n"
PREFIX = f"domain --require-version {VERSION} account"


@dataclass(frozen=True)
class Offer:
    identity: str
    grant: str
    purpose: str
    key: str

    def __post_init__(self) -> None:
        canonical(self.identity)
        canonical(self.grant)
        check_purpose(self.purpose)
        public_key(self.key)

    @property
    def fingerprint(self) -> str:
        # Bind an activation to the stable identity, credential and purpose, never the login.
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()

    def open(self) -> bool:
        return not os.path.lexists(self.marker.parent / "closed")

    def claimed(self) -> bool:
        return self.open() and self.marker.is_file() and self.marker.read_bytes() == b"1"

    @property
    def marker(self) -> Path:
        return STATE / self.grant / "claimed"


def declarations(path: Path, directory: Directory) -> dict[str, Offer]:
    """One grant per user, one purpose per personal key."""
    if not path.exists():
        return {}
    raw: dict[str, dict[str, str]] = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
    if type(raw) is not dict:
        raise ValueError
    active = {u.identity: u.name for u in directory.active_users()}
    records: dict[str, Offer] = {}
    for identity, values in raw.items():
        if type(values) is not dict or set(values) != {"grant", "purpose", "key"}:
            raise ValueError
        offer = Offer(identity=identity, **values)
        if identity not in active or (path.parent / "authorized" / identity).exists():
            raise ValueError
        records[active[identity]] = offer
    if len({o.grant for o in records.values()}) != len(records) or len(
        {o.key for o in records.values()}
    ) != len(records):
        raise ValueError
    return records


def reconcile(offers: dict[str, Offer], *, close_absent: bool = True) -> None:
    """Only the System can create, retire or assign a grant. The handler can set one byte."""
    private_parent(STATE, 0o710)
    os.chown(STATE, -1, UID)
    current = {o.grant: o for o in offers.values()}
    if len(current) != len(offers):
        raise ValueError
    stage = STATE / ".new"
    # Only root can write this parent. A crash before rename never publishes
    # a partial claim or destroys the marker of an accepted invitation.
    if stage.exists():
        private_parent(stage, 0o710)
        for leaf in ("binding", "claimed"):
            (stage / leaf).unlink(missing_ok=True)
        stage.rmdir()
    for folder in STATE.iterdir() if close_absent else ():
        private_parent(folder, 0o710)
        if canonical(folder.name) not in current:
            (folder / "closed").touch(mode=0o600, exist_ok=True)
    for offer in current.values():
        folder = offer.marker.parent
        pin = folder / "binding"
        if not folder.exists():
            private_parent(stage, 0o710)
            os.chown(stage, -1, UID)
            (stage / "binding").write_text(offer.fingerprint)
            (stage / "binding").chmod(0o600)
            with (stage / "claimed").open("xb") as f:
                os.fchown(f.fileno(), -1, UID)
                os.fchmod(f.fileno(), 0o660)
            stage.rename(folder)
        if (
            (folder / "closed").exists()
            or pin.read_text() != offer.fingerprint
            or folder.stat().st_gid != UID
        ):
            raise ValueError("Withdrawn or changed grant")
        info = offer.marker.lstat()
        if (
            info.st_uid != os.geteuid()
            or info.st_gid != UID
            or info.st_nlink != 1
            or info.st_mode != stat.S_IFREG | 0o660
            or info.st_size > 1
        ):
            raise ValueError


def install(
    directory: Directory,
    path: Path,
    limits: str,
    issued: dict[str, Offer],
    allow_invitations: bool,
) -> str:
    offers = declarations(path, directory)
    if not offers.keys().isdisjoint(issued):
        raise ValueError
    offers.update(issued)
    if offers or STATE.exists() or allow_invitations:
        reconcile(offers)
    if not offers and not allow_invitations:
        return ""
    setup_login(LOGIN, UID, limits)
    publish(offers)
    return SSH


def publish(offers: dict[str, Offer]) -> None:
    """Publish exactly the current login and grant for each claimant."""
    stage = POLICY.with_suffix(".new")
    stage.unlink(missing_ok=True)
    with stage.open("x") as f:
        os.fchown(f.fileno(), -1, UID)
        os.fchmod(f.fileno(), 0o640)
        json.dump({name: asdict(o) for name, o in offers.items()}, f)
    stage.replace(POLICY)


def published() -> dict[str, Offer]:
    if not POLICY.exists():
        return {}
    raw: dict[str, dict[str, str]] = json.loads(
        POLICY.read_bytes(), object_pairs_hook=unique_fields
    )
    return {name: Offer(**record) for name, record in raw.items()}


def withdraw(name: str, identity: str, grant: str) -> None:
    """Fence a generation, including forced commands established before replacement."""
    folder = STATE / canonical(grant)
    if folder.exists():
        private_parent(folder, 0o710)
        (folder / "closed").touch(mode=0o600, exist_ok=True)
    current = published()
    if name in current and current[name].grant == grant:
        if current[name].identity != identity:
            raise ValueError
        del current[name]
        publish(current)


def issue(name: str, offer: Offer) -> None:
    current = published()
    if current.get(name, offer) != offer:
        raise ValueError
    reconcile({name: offer}, close_absent=False)
    publish(current | {name: offer})


def keys(offers: dict[str, Offer], name: str) -> list[str]:
    """The SSH daemon alone consumes these lines. Never log them."""
    if name == LOGIN:
        return [
            f'restrict,command="{PROGRAM} offer {o.grant}" {o.key}'
            for o in offers.values()
            if o.open()
        ]
    offer = offers.get(name)
    if offer and offer.claimed():
        return [offer.key]
    return []


def request(offers: dict[str, Offer], grant: str, command: str) -> dict[str, object]:
    ((name, offer),) = [(n, o) for n, o in offers.items() if o.grant == grant]
    if not offer.open():
        raise ValueError
    if command == f"{PREFIX} claim {offer.purpose}":
        with offer.marker.open("r+b", buffering=0) as f:
            if f.write(b"1") != 1:
                raise OSError
            os.fsync(f.fileno())
    elif command != f"{PREFIX} status":
        raise ValueError
    return {
        "version": VERSION,
        "name": name,
        "identity": offer.identity,
        "purpose": offer.purpose,
        "claimed": offer.marker.read_bytes() == b"1",
    }


def main() -> None:
    if os.getuid() != UID or os.geteuid() != UID:
        raise ValueError
    action, value = sys.argv[1:]
    offers = published()
    if action == "keys":
        if value != LOGIN:
            if value not in offers:
                return
            actor = identity_for(pwd.getpwnam(value).pw_uid)
            if actor["identity"] != offers[value].identity or actor["name"] != value:
                return
        for key in keys(offers, value):
            print(key)
    elif action == "offer":
        print(json.dumps(request(offers, value, os.environ["SSH_ORIGINAL_COMMAND"])))
    else:
        raise ValueError


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
