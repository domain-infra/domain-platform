"""One private verifier request, under System custody, without a shell or a login."""

import base64
import json
import os
import signal
import sys
from uuid import UUID

from domain_notifications.enrollment import Client

from domain_system import admission, contact_ssh, online, passkeys
from domain_system.accounts import HOMES, unique_fields
from domain_system.authority import locked
from domain_system.contact_setup import Message, Setup, answer, key
from domain_system.contacts import Contacts, Scope, require
from domain_system.initialize import CONFIG
from domain_system.interface import VERSION

LIMIT = 65536


def credentials(keys: tuple[passkeys.Credential, ...]) -> dict[str, str]:
    return {key.handle.hex(): base64.b64encode(key.public).decode("ascii") for key in keys}


def reviewer(owner: online.Owner, subject: UUID) -> Message:
    """Under the publication lock, require ordinary Linux access and a live device."""
    state = owner.publication()
    require(state.commissioned)
    active = admission.effective(state.admitted)
    require(any(u.identity == str(subject) for u in active.active_users()))
    with owner.registry.book.write() as (db, _):
        require(
            not db.execute(
                "SELECT 1 FROM account_changes WHERE subject=? AND completed IS NULL",
                (str(subject),),
            ).fetchone()
        )
        keys = passkeys.available(db, subject)
        require(bool(keys))
    return {"credentials": credentials(keys)}


def update(book: Contacts, session: passkeys.Session, data: Message) -> None:
    raw = data.pop("witness")
    witness = None if raw is None else answer(raw)
    if "remove" in data:
        require(data.keys() == {"remove"})
        passkeys.change(book, session, witness, remove=answer(data["remove"]))
    else:
        require(data.keys() == {"handle", "public"})
        public = data["public"]
        if type(public) is not str:
            raise ValueError
        credential = passkeys.Credential(
            answer(data["handle"]), base64.b64decode(public, validate=True)
        )
        passkeys.change(book, session, witness, add=credential)


def guided(owner: online.Owner, subject: UUID, action: str, data: Message) -> Message:
    """Hold the exclusive setup lock through one short verifier exchange."""
    entry = owner.contact_plan()[subject]
    require(entry.scope == Scope(subject) and not contact_ssh.hold(subject).exists())
    book = owner.registry.book
    pairing = answer(data.pop("pairing"))
    with book.write() as (db, _):
        session = passkeys.current(db, subject, entry.generation, pairing)
        if action == "setup":
            require(not data)
            return {
                "revision": session.revision.hex(),
                "expires": session.expires,
                "credentials": credentials(session.keys),
                "initial": not owner.designation.closed(db),
            }
    require(answer(data.pop("revision")) == session.revision)
    if action == "change":
        update(book, session, data)
        return {"status": "changed"}
    require(action == "device")
    witness = answer(data.pop("witness"))
    require(any(key.handle == witness for key in session.keys))
    operation = data.pop("operation")
    require(operation in ("begin", "challenge", "confirm", "status", "withdraw", "prefer"))
    require(data.keys().isdisjoint({"action", "identity", "version"}))
    setup = Setup(book, entry.scope, contact_ssh.activate, CONFIG / "notification-origin")
    return setup.manage(
        dict(data, action=operation, identity=str(subject), version=VERSION),
        Client(contact_ssh.exchange),
    )


def dispatch(message: Message) -> Message:
    data = message.copy()
    version = data.pop("version")
    require(type(version) is int and version == VERSION)
    subject = key(data.pop("subject"))
    action = data.pop("action")
    if type(action) is not str:
        raise ValueError
    if action == "review":
        require(not data)
        with locked():
            return reviewer(online.running(CONFIG, HOMES), subject)
    require(action in ("setup", "change", "device"))
    owner = online.running(CONFIG, HOMES)
    # Check before creating a per-user lock. Unrecognized IDs cannot consume disk.
    require(subject in owner.contact_plan())
    with contact_ssh.setup_lock(subject, exclusive=True):
        return guided(owner, subject, action, data)


def main() -> None:
    # Host service credentials are intentionally absent. Only the fixed,
    # owner-installed socket action may run this command inside System.
    require(os.getuid() == os.geteuid() == 0 and CONFIG.is_dir())
    os.umask(0o077)
    signal.alarm(55)
    raw = sys.stdin.buffer.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT)
    data: Message = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields)
    require(type(data) is dict)
    response = {"version": VERSION, "subject": data["subject"], "result": dispatch(data)}
    output = json.dumps(response, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    require(len(output) <= LIMIT)
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
