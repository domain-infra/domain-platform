"""Short-lived browser ceremonies. System is the sole durable enrollment authority."""

import base64
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from domain_approvals.client import Message, key
from fido2.webauthn import (
    AttestedCredentialData,
    PublicKeyCredentialUserEntity,
    RegistrationResponse,
    ResidentKeyRequirement,
)

from domain_approval_portal import identity
from domain_approval_portal.identity import (
    MAX_OPEN,
    UV,
    VERIFICATION,
    Exchange,
    Party,
    assertion,
    digest,
    handle,
    keys,
    mapping,
    require,
)

LIFETIME = 300


@dataclass(frozen=True, slots=True, repr=False)
class Challenge:
    token: str
    expires: float
    revision: str
    purpose: str
    state: object
    target: str | None = None
    staged: AttestedCredentialData | None = None


@dataclass(slots=True, repr=False)
class Session:
    subject: UUID
    pairing: str
    deadline: float
    pending: Challenge | None = None
    revision: str | None = None
    witness: str | None = None
    verified_until: float = 0
    device: str | None = None
    sent: bool = False

    def command(self, action: str, **values: object) -> Message:
        request: Message = {
            "version": 1,
            "action": action,
            "subject": str(self.subject),
            "pairing": self.pairing,
        }
        if action != "setup":
            request.update(revision=self.revision, witness=self.witness)
        return request | values


class Guide:
    """One in-memory session per browser. Restart requires independent re-pairing."""

    def __init__(
        self,
        party: Party,
        exchange: Exchange = identity.system,
        *,
        elapsed: Callable[[], float] = time.monotonic,
    ):
        self.party = party
        self.server = party.verifier()
        self.exchange = exchange
        self.elapsed = elapsed
        self.sessions: dict[str, Session] = {}

    def collect(self) -> None:
        now = self.elapsed()
        for token, s in list(self.sessions.items()):
            if now >= s.deadline:
                del self.sessions[token]
            elif s.pending and now >= s.pending.expires:
                s.pending = None

    def start(self, data: Message, previous: str = "") -> tuple[str, Message]:
        self.collect()
        require(data.keys() == {"subject"})
        subject = key(data["subject"])
        self.sessions.pop(previous, None)
        require(len(self.sessions) < MAX_OPEN)
        cookie = secrets.token_urlsafe(32)
        pairing = hashlib.sha256(subject.bytes + cookie.encode("ascii")).hexdigest()
        self.sessions[cookie] = Session(subject, pairing, self.elapsed() + LIFETIME)
        return cookie, {
            "identity": str(subject),
            "action": "pair",
            "version": 1,
            "pairing": pairing,
        }

    def prompt(
        self,
        s: Session,
        purpose: str,
        credentials: list[AttestedCredentialData],
        target: str | None = None,
        staged: AttestedCredentialData | None = None,
    ) -> Message:
        if s.revision is None:
            raise ValueError
        if purpose == "create":
            user = PublicKeyCredentialUserEntity(
                id=s.subject.bytes, name=str(s.subject), display_name="Domain user"
            )
            creation, state = self.server.register_begin(
                user,
                credentials=credentials,
                resident_key_requirement=ResidentKeyRequirement.REQUIRED,
                user_verification=UV,
            )
            options: Message = dict(creation)
        else:
            require(bool(credentials))
            authentication, state = self.server.authenticate_begin(
                credentials, user_verification=UV
            )
            options = dict(authentication)
        token = secrets.token_urlsafe(32)
        s.pending = Challenge(
            token,
            min(s.deadline, self.elapsed() + VERIFICATION),
            s.revision,
            purpose,
            state,
            target,
            staged,
        )
        return {
            "status": "create" if purpose == "create" else "verify",
            "token": token,
            "options": options,
        }

    def status(
        self,
        s: Session,
        credentials: list[AttestedCredentialData],
        initial: bool,
        response: Message | None = None,
    ) -> Message:
        if response is None:
            response = self.exchange(s.command("device", operation="status"))
        require(response.get("identity") == str(s.subject) and response.get("action") == "status")
        return {
            "status": "ready",
            "initial": initial,
            "keys": [handle(c) for c in credentials],
            "devices": response["verified"],
            "challenge": s.device is not None,
            "sent": s.sent,
        }

    def finish(
        self,
        s: Session,
        task: Challenge,
        response: object,
        credentials: list[AttestedCredentialData],
        initial: bool,
    ) -> Message:
        require(task.revision == s.revision and self.elapsed() < task.expires)
        if task.purpose == "create":
            packet = mapping(response)
            require(packet.get("type") == "public-key")
            registration = RegistrationResponse.from_dict(packet)
            verified = self.server.register_complete(task.state, registration)
            new = verified.credential_data
            if not new:
                raise ValueError
            require(
                new.credential_id == registration.raw_id
                and handle(new) not in {handle(c) for c in credentials}
            )
            return self.prompt(s, "prove", [new], staged=new)
        allowed = credentials if task.staged is None else [task.staged]
        credential = self.server.authenticate_complete(
            task.state, allowed, assertion(response, s.subject)
        )
        witness = handle(credential)
        if task.purpose == "prove":
            require(task.staged == credential)
            reply = self.exchange(
                s.command(
                    "change", handle=witness, public=base64.b64encode(credential).decode("ascii")
                )
            )
            require(reply == {"status": "changed"})
        elif task.purpose == "remove":
            reply = self.exchange(s.command("change", remove=task.target) | {"witness": witness})
            require(reply == {"status": "changed"})
        else:
            s.witness = witness
            s.verified_until = self.elapsed() + VERIFICATION
            if task.purpose == "add":
                return self.prompt(s, "create", credentials)
            if task.purpose == "withdraw":
                result = self.exchange(
                    s.command("device", operation="withdraw", route=task.target)
                )
                return self.status(s, credentials, initial, result)
            elif task.purpose == "subscribe":
                return self.subscribe(s)
            else:
                require(task.purpose == "access")
            return self.status(s, credentials, initial)

        updated = self.exchange(s.command("setup"))
        current = keys(updated)
        require(updated["revision"] != s.revision)
        s.revision = digest(updated["revision"])
        if witness not in {handle(c) for c in current}:
            s.witness = None
            return self.prompt(s, "access", current)
        s.witness = witness
        s.verified_until = self.elapsed() + VERIFICATION
        return self.status(s, current, initial)

    def subscribe(self, s: Session) -> Message:
        result = self.exchange(s.command("device", operation="begin"))
        require(result["identity"] == str(s.subject) and result["action"] == "pending")
        s.device = str(key(result["challenge"]))
        s.sent = False
        return {"status": "subscribe", "subscription": result["subscription"]}

    def step(self, cookie: str, data: Message) -> Message:
        self.collect()
        s = self.sessions[cookie]
        previous, s.pending = s.pending, None
        live = self.exchange(s.command("setup"))
        revision = digest(live["revision"])
        credentials = keys(live)
        initial = live["initial"]
        require(self.elapsed() < s.deadline)
        if type(initial) is not bool:
            raise ValueError
        if data == {"action": "connect"}:
            s.revision = revision
            s.witness = None
            return self.prompt(s, "access" if credentials else "create", credentials)
        require(s.revision == revision)
        if data.keys() == {"token", "response"}:
            if previous is None or previous.token != data["token"]:
                raise ValueError
            return self.finish(s, previous, data["response"], credentials, initial)
        require(s.witness is not None and s.witness in {handle(c) for c in credentials})
        if data == {"action": "add"}:
            return self.prompt(s, "add", credentials)
        if data.keys() == {"action", "target"}:
            if data["action"] == "remove":
                target = digest(data["target"])
                require(len(credentials) > 1 and target in {handle(c) for c in credentials})
                return self.prompt(s, "remove", credentials, target)
            require(data["action"] == "withdraw")
            return self.prompt(s, "withdraw", credentials, str(key(data["target"])))
        if data == {"action": "subscribe"}:
            if self.elapsed() >= s.verified_until:
                return self.prompt(s, "subscribe", credentials)
            return self.subscribe(s)
        if data == {"action": "status"}:
            return self.status(s, credentials, initial)
        require(s.device is not None)
        if data == {"action": "challenge"}:
            require(not s.sent)
            sent = self.exchange(s.command("device", operation="challenge", challenge=s.device))
            require(sent["action"] == "sent" and sent["challenge"] == s.device)
            s.sent = True
            return {"status": "sent"}
        require(s.sent and data.keys() == {"action", "proof"} and data["action"] == "confirm")
        proof = digest(data["proof"])
        # A submitted answer consumes the challenge. Reconcile from System if
        # the confirmation failed or its reply was interrupted.
        challenge, s.device, s.sent = s.device, None, False
        result = self.exchange(
            s.command("device", operation="confirm", challenge=challenge, proof=proof)
        )
        return self.status(s, credentials, initial, result)
