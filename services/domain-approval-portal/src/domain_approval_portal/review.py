"""Read live credentials from System. Each resource owner decides its own authority."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from secrets import token_urlsafe
from typing import cast
from uuid import UUID

from domain_approvals import Request, canonical
from domain_approvals.client import Denied, Message, inspection, key, query
from fido2.webauthn import AttestedCredentialData, AuthenticationResponse

from domain_approval_portal import identity
from domain_approval_portal.identity import (
    MAX_OPEN,
    UV,
    VERIFICATION,
    Exchange,
    Party,
    keys,
    mapping,
    require,
)

REVIEW = 120
GRANT = 300


@dataclass(frozen=True)
class Duty:
    owner: UUID
    individual: UUID | None
    exchange: Exchange

    def __post_init__(self) -> None:
        require(self.owner.int > 0 and (self.individual is None or self.accepts(self.individual)))

    def accepts(self, who: UUID) -> bool:
        return who.int > 0 and who != self.owner and self.individual in (None, who)

    def pending(self, who: UUID) -> list[str]:
        require(self.accepts(who))
        return cast(list[str], self.exchange(query("list", individual=str(who)))["pending"])

    def visible(self, who: UUID) -> bool:
        if not self.accepts(who):
            return False
        if self.individual is not None:
            return True
        try:
            return bool(self.pending(who))
        except Denied:
            return False

    def current(self, now: int, who: UUID) -> Request | None:
        individual = str(who)
        pending = self.pending(who)
        if not pending:
            return None
        rid = str(key(pending[0]))
        statement = inspection(self.exchange(query("show", rid, individual=individual)))
        require(
            str(statement.identifier) == rid
            and statement.owner == self.owner
            and statement.requester != who
        )
        require(statement.expires <= 253402300799)
        statement.current(now)
        return statement


@dataclass(frozen=True, repr=False)
class Login:
    individual: UUID
    credential: AttestedCredentialData


@dataclass(frozen=True)
class Review:
    login: Login
    resource: str
    statement: Request
    until: int
    deadline: float


@dataclass(frozen=True)
class Decision:
    review: Review
    outcome: str


@dataclass(frozen=True, repr=False)
class Ceremony:
    state: object
    decision: Decision | None


@dataclass(frozen=True, repr=False)
class Pending:
    deadline: float
    browser: str
    value: Login | Review | Ceremony


class Portal:
    """One worker owns all short-lived assertions. Restart discards unfinished work."""

    def __init__(
        self,
        party: Party,
        duties: dict[str, Duty],
        resolve: Exchange = identity.system,
        *,
        clock: Callable[[], float] = time.time,
        elapsed: Callable[[], float] = time.monotonic,
    ):
        self.party = party
        self.server = party.verifier()
        self.duties = duties.copy()
        self.resolve = resolve
        self.clock = clock
        self.elapsed = elapsed
        self.pending: dict[str, Pending] = {}

    def current_keys(self, who: UUID) -> list[AttestedCredentialData]:
        require(any(d.accepts(who) for d in self.duties.values()))
        active = keys(self.resolve({"version": 1, "action": "review", "subject": str(who)}))
        require(bool(active))
        return active

    def save(self, browser: str, value: Login | Review | Ceremony, seconds: int) -> str:
        now = self.elapsed()
        self.pending = {k: v for k, v in self.pending.items() if v.deadline > now}
        require(bool(browser) and len(self.pending) < MAX_OPEN)
        token = token_urlsafe(32)
        self.pending[token] = Pending(now + seconds, browser, value)
        return token

    def take(self, browser: str, token: object) -> Login | Review | Ceremony:
        if type(token) is not str:
            raise ValueError
        entry = self.pending.pop(token)
        require(entry.browser == browser and self.elapsed() < entry.deadline)
        return entry.value

    def options(self, browser: str, decision: Decision | None) -> Message:
        allowed = None if decision is None else [decision.review.login.credential]
        options, state = self.server.authenticate_begin(allowed, user_verification=UV)
        token = self.save(browser, Ceremony(state, decision), VERIFICATION)
        return {"token": token, "options": dict(options)}

    def begin(self, data: Message, browser: str) -> Message:
        if not data:
            require(bool(self.duties))
            return self.options(browser, None)
        value = self.take(browser, data.get("token"))
        if isinstance(value, Login):
            resource = data.get("resource")
            if type(resource) is not str or data.keys() != {"token", "resource"}:
                raise ValueError
            return self.inbox(browser, value, resource)
        if not isinstance(value, Review):
            raise ValueError
        require(data.keys() == {"token", "outcome", "fingerprint"})
        action = data["outcome"]
        if type(action) is not str or action not in ("approve", "deny"):
            raise ValueError
        require(value.statement.fingerprint == data["fingerprint"])
        self.check_review(value)
        return self.options(browser, Decision(value, action))

    def check_review(self, review: Review) -> None:
        now = int(self.clock())
        require(self.elapsed() < review.deadline)
        review.statement.current(now)
        require(now < review.until <= review.statement.expires)

    def notice(self, resource: str, who: UUID) -> Message:
        duty = self.duties[resource]
        require(duty.accepts(who))
        self.current_keys(who)
        current = duty.current(int(self.clock()), who)
        return {
            "version": 1,
            "owner": str(duty.owner),
            "individual": str(who),
            "pending": None
            if current is None
            else {
                "id": str(current.identifier),
                "created": current.created,
                "expires": current.expires,
                "link": self.party.origin + "/",
            },
        }

    def inbox(self, browser: str, login: Login, resource: str) -> Message:
        duty = self.duties[resource]
        require(duty.accepts(login.individual))
        require(login.credential in self.current_keys(login.individual))
        statement = duty.current(int(self.clock()), login.individual)
        if statement is None:
            return {"status": "empty"}
        review = Review(
            login,
            resource,
            statement,
            min(statement.expires, int(self.clock()) + GRANT),
            self.elapsed() + REVIEW,
        )
        self.check_review(review)
        return {
            "status": "pending",
            "token": self.save(browser, review, REVIEW),
            "statement": {
                "metadata": {
                    **cast(Message, statement.statement()["metadata"]),
                    "terms": {name: canonical(value) for name, value in statement.terms},
                },
                "requester_supplied": {"description": statement.description},
                "fingerprint": statement.fingerprint,
            },
            "until": review.until,
        }

    def complete(self, data: Message, browser: str) -> Message:
        require(data.keys() == {"token", "assertion"})
        ceremony = self.take(browser, data["token"])
        if not isinstance(ceremony, Ceremony):
            raise ValueError
        packet = mapping(data["assertion"])
        require(packet.get("type") == "public-key")
        response = AuthenticationResponse.from_dict(packet)
        user = response.response.user_handle
        choice = ceremony.decision
        if choice is None:
            if not user:
                raise ValueError
            who = UUID(bytes=user)
            credential = self.server.authenticate_complete(
                ceremony.state, self.current_keys(who), response
            )
            login = Login(who, credential)
            resources = [name for name, duty in self.duties.items() if duty.visible(who)]
            if not resources:
                return {"status": "empty"}
            if len(resources) == 1:
                return self.inbox(browser, login, resources[0])
            return {
                "status": "choose",
                "resources": resources,
                "token": self.save(browser, login, REVIEW),
            }
        review = choice.review
        self.check_review(review)
        login = review.login
        require(user in (None, login.individual.bytes))
        self.server.authenticate_complete(ceremony.state, [login.credential], response)
        duty = self.duties[review.resource]
        original = review.statement
        require(duty.accepts(login.individual) and duty.owner == original.owner)
        individual = str(login.individual)
        rid = str(original.identifier)
        latest = duty.exchange(query("show", rid, individual=individual))
        require(canonical(latest) == canonical(original.inspection()))
        require(login.credential in self.current_keys(login.individual))
        self.check_review(review)
        # The owner checks all terms again atomically with its own transition.
        reply = duty.exchange(
            query(choice.outcome, rid, original.fingerprint, review.until, individual=individual)
        )
        return {"status": reply["outcome"]}
