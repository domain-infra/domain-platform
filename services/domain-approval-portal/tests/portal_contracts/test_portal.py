"""Verify actual signed WebAuthn assertions and immutable owner transitions."""

import base64
from dataclasses import replace
from typing import cast
from uuid import UUID

import pytest
from domain_approvals import Request
from domain_approvals.client import Denied, Message

from domain_approval_portal.identity import MAX_OPEN, Party, handle
from domain_approval_portal.review import Duty, Portal
from portal_contracts.authenticator import Authenticator

ORIGIN = "https://localhost:24443"
REVIEWER = UUID(int=4)
ITEM = Request(
    UUID(int=1), UUID(int=2), UUID(int=3), "example", 10, 900, (("seconds", 600),), "<untrusted>"
)


class Trial(Authenticator):
    def __init__(self):
        self.now = 50
        super().__init__("localhost", REVIEWER)
        self.party = Party(ORIGIN)
        self.http_cookie = ""
        self.active = True
        self.duties = {"repository": Duty(ITEM.owner, REVIEWER, self.owner)}
        self.pending: Request | None = ITEM
        self.replies: list[Message] = []
        self.calls = 0
        self.portal = Portal(
            self.party, self.duties, self.resolve, clock=lambda: self.now, elapsed=lambda: self.now
        )

    def resolve(self, msg: Message) -> Message:
        assert msg == {"version": 1, "subject": str(REVIEWER), "action": "review"}
        return {
            "credentials": {handle(self.credential): base64.b64encode(self.credential).decode()}
            if self.active
            else {}
        }

    def begin(self, data: Message) -> Message:
        return self.portal.begin(data, "first")

    def complete(self, data: Message) -> Message:
        return self.portal.complete(data, "first")

    def owner(self, msg: Message) -> Message:
        self.calls += 1
        assert msg["identity"] == str(REVIEWER)
        if msg["review"] == "list":
            return {"pending": [str(self.pending.identifier)] if self.pending else []}
        if self.pending is None:
            raise Denied
        if msg["review"] == "show":
            return self.pending.inspection()
        self.replies.append(msg)
        self.pending = None
        return {"outcome": "approved" if msg["review"] == "approve" else "denied"}

    def view(self) -> Message:
        challenge = self.begin({})
        return self.complete(self.answer(challenge))

    def choose(self, action: str = "approve") -> Message:
        view = self.view()
        statement = cast(Message, view["statement"])
        assert statement["fingerprint"] == ITEM.fingerprint and view["until"] == self.now + 300
        return self.begin(
            {"token": view["token"], "fingerprint": ITEM.fingerprint, "outcome": action}
        )


@pytest.mark.parametrize("action", ["approve", "deny"])
def test_decision_bound_to_one_inspection_and_two_verified_assertions(action: str):
    t = Trial()
    packet = t.answer(t.choose(action))
    assert not t.replies and t.calls == 2
    result = t.complete(packet)
    assert result == {"status": "approved" if action == "approve" else "denied"}
    assert t.replies == [
        {
            "version": 1,
            "id": str(ITEM.identifier),
            "review": action,
            "identity": str(REVIEWER),
            "fingerprint": ITEM.fingerprint,
            "until": 350,
        }
    ]
    with pytest.raises(KeyError):
        t.complete(packet)
    assert len(t.replies) == 1


@pytest.mark.parametrize("case", ["cross", "flags", "origin", "person", "credential", "challenge"])
def test_reject_unauthenticated_collection(case: str):
    t = Trial()
    challenge = t.begin({})
    packet = t.answer(
        challenge,
        cross=case == "cross",
        origin="https://localhost" if case == "origin" else ORIGIN,
        flags=1 if case == "flags" else 5,
        user=ITEM.owner if case == "person" else REVIEWER,
        wrong_key=case == "credential",
    )
    if case == "challenge":
        packet["token"] = t.begin({})["token"]
    with pytest.raises(ValueError):
        t.complete(packet)
    with pytest.raises(KeyError):
        t.complete(packet)
    assert not t.calls


@pytest.mark.parametrize("case", ["changed", "cancelled", "expired", "denied", "restarted"])
def test_recheck_before_submission(case: str):
    t = Trial()
    packet = t.answer(t.choose())
    if case == "changed":
        t.pending = replace(ITEM, description="different")
    if case == "cancelled":
        t.pending = None
    if case == "expired":
        t.now += 60
    if case == "denied":
        packet = t.answer(t.begin({})) | {"token": packet["token"]}
    if case == "restarted":
        t.portal = Portal(t.party, t.duties, t.resolve)
    with pytest.raises((ValueError, KeyError, Denied)):
        t.complete(packet)
    assert not t.replies


@pytest.mark.parametrize(
    "bad",
    [
        "http://localhost",
        "https://localhost/",
        "https://a@localhost",
        "https://localhost:0",
        "https://127.0.0.1",
        "https://example.test/path",
    ],
)
def test_require_canonical_https_origin(bad: str):
    with pytest.raises(ValueError):
        Party(bad)


def test_stale_and_altered_view_tokens():
    t = Trial()
    for field in ("fingerprint", "outcome", "expired"):
        view = t.view()
        response: Message = {
            "token": view["token"],
            "fingerprint": ITEM.fingerprint,
            "outcome": "deny",
        }
        if field == "expired":
            t.now += 120
        else:
            response[field] = "other"
        with pytest.raises(ValueError):
            t.begin(response)
        with pytest.raises(KeyError):
            t.begin(response)
    assert not t.replies


def test_capacity_and_empty_inbox():
    t = Trial()
    for _ in range(MAX_OPEN):
        t.begin({})
    with pytest.raises(ValueError):
        t.begin({})
    assert not t.calls
    t.now += 60
    t.pending = None
    assert t.view() == {"status": "empty"}


def test_review_ends_while_waiting_for_second_assertion():
    trial = Trial()
    view = trial.view()
    trial.now += 119
    packet = trial.answer(
        trial.begin(
            {"outcome": "approve", "token": view["token"], "fingerprint": ITEM.fingerprint}
        )
    )
    trial.now += 1
    with pytest.raises(ValueError):
        trial.complete(packet)
    assert not trial.replies


def test_decision_window_and_requested_lifetime_are_independent():
    trial = Trial()
    view = trial.view()
    statement = cast(Message, view["statement"])
    meta = cast(Message, statement["metadata"])
    assert view["until"] == trial.now + 300
    assert meta["terms"] == {"seconds": "600"}
    assert meta["expires"] == ITEM.expires


def test_display_preserves_typed_terms():
    trial = Trial()
    trial.pending = replace(
        ITEM, terms=(("count", 2**63 - 1), ("enabled", False), ("label", "false"))
    )
    statement = cast(Message, trial.view()["statement"])
    meta = cast(Message, statement["metadata"])
    assert meta["terms"] == {
        "count": "9223372036854775807",
        "enabled": "false",
        "label": '"false"',
    }
    assert statement["fingerprint"] == trial.pending.fingerprint


def test_two_independent_grantors_share_one_live_key():
    trial = Trial()
    other = Trial()
    other.pending = replace(ITEM, owner=UUID(int=91), identifier=UUID(int=92))
    trial.duties["storage"] = Duty(other.pending.owner, REVIEWER, other.owner)
    trial.portal = Portal(
        trial.party,
        trial.duties,
        trial.resolve,
        clock=lambda: trial.now,
        elapsed=lambda: trial.now,
    )

    def choose(resource: str, action: str) -> Message:
        menu = trial.view()
        assert menu["status"] == "choose" and menu["resources"] == ["repository", "storage"]
        invitation = {"token": menu["token"], "resource": resource}
        view = trial.begin(invitation)
        with pytest.raises(KeyError):
            trial.begin(invitation)
        statement = cast(Message, view["statement"])
        return trial.answer(
            trial.begin(
                {
                    "token": view["token"],
                    "fingerprint": statement["fingerprint"],
                    "outcome": action,
                }
            )
        )

    assert trial.complete(choose("storage", "deny")) == {"status": "denied"}
    assert not trial.calls and len(other.replies) == 1
    assert trial.complete(choose("repository", "approve")) == {"status": "approved"}
    assert len(trial.replies) == len(other.replies) == 1
    assert other.replies[0]["id"] != trial.replies[0]["id"]


@pytest.mark.parametrize("stage", ["login", "finish", "session"])
def test_withdrawal_and_session_replacement_fence_an_inflight_decision(stage: str):
    t = Trial()
    packet = t.answer(t.begin({}) if stage == "login" else t.choose())
    if stage == "session":
        with pytest.raises(ValueError):
            t.portal.complete(packet, "unrelated")
    else:
        t.active = False
        with pytest.raises(ValueError):
            t.complete(packet)
    with pytest.raises(KeyError):
        t.complete(packet)
    assert not t.replies


@pytest.mark.parametrize("outcome", ["withdraw", "race", "substitute"])
def test_two_authenticated_reviewers_share_one_owner_request(outcome: str):
    users = {
        who: Authenticator("localhost", who) for who in (REVIEWER, UUID(int=19), UUID(int=20))
    }
    alice, bob, outside = users.values()
    assigned = {alice.user, bob.user}
    committed: list[tuple[str, UUID]] = []

    def keys(packet: Message) -> Message:
        credential = users[UUID(str(packet["subject"]))].credential
        return {"credentials": {handle(credential): base64.b64encode(credential).decode()}}

    def owner(packet: Message) -> Message:
        who = UUID(str(packet["identity"]))
        if committed or who not in assigned:
            raise Denied
        if packet["review"] == "list":
            return {"pending": [str(ITEM.identifier)]}
        assert packet["id"] == str(ITEM.identifier)
        if packet["review"] == "show":
            return ITEM.inspection()
        committed.append((str(packet["review"]), who))
        return {"outcome": "approved" if packet["review"] == "approve" else "denied"}

    portal = Portal(
        Party(ORIGIN), {"service": Duty(ITEM.owner, None, owner)}, keys, clock=lambda: 50
    )

    def view(person: Authenticator) -> Message:
        session = str(person.user)
        return portal.complete(person.answer(portal.begin({}, session)), session)

    def confirm(person: Authenticator, choice: str) -> Message:
        invitation = view(person)
        ceremony = portal.begin(
            {"outcome": choice, "token": invitation["token"], "fingerprint": ITEM.fingerprint},
            str(person.user),
        )
        return person.answer(ceremony)

    assert view(outside) == {"status": "empty"}
    for person in (alice, bob):
        notice = portal.notice("service", person.user)
        assert notice["individual"] == str(person.user)
        assert cast(Message, notice["pending"])["id"] == str(ITEM.identifier)
    decision = confirm(alice, "approve")
    opposition = confirm(bob, "deny")
    assert not committed
    if outcome == "withdraw":
        assigned.remove(alice.user)
        with pytest.raises(Denied):
            portal.complete(decision, str(alice.user))
        assert view(alice) == {"status": "empty"}
    elif outcome == "substitute":
        with pytest.raises(ValueError):
            portal.complete(decision, str(bob.user))
    assert portal.complete(opposition, str(bob.user)) == {"status": "denied"}
    if outcome == "race":
        with pytest.raises(Denied):
            portal.complete(decision, str(alice.user))
    assert committed == [("deny", bob.user)]
