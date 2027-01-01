"""Private, write-only ntfy translation. Binding authority is supplied separately."""

import base64
import http.client
import json
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from domain_config.statements import check
from domain_notifications.enrollment import Message, topic
from domain_notifications.event import Channel, Kind
from domain_notifications.handoff import Dispatch, portal
from domain_notifications.receipts import Admission, Outcome, Receipts

from .admin import PUBLISHER


@dataclass(frozen=True, slots=True)
class Publisher:
    trust: ssl.SSLContext
    password: str = field(repr=False)
    now: Callable[[], int]
    port: int

    def __post_init__(self) -> None:
        check(type(self.port) is int and 1024 <= self.port <= 65535)

    def publish(
        self, device: UUID, message: str, expires: int, link: str | None = None
    ) -> Outcome:
        check(self.trust.verify_mode == ssl.CERT_REQUIRED and self.trust.check_hostname)
        auth = base64.b64encode(f"{PUBLISHER}:{self.password}".encode("ascii")).decode("ascii")
        headers = {"Authorization": "Basic " + auth, "Content-Type": "text/plain"}
        if link is not None:
            headers["Click"] = portal(link)
        origin = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=1, context=self.trust)
        try:
            try:
                origin.connect()
            except OSError:
                return Outcome.ABSENT
            check(self.now() < expires)
            origin.request("POST", "/" + topic(device), body=message, headers=headers)
            reply = origin.getresponse()
            if reply.status in (401, 403, 429):
                return Outcome.ABSENT
            check(reply.status == 200)
            data = reply.read(4097)
            check(len(data) <= 4096)
            native: Message = json.loads(data)
            check(
                type(native) is dict
                and native.get("event") == "message"
                and native.get("topic") == topic(device)
                and native.get("message") == message
                and native.get("click") == link
                and self.now() < expires
            )
            return Outcome.ACCEPTED
        finally:
            origin.close()


@dataclass(frozen=True, slots=True, repr=False)
class Delivery:
    publisher: Publisher
    path: Path
    origin: str
    admit: Admission

    def __post_init__(self) -> None:
        portal(self.origin)

    def _publish(self, request: Dispatch) -> Outcome:
        review = request.notice.kind is Kind.DECISION_REQUESTED
        return self.publisher.publish(
            request.binding,
            "An approval is waiting for review." if review else "A service status has changed.",
            request.notice.expires,
            self.origin if review else None,
        )

    def accept(self, body: bytes) -> bytes | None:
        # A write-only publisher cannot prove absence after an ambiguous native write.
        # Leave it unsettled for owner review. Never use a subscriber token to investigate.
        return Receipts(self.path, Channel.NTFY, self.publisher.now).accept(
            body, admit=self.admit, apply=self._publish, reconcile=lambda _: Outcome.UNKNOWN
        )
