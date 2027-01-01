"""One authenticated local owner endpoint for review and workspace lease control."""

import json
import socket
from collections.abc import Callable
from dataclasses import dataclass

from domain_approvals import Respondent, canonical
from domain_approvals.client import fields
from domain_config.ssh import public_key
from domain_delegation import Caller, Route, Ticket
from domain_delegation.ledger import State as Access
from domain_delegation.schema import Message, key, mapping, name
from domain_delegation.transport import Resolve, credentials, receive

from .admission import Admission
from .scheduler import Refused, State, require


@dataclass(frozen=True, slots=True)
class LeaseEndpoint:
    """The resource comes from the enrolled socket and the user from kernel credentials."""

    owner: Admission
    window: int

    def serve(self, peer: socket.socket, current: Callable[[], Route], resolve: Resolve) -> None:
        """Accept one packet. Enable SO_PASSCRED on the listener before accepting."""
        peer.settimeout(5)
        try:
            packet = receive(peer, 4096, server=True)
            data = mapping(json.loads(packet.decode("ascii"), object_pairs_hook=fields))
            actor = resolve(credentials(peer)[1])
            route = current()
            require(route == self.owner.authority.route and route.owner == self.owner.owner)
            require(key(data["identity"]) == actor)
            if "review" in data:
                reply = self.owner.review(Respondent(actor), data)
            else:
                reply = self.lease(Caller(route, actor), data)
        except (KeyError, TypeError, ValueError, RecursionError):
            reply = {"version": 1, "error": "refused"}
        raw = canonical(reply).encode("ascii")
        require(len(raw) <= 4096 and peer.send(raw) == len(raw))

    def lease(self, caller: Caller, data: Message) -> Message:
        """Reuse the access request ID. Only an exact offer can consume a decision."""
        action = name(data["action"])
        ticket = Ticket(caller, key(data["id"]))
        header: Message = {
            "version": 1,
            "command": "lease",
            "action": action,
            "resource": caller.route.resource,
            "identity": str(caller.identity),
            "id": str(ticket.identifier),
        }
        require(caller.route == self.owner.authority.route and type(data["version"]) is int)
        require(action in ("status", "claim", "release", "cancel", "ssh"))
        if action == "release" and "offer" in data:
            require(data == header | {"offer": str(key(data["offer"]))})
        elif action == "claim":
            require(data.keys() == header.keys() | {"offer", "client_key"})
            require(all(data[k] == v for k, v in header.items()))
        else:
            require(data == header)
        if action == "cancel":
            self.owner.cancel(ticket)
        elif action in ("claim", "release", "ssh"):
            # Verify the entire enrollment before using the scheduler's consumer key.
            self.owner.status(ticket)
            scheduler = self.owner.scheduler(self.window)
            if action == "claim":
                scheduler.claim(
                    caller.identity,
                    ticket.identifier,
                    key(data["offer"]),
                    public_key(data["client_key"]),
                )
            elif action == "ssh":
                item, host_key = scheduler.connection(caller.identity, ticket.identifier)
                return header | {
                    "generation": str(item.generation),
                    "deadline": item.deadline,
                    "address": item.destination.address,
                    "port": item.destination.port,
                    "host_key": host_key,
                }
            else:
                scheduler.cancel(
                    caller.identity,
                    ticket.identifier,
                    claimed_only=True,
                    generation=key(data["offer"]) if "offer" in data else None,
                )
        return header | self.summary(ticket, action == "status")

    def summary(self, ticket: Ticket, include_offer: bool) -> Message:
        """Only the caller's own ticket and relative place in this profile's queue."""
        scheduler = self.owner.scheduler(self.window)
        with scheduler.write() as tx:
            item = self.owner.refresh(tx, tx.get(ticket))
            row = tx.db.execute(
                "SELECT * FROM jobs WHERE request=? AND consumer=?",
                (str(ticket.identifier), str(ticket.caller.identity)),
            ).fetchone()
            if row is not None and row["state"] in (State.RECLAIMING, State.RELEASED):
                return {"state": row["state"], "position": 0, "deadline": 0}
            if item.state in (Access.PENDING, Access.APPROVED, Access.BLOCKED):
                until = item.valid_until or item.request.expires
                if row is None:
                    return {"state": item.state.value, "position": 0, "deadline": until}
                require(item.state == Access.APPROVED)
                if row["state"] == State.QUEUED:
                    position = tx.db.execute(
                        "SELECT count(*) FROM jobs WHERE state='queued' AND profile=? AND sequence<=?",
                        (row["profile"], row["sequence"]),
                    ).fetchone()[0]
                    return {"state": "queued", "position": position, "deadline": until}
                require(row["state"] == State.OFFERED)
                if tx.now >= row["claim_before"]:
                    return {"state": "expired", "position": 0, "deadline": 0}
                reply: Message = {
                    "state": "offered",
                    "position": 0,
                    "deadline": row["claim_before"],
                }
                if include_offer:
                    reply["offer"] = row["generation"]
                return reply
            if item.state in (Access.ACTIVE, Access.RECONCILE):
                if row is None or self.owner.resolve(tx, ticket.identifier) is None:
                    raise Refused("Unconfirmed workspace")
                return {"state": row["state"], "position": 0, "deadline": row["deadline"]}
            return {"state": item.state.value, "position": 0, "deadline": 0}
