"""One authenticated hosting app request on a local System sequenced-packet socket."""

import socket
import sqlite3
from collections.abc import Callable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass
from uuid import UUID

from domain_delegation import decode, encode
from domain_delegation.schema import Message, key
from domain_delegation.transport import credentials, receive

from domain_system import publishers
from domain_system.account_keys import AccountKeys
from domain_system.account_registry import AtCapacity, Registry
from domain_system.accounts import Directory
from domain_system.contacts import Refused, require
from domain_system.hosting import HostingGrant
from domain_system.interface import VERSION
from domain_system.thread_accounts import (
    Creation,
    Reservation,
    ThreadAccounts,
)
from domain_system.thread_changes import ACTIONS, Request, retirement_status

LIMIT = 2048


@dataclass(frozen=True, slots=True)
class Endpoint:
    """Resolve policy locally, with the same directory snapshot that allocates the user."""

    registry: Registry
    policy: Callable[[UUID, UUID], HostingGrant]
    reserved_keys: frozenset[str] = frozenset()
    publish: Callable[[Reservation], None] | None = None

    manage: Callable[[ThreadAccounts, Request], Message] | None = None
    guard: Callable[[], AbstractContextManager[None]] = nullcontext

    def issuer(self, directory: Directory, uid: int) -> HostingGrant:
        for account in directory.publishers:
            if account.uid == uid and account.state == "active":
                publishers.verify(account)
                authority = UUID(account.identity)
                grant = self.policy(authority, account.generation)
                require(grant.app == authority)
                return grant
        raise Refused

    def exchange(self, peer: socket.socket) -> Message:
        request = decode(receive(peer, LIMIT, server=True), LIMIT)
        uid = credentials(peer)[1]
        accounts = ThreadAccounts(
            self.registry, lambda directory: self.issuer(directory, uid), self.reserved_keys
        )
        require(type(request["version"]) is int and request["version"] == VERSION)
        if request["action"] in ACTIONS and self.manage is not None:
            try:
                return self.manage(accounts, Request.parse(request))
            except (OSError, sqlite3.Error):
                if request["action"] != "retire":
                    raise
                # An operational failure can follow a durable commit.
                return {"version": VERSION, "error": "indeterminate"}
        with self.guard():
            return self.enroll(accounts, request)

    def enroll(self, accounts: ThreadAccounts, request: Message) -> Message:
        thread = key(request["thread"])
        fields = {"version", "action", "thread"}
        if request["action"] == "retire_status":
            order = Request.parse({**request, "action": "retire"})
            return {
                "version": VERSION,
                "request": str(order.request),
                "status": retirement_status(accounts, order),
            }
        if request["action"] == "retirement":
            require(request.keys() == fields | {"request"})
            original = key(request["request"])
            identity, binding = accounts.retirement(thread, original)
            return {
                "version": VERSION,
                "state": "retired",
                "thread": str(thread),
                "request": str(original),
                "identity": str(identity),
                "binding": str(binding),
            }
        if request["action"] == "reserve":
            require(request.keys() == fields | {"request", "parent", "setup_key", "login_key"})
            setup, login = request["setup_key"], request["login_key"]
            if type(setup) is not str or type(login) is not str:
                raise Refused
            parent = request["parent"]
            order = Creation(
                key(request["request"]),
                thread,
                AccountKeys(setup, login),
                None if parent is None else key(parent),
            )
            outcome = accounts.reserve(order)
        else:
            require(request["action"] == "reopen" and request.keys() == fields)
            outcome = accounts.reopen(thread)
        agent = outcome.scope.agent
        if agent is None or agent.thread != thread:
            raise Refused
        if self.publish is not None:
            try:
                self.publish(outcome)
            except (KeyError, ValueError, OSError, sqlite3.Error):
                return {"version": VERSION, "error": "publication_pending"}
        return {
            "version": VERSION,
            "thread": str(thread),
            "identity": str(outcome.scope.subject),
            "login": outcome.user.name,
            "binding": str(agent.binding),
            "setup_until": outcome.deadline,
        }

    def serve(self, peer: socket.socket) -> None:
        """Enable SO_PASSCRED before accepting. Reconcile uncertain retirement by operation."""
        peer.settimeout(5)
        try:
            result: Message = self.exchange(peer)
        except AtCapacity:
            result = {"version": VERSION, "error": "at_capacity"}
        except (KeyError, ValueError, TypeError, OSError, sqlite3.Error):
            result = {"version": VERSION, "error": "refused"}
        raw = encode(result, LIMIT)
        require(peer.send(raw) == len(raw))
