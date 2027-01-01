"""Assignment exchange over a host-specific authenticated control channel."""

from dataclasses import dataclass
from uuid import UUID

from domain_approvals import identity, instant
from domain_config.ssh import Destination, public_key
from domain_config.statements import canonical, unpack

from .project import Project, digest
from .scheduler import Assignment, Permission, Refused, Scheduler, State, require


def identifier(value: object) -> UUID:
    if not isinstance(value, str):
        raise Refused("Invalid identifier")
    key = UUID(value)
    identity(key)
    require(str(key) == value)
    return key


def timestamp(value: object) -> int:
    if type(value) is not int:
        raise Refused("Invalid time")
    instant(value)
    return value


def encode(item: Assignment) -> bytes:
    grant = item.permission
    return canonical(
        {
            "request": str(grant.request),
            "consumer": str(grant.consumer),
            "permission": str(grant.reference),
            "profile": str(grant.profile),
            "seconds": grant.seconds,
            "valid_until": grant.valid_until,
            "system": str(item.system),
            "allocation": str(item.allocation),
            "generation": str(item.generation),
            "deadline": item.deadline,
            "address": item.destination.address,
            "port": item.destination.port,
            "client_key": item.client_key,
            "project": None
            if item.project is None
            else {
                "approval": str(item.project.approval),
                "predecessor": str(item.project.predecessor),
                "custody": str(item.project.custody),
                "inventory": item.project.inventory,
            },
        }
    )


def decode(raw: bytes) -> Assignment:
    data = unpack(raw)
    grant = Permission(
        identifier(data.get("request")),
        identifier(data.get("consumer")),
        identifier(data.get("permission")),
        identifier(data.get("profile")),
        timestamp(data.get("seconds")),
        timestamp(data.get("valid_until")),
    )
    project = None
    if data.get("project") is not None:
        incoming = unpack(canonical(data["project"]))
        project = Project(
            identifier(incoming.get("approval")),
            identifier(incoming.get("predecessor")),
            identifier(incoming.get("custody")),
            digest(incoming.get("inventory")),
        )
    item = Assignment(
        grant,
        identifier(data.get("system")),
        identifier(data.get("allocation")),
        identifier(data.get("generation")),
        timestamp(data.get("deadline")),
        Destination.parse(data.get("address"), data.get("port")),
        public_key(data.get("client_key")),
        project,
    )
    require(encode(item) == raw)
    return item


@dataclass(frozen=True, slots=True)
class Channel:
    """Both peers select this scope from enrollment outside the message."""

    owner: UUID
    system: UUID
    allocation: UUID
    profile: UUID
    destination: Destination

    def __post_init__(self) -> None:
        for key in (self.owner, self.system, self.allocation, self.profile):
            identity(key)

    def binding(self) -> dict[str, object]:
        return {
            "version": 1,
            "owner": str(self.owner),
            "system": str(self.system),
            "allocation": str(self.allocation),
            "profile": str(self.profile),
            "address": self.destination.address,
            "port": self.destination.port,
        }

    def check(self, item: Assignment) -> None:
        require(item.destination == self.destination)
        require(
            (item.system, item.allocation, item.permission.profile)
            == (self.system, self.allocation, self.profile)
        )

    def message(
        self,
        action: str,
        item: Assignment | None = None,
        receipt: UUID | None = None,
        *,
        host_key: str | None = None,
        archive: UUID | None = None,
    ) -> bytes:
        data = self.binding()
        data["action"] = action
        if item is not None:
            self.check(item)
            data["assignment"] = unpack(encode(item))
        require((action == "started") == (host_key is not None))
        if host_key is not None:
            data["host_key"] = public_key(host_key)
        require(archive is None or action == "retired")
        if action == "retired":
            if archive is not None:
                identity(archive)
            data["archive"] = str(archive) if archive is not None else None
        if receipt is not None:
            identity(receipt)
            data["receipt"] = str(receipt)
        return canonical(data)

    def assignment(self, raw: bytes) -> Assignment:
        data = unpack(raw)
        require(all(data.get(key) == value for key, value in self.binding().items()))
        item = decode(canonical(data.get("assignment")))
        self.check(item)
        return item

    def pending(self, raw: bytes) -> tuple[State, Assignment] | None:
        if raw == self.message("idle"):
            return None
        item = self.assignment(raw)
        for state in (State.PROVISIONING, State.RECLAIMING):
            if raw == self.message(state, item):
                return state, item
        raise Refused("Invalid assignment")

    def exchange(self, service: Scheduler, raw: bytes) -> bytes:
        """Called only by the forced command for this authenticated resource owner."""
        require(service.owner == self.owner)
        if raw == self.message("poll"):
            service.reconcile()
            pending = service.dispatch(self.system)
            if pending is None:
                return self.message("idle")
            state, item = pending
            return self.message(state, item)
        item = self.assignment(raw)
        data = unpack(raw)
        if data.get("action") == "started":
            host_key = public_key(data.get("host_key"))
            require(raw == self.message("started", item, host_key=host_key))
            service.started(item, host_key)
        else:
            receipt = identifier(data.get("receipt"))
            archive = identifier(data["archive"]) if data.get("archive") is not None else None
            require(raw == self.message("retired", item, receipt, archive=archive))
            service.retired(item, receipt, archive=archive)
        return self.message("accepted", item)
