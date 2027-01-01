"""Linux accounts for one Domain System. Membership refers to stable identities."""

import grp
import json
import pwd
import re
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Literal, NotRequired, TypedDict
from uuid import UUID, uuid5

HOMES = Path("/home")
CLAIM_LOGIN = "domain-claim"
CLAIM_UID = 890
CONTACT_LOGIN = "domain-contact"
CONTACT_UID = 891
INPUT_OWNER = "domain-input"


class ImageConflict(ValueError):
    """The selected image already owns a reserved name or numeric identity."""


type State = Literal["active", "suspended", "retired"]


def check_purpose(value: str) -> None:
    if type(value) is not str or not re.fullmatch("[a-z][a-z0-9-]{0,47}", value):
        raise ValueError


def canonical(value: str) -> str:
    if type(value) is not str or str(UUID(value)) != value:
        raise ValueError
    return value


def validate_identity(identity: str, name: str) -> None:
    canonical(identity)
    if not re.fullmatch("[a-z][a-z0-9_-]{0,30}", name):
        raise ValueError("Invalid login name")


def validate(identity: str, name: str, number: int, state: State) -> None:
    validate_identity(identity, name)
    if type(number) is not int or not 1000 <= number < 60000:
        raise ValueError("Invalid account number")
    if state not in ("active", "suspended", "retired"):
        raise ValueError("Invalid lifecycle state")


@dataclass(frozen=True)
class User:
    identity: str
    name: str
    uid: int
    state: State
    linger: bool
    reviews: tuple["Review", ...] = ()

    def __post_init__(self) -> None:
        validate(self.identity, self.name, self.uid, self.state)
        if type(self.linger) is not bool:
            raise ValueError("Invalid lingering policy")

    @property
    def home(self) -> Path:
        return HOMES / self.identity


@dataclass(frozen=True)
class Delegation:
    """A System-owned grant for one group. Each change consumes one revision."""

    grant: str
    administrator: str
    revision: int

    def __post_init__(self) -> None:
        canonical(self.grant)
        canonical(self.administrator)
        if (
            not UUID(self.grant).int
            or type(self.revision) is not int
            or not 0 < self.revision < 2**63
        ):
            raise ValueError("Invalid delegation")


@dataclass(frozen=True)
class Review:
    """Pin the grantor to consult for a user or group's review duties."""

    target: str
    owner: str
    projection: str = "roster"

    def __post_init__(self) -> None:
        if (
            self.projection not in ("membership", "roster")
            or not UUID(canonical(self.owner)).int
            or type(self.target) is not str
            or not re.fullmatch("[a-z][a-z0-9-]{0,47}", self.target)
        ):
            raise ValueError("Invalid review authority")


@dataclass(frozen=True)
class Group:
    identity: str
    name: str
    gid: int
    state: State
    members: tuple[str, ...]
    administration: Delegation | None = None
    reviews: tuple[Review, ...] = ()

    def __post_init__(self) -> None:
        validate(self.identity, self.name, self.gid, self.state)
        if len(set(self.members)) != len(self.members):
            raise ValueError("Duplicate group member")


@dataclass(frozen=True)
class Target:
    """A public service address. Private resources and policy stay at the grantor."""

    target: str
    resource: str

    def __post_init__(self) -> None:
        for label in (self.target, self.resource):
            if type(label) is not str or not re.fullmatch("[a-z][a-z0-9-]{0,47}", label):
                raise ValueError("Invalid public service address")


@dataclass(frozen=True)
class PublisherAccount:
    """One System service identity per authority, distinct from all operators."""

    identity: str
    uid: int
    responsible: str
    revision: int
    state: State
    targets: tuple[Target, ...] = ()
    deployer: str | None = None

    def __post_init__(self) -> None:
        if self.deployer is not None and (
            not UUID(canonical(self.deployer)).int or not self.targets
        ):
            raise ValueError("Invalid deployment assignment")
        for identifier in (self.identity, self.responsible):
            if not UUID(canonical(identifier)).int:
                raise ValueError("Invalid publisher identity")
        if (
            type(self.uid) is not int
            or not 60000 <= self.uid < 61000
            or type(self.revision) is not int
            or not 0 < self.revision < 2**63
            or self.state not in ("active", "suspended", "retired")
        ):
            raise ValueError("Invalid publisher assignment")

    @property
    def name(self) -> str:
        return f"domain-pub-{self.uid}"

    @property
    def generation(self) -> UUID:
        return uuid5(UUID(self.identity), f"publisher/{self.revision}")


@dataclass(frozen=True)
class Directory:
    users: tuple[User, ...]
    groups: tuple[Group, ...]
    publishers: tuple[PublisherAccount, ...] = ()

    def __post_init__(self) -> None:
        operators = (*self.users, *self.groups)
        if any(entry.name.startswith("domain-pub-") for entry in operators):
            raise ValueError("Reserved publisher login")
        targets: set[str] = set()
        resources: dict[str, str] = {}
        for publisher in self.publishers:
            if publisher.state != "active":
                continue
            for item in publisher.targets:
                if (
                    item.target in targets
                    or resources.setdefault(item.resource, publisher.identity)
                    != publisher.identity
                ):
                    raise ValueError("Ambiguous enrolled service")
                targets.add(item.target)
        entries = (*operators, *self.publishers)
        owners = {entry.identity for entry in operators}
        if any(pub.deployer is not None and pub.deployer not in owners for pub in self.publishers):
            raise ValueError("Unknown publisher deployer")
        if any(pub.responsible not in owners for pub in self.publishers):
            raise ValueError("Unknown publisher responsibility")
        if len({entry.identity for entry in entries}) != len(entries):
            raise ValueError("Stable identifier reused")
        # Each user also owns a private primary group with the same number.
        numbers = [user.uid for user in self.users] + [group.gid for group in self.groups]
        numbers.extend(pub.uid for pub in self.publishers)
        if len(set(numbers)) != len(numbers):
            raise ValueError("Numeric identifier reused")
        reserved = [entry.name for entry in entries if entry.state != "retired"]
        if {CLAIM_LOGIN, CONTACT_LOGIN, INPUT_OWNER}.intersection(reserved):
            raise ValueError("Reserved service identity")
        if len(set(reserved)) != len(reserved):
            raise ValueError("Name still reserved")
        known = {user.identity for user in self.users}
        if any(not known.issuperset(group.members) for group in self.groups):
            raise ValueError("Unknown group member")
        grants: set[str] = set()
        assigned: dict[str, Review] = {}
        for subject in operators:
            if len(set(subject.reviews)) != len(subject.reviews):
                raise ValueError("Duplicate review assignment")
            for duty in subject.reviews:
                if (
                    (
                        duty.projection == "membership"
                        and (not isinstance(subject, Group) or duty.target in assigned)
                    )
                    or assigned.setdefault(duty.target, duty) != duty
                    or duty.owner in owners
                ):
                    raise ValueError("Ambiguous review authority")
        for group in self.groups:
            authority = group.administration
            if authority is not None:
                if authority.administrator not in known or authority.grant in grants:
                    raise ValueError("Invalid group administrator")
                grants.add(authority.grant)

    def check_image(self, allocated: set[int] | None = None) -> None:
        """Check the image before installing services or changing persistent state."""
        accounts = pwd.getpwall()
        groups = grp.getgrall()
        if not accounts or not groups:
            raise RuntimeError("Image account lookup failed")
        names = {entry.pw_name for entry in accounts} | {g.gr_name for g in groups}
        numbers = (
            {entry.pw_uid for entry in accounts}
            | {entry.pw_gid for entry in accounts}
            | {g.gr_gid for g in groups}
        )
        # A login also needs its own identically named and numbered private group.
        reserved = {u.name for u in (*self.users, *self.groups) if u.state != "retired"}
        reserved.update(pub.name for pub in self.publishers)
        assigned = {u.uid for u in self.users} | {g.gid for g in self.groups}
        assigned.update(pub.uid for pub in self.publishers)
        if allocated:
            assigned.update(allocated)
        if names.intersection(
            reserved | {CLAIM_LOGIN, CONTACT_LOGIN, INPUT_OWNER}
        ) or numbers.intersection(assigned | {CLAIM_UID, CONTACT_UID}):
            raise ImageConflict

    def active_users(self) -> tuple[User, ...]:
        return tuple(u for u in self.users if u.state == "active")

    def restrict(self, allowed: set[str]) -> "Directory":
        """Use one admission view for users, group membership and delegated authority."""
        users = tuple(
            replace(user, state="suspended")
            if user.state == "active" and user.identity not in allowed
            else user
            for user in self.users
        )
        groups = tuple(
            replace(
                group,
                members=tuple(member for member in group.members if member in allowed),
                administration=group.administration
                if group.administration and group.administration.administrator in allowed
                else None,
            )
            for group in self.groups
        )
        return Directory(users, groups, self.publishers)

    def review_assignments(self) -> dict[Review, set[str]]:
        """Keep enrolled subjects stable through suspension. Resolve eligibility separately."""
        duties: dict[Review, set[str]] = {}
        for subject in (*self.users, *self.groups):
            for duty in subject.reviews:
                duties.setdefault(duty, set()).add(subject.identity)
        return duties

    def review_recipients(self, duty: Review) -> set[str]:
        return {
            person
            for subject in self.review_assignments().get(duty, set())
            for person in self.recipients(subject)
        }

    def membership(self, group: Group) -> tuple[str, ...]:
        if group.state != "active":
            return ()
        members = set(group.members)
        return tuple(u.name for u in self.active_users() if u.identity in members)

    def resolve(self, address: str) -> str:
        """Resolve an active name exactly once. Store the returned ID with the request."""
        kind, _, name = address.partition(":")
        entries: tuple[User | Group, ...]
        if kind == "user":
            entries = self.users
        elif kind == "group":
            entries = self.groups
        else:
            raise ValueError("Expected user or group address")
        for entry in entries:
            if entry.name == name and entry.state == "active":
                return entry.identity
        raise ValueError("Unknown or inactive address")

    def recipients(self, identity: str) -> tuple[str, ...]:
        """Recheck lifecycle and current group membership against the stored ID."""
        for user in self.active_users():
            if user.identity == identity:
                return (user.identity,)
        for group in self.groups:
            if group.identity == identity and group.state == "active":
                members = set(group.members)
                return tuple(u.identity for u in self.active_users() if u.identity in members)
        return ()

    def encode(self) -> bytes:
        """Use the same canonical owner snapshot for durable state and delegated operations."""
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("ascii")

    def check_successor(self, previous: "Directory") -> None:
        """Keep tombstones and numeric identities through renames and restores."""
        assignments = {p.identity: p for p in self.publishers}
        for prior_publisher in previous.publishers:
            publisher = assignments.get(prior_publisher.identity)
            if (
                publisher is None
                or publisher.uid != prior_publisher.uid
                or (
                    publisher != prior_publisher and publisher.revision <= prior_publisher.revision
                )
                or (prior_publisher.state == "retired" and publisher != prior_publisher)
            ):
                raise ValueError("Invalid publisher transition")
        current = {entry.identity: entry for entry in (*self.users, *self.groups)}
        prior = {
            g.administration.grant: g for g in previous.groups if g.administration is not None
        }
        for group in self.groups:
            authority = group.administration
            if authority is None or authority.grant not in prior:
                continue
            old = prior[authority.grant]
            before = old.administration
            if (
                before is None
                or group.identity != old.identity
                or before.administrator != authority.administrator
                or authority.revision < before.revision
                or (group.members != old.members and authority.revision == before.revision)
            ):
                raise ValueError("Invalid delegation transition")
        for entry in (*previous.users, *previous.groups):
            updated = current.get(entry.identity)
            if isinstance(entry, User):
                if not isinstance(updated, User) or updated.uid != entry.uid:
                    raise ValueError("User identity lost")
            elif not isinstance(updated, Group) or updated.gid != entry.gid:
                raise ValueError("Group identity lost")
            if entry.state == "retired" and updated.state != "retired":
                raise ValueError("Retired identity reactivated")


class AccountRecord(TypedDict):
    identity: str
    name: str
    uid: int
    state: State
    linger: bool
    reviews: NotRequired[list[dict[str, str]]]


class DelegationRecord(TypedDict):
    grant: str
    administrator: str
    revision: int


class GroupRecord(TypedDict):
    identity: str
    name: str
    gid: int
    state: State
    members: list[str]
    administration: NotRequired[DelegationRecord | None]
    reviews: NotRequired[list[dict[str, str]]]


def unique_fields(items: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate field")
    return result


class TargetRecord(TypedDict):
    target: str
    resource: str


class PublisherRecord(TypedDict):
    deployer: NotRequired[str | None]
    targets: NotRequired[list[TargetRecord]]
    identity: str
    uid: int
    responsible: str
    revision: int
    state: State


class DirectoryRecord(TypedDict):
    publishers: NotRequired[list[PublisherRecord]]
    users: list[AccountRecord]
    groups: list[GroupRecord]


def read_directory(source: bytes) -> Directory:
    data: DirectoryRecord = json.loads(source, object_pairs_hook=unique_fields)
    if (
        set(data) - {"publishers"} != {"users", "groups"}
        or type(data.get("publishers", [])) is not list
        or type(data["users"]) is not list
        or type(data["groups"]) is not list
    ):
        raise ValueError("Incomplete directory")
    users, groups = data["users"], data["groups"]

    def assignments(duties: list[dict[str, str]]) -> tuple[Review, ...]:
        if type(duties) is not list or any(
            type(item) is not dict or set(item) - {"projection"} != {"target", "owner"}
            for item in duties
        ):
            raise ValueError("Invalid review assignment")
        return tuple(
            Review(duty["target"], duty["owner"], duty.get("projection", "roster"))
            for duty in duties
        )

    individuals: list[User] = []
    for user in users:
        if set(user) - {"reviews"} != {"identity", "name", "uid", "state", "linger"}:
            raise ValueError("Unexpected user fields")
        individuals.append(
            User(
                user["identity"],
                user["name"],
                user["uid"],
                user["state"],
                user["linger"],
                assignments(user.get("reviews", [])),
            )
        )
    records: list[Group] = []
    for group in groups:
        delegation = group.get("administration")
        if type(group["members"]) is not list or set(group) - {"administration", "reviews"} != {
            "identity",
            "name",
            "gid",
            "state",
            "members",
        }:
            raise ValueError("Unexpected group fields")
        records.append(
            Group(
                group["identity"],
                group["name"],
                group["gid"],
                group["state"],
                tuple(group["members"]),
                None if delegation is None else Delegation(**delegation),
                assignments(group.get("reviews", [])),
            )
        )
    publishers: list[PublisherAccount] = []
    for item in data.get("publishers", []):
        if set(item) - {"targets", "deployer"} != {
            "identity",
            "uid",
            "responsible",
            "revision",
            "state",
        }:
            raise ValueError("Unexpected publisher fields")
        targets = item.get("targets", [])
        if type(targets) is not list:
            raise ValueError("Malformed service addresses")
        publishers.append(
            PublisherAccount(
                item["identity"],
                item["uid"],
                item["responsible"],
                item["revision"],
                item["state"],
                tuple(Target(**row) for row in targets),
                item.get("deployer"),
            )
        )
    directory = Directory(tuple(individuals), tuple(records), tuple(publishers))
    for publisher in publishers:
        if publisher.state == "active" and not directory.recipients(publisher.responsible):
            raise ValueError("Active publisher needs an assigned operator")
    return directory


if __name__ == "__main__":
    # Run inside the exact image without mounting the service account's files.
    try:
        read_directory(sys.stdin.buffer.read()).check_image()
    except ImageConflict:
        raise SystemExit(42) from None
    except Exception:
        raise SystemExit(1) from None
