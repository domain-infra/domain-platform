"""Delegate one group operation to a currently admitted System administrator."""

from dataclasses import dataclass, replace

from domain_config.statements import positive
from domain_delegation.schema import Message

from domain_system.accounts import Delegation, Directory, Group, User
from domain_system.accounts import canonical as identity
from domain_system.contacts import require
from domain_system.interface import VERSION

WINDOW = 600


def subject(directory: Directory, group: str, member: str, actor: User) -> tuple[Group, User]:
    require(actor in directory.active_users())
    (target,) = (g for g in directory.groups if g.identity == group and g.state == "active")
    (user,) = (u for u in directory.active_users() if u.identity == member)
    require(
        target.administration is not None and target.administration.administrator == actor.identity
    )
    require(user != actor)
    return target, user


def inspect(directory: Directory, actor: User, request: Message) -> Message:
    """Resolve names for inspection only. Mutations always require stable IDs."""
    require(set(request) == {"version", "action", "group", "member"})
    group, member = request["group"], request["member"]
    if type(group) is not str or type(member) is not str:
        raise ValueError
    target, user = subject(
        directory,
        directory.resolve(group) if group.startswith("group:") else group,
        directory.resolve(member) if member.startswith("user:") else member,
        actor,
    )
    grant = target.administration
    if grant is None:
        raise ValueError
    return {
        "version": VERSION,
        "group": target.identity,
        "grant": grant.grant,
        "revision": grant.revision,
        "member": user.identity,
        "included": user.identity in target.members,
    }


@dataclass(frozen=True)
class Change:
    group: str
    administrator: str
    grant: str
    revision: int
    action: str
    member: str
    issued: int

    def __post_init__(self) -> None:
        for value in (self.group, self.member, self.administrator, self.grant):
            identity(value)
        require(self.action in ("add", "remove") and self.member != self.administrator)
        require(positive(self.revision) and positive(self.issued))

    @classmethod
    def requested(cls, actor: User, request: Message, now: int) -> "Change":
        require(set(request) == {"version", "action", "group", "grant", "revision", "member"})
        group, grant, member = request["group"], request["grant"], request["member"]
        revision, action = request["revision"], request["action"]
        if (
            type(group) is not str
            or type(member) is not str
            or type(grant) is not str
            or type(revision) is not int
            or type(action) is not str
        ):
            raise ValueError
        return cls(group, actor.identity, grant, revision, action, member, now)

    def propose(self, directory: Directory, actor: User, now: int) -> Directory:
        target, _ = subject(directory, self.group, self.member, actor)
        return self.apply(directory, target, now)

    def apply(self, directory: Directory, target: Group, now: int) -> Directory:
        require(self.issued <= now < self.issued + WINDOW)
        require(
            target in directory.groups
            and target.state == "active"
            and self.group == target.identity
        )
        authority = target.administration
        if authority is None or authority != Delegation(
            self.grant, self.administrator, self.revision
        ):
            raise ValueError
        require(
            {self.administrator, self.member} <= {u.identity for u in directory.active_users()}
        )
        members = list(target.members)
        if self.action == "add":
            require(self.member not in members)
            members.append(self.member)
        else:
            members.remove(self.member)
        updated = replace(
            target,
            members=tuple(members),
            administration=replace(authority, revision=self.revision + 1),
        )
        desired = replace(
            directory, groups=tuple(updated if g == target else g for g in directory.groups)
        )
        desired.check_successor(directory)
        return desired
