"""Bind the reviewed System seed to the recoverable directory and current contact proofs."""

from dataclasses import dataclass, replace
from pathlib import Path
from uuid import UUID

from domain_system import administration, contact_ssh, hosting
from domain_system.account_registry import Publication, Registry
from domain_system.accounts import Directory, read_directory
from domain_system.contacts import Contacts, require


@dataclass(frozen=True, slots=True, repr=False)
class Owner:
    seed: Directory
    registry: Registry
    policy: hosting.Policy
    plan: contact_ssh.Plan
    reserved_keys: frozenset[str]

    @property
    def designation(self) -> administration.Designation:
        initial = self.registry.designation
        if initial is None:
            raise ValueError("Missing first human administrator")
        return initial

    def publication(self) -> Publication:
        state = self.registry.publication(
            self.reserved_keys, tuple(entry.scope for entry in self.plan.values())
        )
        original = {u.identity for u in self.seed.users}
        # Runtime enrollment may consume only reviewed, quota-backed service slots.
        initial = {p.identity: p for p in self.seed.publishers}
        for publisher in state.requested.publishers:
            if publisher.identity in initial:
                require(publisher == initial[publisher.identity])
            elif (
                self.policy.publishing is None or publisher.uid not in self.policy.publishing.uids
            ):
                raise ValueError("Unallocated publisher")
        pool = self.policy.uids
        admitted = {u.identity for u in state.admitted.active_users()}
        require(state.threads.keys().isdisjoint(state.humans))
        humans = set(state.humans)
        for user in state.requested.active_users():
            if user.identity in original:
                require(
                    UUID(user.identity) not in state.threads and UUID(user.identity) not in humans
                )
                continue
            require(user.uid in pool)
            subject = UUID(user.identity)
            if subject in humans:
                humans.remove(subject)
                invitation = state.humans[subject]
                delegation = self.policy.invitations[invitation.order.authority]
                require(
                    user.uid in delegation.uids and delegation.purpose == invitation.order.purpose
                )
                invitation.order.keys.check_available(self.reserved_keys)
                if user.identity in admitted and not invitation.offer().claimed():
                    # During a rotation the verified contacts survive. Linux access
                    # remains fenced until the new purpose has been claimed.
                    admitted.remove(user.identity)
                continue
            item = state.threads.get(UUID(user.identity))
            if item is None:
                require(user.identity not in admitted)
                continue
            agent = item.scope.agent
            if agent is None:
                raise ValueError
            _, grant = self.policy.grants[agent.app]
            require(user.uid in grant.uids)
        require(not humans)
        return replace(state, admitted=state.admitted.restrict(admitted))

    def setup(self, state: Publication) -> contact_ssh.Plan:
        if not state.commissioned:
            first = self.designation
            return {
                first.subject: contact_ssh.Enrollment(
                    self.plan[first.subject].scope, first.setup_key
                )
            }
        active = {UUID(u.identity) for u in state.requested.active_users()}
        plan = {who: entry for who, entry in self.plan.items() if who in active}
        for who, entry in state.threads.items():
            require(who not in plan)
            plan[who] = contact_ssh.Enrollment(entry.scope, entry.setup)
        for who, invitation in state.humans.items():
            require(who not in plan)
            plan[who] = invitation.setup()
        return plan

    def contact_plan(self) -> contact_ssh.Plan:
        """A human must first claim the purpose with the independent login key."""
        state = self.publication()
        plan = self.setup(state)
        for who, invitation in state.humans.items():
            if not invitation.offer().claimed():
                del plan[who]
        return plan


def load(config: Path, book: Contacts, seed: Directory, source: bytes) -> Owner:
    policy = hosting.load(config, seed)
    plan = contact_ssh.declarations(source)
    primary, keys = administration.enrollment(config, seed, plan)
    return Owner(seed, Registry(book, seed, primary), policy, plan, keys)


def running(config: Path, homes: Path) -> Owner:
    """The host must have checked all reserved UIDs before this service started."""
    seed = read_directory((homes / ".identities").read_bytes())
    require(read_directory((config / "directory.json").read_bytes()) == seed)
    source = contact_ssh.POLICY.read_bytes()
    require(source == (config / "contacts.json").read_bytes())
    owner = load(config, contact_ssh.registry(), seed, source)
    require(owner.policy.digest == hosting.FROZEN.read_bytes())
    with owner.registry.book.write() as (db, _):
        owner.designation.closed(db)
    return owner
