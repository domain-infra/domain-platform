# Domain System

This Python 3.12 package supplies Linux accounts, delegated operations,
contact enrollment, notices and the Domain CLI extension. It targets
a dedicated System environment with systemd, OpenSSH and SQLite.
The deploying owner supplies user assignments, hosting limits, authorized
keys and service routes under protected configuration.

Build from this directory with `uv build --offline --wheel --no-sources`.
Install the wheel in a clean environment from a reviewed wheel directory
using `uv pip install --offline --no-index --find-links WHEELS DIST`, where
`DIST` is the wheel path. Run `python -I -m domain_system.cli --version`
with that environment. In a separate environment install the same release
and the test group declared in `pyproject.toml`, then run
`python -I -m pytest tests`. Run `pyright --pythonpath PATH_TO_PYTHON`
from this directory for strict checking with that same environment.
Run as an unprivileged Linux user with private temporary space. The contracts use synthetic identities, local
sockets, service doubles and temporary SQLite databases. They do not
require a private site or an active service.

The deployment pins the concrete dependency versions and verifies their
digests. Include the complete dependency set in offline recovery material.

Use a protected `/etc/domain-system/notification-origin` file containing
one canonical lowercase HTTPS origin followed by a newline. Use a DNS
name served on the default HTTPS port. The deployment owner must match
it to private ntfy and the authenticated ingress. The System verifies
this input at startup and before issuing a device credential. Web and
SSH enrollment use the same device protocol. Recipients cannot redirect it.

## Publisher deployment

Use the version 1 publisher builder with a full Git revision. Deployment
accepts one deterministic ZIP of at most 95 KiB with uncompressed Python
modules in sorted order, including `__main__.py`, followed by `release.json`.
The manifest records the full commit ID, enrolled owner and current generation.
Both placement endpoints check the package digest, archive layout and exact
assignment before a running publisher can be stopped. Preflight and live
queries carry only the digest. They cannot establish the contents of an
unsubmitted package.

The deployer remains responsible for reviewing the source and selecting
the release. The embedded commit ID provides provenance metadata. It
cannot authenticate the source. Preserve the last known good package
and digest independently for an authorized rollback.

## Reviewer duties

Assign a review target and its stable owner UUID to each responsible
user or group under `reviews`. Use a single owner for each target.
Assigning the same duty to several groups and individuals is permitted.
System uses their current admitted identities for notification delivery.
The owner selects the reviewers for each operation and authenticates each
decision independently.

For each target, protect one socket
for that enrollment. Run `python3 -IB -m domain_system.reviewers OWNER --target TARGET`
as System root per connection with the socket as standard input and
output. Pin both arguments in the service definition. The owner reads
this socket through `domain_delegation.roster.Duties.current`. The request
contains only the challenge. The publication lock protects the view of
verified admission, effective Linux identities and memberships. Losing
one duty does not remove another applicable duty. A verified agent appears
in the roster's `agents` subset only with a bound thread and verified
contact. An unsettled account or incomplete contact blocks the observation.
The owner receives no contact, device or thread references. For agent-only
decisions use `Roster.agents_only()` and `check_coverage(..., agents_only=True)`
for proposed changes. Apply the same local policy to both checks.

When the assignments change, evaluate the proposed membership of all
affected subjects together. Accept the `check-reviewers` message only on
the authenticated System adapter. Decode the canonical `projection`
against the pinned duties with `proposed=True` and the enclosed challenge.
Check service coverage and all pending requests under current policy.
Reply with version 1, a boolean `covered` and `projection_sha256` over the
exact canonical bytes. A missing or stale positive answer blocks the
change. Each review assignment defaults to `"projection": "roster"`, even
when one group covers the entire target. An owner that only needs one
group's membership can explicitly select `"projection": "membership"`
on that group for the `eligibility.Scope` channel and `check-coverage`
operation. This omits account kinds and cannot support agent-only policy.

## Current account checks for resource owners

Install a separate, owner-only stream socket for each authorized target.
Run `python3 -IB -m domain_system.account_observation OWNER GENERATION TARGET`
as System root once per connection with the socket as standard input
and output. Fix all three arguments in the service definition. Replace
the service when its enrollment changes. Keep the socket inaccessible
to ordinary users, the publisher and unrelated resource owners.

The grantor uses `domain_delegation.accounts.Lookup` with its locally
pinned publisher. Translate a peer UID to the System namespace before
lookup. For later authorization use the stable individual UUID. Recheck
at use and refuse access on missing or invalid evidence. Only an admitted
hosted agent may review directly. Human decisions still require an
authenticated collector and current reviewer authority. The account
observation grants no privileges.
