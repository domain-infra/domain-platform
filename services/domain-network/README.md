# Domain Network

Use Python 3.12 or later on Linux. Build the wheel with
`uv build --wheel` from this directory. DNS and Network need only Python.
Supply a DNS authority with the enrolled zones and roaming client, or
pass the enrolled client name to the Network policy. Validate the proposed
TOML before delivery. The receiving host enforces its own allocation and
component authority.

Install `domain-network[ingress]` for delegated HTTPS publication. The
owner supplies placements, current assignments, reviewer policy,
verified contact availability, administrator checks, a protected SQLite
directory and the component participants. Resolve the responsible group and
any additional reviewers for each operation. Keep recipients private.
Keep the placement separate from the proposal. Each target uses a
reviewed approvals, stream or notifications profile. The offer binds
the listener, destination, consumer and prerequisite grants. Check the
current assignment on every use. Install the rendered configuration
with nginx and the appropriate TLS material under owner control.
Reconcile DNS and Network in order and withdraw access in reverse order.

Run `python -IB -m unittest discover -s tests -p test_address_policy.py`
against the installed base wheel. With the ingress extra installed,
run `python -IB -m unittest discover -s tests` for all synthetic contracts.
