# Development Workspaces

This Python 3.12+ package schedules exclusive access to a pool of Development
Systems. Run the service separately from the KVM guests it allocates. Each
host enforces resource limits, deadlines and cleanup even when the service
is unreachable.

## Integration

* Enroll each host over an authenticated channel. Verify the host qualification
  report independently and pin its digest in the inventory. Refresh host
  availability and the requester's current identity before admitting work.
* Resolve the current review policy for the requested operation, including
  the responsible group and any named reviewers. Supply verified contact
  availability separately. A blocked request can resume when coverage
  returns. Check administrator membership independently for revocation.
* Use one private SQLite database for requests, decisions and jobs. The
  scheduler offers compatible capacity in approval order. Waiting consumes
  no lease time. Claiming commits an assignment for one generation.
* Send the encoded assignment over the enrolled channel. The codec checks
  record structure. The transport must authenticate the peer. Reconcile the
  host's acknowledgement before granting access. The client manages the
  private key and pins the host for this generation.
* Withdraw access before retirement. Keep the allocation unavailable until
  the host confirms cleanup. Verify archive evidence for recoverable project
  data before releasing storage.

## Build and test

Supply the declared domain dependencies from a trusted package source.
Build with `uv build --wheel --no-sources`. In a fresh environment, install
the wheel with its dependencies and the test group from `pyproject.toml`.
Run `python -I -m pytest tests` from this directory. The synthetic contracts
exercise scheduling, transfer, admission, host messages and archive checks
without a running Domain System or a KVM host.
