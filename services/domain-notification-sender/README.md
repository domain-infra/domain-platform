# Domain notification sender

This Linux Python 3.12+ systemd socket service verifies the local System
peer, then forwards one canonical request over mutually authenticated
HTTPS to the enrolled loopback receiver. Install the wheel and its
declared dependencies under a read-only runtime. Build with
`uv build --wheel`. Install the test group separately and run
`python -m pytest tests` for synthetic peer, channel and route checks.

Pass `domain_notification_sender.sender.main` a `Routes` instance from
trusted deployment configuration. Assign distinct unprivileged accounts,
ports and mTLS identities for device delivery and agent wake. System owns
the private sockets under `/run/domain-owners`. Bind the wake socket to the
canonical hosting app UUID. The socket, peer and sender account select
the authorized route. Request data cannot redirect delivery.

The sender needs the client certificate, client key and receiver trust
anchor supplied by systemd. Keep device administration and native
provider credentials outside its service identity.
