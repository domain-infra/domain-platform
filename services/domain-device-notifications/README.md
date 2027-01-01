# Domain Device Notifications

Use Linux amd64 with Python 3.12+, systemd, SQLite, TLS and the ntfy
release and digest verified by `domain_device_notifications.admin`. Install the wheel
and its declared dependencies. The wheel contains no server binary.
Build with `uv build --wheel`. With the test group installed, run
`python -m pytest tests` for synthetic registration, retirement, recovery,
admission and publication contracts.

The deployment selects the provider and publisher service identities,
unprivileged loopback ports, credentials, native configuration and
canonical approval origin. Use `registration.main(native_port)` with a
protected activated registration socket. Use `admission.main(publisher)`
under the registration identity to hold the exact current binding.
Run `listener.main(publisher, native_port, delivery_port)` as the separate
publisher. Keep registration state and user administration inaccessible
to that publisher. Use separate mTLS and native ntfy credentials.

Install the verified binary in `/opt/domain-device-notifications`. Keep device and
publication state in independent protected directories under `/var/lib`.
Freeze administration and drain both services before a paired checkpoint.
Treat an ambiguous native publish as unresolved until reconciled by its owner.
