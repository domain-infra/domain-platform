# Domain Approvals portal

This Python 3.12+ Linux application collects authenticated decisions for
independent resource owners. It also serves guided account enrollment.
Install the wheel with its declared client, aiohttp and FIDO2 dependencies.
Build it with `uv build --wheel`. Install the test group separately and run
`python -m pytest tests` against the installed wheel for synthetic HTTP,
WebAuthn, notice and setup contracts. Test actors stay outside the runtime.

Run `python -m domain_approval_portal DIRECTORY` as a dedicated unprivileged
user. Supply a canonical absolute directory with mode 0700. It holds
`enrollment.json`, `chain.pem` and `key.pem` as owner-only files with mode
0600. Use a canonical HTTPS origin, an unprivileged loopback TLS port
and a map of duties. Each entry names an `owner` UUID and either
`"reviewers": "assigned"` for the owner's current policy or an
`individual` UUID to limit the channel to one person. An empty map
enables setup alone.

Sign in with an active passkey. Shared channels appear only when the
owner confirms pending work for that person. Confirm the reviewed terms
in a fresh ceremony. The owner rechecks eligibility and consumes at most
one response. On the private System notice socket accept one binary
reviewer UUID (16 bytes) followed by EOF from the authorized peer.
Return the same UUID with the notice or empty result. A poll cannot
create a browser session or decide a request.

The deployment supplies a trusted HTTPS route, identity access, delegated
local sockets and systemd activation for the selected duties. The origin
and the WebAuthn relying party must agree. Authentication collects a
decision for a specific request. The resource owner verifies continuing
eligibility and controls fulfillment. The displayed deadline limits when
the owner can use an approval. A lease can outlast that deadline. Review
the requested duration before deciding and consult the owner's result for
the actual expiration.
