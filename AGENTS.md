# Contributing

Install Git and the versions pinned in `mise.toml` on Linux. Read the project README
for additional dependencies and review the tasks before trusting this checkout.
Prepare the locked environment with `mise run setup`. Run `mise run format` on your
changes, then `mise run ci` for formatting checks, lint, strict Pyright and source tests.

Keep examples synthetic and provide a focused regression test with each fix.
Report ordinary reproducible problems in this project’s issue tracker. Use the
maintainer’s private reporting channel for security issues. Omit operational
configuration, private addresses, credentials, logs and personal data.

## Shared packages

Before setup, check out [domain-tooling](https://github.com/domain-infra/domain-tooling/tree/6c1caa246f8d5dc35d0420256376d2381cbba42a)
at commit `6c1caa246f8d5dc35d0420256376d2381cbba42a`. Verify the revision with
`git rev-parse HEAD`. Build all shared wheels with
`mise x -- uv build --wheel --all-packages --out-dir dist` in its checkout.
Copy the wheels referenced by this project's `uv.lock` into `.local/tooling/`.
Verify the hashes recorded in the lock before using them. A mismatch requires
a matching release or a reviewed dependency update. Keep wheels out of Git.
Deployment policy and credentials belong to each installation.

## Hosted checks

GitHub Actions runs the [CI workflow](.github/workflows/ci.yml) on pull requests,
updates to `main` and manual runs. It builds the pinned shared packages and
runs `mise run ci` on a clean Linux runner. The locked install verifies the wheel
hashes. Update the Tooling revision in the workflow and this guide together
with the dependency pins and lock when adopting a new release.
Keep deployments and system qualification separate from these checks.
