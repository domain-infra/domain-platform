# Domain Platform

- [domain-approval-portal](services/domain-approval-portal/README.md)
- [domain-development-workspaces](services/domain-development-workspaces/README.md)
- [domain-network](services/domain-network/README.md)
- [domain-notification-sender](services/domain-notification-sender/README.md)
- [domain-device-notifications](services/domain-device-notifications/README.md)
- [domain-system](services/domain-system/README.md)

## Development

Prepare the pinned Mise tools. Place the selected domain-tooling wheels in `.local/tooling/`. Check their hashes against the lock. Run `mise run ci` on Linux. Use the synthetic examples and tests before selecting site policy in a separate deployment.

Follow the [shared package instructions](AGENTS.md#shared-packages) before setup.

## License

Project code and documentation are available under the [MIT License](LICENSE).
External dependencies retain their own licenses.
Keep the [original MIT notice](LICENSE.guard) with material derived from the Codex Output Guard reference implementation.
