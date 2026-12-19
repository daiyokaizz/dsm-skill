# Security policy

[简体中文](SECURITY.zh-CN.md)

This preview is for controlled evaluation. Keep the local client, OS account, configuration directory, installation path and parent directories trusted. Do not give an AI client unrestricted shell or filesystem access to the service account. Anyone able to run commands as that account may be able to use credentials or alter local audit records.

## Boundaries

- The MCP and HTTP catalogs with an explicit configuration are read-only. Operator CLI write commands remain available behind separate policy gates. Keep write roots empty and leave approval mode off. A read-only application cannot override the permissions of an overprivileged DSM user elsewhere.
- Use two distinct non-admin accounts, direct HTTPS, a trusted CA and minimal share rights. Confirm inherited permissions. Never disable verification, MFA or brute-force protection to get a successful test.
- The OS credential service is preferred. Optional encrypted files use separate local keys without a master password. A process able to read both locations can recover the data. Configuration contains hostnames and usernames. Keep `~/.config/dsm-skill/` and `~/.dsm-skill-keys/` private and out of source control. Use interactive password prompts only.
- Local HTTP requires a random bearer token. Prefer stdio. Never expose the loopback listener through public tunnels. Review any configured audit forwarding destination. A locally hashed audit chain cannot defend against a fully compromised host.
- Treat NAS files, names and device messages as untrusted. Inline file content and metadata may reach your AI provider. Review client data retention and permissions before connecting.

## Private reporting

No public intake channel is active during private review. Use the existing private channel through which the maintainer provided this copy. If no such channel exists, withhold sensitive details until a private reporting route is confirmed. Never use public issues for vulnerability reports. Share only a version, affected component, potential impact and a synthetic reproduction. Do not send credentials, real endpoints, logs, screenshots, private files or device identifiers.

If credentials may be exposed, isolate the affected client, stop automated retries and have the DSM administrator revoke sessions, devices and affected credentials. Deleting a local entry alone does not revoke remote access.
