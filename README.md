# dsm-skill

[简体中文](README.zh-CN.md) · [Security](SECURITY.md) · [Local checks](CONTRIBUTING.md)

**0.1 Beta · private preview.** A Python service for inspecting a Synology NAS from an MCP client. It runs on the operator's computer. No agent or package is installed on the NAS. This is an independent project. The project is licensed under [Apache-2.0](LICENSE) and remains private during testing.

Ask for a health summary, current CPU and memory use, disk temperatures, volume capacity or network rates. The configured MCP server exposes 13 read-only tools. File search and inline reads require an explicitly allowed directory. VM inspection requires compatible VMM permissions. Missing observations remain unknown.

| Mode | Data and limits |
| --- | --- |
| No configuration | Bundled examples. No NAS connection. |
| MCP stdio or local HTTP with `--config` | Read-only calls over HTTPS. No approval, write, delete or admin tools. |
| Local operator CLI | Also contains separately gated write commands. The setup wizard creates no write grants. Leave write roots empty for this preview. |
| Explicit sandbox | Simulated actions on synthetic data. Never combine it with a real configuration. |

## Try it without a NAS

Use a trusted copy of the repository, Python 3.12 or 3.13, venv and ensurepip. On Linux, run these commands as a regular user from the repository root. Installation downloads dependencies. Add `--wheelhouse /path/to/wheels` to the installer for a complete, trusted local set of build and runtime wheels.

```sh
python3.13 -I tools/install_linux.py --install-only
DSM="$HOME/.local/share/dsm-skill/venv/bin/dsm"
CFG="$HOME/.config/dsm-skill/config.local.yaml"
"$DSM" capabilities
"$DSM" health report
```

The last two commands use synthetic data. On macOS, use `python3.13 -m venv .venv` followed by `.venv/bin/python -m pip install .` and set `DSM="$PWD/.venv/bin/dsm"`. Set CFG as above. Keep using the same shell or set these variables again.

## Connect a client

1. Prepare two separate non-admin accounts with different passwords. Delegate only monitoring to `observe`. Give `files` File Station access and read-only rights on one test share. Review inherited group access. Skip unavailable functions instead of escalating privileges.
2. Run the following commands in your own interactive terminal. The wizard currently uses Chinese and English prompts. Enter a direct HTTPS endpoint, optionally a trusted CA file, then one File Station directory per line. An empty list disables file reads. Choose native credential storage when available. Enter both usernames before entering passwords twice with echo disabled. Read the [local storage limits](SECURITY.md) before opting into encrypted files.
3. Review the offline report. Credential status indicates local readability only. These commands do not log in to DSM.

```sh
"$DSM" setup
"$DSM" doctor --config "$CFG"
"$DSM" credential status
"$DSM" mcp-config --config "$CFG"
```

Merge only the generated `synology-dsm` entry into your client's `mcpServers` object. See the [example](docs/mcp.example.json). Use the same machine and OS user. Keep passwords out of the client, scripts and chat. Clients supporting skill instructions can also use [SKILL.md](SKILL.md).

After reviewing what the AI provider may receive, start with `dsm.capabilities`. **This can contact the configured NAS.** Ask the client to call `dsm.health.report` and flag missing evidence explicitly. For the local dashboard use `"$DSM" console --config "$CFG"` in an interactive terminal.

## Troubleshooting and removal

- `file_reads_disabled` is expected for monitoring only. To fix setup problems, verify the selected configuration, its ownership and mode 0600 on Linux/macOS. Use the exact client launcher and argument list from `mcp-config`.
- If login fails, stop retries. Check the OS credential store, certificate chain, account and application rights. Never bypass TLS or MFA. After a DSM password change, use `"$DSM" credential update observe` or replace observe with files. Restart clients.
- Disconnect the client and stop services. To forget local credentials, run `"$DSM" credential remove observe` and `"$DSM" credential remove files` before removing the environment. Confirm references are not shared. Remove only your own virtual environment. Review remaining configuration, key files and audit retention separately. Local removal does not revoke DSM sessions.

The local preview has been exercised with synthetic and loopback services. It does not certify your NAS, network, CPU architecture or desktop key store. No public release has been made.
