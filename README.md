# dsm-skill

[简体中文](README.zh-CN.md) · [Security](SECURITY.md) · [Local checks](CONTRIBUTING.md)

**0.1 Beta · Private preview · [Apache-2.0](LICENSE)**

Check Synology NAS health, storage and network activity from an AI client. dsm-skill runs on your computer and requires no package on the NAS. This is an independent project.

> **Without a configuration, queries use synthetic data and never contact a NAS.**

After connecting MCP, try asking “Which volumes are nearly full? Show usage percentages and disk temperatures. List any missing readings or permissions separately.”

[Try the demo](#demo) · [Connect MCP](#connect) · [Troubleshooting](#troubleshooting-and-removal)

| Question | MCP tool | Scope |
| --- | --- | --- |
| What can I inspect? | `dsm.capabilities` | Check available operations and directory limits first |
| Is my NAS healthy? | `dsm.health.report` | CPU, memory, volume usage, disk temperatures and network rates. Missing readings stay unknown |
| Where is a file? | `dsm.file.search` | Only directories allowed by both DSM and local policy. Disabled by default |
| Which VMs are running? | `dsm.vm.list` | Requires VMM inspection rights |

**Access limits** · Configured MCP and local HTTP expose 13 read-only tools. The operator CLI includes separately gated writes. Keep write roots empty during the preview and avoid granting AI clients unrestricted shell access. Use the sandbox only with synthetic data.

<a id="demo"></a>

## Try it without a NAS

Use a trusted copy of the repository, Python 3.12 or 3.13, venv and ensurepip. On Linux, run these commands as a regular user from the repository root. Installation downloads dependencies. Add `--wheelhouse /path/to/wheels` to the installer for a complete, trusted local set of build and runtime wheels.

```sh
python3.13 -I tools/install_linux.py --install-only
DSM="$HOME/.local/share/dsm-skill/venv/bin/dsm"
CFG="$HOME/.config/dsm-skill/config.local.yaml"
"$DSM" capabilities
"$DSM" health report
```

Both queries should return `"ok": true` and `SYNTHETIC_DATA`. Look at `data.overall` in the health report for the example status. No credentials or NAS connection are needed.

For Python 3.12, substitute `python3.12` for `python3.13`. Skip installation if already installed. The installer refuses to overwrite an existing environment.

On macOS, use `python3.13 -m venv .venv` followed by `.venv/bin/python -m pip install .` and set `DSM="$PWD/.venv/bin/dsm"`. Set CFG as above. Keep using the same shell or set these variables again.

<a id="connect"></a>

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

## Verification scope

A fresh Linux ARM64 container with Python 3.13, a non-root user and offline wheels covered installation, encrypted file credentials, MCP startup, default denial and local audit. CI tests Python 3.12 and 3.13 on Ubuntu and macOS. Windows validation is pending.
