# dsm-skill · 群晖只读助手

[English](README.md) · [安全说明](SECURITY.zh-CN.md) · [本地检查](CONTRIBUTING.md)

**0.1.0b1 · 公开测试版 · [Apache-2.0](LICENSE)**

通过 AI 客户端查看群晖 NAS 的健康状况、存储和网络。dsm-skill 在你的电脑上运行，无需在 NAS 上安装套件。项目由社区独立开发。

> **不带配置的查询只返回模拟数据，不会连接 NAS。**

可在接入 MCP 后提问 “哪些卷快满了？列出已用比例和硬盘温度，单独标出缺少权限或数据的项目。”

[模拟试用](#demo) · [接入 MCP](#connect) · [账号权限](docs/ACCOUNTS.md) · [排障与卸载](docs/SUPPORT.md)

| 想了解什么 | MCP 工具 | 范围 |
| --- | --- | --- |
| 现在能查什么 | `dsm.capabilities` | 先确认可用能力和目录限制 |
| NAS 是否健康 | `dsm.health.report` | CPU、内存、卷容量、硬盘温度和网络流量，缺失项保留为未知 |
| 文件在哪里 | `dsm.file.search` | 仅限 DSM 与本地配置同时允许的目录，默认关闭 |
| 哪些虚拟机在运行 | `dsm.vm.list` | 需要 VMM 查询权限 |

**使用边界**　配置后的 MCP 和本机 HTTP 提供 13 个只读工具。本地 CLI 另有受控写入命令，测试期间请保持写入范围为空，避免授予 AI 任意终端权限。模拟沙盒仅用于合成数据。

<a id="demo"></a>

## 先试用模拟数据

准备 Python 3.12 或 3.13、venv 和 ensurepip。Linux 下使用普通用户在可信项目根目录运行以下命令。安装默认联网下载依赖，有完整可信的构建和运行依赖时可追加 `--wheelhouse /path/to/wheels`。

```sh
python3.13 -I tools/install_linux.py --install-only
DSM="$HOME/.local/share/dsm-skill/venv/bin/dsm"
CFG="$HOME/.config/dsm-skill/config.local.yaml"
"$DSM" capabilities
"$DSM" health report
```

两次查询都应返回 `"ok": true` 和 `SYNTHETIC_DATA`。查看健康报告的 `data.overall` 可了解示例结果。此时无需账号，也未连接 NAS。

使用 Python 3.12 时将命令中的 `python3.13` 换为 `python3.12`。已安装时跳过安装命令，安装器会拒绝覆盖已有环境。

macOS 下可先运行 `python3.13 -m venv .venv` 和 `.venv/bin/python -m pip install .`，然后设置 `DSM="$PWD/.venv/bin/dsm"`。CFG 沿用上方设置。更换终端后请重新设置这两个路径变量。

<a id="connect"></a>

## 接入 MCP 客户端

阅读[账号与最小权限](docs/ACCOUNTS.md)。准备两个权限独立的非管理员账号，分别用于监控和只读文件访问。先用不含敏感信息的专用目录。请在私人交互终端操作，不要向 AI 提供任何密码或令牌。

```sh
"$DSM" setup
"$DSM" doctor --config "$CFG"
"$DSM" credential status
"$DSM" mcp-config --config "$CFG"
```

向导会询问 HTTPS 地址、可选的可信 CA、只读目录、凭据来源和两组账号。目录留空时禁止文件读取。上述命令不会尝试 DSM 登录。凭据可读仅表示本地存储可用。将输出中的 synology-dsm 条目合并到客户端的 mcpServers 对象中，参考 [JSON 示例](docs/mcp.example.json)。客户端需使用同一台机器和系统用户。支持 Skill 的客户端可另行导入 [SKILL.md](SKILL.md)。

确认数据可以交给所选 AI 服务后，再请客户端调用 `dsm.capabilities` 和 `dsm.health.report`。**这一步会尝试连接 NAS。** 也可在交互终端运行 `"$DSM" console --config "$CFG"` 查看本机监控面板。

当前验证使用合成数据和回环服务，未验证你的 NAS、网络或桌面凭据库。遇到问题可查看[排障和卸载](docs/SUPPORT.md)。如需反馈，仅提供脱敏错误码和最小复现步骤。

## 验证范围

在全新 Linux ARM64 环境中使用 Python 3.13、普通用户和离线依赖，验证了安装、加密文件凭据、MCP 启动、默认拒绝和本地审计。CI 覆盖 Ubuntu 与 macOS 的 Python 3.12 和 3.13。Windows 尚未验收。
