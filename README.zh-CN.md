# dsm-skill · 群晖只读助手

[English](README.md) · [安全说明](SECURITY.zh-CN.md) · [本地检查](CONTRIBUTING.md)

**0.1 Beta · 私有预发布**　这是一个独立项目，采用 [Apache-2.0 许可证](LICENSE)，目前仅供私有仓库内测。程序运行在自己的电脑上，通过 MCP 接入 AI 客户端，无需在 NAS 上安装程序。

可查询健康报告、CPU、内存、硬盘温度、存储卷容量和网络流量。授权后可搜索目录、读取小文件，或查看具有相应权限的虚拟机。缺少权限或数据时，结果应标为未知。

| 入口 | 使用边界 |
| --- | --- |
| 不带配置的查询 | 使用内置合成数据，不连接 NAS |
| 指定配置的 MCP 和本机 HTTP | 13 个只读工具，无写入、删除、审批执行或管理员接口 |
| 本地操作员 CLI | 另有受控写入命令。向导默认不授予写权限，预览期间请保持写入范围为空 |
| 模拟沙盒 | 只使用模拟数据，与真实配置隔离 |

## 先试用模拟数据

准备 Python 3.12 或 3.13、venv 和 ensurepip。Linux 下使用普通用户在可信项目根目录运行以下命令。安装默认联网下载依赖，有完整可信的构建和运行依赖时可追加 `--wheelhouse /path/to/wheels`。

```sh
python3.13 -I tools/install_linux.py --install-only
DSM="$HOME/.local/share/dsm-skill/venv/bin/dsm"
CFG="$HOME/.config/dsm-skill/config.local.yaml"
"$DSM" capabilities
"$DSM" health report
```

macOS 下可先运行 `python3.13 -m venv .venv` 和 `.venv/bin/python -m pip install .`，然后设置 `DSM="$PWD/.venv/bin/dsm"`。CFG 沿用上方设置。更换终端后请重新设置这两个路径变量。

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
