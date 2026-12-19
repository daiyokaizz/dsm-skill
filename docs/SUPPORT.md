# 排障与卸载

在运行客户端的同一 Linux 用户下执行。这里沿用默认安装路径。

```sh
DSM="$HOME/.local/share/dsm-skill/venv/bin/dsm"
CFG="$HOME/.config/dsm-skill/config.local.yaml"
"$DSM" doctor --config "$CFG"
```

| 现象 | 处理 |
|---|---|
| 无法安装 | 检查解释器版本、对应的 venv、ensurepip、目录权限及软件包源。已准备匹配平台和 Python 版本的完整可信 wheel 目录时，可给安装命令加 `--wheelhouse /path/to/wheels` 离线安装。需包含构建依赖。 |
| 安装目录已存在 | 先检查已有版本，避免覆盖。可指定 `--venv` 使用新的私有目录。后续命令也要使用新路径。 |
| `private_config_invalid_or_unreadable` | 确认 setup 已成功。配置必须是当前用户所有的 0600 普通文件，不使用符号链接或额外硬链接。 |
| `profiles_not_isolated` | 核对两个角色的账号和凭据引用，禁止共享账号。 |
| 只有演示数据 | 重新生成 MCP 配置，确保启动参数包含 `--config` 和 YAML 绝对路径。 |
| 登录失败 | 先停止重试，检查系统库是否解锁、是否使用同一用户。TLS 错误请核对证书链和主机名。登录拒绝请管理员核对账号、应用权限及登录防护。 |
| 缺少监控、文件或虚拟机数据 | 检查套件、委派权限和本地目录范围。未观测不代表正常。 |
| 更换了 DSM 密码 | 在私人终端运行 `"$DSM" credential update observe` 或 `"$DSM" credential update files`，只更新本地副本，随后重启客户端。 |

`doctor` 中 errors 为空时返回 0，有错误返回 1。warnings 是限制提示，not_checked 是未验证项。可用 `"$DSM" audit verify --config "$CFG"` 在本地检查审计链完整性。

## 卸载

1. 先从 AI 客户端移除 synology-dsm 启动项，退出 MCP 和控制台进程。
2. 如需移除本次配置的本地凭据，在删除程序或 YAML 前分别执行以下命令。核实引用未被其他配置共用。若需要保留凭据以便重装，请跳过这一步。

```sh
"$DSM" credential remove observe
"$DSM" credential remove files
```

3. 使用文件管理器核实并删除本次创建的虚拟环境目录，默认为 `~/.local/share/dsm-skill/venv`，再移除解压目录。未修改系统 Python 或 shell 启动文件。
4. 根据留存要求处理 `~/.config/dsm-skill/` 中的配置和审计，以及 `~/.dsm-skill-keys/` 中的剩余密钥。勿整目录清除其他配置，勿将密钥与密文一起分享。丢失密钥后无法从密文恢复密码。
5. 本地卸载不会注销 NAS 上的账号或设备授权。停止试用时，请 NAS 管理员另行复核并撤销相应权限。
