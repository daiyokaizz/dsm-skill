# Local review and contribution checks

[English overview](README.md) · [中文说明](README.zh-CN.md)

This private preview uses the [Apache-2.0 license](LICENSE). A private reporting channel must be selected before inviting public contributions. Do not send patches, logs or real configuration to a public forum during this phase.

Use Python 3.12 or 3.13 and Node.js. Use a fresh virtual environment and synthetic data. Dependency installation requires a trusted package source. No NAS, cloud account or DSM credentials are needed.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install build
python -m build
python -I tools/check_distribution.py --normalize-sdist dist
python -m pip install '.[test]'
python -m pip check
python -I tools/check_distribution.py dist
python -I tools/check_public_tree.py
ruff check src tests tools
node --check src/synology_dsm/transports/console_ui/console.js
node --check src/synology_dsm/transports/console_ui/monitor.js
python tools/generate_schemas.py --check
python -m pytest -q tests/unit tests/contract
python -m unittest discover -s tests/tools -t .
```

Start with a clean build directory. Review every staged path and the complete diff. Run `gitleaks dir --redact=100 .` on the candidate tree and `gitleaks git --redact=100 --log-opts=--all .` on the history. A clean scan is one check, not a guarantee. Keep the file inventory narrow. Never stage credentials, captures, actual device responses, local configuration, home directories, audit logs or identifiers.

The tests named `live_*` exercise the configured transport against local fixtures. Do not point them at a real system. Keep new tests self-contained. When changing permissions or a transport, include denial cases and check the public error and audit behavior.

## 中文检查说明

本仓库采用 [Apache-2.0 许可证](LICENSE)，目前处于私有预发布阶段。确定私密报告渠道前，暂不公开征集贡献。使用 Python 3.12 或 3.13、Node.js、全新虚拟环境和可信软件源执行上面的命令。构建前确保 dist 下没有旧包。

提交前核对每个暂存文件及完整差异，检查文件清单，分别扫描候选目录和 Git 历史。扫描通过不能代替人工复核。禁止加入真实设备返回值、网络采集数据、用户配置、凭据、审计日志或可识别个人的信息。

带 live 字样的合同测试使用模拟服务和本机回环地址。不要将测试指向真实设备。涉及权限或传输层的改动应覆盖拒绝路径、脱敏错误和审计行为。发现安全问题时，遵循[安全说明](SECURITY.zh-CN.md)。
