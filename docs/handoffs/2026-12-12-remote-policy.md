# 远程 Windows 策略 · 隔离验证交接

2026-12-12 验证基线为 `main` 的 `c3c0ab440646803b37688274061013bf3cfecdb2`。2026-12-16 将已有测试按仓库归档，未改产品逻辑。

原离线合同 10 项和[补充 schema 检查](../../tools/isolated-checks/compat-schema.py) 9 项通过。归档时补充检查输出与原记录相同。在仓库根目录使用预装 Python 3.12、jsonschema 4.26 和 referencing 运行。

```sh
python3 -S -B -m unittest tests.test_phase_2_3_contracts
python3 -B tools/isolated-checks/compat-schema.py
```

请求要求布尔型 `allowRemote`。允许远程的仓库示例仍选 Wine。合成 `remote` 计划可通过 schema，未登记的 `remote.launch` 操作被拒。该提交的 14 个工作区成员中未找到独立远程运行时包。

[项目审计](../reports/2026-12-02-project-audit.md) 与[组件设计](../architecture/component-model.md) 将 VM/Remote 列为策略、合同和候选方向。未启动提供方、探测器或 Windows 会话。已查记录不能证明远程 Windows 实际执行。后续需取得可执行的提供方和授权隔离环境，核对会话启动、结果回读及退出恢复。冻结的迁移线路未重跑。
