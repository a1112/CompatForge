# Application Service API 0.12

CompatForge `0.12.0` 在 `compatforge-service` 提供应用管理、文件检查、计划预览和自动化调试。C ABI、CLI 和桌面共用 Service 分发与 Core 策略。Tauri 负责显示、文件选择和本地 WebView 的调用入口。

## 生命周期

1. 使用已有 `CoreConfig` 创建 `AutomationService`，`serviceRoot` 与 `storageRoot` 必须为绝对路径。
2. Service 在 `serviceRoot` 持久化应用、设置、Job 与 Bottle 归档收据；Bottle 内容继续位于 Core `storageRoot`。
3. Job submit 会执行 PE inspection、PreparedLaunch prepare/authorize 和 ProcessSupervisor start。
4. 调用方使用 `jobs.poll` 拉取 RuntimeEvent；使用 `jobs.cancel` 终止；视觉或交互检查完成后使用 `jobs.assess` 写入 accepted、failed 或 unverified 结论。
5. Service 释放时终止其拥有的活动任务。再次打开时，未到达终态的旧 Job 会标记为 failed，不伪装成仍在运行。

## 公共操作

| 分组 | 操作 |
| --- | --- |
| 文件检查与计划 | `executables.inspect`、`launch.plan` |
| Applications | `applications.seed-defaults/list/get/upsert/remove` |
| Bottles | `bottles.list/get/create/archive/archives.list/restore` |
| Settings | `settings.get/update` |
| Jobs | `jobs.submit/list/get/poll/cancel/assess` |

`jobs.submit` 支持 `install`、`launch`、`compatibility-test` 与 `adaptation-trial`。安装器必须匹配 Application 中固定文件名和可选 SHA-256，使用 `immutableArtifact`；安装后入口从固定 Bottle `drive_c` 相对路径解析并使用 `bottleInPlace`。适配试验可以追加参数和环境变量，但不能覆盖 Core 的网络、路径、摘要和 Runtime 证据边界。

## JSON 请求

```json
{
  "schemaVersion": "1",
  "requestId": "agent-request-01",
  "operation": "jobs.submit",
  "payload": {
    "schemaVersion": "1",
    "applicationId": "7zip",
    "kind": "launch"
  }
}
```

成功响应沿用 `schemaVersion/requestId/operation/result`。Rust 返回 `ServiceError`，C ABI 通过 status 与 `cf_last_error_json` 返回错误。CLI 单次调用和默认常驻模式遇到请求错误会返回非零退出码。

## 文件检查和启动计划

| 操作 | `payload` | `result` |
| --- | --- | --- |
| `executables.inspect` | `{"path":"/absolute/guest.exe"}`，绝对宿主路径 | [PE inspection v1](../../schemas/executable-inspection.schema.json)，包含架构、子系统和文件 SHA-256 |
| `launch.plan` | [LaunchRequest v1](../../schemas/launch-request.schema.json) | [LaunchPlan v1](../../schemas/launch-plan.schema.json)，由服务创建时绑定的 `CoreConfig` 决定 Runtime、Translator、图形和沙箱策略 |

`inspect`、`plan` 和这两个会话操作使用同一应用层。`launch.plan` 只编译策略，计算时不会读取 `executable.path`，也无需启动 Runtime。用相同的 `CoreConfig` 和 `LaunchRequest` 时，它与原有 CLI `plan` 返回同一个 JSON 计划。需要绑定文件摘要时使用现有 `prepared-plan`。正式执行继续通过 PreparedLaunch 授权和主机权限。打开完整 `api-session` 时会初始化服务目录并恢复未终结作业，独立预览请用调用方自有的 `serviceRoot` 和 `storageRoot`。

宿主文件检查只授予直接运行 CLI 或持有同进程 C ABI Service 的可信本地调用方，文件读取服从该进程的现有系统权限。应用内 WebView 可经 `service_call` 预览计划，直接调用 `executables.inspect` 会被拒绝。桌面的安装和启动继续经已选文件、应用登记和 `jobs.submit` 进入同一检查器，随后由 Core 绑定并授权执行。

传统 `inspect` 和 `plan` 的成功 JSON、失败退出码 `1` 和默认文本诊断沿用原格式。需要稳定错误代码时，在这两个命令前加 `--json-errors`。成功时 JSON 保持在 stdout，失败时 stdout 为空且 stderr 写入单行版本化 JSON。直接命令的 `requestId` 为 `null`，`operation` 为 `inspect` 或 `plan`。常驻模式通过既有 `--continue-on-error` 在 stdout 为每条请求返回独立响应。

| `error.code` | 含义 |
| --- | --- |
| `invalid-request` | 请求形状、版本、路径格式或启动约束无效 |
| `invalid-executable` | 文件无法作为受支持的 PE 文件检查，例如格式无效、非常规文件或符号链接 |
| `provider-unavailable` | 计划缺少所需 Runtime、绑定、Translator、图形后端或能力 |
| `not-found` | 文件、资源或操作不存在 |
| `permission-denied` | 当前系统身份或入口权限不允许宿主文件检查 |
| `conflict` | 读入期间文件发生变化，或服务报告资源冲突 |
| `service-failed` | 其余系统或服务错误 |

```json
{"schemaVersion":"1","requestId":"preview-plan","operation":"launch.plan","error":{"code":"provider-unavailable","message":"no compatible runtime provider"}}
```

### 独立 Python 消费者

在仓库根目录构建 CLI，并为本次读取准备独立目录。

```bash
cargo build --locked -p compatforge-cli
case_root="$(mktemp -d)"
cp tests/fixtures/hello-x86_64.exe "$case_root/console.exe"
python3 - "$case_root" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1]).resolve()
context = json.loads(Path("examples/context-config.linux-arm64.json").read_text())
context["storageRoot"] = str(root / "storage")
request = json.loads(Path("examples/launch-request.json").read_text())
request["executable"]["path"] = str(root / "console.exe")
request["constraints"]["networkPolicy"] = "deny"
service = {"schemaVersion": "1", "serviceRoot": str(root / "service")}
for name, value in (("context", context), ("request", request), ("service", service)):
    (root / (name + ".json")).write_text(json.dumps(value), encoding="utf-8")
PY
python3 examples/inspect_and_plan.py target/debug/compatforge-cli \
  "$case_root/context.json" "$case_root/service.json" "$case_root/request.json"
```

该例使用假定 Linux arm64 能力的合成 `CoreConfig`，可在 macOS 离线重放。预期为 x86_64 Console PE、Wine/FEX/DXVK 和 `network: deny`。本机 R-SDK 已登记的 CompatForge 操作为 `/api/interop/v2/providers/validate`。后续若要暴露这两个操作，可由 R-SDK 产品接入层消费本地 v1 契约，并显式传入所需的产品授权。

## 接入方式

- Rust：`AutomationService::new` 与 typed methods，或 `call(ServiceRequest)`。
- C ABI：`cf_service_create`、`cf_service_call`、`cf_service_release`；ABI major 保持 `1`。
- CLI 单次：`compatforge-cli api <context.json> <service.json> <request.json>`。
- CLI 常驻 `compatforge-cli api-session <context.json> <service.json>`。stdin/stdout 使用一行一个 JSON。需要 submit/poll/cancel 的调用方应使用同一常驻会话，Service 退出时会清理活动任务。
- CLI 可在上述命令末尾显式传入 `--continue-on-error`。每个非空 UTF-8 请求行返回一个成功或错误对象，随后可继续提交请求。业务错误沿用请求的 `requestId` 和 `operation`，请求行无法解析时两者为 `null`。流读写错误仍以非零退出码结束会话，EOF 正常结束。
- Tauri：主窗口和设置窗口使用 `service_call`，后端通过 `AutomationService::call_from_desktop` 使用同一分发器。

JSON Schema 位于 `schemas/application.schema.json`、`service-config.schema.json`、`service-request.schema.json`、`service-response.schema.json`、`service-settings.schema.json` 和 `job.schema.json`。

CLI 的版本化错误结构见 [service-session-error.schema.json](../../schemas/service-session-error.schema.json)。
