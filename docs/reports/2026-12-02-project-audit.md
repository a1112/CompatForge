# CompatForge 项目全量审计

审计日期为 2026-12-02（Asia/Shanghai），本机基线为 `main` 的 `dac1dcd3428eb23ad69b2a318fb201169e9c3787`。起始工作树已有作业状态修复及 7-Zip 实机报告。审查覆盖这两项、14 个 Rust 工作区成员、独立 Tauri 工作区、原生窗口桥接、TypeScript、CLI、C ABI、Schema、验收工具、发布流程、本地分支候选及相邻消费者合同。复测使用缓存、单任务 Rust 构建和隔离合成样本。GitHub #11–#19 均读取正文并核对为开放状态。

## 本地已修复并验证

| 模块 | 复现与原影响 | 修复及验证 |
| --- | --- | --- |
| 常驻 CLI | 同一 stdin 依次发送列表、查询不存在的 Bottle、列表。原会话退出 1，只回第一条。上轮真实作业提交失败也结束了会话 | 新增显式 `--continue-on-error`。对成功、业务错误、坏 JSON、成功依次回四条，进程退出 0。默认模式沿用失败即退出的合同，实测仍退出 1 且只回第一条。逐行错误有独立 Schema。[CLI](../../apps/cli/src/main.rs) · [接口](../architecture/application-service-api.md) |
| Bottle 归档 ID | 240 字节的合法 ID 能创建，原归档将完整 ID 加入目录名，返回 `File name too long` | 新归档使用独立短 ID，CLI 及 Rust 均完成此长度的创建、归档和恢复。旧格式收据通过恢复测试。[Registry](../../crates/compatforge-service/src/registry.rs) |
| Bottle 收据失败 | 收据目录临时不可用时，原实现先移走样本，再因收据写入失败返回错误，样本留在无收据的归档目录 | 收据先落地，再移动 Bottle。对测试目录注入写权限失败，样本仍在活动 Bottle。恢复时注入收据删除失败，数据和收据留在归档位，恢复权限后重试读回原字节。[Registry](../../crates/compatforge-service/src/registry.rs) |
| 作业终态与重启诊断 | 上轮实机出现 Wine 清理失败后进程退出 0。合成事件确认 `TimedOut → Exited(0)` 也会显示成功。重启恢复会覆盖旧作业已存的诊断 | 接续原清理状态修复，超时事件同样保留失败。重启将未完成作业标为失败并保留原诊断。清理失败、超时和事件流缺失退出都有回归样本。[作业与事件](../../crates/compatforge-service/src/jobs.rs) · [Registry](../../crates/compatforge-service/src/registry.rs) · [7-Zip 记录](2026-12-01-macos-7zip-p2.md) |
| 桌面设置 | 模拟输入“诊断”会重建整个设置页，移除正在输入的节点。服务接受并发值 3，旧界面只有五个选项 | 搜索只更新导航，保留输入节点。选项覆盖 1–16，能正确选中已保存的 3。两项回归在修复前失败、修复后通过。[设置](../../apps/desktop/src/settings.ts) · [测试](../../apps/desktop/tests/ui-regression.test.mjs) |
| 桌面作业刷新 | 本地分支 `5e948b1` 记录失败的 IPC 刷新会提前释放轮询所有权。延迟三个请求、使另一个失败，主线提前结束刷新 | 等这一批其他请求结束后，再把错误交给轮询处理。负例由失败转为通过，18 项 UI 及窗口脚本测试加入本地桌面 CI 工作流。[主窗口](../../apps/desktop/src/main.ts) · [测试](../../apps/desktop/tests/ui-regression.test.mjs) · [CI](../../.github/workflows/ci.yml) |
| 用户文档 | README 的 soak 命令缺 Runtime 选择及入口字段。GUI 基线的 SumatraPDF 是便携包，桌面和 Service 默认使用另一个固定安装包 | 补齐 README 命令并以真实解析器验证，明确两包用途。缓存的安装版 SHA-256 与桌面定义一致。[README](../../README.md) · [soak 参数](../../tools/run_gui_soak.py) · [应用种子](../../crates/compatforge-service/src/registry.rs) |

Android 的编译边界修正在下方子工程及验证清单记录。

## 子工程和候选分支

| 位置 | 当前内容、证据和后续条件 |
| --- | --- |
| `apps/desktop/src-tauri/native-window-corners` | 当前主线跟踪的独立 crate，随 `f2817d7` 进入主线，提供 AppKit/DWM 桥接。历史独立检出 `29b4817` 中 manifest、源码和调用文件三个 Git blob 与主线相同，进程模块整体 blob 不同。后续按功能比较进程补丁，并在真实窗口上测拖动、八向缩放、最大化和关闭。[窗口说明](../../apps/desktop/src-tauri/src/WINDOW_CHROME.md) |
| `origin/codex/android-local-runtime-spike` 的 `apps/android` | 本地引用 `8096c4d` 有 Kotlin、JNI、Gradle 和 3 个历史 instrumentation 结果。试验对象是支持 ARM64 转译的 x86_64 模拟器，已测普通 app UID、执行权限和固定 7-Zip PE inspection。APK 源码位于候选分支。实际 Windows 运行需 ARM64 设备、明确 ADB serial、可核验 Box64/Wine/显示栈、目标 SDK 36 下的业务、GUI 和清理。可复用候选接口测试及本轮 Core 平台修正。 |
| `origin/codex/provider-contract-v1`、`origin/fix/managed-msi-install`、`origin/fix/managed-launcher-working-directory` | `cdd949b` 有 v2 绑定与 Linux 用户守护进程，`cfc9b6c` 有托管 MSI 安装代，`93650d1` 修正安装代工作目录。相对当前主线有不同的基础。需先确定应用代和 Provider 合同的组合基线，再用 C ABI、EXE/MSI 夹具与 ForgeOS VM 验证。 |
| `origin/fix/peazip-classic-theme` | `4b929d4` 绑定经典主题，`7061efc` 补准备期取消所有权。ForgeStore 的 2026-10-01 报告有真实 GUI 文件流、取消和本地签名市场证据；当前主线保有设计。合入前先与选中的托管安装代基线对照，复测按钮、ZIP 往返、取消及旧 EXE 行为。[设计](../plans/2026-09-30-peazip-classic-theme-design.md) |
| 其他候选 | `70ef83c` 提供 Windows 按屏幕恢复和启动尺寸，需 Windows 多屏/DPI/恢复实机。`8c50068` 提供版本清单和维护工具，采用前需选定版本权威和 tags 关系。较早的 M0 同名分支与主线 `dac1dcd` 的 patch ID 不同，保留逐补丁对照。 |

当前工作目录未登记 Git 子模块或新物理嵌套检出。新发现的 APK 子工程属于上述本地候选引用。相邻工程按各自仓库和会话处理。

## GitHub 开放工单逐号核对

| 工单 | 已有实现与证据 | 缺证项、依赖与可本地先做的部分 |
| --- | --- | --- |
| [#11 根许可证和分发责任](https://github.com/a1112/CompatForge/issues/11) | 根目录尚无 `LICENSE`。README、贡献和合规文档列出来源、Wine、DXVK/vkd3d、翻译器、D3DMetal、QEMU、SBOM 与 NOTICE 要求。[合规](../compliance.md) | 所有者需选择许可证、第三方合规负责人、升级路径与贡献规则。可先盘点固定组件及其来源、依赖和分发证据。#12 和公开 Runtime 分发依赖此决定。 |
| [#12 可重现的版本化制品](https://github.com/a1112/CompatForge/issues/12) | Linux x86_64 CLI/FFI bundle 有标签、锁文件、二进制摘要、确定性归档及 provenance 工作流。ForgeOS 本地源锁和历史镜像日志消费 `0.12.0-rc.2`，源提交 `11a56d1`。[Bundle](../guides/linux-release-bundle.md) | 需决定以 0.12/后续版本承接原 0.10 工单。缺 macOS 对应制品、不同构建宿主的复现或差异解释、SBOM/NOTICE 同发、保留策略和当前提交的结果。可先复用确定性打包与消费者摘要校验。依赖 #11。 |
| [#13 Linux/macOS Qt 或 C ABI 烟测](https://github.com/a1112/CompatForge/issues/13) | macOS arm64 上四个外部 C 消费者通过。Qt 6.11.1 经实际 C ABI 完成应用列表读回和缺失 Bottle 拒绝，缓存 Tauri 应用通过独立启动 smoke。[本机复测](#工单-13-离线复测) | Linux x86_64、Intel macOS、Qt 目标基线及不兼容 ABI 和缺少增量符号的 CI 拒绝门禁仍待验。是否继续按 Qt 客户端作为产品目标需与 ADR 0012 对照。 |
| [#14 认证 IPC 与 daemon 租约](https://github.com/a1112/CompatForge/issues/14) | 主线有单进程 Job 和 Wine prefix 租约。候选 `cdd949b` 有有限帧、同 UID Unix socket、v2 hello/binding 和用户守护进程，符合两相邻消费者的固定合同。[进程边界](../implementation/phase-0-process-supervisor.md) | 主线缺守护进程入口和跨进程所有权。选基线后在普通用户 Linux 会话验双客户端竞争、断线、退出和清理。可先复用候选的假 Provider 与帧拒绝测试。 |
| [#15 Runtime Pack 物化与 GC](https://github.com/a1112/CompatForge/issues/15) | Store 已有 opaque blob 摘要、内容寻址、当前引用与回滚。GUI runner 另有面向特定应用便携包的受限解包。[Runtime Pack](../implementation/phase-1-runtime-pack.md) | 缺通用归档物化、不可变树、崩溃恢复、可达性 GC。可先用合成档案和故障注入验证 staged tree。GC 的活动/租约判定依赖 #14。 |
| [#16 仅经 PreparedLaunch 运行真实 Console PE](https://github.com/a1112/CompatForge/issues/16) | PreparedLaunch、CLI 和 additive C ABI 已有 inspection、Context/计划/摘要重验及事件。历史双 Runtime 报告有 4 次绑定旧基线的真实 Console。[可信启动](../implementation/phase-1-trusted-launch-preparation.md) · [历史实机](2026-08-21-macos-local-dual-runtime-acceptance.md) | 可先复用 ABI 和负例。在当前提交固定 Console、Runtime 与宿主，重采顺序事件及篡改/陈旧 Context 拒绝。产品门禁依赖 #14、#15，需决定是否先接受本地预览。 |
| [#17 Qt/C++ 薄桌面](https://github.com/a1112/CompatForge/issues/17) | 当前 Tauri/TypeScript 调用共享服务，Core 管启动及进程，已有 macOS 窗口与 Runtime 历史证据。[ADR 0012](../decisions/0012-tauri-desktop-shell.md) | 所有者需决定如何处理 Qt 旧目标。Linux/Wayland 入口需 #14 的同一服务合同和真实桌面验证，依赖 #13 的跨平台 ABI/薄壳证据。 |
| [#18 密钥、轮换与撤销](https://github.com/a1112/CompatForge/issues/18) | 有 canonical manifest、签名 envelope 与 verifier 接口，默认 CLI 拒绝签名与要求签名的 channel。[Runtime Pack](../implementation/phase-1-runtime-pack.md) · [签名](../decisions/0003-signed-runtime-packs-and-recipes.md) | 缺真实信任根、轮换/过期/撤销、离线验证、失败审计及防回退。可先用测试密钥和临时信任库定义负例，正式密钥和发布策略依赖 #11。 |
| [#19 五应用 macOS 矩阵](https://github.com/a1112/CompatForge/issues/19) | 五项固定应用有自动窗口/截图/退出/清理矩阵。另有早期双 Runtime 16 路径、单轮 canary 5/5 和前轮 7-Zip 双向文件及恢复证据。[交互认证](../implementation/phase-2-1-interactive-certification.md) · [7-Zip](2026-12-01-macos-7zip-p2.md) | 正式 soak 只有 17 轮完整验证，在第 18 轮停止，87/300 应用项通过生命周期。需在可观察桌面复跑单轮，然后从新根完成 60/60。Intel Mac、五款应用的文件/图形/IME/正常退出和支持包仍缺，依赖 #16 及有代表性的迁移资产。 |

## 模块级待办与验证条件

| 模块 | 已证实问题或边界 | 本地可先做的部分与缺少条件 |
| --- | --- | --- |
| 作业与 Bottle 所有权 | `jobs.submit` 在准备前读取活跃数，成功启动后才登记内存所有者。并发提交的检查与占位分离，准备中的取消找不到所有者。归档检查基于当前应用绑定和持久化终态，状态可能早于实际资源清理。第二个 Service 初始化会处理同目录中所有非终态 Job。[作业](../../crates/compatforge-service/src/jobs.rs) · [Service](../../crates/compatforge-service/src/lib.rs) | 可用合成延迟进程做并发、准备期取消、目录重开和归档竞态用例。产品实现需选 daemon/generation 的单一所有权基线，覆盖两个客户端与停止握手。本轮验证覆盖普通文件故障，突然掉电及跨进程事务仍需故障注入。 |
| 评价、用户设置和诊断 | `jobs.assess` 接受调用者给活动 Job 记录的评价。安装 Job 的进程终态与安装入口可用性在两处计算。登录打开、自动发现开关、默认 Windows/架构、截图、诊断保留和自动回滚可保存，主线缺完整消费。支持包脱敏与用户入口也待统一。[设置和评价模型](../../crates/compatforge-service/src/model.rs) · [桌面设置](../../apps/desktop/src/settings.ts) | 需明确自报评价与正式兼容认证、安装完成条件、设置生效和保留语义。可先用合成 Job 验入口缺失、清理失败和证据时点。现场验收需登录会话，自动回滚依赖安装代。 |
| macOS Runtime 与稳定性 | 8 月双 Runtime 通过绑定旧系统和提交。9 月较新系统缺完整交互矩阵，记录了 Whisky 官方资源不可用。12 月读到本机派生 Runtime 和 7-Zip 记录，含 `ClientCleanup`、`FontPreparation; ServerWait`、随后重验成功，以及默认沙箱拒绝 wineserver 绑定 socket。[历史复验](2026-09-28-macos-validation.md) · [7-Zip](2026-12-01-macos-7zip-p2.md) | 保留 Runtime 摘要和合成档案。在能绑定本地 socket、已解锁并可观察的会话中逐次复跑。需现场观察菜单、文件操作、正常退出与连续启动。 |
| M0 与交互工具 | 缓存 `m0-canary-af8b457-001` 首轮因汇总合同或 Runtime identity 无效失败，后续 `m0-canary-c946878-001` 及屏幕 canary 各 5/5。正式 `001` 首轮五项缺窗口/截图，被归为运行回归。正式 `002` 运行到第 18 轮，最后一轮 WinMerge、Audacity、Everything 被归为观察基础设施阻塞。[M0](../plans/2026-08-30-phase-2-3-m0-soak-freeze-design.md) | 可先离线复验固定资产、回执、恢复边界和输出根，再跑一轮屏幕预检。60 轮需要持续可观察会话，并保留实际锁屏、Title/截图和清理证据。 |
| Linux Provider、性能和图形 | x86_64 有显式 Wine/WineD3D Console、受绑定的 DXVK 合成检查和发布工具。已有 Ubuntu/Hyper-V 匹配工作负载的 28 次测量。ForgeOS 自身路径、真实 X11/Wayland GUI、图形和驱动各有独立缺证。[Linux Provider](../implementation/phase-2-3-linux-x86_64-runtime-provider-preview.md) · [性能](../linux-performance.md) | 可先复用 schema、发布、DXVK 合成和拒绝路径。实测需 Linux x86_64 普通 UID、固定 Wine/ICD、可观察 X11 或 Wayland portal 和确定镜像。Linux ARM64 FEX/Box64、ARM64 Guest、vkd3d/D3D12、NTSync 需独立设备和驱动矩阵。 |
| MSI 与应用适配 | 当前 `main` 的 MSI 请求校验用于静态检查，Service install 仍对输入做 PE inspection。ForgeStore 的 JASP 0.97.1 原作业在 1,299,197,952 字节的固定 MSI 上拒绝。MSI 候选另有 Qalculate 功能及回滚证据，Audacity MSI 首次启动向导仍阻塞。PeaZip 经典主题有候选实测，首次提取的拦截提示需按当时输入复核。[MSI 设计](../plans/2026-09-30-rolling-msi-integration-design.md) · [PeaZip](../plans/2026-09-30-peazip-classic-theme-design.md) | 可先复用 EXE/MSI 的合成校验和安装代回滚。JASP 需固定 MSI、隔离 ForgeOS/Wine VM、足够内存和磁盘及合成 CSV，验安装、统计、保存重开、回滚与重启。LibreOffice、Firefox、Audacity、WinSCP 各自需要固定资产及相应场景。 |
| Mac-Win 数据迁移 | 主线已有离线资产来源审核、迁移计划、内容快照与回滚，合成 win32/win64 有独立 golden。macOS 会拒绝写入式快照，旧实用配方到真实应用运行仍缺闭环。[迁移](../implementation/phase-1-bottle-migration.md) · [资产来源](../migration/macwin-portable-assets.md) | 本轮复用合成基线。真实验收需用户指定旧 Bottle/配方、签名有效的资产和固定 Runtime，在支持快照写入的 Linux/Windows 比对数据，再在目标 macOS 运行。Mac-Win 老仓的窗口和旧数据由对应会话验证。 |
| 依赖、构建与 Windows | 当前 Vite 8.2.1。本地候选 `d21354b` 为 `GHSA-rq7h-c2jc-7f22` 固定 8.2.4，使用该候选锁在独立目录离线安装实际返回 `ENOTCACHED`。本机现有工具亦无法证明 Rust 声明的 1.78 最低版本。DWM 和紧凑窗口候选缺当前版本实机证据。 | 取得已审版本的完整锁定依赖后在隔离目录验安装、生产构建及 UI。最低 Rust 版本可用相应工具链跑既有 workspace 门禁。原生窗口需 Windows 11、DWM、多屏/DPI 及对应构建。 |
| 平台产品化与发布 | VM/Remote 当前以策略、Provider 合同和模拟候选为主。真实授权、来宾会话、恢复及隔离需要宿主集成。计划中的 `networkPolicy: deny` 需要对应宿主实际执行。[平台](../platform-support.md) · [安全模型](../security.md) | 可先复用策略测试验证 fallback 和拒绝原因。发布需要 #11、#12、#18 的决策及各平台签名、SBOM/NOTICE、可安装制品与升级回滚证据。 |

## 跨仓合同核对

| 消费方 | 本地可定位的证据与差异 |
| --- | --- |
| ForgeOS | `supply-chain/image-sources.toml:111` 锁定 `linux-runtime-v0.12.0-rc.2`、源提交 `11a56d1` 及制品、CLI、FFI 摘要。本地 tag 指向同一源提交，历史镜像记录可在 `docs/evidence/packages-ab/packages-build-v2.log` 定位。当前主线仍有 `local linux context`、`prepared-*`、`api` 和核心 C ABI。重建镜像前需先确定是复现旧 pin，还是验证 v2 组合。 |
| ForgeStore 与 ForgeDesktop | `ForgeStore:contracts/compatforge-provider-lock-v1.json` 和 `ForgeDesktop:tools/compatforge-provider-lock-v1.json` 指向同一 `cdd949b`、版本 0.12.0、合同 2.0.0 和 `x86_64-unknown-linux-gnu`。Store 需要 `service-call` 和安装代/回滚，Desktop 需要 `desktop-export`、`desktop-launch` 与 `desktop.launchers`。命令和能力子集按消费者划分。当前主线 CLI 缺这些命令。可复用两个消费者的预检、exact pin 和 VM 组成验收。 |
| ForgeTools、ForgeDeploy、ForgeMarket | ForgeTools 的 README 将职责放在宿主启动和 `FORGEOS_READY`，ForgeDeploy 与 ForgeMarket 有各自安装、分发及验收记录。核对各自入口与文档后，本次发现的 CompatForge 固定二进制/服务 pin 位于前两行。 |

## 本轮验证清单

- 同一 CLI 入口完成归档和 JSON Lines 前后对照，使用独立合成 Bottle 与收据故障。Rust workspace 全目标串行测试通过，430 项通过，4 个显式用例 ignored。
- TypeScript 检查和生产构建通过，18 项 Node 前端与窗口脚本测试通过。前端证据来自模拟 IPC。原生窗口手工操作仍以分版本实机记录为准。
- Python 迁移 golden、双 Runtime 投影、Linux Provider Schema、基准和发布包检查运行 40 项，37 通过、3 个按平台跳过。另 10 项 Phase 2.3 合同测试、仓库校验和差异格式检查通过。
- Android 修复前在默认工具链的 ARM64 目标再现 `publish_object` 编译错误。调整平台条件后，`cargo check --offline --locked -j 1 --workspace --target aarch64-linux-android` 通过。APK 构建和设备运行按上述 G0 条件验证。[快照](../../crates/compatforge-bottle/src/snapshot.rs)
- macOS 本地四个外部 C 动态消费者通过，覆盖 capability、PE、PreparedLaunch 和 Service。独立 Tauri workspace 用本机依赖缓存执行 `cargo check --offline --locked -j 1` 通过。

## 工单 #13 离线复测

- 本机为 Apple Silicon arm64，macOS `27.2.1 (26B131)`。QtCore `6.11.1` 的终端夹具用 `QLibrary` 加载 arm64 `libcompatforge_ffi.dylib`，读回 API `0.12.0`、ABI `1`。在临时目录用固定 Context 样本创建服务，`applications.list` 返回 `7zip`、`notepad-plus-plus`、`sumatrapdf`，请求 ID 与操作名一致。随后查询不存在的 `missing-cf13` Bottle，返回 `CF_STATUS_NOT_FOUND (15)`，响应指针清空，`cf_last_error_json` 给出结构化错误。同一个服务再次读回相同结果；字符串及句柄由公开 ABI 对应释放函数释放。夹具源码和回执保留在本机临时目录。[公开头文件](../../crates/compatforge-ffi/include/compatforge.h)
- 从旧构建缓存的 `CompatForge.app/Contents/MacOS` 传入文件名 `CompatForge`，修复前 Python 将它交给 `PATH` 查找并抛出 `FileNotFoundError`。同一脚本接到存在但不可执行的普通文件也会抛出 traceback。脚本现将参数转换为绝对路径，将启动错误作为一行诊断输出。修复后在正常 macOS 会话以同一文件名启动缓存包，准备标记检查和进程退出均通过。不可执行文件退出 1，缺失文件退出 2，均有受控诊断。默认沙箱曾返回应用退出 `-6`，正常会话的复测使用相同缓存二进制。[桌面脚本](../../apps/desktop/tests/smoke.py) · [定向回归](../../tests/test_macos_dual_runtime_acceptance.py)
- macOS 验收合同运行 118 项，115 通过、3 跳过，仓库校验通过。测试同步核对前一轮新增的桌面 UI 步骤，CI 合同仍要求它按指定命令运行。
- 缓存 Tauri 启动用于验证 smoke 入口，Qt 读回单独使用本次审计缓存中构建的动态库。Linux x86_64、Intel macOS 和远端 CI 待另验。本轮未使用 Wine 或下载依赖。
