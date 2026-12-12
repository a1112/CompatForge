# CompatForge macOS 首窗与窗口几何复验

## 基线和复现条件

| 条目 | M2 Mac mini 原验收 | 本机对照 |
| --- | --- | --- |
| 主机 | Apple M2，macOS 27.0.1（26A434），1920×1080 点 | Apple M3 Max，macOS 27.2.1（26B131），1728×1117 点，WebKit `22625.2.8.11.9` |
| 包 | 0.12.0，干净的 `dac1dcd3428eb23ad69b2a318fb201169e9c3787`，arm64 | 同一提交的干净源文件，使用本机 Rust 1.97.1 与 Node 26.4.0 离线构建，arm64 |
| 可执行文件 SHA-256 | `9a751050aeeab27d94847d772bc57b661eb5cb493fbbc084589acbdcc8013f8a` | `9c24611b84aaea543ab1eb0f8a64007150882962b845ab2da0c32497131572dd` |
| 入口 | LaunchServices 打开 `.app`，通过五组验收参数指向内置盘副本和预备好的 CrossOver Runtime | 同样走 `open -n -a … --args` 和五组验收参数，固定使用 CrossOver 派生 Wine `11.0-8726-g2e2f5fca349` |
| 数据 | 已安装的 Win32 Round Trip Probe 和三条真实完成作业 | 独立空目录，以及同一份包含一个已安装合成样例和三条完成记录的隔离目录。合成记录只用于回读 |

mini 在关闭旧进程并以正常 `.app` 入口重开后，宽高 `1360×860` 的窗口约 47 秒仍为黑屏。系统 `Window → Fill` 触发绘制，已安装样例与三条作业出现。同一实例上四边拖动维持原尺寸。原窗口证据在 mini 的 `/Volumes/mac-move/compatforge-m2-20261203.m7cUGL3V/window-qa/summary.json`。[mini 原会话](codex://threads/01a0e5cf-9275-7430-8290-13ed1372e716)

## 首窗、WebView 和屏幕证据

- 本机干净基线用空目录启动时，约 3 秒的目标窗口截图已显示运行环境就绪和三个应用。同一基线带合成历史冷启动时，首个 WindowServer 记录在约 0.4 秒出现，首张截图仍只有浅色背景。约 3 秒的目标窗口截图已显示四张应用卡、已安装状态及三条历史。两次均在操作窗口前取证。[空目录启动截图](/private/tmp/compatforge-window-20261203.zm5FM3Kx/baseline-cold-3s.png) · [带历史的启动截图](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-baseline/cold-3s.png)
- 本机受限进程中的 WindowServer、屏幕读取和辅助功能预检不可用。用现有桌面会话执行时，这三项预检可用，截图按应用 PID 对应的 WindowServer 窗口 ID 获取。候选有一轮重开的约 3 秒和 7 秒截图均已显示完整应用界面，随后第一次 AX 查询仍只返回外层窗口。因此 `AXWebArea` 的读取延迟单独记录，屏幕绘制以目标截图为证。[宿主预检](/private/tmp/compatforge-window-20261203.zm5FM3Kx/host-preflight.json) · [已绘制的重开窗口](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate-reopen-visual/reopen-7s.png) · [同轮 AX 查询](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate-reopen-visual/reopen-ui.json)
- 候选正常冷启动和产品关闭后重开，约 3 秒的目标截图均显示已安装样例及三条已完成记录。冷启动约 0.7 秒的截图已经画出正在等待运行环境的前端，重开约 0.4 秒的截图为浅色背景。启动进程 `64576` 关闭后退出，重开进程为 `66103`。重开后的 AX 最近活动回读三条作业，运行记录页截图也显示三条。合成样例与作业文件摘要一致。[候选冷启动](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate/cold-3s.png) · [关闭后重开](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate/reopen-3s.png) · [运行记录](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate/reopen-jobs.png)
- 本机未复现 mini 的持续黑屏。候选主窗改由 AppKit 提供窗口边框、裁剪与铺满状态，绕开原主窗启动时的透明 CALayer 与前端裁剪路径。M2 首窗黑屏的根因和修复效果仍需在原机用同一数据副本做对照。

## 缩放和还原

本机干净基线在一次拖动后为 `(273, 93, 1483, 860)`，系统 Fill 后为 `(0, 33, 1728, 1010)`，点产品「还原」后为 `(50, 467, 800, 600)`。坐标是 CoreGraphics 的屏幕点，原点在主屏左上。[基线正常边框](/private/tmp/compatforge-window-20261203.zm5FM3Kx/baseline-geometry-after-title.json) · [Fill](/private/tmp/compatforge-window-20261203.zm5FM3Kx/baseline-geometry-fill.json) · [异常还原](/private/tmp/compatforge-window-20261203.zm5FM3Kx/baseline-geometry-after-fill-restore.json)

锁定的 Tao 0.35.3 在 macOS 上让 `drag_resize_window` 直接返回 `NotSupported`。无标题样式的 Tao 恢复分支使用自己保存的普通窗口帧，外部 Fill 触发的路径能在该帧缺失时落到 `800×600`。macOS 主窗现使用 AppKit 原生边框和 Overlay 标题栏，由系统负责边缘命中和还原。继续用原产品按钮操作窗口，隐藏重叠的三枚原生按钮。JavaScript 停止创建 macOS 网页缩放手柄，继续发布状态事件。[Tauri 窗口配置](../../apps/desktop/src-tauri/src/project_window_chrome.rs) · [网页手柄](../../apps/desktop/src-tauri/src/project-window-chrome.js)

| 候选实测 | 操作前 `(x, y, w, h)` | 操作后 `(x, y, w, h)` |
| --- | --- | --- |
| 右缘外拖 | `(184, 71, 1360, 860)` | `(184, 71, 1440, 860)` |
| 左缘内拖 | `(184, 71, 1440, 860)` | `(231, 71, 1393, 860)` |
| 下缘外拖 | `(231, 71, 1393, 860)` | `(231, 71, 1393, 921)` |
| 上缘内拖 | `(231, 71, 1393, 921)` | `(231, 109, 1393, 883)` |
| 右下角 | `(231, 109, 1393, 883)` | `(231, 109, 1352, 848)` |
| 左上角 | `(231, 109, 1352, 848)` | `(189, 76, 1394, 881)` |
| 右上角（将测试窗口移离屏幕顶部后） | `(190, 160, 1360, 860)` | `(190, 224, 1300, 796)` |
| 左下角 | `(189, 76, 1389, 881)` | `(222, 76, 1356, 851)` |
| 标题栏拖动 | `(222, 76, 1356, 851)` | `(267, 76, 1356, 851)` |
| 产品最大化 → 产品还原 | `(267, 76, 1356, 851)` | `(0, 33, 1728, 1010)` → `(267, 76, 1356, 851)` |
| 系统 Fill → 产品还原 | `(267, 76, 1356, 851)` | `(0, 33, 1728, 1010)` → `(267, 76, 1356, 851)` |

右上角靠近屏幕顶部的两次拖动只改变宽度。移开屏幕顶部后，同一候选的真实右上角手势改变了两轴并保持下边位置。[主测试边框](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate/summary.json) · [右上角补验](/private/tmp/compatforge-window-20261203.zm5FM3Kx/corner-confirmation/after-ne.json) · [Fill 后还原截图](/private/tmp/compatforge-window-20261203.zm5FM3Kx/measurements-candidate/native-fill-then-product-restore.png)

本机 JavaScript 回归 19 项通过，当前工作树的 Tauri `cargo check --offline --locked -j1`、仓库契约校验和 `git diff --check` 均通过。Windows 和 Linux 的操作分支保持原逻辑，其他系统与多显示器组合的几何实测待补。[本机证据包及逐项复核结果](/private/tmp/compatforge-window-20261203.zm5FM3Kx/CompatForge-window-evidence.zip)

## M2 复测入口

1. 将 [arm64 候选包](/private/tmp/compatforge-window-20261203.zm5FM3Kx/CompatForge-macos-window-candidate.zip) 解压到 mini 内置盘上一个新目录，用 `codesign --verify --strict` 检查包。其 ZIP SHA-256 为 `3ccd92326818c3fa5a19468cf18d3cd480f295c37936e16752dfd550896266f6`，可执行文件 SHA-256 为 `5769017fb1403b1468d7745feb96de081a27768f078be2c6dc0ce4f625bd5e76`。也可以用 [仅本次窗口修复的补丁](/private/tmp/compatforge-window-20261203.zm5FM3Kx/window-fix.patch) 在原干净提交处离线构建。包使用本地 ad-hoc 签名。
2. 在 mini 创建全新的 `app-data-probe` 内置盘副本，沿用已验证的 Runtime 描述和权限。基线和候选顺序运行，各自使用等价的隔离数据副本。变量取上一轮 `window-qa` 的 `.app`、`acceptanceRoot` 和 Runtime 四项，不启用 smoke 模式。

   ```bash
   open -n -a "$test_app" --args \
     --acceptance-root "$isolated_data" \
     --wine-root "$materialized_root" \
     --wine "$wine_entry" --wineserver "$wineserver_entry" \
     --version "$wine_version"
   ```

3. 从 `.app` 冷启动以及点产品「关闭」后的下一次启动，都先等待并在约 3、15、47 秒记录同一 PID 的 WindowServer 边框、目标窗口截图和现场可见内容。记录 `AXWebArea`、已安装卡片和三条完成记录，首次 AX 只见外层窗口时复查。可以用 `xcrun swiftc window-check.swift -o window-check` 编译 [观测助手](/private/tmp/compatforge-window-20261203.zm5FM3Kx/window-check.swift)，用其只读命令 `window-list PID` 与 `inspect PID` 分别取窗口和 AX 数据。用 `/usr/sbin/screencapture -x -o -l"$window_id" first-window.png` 保存目标窗口的内容。使用现有的屏幕录制与辅助功能授权。
4. 若首窗仍黑，保留操作前的截图、AX 内容和 PID，再执行一次系统 Fill 并重采。外层窗口出现、AX 已读到页面、目标截图与现场均黑时，进一步检查绘制或合成。若只有读取工具显示黑而现场页面可见，记录为捕获差异。若 AX 也迟迟只有外层窗口，保留启动日志和 Web Content 进程状态以定位页面就绪。
5. 在界面就绪后，从四边的中点拖动，每次记录前后 `(x, y, w, h)`。再依次验证产品最大化 → 产品还原，以及系统 Fill → 产品还原。第二次还原应精确回到 Fill 前窗口帧。最后确认同一隔离数据重开后，应用状态和三条历史仍可读。
