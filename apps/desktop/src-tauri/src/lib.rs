#![forbid(unsafe_code)]

mod window_geometry;
mod window_placement;
use compatforge_capability::{ContextCapabilityQuery, HostProbe};
use compatforge_domain::{validate_portable_relative_path, CapabilityReport, ProviderDescriptor, SCHEMA_VERSION_V1};
use compatforge_provider_macos::{create_local_context, MacOsLocalContextReceipt, MacOsLocalContextRequest};
use compatforge_service::{AutomationService, ServiceConfig, ServiceRequest, ServiceResponse};
use serde::Serialize;
use serde_json::Value;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
#[cfg(target_os = "macos")]
use tauri::TitleBarStyle;
use tauri::{AppHandle, Manager, RunEvent, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const INVALID_LAUNCH_ARGUMENTS: &str = "CompatForge 开发者验收启动参数无效";
const DESKTOP_LAUNCH_FAILED: &str = "CompatForge 桌面应用启动失败";
const MAX_RUNTIME_VERSION_BYTES: usize = 128;

#[derive(Debug, Clone, Default)]
struct DesktopLaunchOptions {
    acceptance_root: Option<PathBuf>,
    runtime_override: Option<RuntimeOverride>,
}

#[derive(Debug, Clone)]
struct RuntimeOverride {
    materialized_root: PathBuf,
    wine: String,
    wineserver: String,
    version: String,
}

impl DesktopLaunchOptions {
    fn parse<I, S>(arguments: I) -> Result<Self, &'static str>
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let mut arguments = arguments.into_iter().map(Into::into);
        arguments.next().ok_or(INVALID_LAUNCH_ARGUMENTS)?;

        let mut acceptance_root = None;
        let mut wine_root = None;
        let mut wine = None;
        let mut wineserver = None;
        let mut version = None;
        while let Some(flag) = arguments.next() {
            let flag = flag.to_str().ok_or(INVALID_LAUNCH_ARGUMENTS)?;
            let value = arguments.next().ok_or(INVALID_LAUNCH_ARGUMENTS)?;
            let value = value.to_str().ok_or(INVALID_LAUNCH_ARGUMENTS)?;
            if value.starts_with("--") {
                return Err(INVALID_LAUNCH_ARGUMENTS);
            }
            match flag {
                "--acceptance-root" => set_once(&mut acceptance_root, value.to_owned())?,
                "--wine-root" => set_once(&mut wine_root, value.to_owned())?,
                "--wine" => set_once(&mut wine, value.to_owned())?,
                "--wineserver" => set_once(&mut wineserver, value.to_owned())?,
                "--version" => set_once(&mut version, value.to_owned())?,
                _ => return Err(INVALID_LAUNCH_ARGUMENTS),
            }
        }

        let supplied = [
            acceptance_root.is_some(),
            wine_root.is_some(),
            wine.is_some(),
            wineserver.is_some(),
            version.is_some(),
        ];
        if supplied.iter().all(|value| !value) {
            return Ok(Self::default());
        }
        if !supplied.iter().all(|value| *value) {
            return Err(INVALID_LAUNCH_ARGUMENTS);
        }

        let acceptance_root = acceptance_root.unwrap();
        let wine_root = wine_root.unwrap();
        let wine = wine.unwrap();
        let wineserver = wineserver.unwrap();
        let version = version.unwrap();
        if !posix_path_is_absolute(&acceptance_root) || !posix_path_is_absolute(&wine_root) {
            return Err(INVALID_LAUNCH_ARGUMENTS);
        }
        validate_portable_relative_path("wine", &wine).map_err(|_| INVALID_LAUNCH_ARGUMENTS)?;
        validate_portable_relative_path("wineserver", &wineserver).map_err(|_| INVALID_LAUNCH_ARGUMENTS)?;
        if !valid_runtime_version(&version) {
            return Err(INVALID_LAUNCH_ARGUMENTS);
        }

        Ok(Self {
            acceptance_root: Some(PathBuf::from(acceptance_root)),
            runtime_override: Some(RuntimeOverride {
                materialized_root: PathBuf::from(wine_root),
                wine,
                wineserver,
                version,
            }),
        })
    }
}

fn set_once(slot: &mut Option<String>, value: String) -> Result<(), &'static str> {
    if slot.replace(value).is_some() {
        Err(INVALID_LAUNCH_ARGUMENTS)
    } else {
        Ok(())
    }
}

fn posix_path_is_absolute(value: &str) -> bool {
    value.starts_with('/')
}

fn valid_runtime_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_RUNTIME_VERSION_BYTES
        && value.trim() == value
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+' | b' ' | b'(' | b')'))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct CapabilityView {
    id: String,
    label: String,
    status: String,
    available: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeSnapshot {
    runtime_ready: bool,
    runtime_status: String,
    smoke_mode: bool,
    capabilities: Vec<CapabilityView>,
    receipt: Option<Value>,
    error: Option<String>,
}

struct DesktopRuntime {
    acceptance_root: Option<PathBuf>,
    runtime_override: Option<RuntimeOverride>,
    runtime_store_root: PathBuf,
    storage_root: PathBuf,
    service_root: PathBuf,
    smoke_mode: bool,
    service: Option<Arc<AutomationService>>,
    receipt: Option<MacOsLocalContextReceipt>,
    capabilities: Option<CapabilityReport>,
    runtime_status: String,
    error: Option<String>,
}

impl DesktopRuntime {
    fn new(base: PathBuf, smoke_mode: bool, options: DesktopLaunchOptions) -> Self {
        let root = options.acceptance_root.as_deref().unwrap_or(&base);
        let runtime_store_root = root.join("runtime-store");
        let storage_root = root.join("storage");
        let service_root = root.join("service");
        Self {
            acceptance_root: options.acceptance_root,
            runtime_override: options.runtime_override,
            runtime_store_root,
            storage_root,
            service_root,
            smoke_mode,
            service: None,
            receipt: None,
            capabilities: None,
            runtime_status: if smoke_mode {
                "Smoke 模式：未执行 Runtime Bootstrap".into()
            } else {
                "正在准备运行环境…".into()
            },
            error: None,
        }
    }

    fn snapshot(&self) -> RuntimeSnapshot {
        RuntimeSnapshot {
            runtime_ready: self.service.is_some(),
            runtime_status: self.runtime_status.clone(),
            smoke_mode: self.smoke_mode,
            capabilities: self
                .capabilities
                .as_ref()
                .map(capability_views)
                .unwrap_or_else(waiting_capabilities),
            receipt: self
                .receipt
                .as_ref()
                .and_then(|receipt| serde_json::to_value(receipt).ok()),
            error: self.error.clone(),
        }
    }
}

struct BootstrapResult {
    service: Arc<AutomationService>,
    receipt: MacOsLocalContextReceipt,
    capabilities: CapabilityReport,
}

struct AppState {
    runtime: Mutex<DesktopRuntime>,
    bootstrap: Mutex<()>,
}

impl AppState {
    fn new(runtime: DesktopRuntime) -> Self {
        Self {
            runtime: Mutex::new(runtime),
            bootstrap: Mutex::new(()),
        }
    }

    fn shutdown(&self) {
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.service = None;
        }
    }
}

fn lock_runtime<'a>(state: &'a State<'_, AppState>) -> Result<MutexGuard<'a, DesktopRuntime>, String> {
    state.runtime.lock().map_err(|_| "桌面运行状态锁已损坏".into())
}

fn service(state: &State<'_, AppState>) -> Result<Arc<AutomationService>, String> {
    lock_runtime(state)?
        .service
        .clone()
        .ok_or_else(|| "运行环境尚未完成 Bootstrap".into())
}

#[tauri::command]
fn state_snapshot(state: State<'_, AppState>) -> Result<RuntimeSnapshot, String> {
    Ok(lock_runtime(&state)?.snapshot())
}

#[tauri::command]
async fn bootstrap_runtime(state: State<'_, AppState>) -> Result<RuntimeSnapshot, String> {
    #[cfg(target_os = "macos")]
    project_window_chrome::trace(format_args!("runtime-bootstrap-start"));
    let _bootstrap = state.bootstrap.lock().map_err(|_| "Bootstrap 状态锁已损坏")?;
    let (runtime_store_root, storage_root, service_root, runtime_override) = {
        let runtime = lock_runtime(&state)?;
        (
            runtime.runtime_store_root.clone(),
            runtime.storage_root.clone(),
            runtime.service_root.clone(),
            runtime.runtime_override.clone(),
        )
    };
    let result = bootstrap_core(
        &runtime_store_root,
        &storage_root,
        &service_root,
        runtime_override.as_ref(),
    );
    #[cfg(target_os = "macos")]
    project_window_chrome::trace(format_args!("runtime-bootstrap-finished ready={}", result.is_ok()));
    let mut runtime = lock_runtime(&state)?;
    match result {
        Ok(result) => {
            runtime.runtime_status = format!("运行环境就绪 · {} · {}", result.receipt.version, result.receipt.pack_id);
            runtime.service = Some(result.service);
            runtime.receipt = Some(result.receipt);
            runtime.capabilities = Some(result.capabilities);
            runtime.error = None;
            Ok(runtime.snapshot())
        }
        Err(message) => {
            runtime.runtime_status = "Runtime Bootstrap 失败".into();
            runtime.error = Some(message.clone());
            Err(message)
        }
    }
}

#[tauri::command]
async fn service_call(request: ServiceRequest, state: State<'_, AppState>) -> Result<ServiceResponse, String> {
    service(&state)?.call_from_desktop(request).map_err(|error| error.to_string())
}

#[tauri::command]
fn clear_error(state: State<'_, AppState>) -> Result<RuntimeSnapshot, String> {
    let mut runtime = lock_runtime(&state)?;
    runtime.error = None;
    Ok(runtime.snapshot())
}

#[tauri::command]
fn open_settings(app: AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window("settings") {
        window.show().map_err(|error| error.to_string())?;
        window.set_focus().map_err(|error| error.to_string())?;
        return Ok(());
    }
    let builder = WebviewWindowBuilder::new(&app, "settings", WebviewUrl::App("settings.html".into()))
        .title("CompatForge 设置")
        .inner_size(980.0, 680.0)
        .min_inner_size(760.0, 560.0)
        .resizable(true)
        .decorations(true);
    #[cfg(target_os = "macos")]
    let builder = builder.hidden_title(true).title_bar_style(TitleBarStyle::Overlay);
    builder.build().map_err(|error| error.to_string())?;
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
enum MainWindowStage {
    Mounted,
    AnimationFrame,
}

#[tauri::command]
fn main_window_stage(window: tauri::WebviewWindow, phase: MainWindowStage) -> Result<bool, String> {
    if window.label() != "main" {
        return Err("此命令仅适用于主窗口".into());
    }
    #[cfg(target_os = "macos")]
    match phase {
        MainWindowStage::Mounted => {
            let trace = project_window_chrome::trace(format_args!("frontend-mounted"));
            window
                .state::<project_window_chrome::MacosMainWindow>()
                .present(&window, "frontend-mounted")
                .map_err(|error| error.to_string())?;
            Ok(trace)
        }
        MainWindowStage::AnimationFrame => Ok(project_window_chrome::trace(format_args!("frontend-animation-frame"))),
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = phase;
        Ok(false)
    }
}

#[tauri::command]
fn toggle_main_window_maximize(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("此命令仅适用于主窗口".into());
    }
    #[cfg(target_os = "macos")]
    let result = window.state::<project_window_chrome::MacosMainWindow>().toggle_zoom(&window);
    #[cfg(not(target_os = "macos"))]
    let result = window.is_maximized().and_then(|maximized| {
        if maximized {
            window.unmaximize()
        } else {
            window.maximize()
        }
    });
    result.map_err(|error| error.to_string())
}

fn show_main_window(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    if !app.state::<project_window_chrome::MacosMainWindow>().presenting() {
        return;
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn ensure_tray(app: &AppHandle) -> Result<(), String> {
    if app.tray_by_id("compatforge").is_some() {
        return Ok(());
    }
    let icon = app.default_window_icon().ok_or("缺少托盘图标")?;
    let show = MenuItem::with_id(app, "show-main", "显示 CompatForge", true, None::<&str>)
        .map_err(|error| error.to_string())?;
    let quit =
        MenuItem::with_id(app, "quit", "退出 CompatForge", true, None::<&str>).map_err(|error| error.to_string())?;
    let menu = Menu::with_items(app, &[&show, &quit]).map_err(|error| error.to_string())?;
    TrayIconBuilder::with_id("compatforge")
        .icon(icon.clone())
        .tooltip("CompatForge")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show-main" => show_main_window(app),
            "quit" => {
                app.state::<AppState>().shutdown();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(
                event,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
            ) {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn close_to_background_enabled(state: &AppState) -> bool {
    let service = state.runtime.lock().ok().and_then(|runtime| runtime.service.clone());
    service
        .and_then(|service| service.get_settings().ok())
        .is_some_and(|settings| settings.close_to_background)
}

fn bootstrap_core(
    runtime_store_root: &Path,
    storage_root: &Path,
    service_root: &Path,
    runtime_override: Option<&RuntimeOverride>,
) -> Result<BootstrapResult, String> {
    create_directory(runtime_store_root, "Runtime Store")?;
    create_directory(storage_root, "存储目录")?;
    create_directory(service_root, "服务目录")?;
    let host = HostProbe::probe().map_err(|error| format!("主机能力探测失败：{error}"))?;
    let request = local_context_request(runtime_store_root, storage_root, runtime_override)?;
    let local = create_local_context(&host, &request).map_err(|error| format!("Runtime Bootstrap 失败：{error}"))?;
    let capabilities =
        ContextCapabilityQuery::report(&local.config).map_err(|error| format!("能力报告生成失败：{error}"))?;
    let service = AutomationService::new(
        local.config,
        ServiceConfig {
            schema_version: SCHEMA_VERSION_V1.into(),
            service_root: path_text(service_root)?,
        },
    )
    .map_err(|error| format!("应用服务初始化失败：{error}"))?;
    service
        .seed_default_applications()
        .map_err(|error| format!("默认应用登记失败：{error}"))?;
    Ok(BootstrapResult {
        service: Arc::new(service),
        receipt: local.receipt,
        capabilities,
    })
}

fn local_context_request(
    runtime_store_root: &Path,
    storage_root: &Path,
    runtime_override: Option<&RuntimeOverride>,
) -> Result<MacOsLocalContextRequest, String> {
    let (materialized_root, wine, wineserver, version) = match runtime_override {
        Some(runtime) => (
            Some(path_text(&runtime.materialized_root)?),
            Some(runtime.wine.clone()),
            Some(runtime.wineserver.clone()),
            Some(runtime.version.clone()),
        ),
        None => (None, None, None, None),
    };
    Ok(MacOsLocalContextRequest {
        schema_version: SCHEMA_VERSION_V1.into(),
        runtime_store_root: path_text(runtime_store_root)?,
        storage_root: path_text(storage_root)?,
        materialized_root,
        wine,
        wineserver,
        version,
    })
}

fn create_directory(path: &Path, label: &str) -> Result<(), String> {
    std::fs::create_dir_all(path).map_err(|error| format!("无法创建{label}：{error}"))
}

fn path_text(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| "路径不是有效 UTF-8".into())
}

fn capability_views(report: &CapabilityReport) -> Vec<CapabilityView> {
    vec![
        capability_view("runtime", "Wine Runtime", &report.runtime_providers, "wine"),
        capability_view("rosetta", "Rosetta 2", &report.translators, "rosetta"),
        capability_view("graphics", "图形兼容", &report.graphics_backends, "wined3d"),
    ]
}

fn waiting_capabilities() -> Vec<CapabilityView> {
    [
        ("runtime", "Wine Runtime"),
        ("rosetta", "Rosetta 2"),
        ("graphics", "图形兼容"),
    ]
    .into_iter()
    .map(|(id, label)| CapabilityView {
        id: id.into(),
        label: label.into(),
        status: "等待 Bootstrap".into(),
        available: false,
    })
    .collect()
}

fn capability_view(id: &str, label: &str, providers: &[ProviderDescriptor], kind: &str) -> CapabilityView {
    let provider = providers.iter().find(|provider| provider.kind == kind);
    let (status, available) = match provider {
        Some(provider) if provider.available => {
            let status = if provider.version.is_empty() {
                "可用".into()
            } else {
                format!("可用 · {}", provider.version)
            };
            (status, true)
        }
        Some(provider) => (provider.reason.clone().unwrap_or_else(|| "不可用".into()), false),
        None => ("未报告".into(), false),
    };
    CapabilityView {
        id: id.into(),
        label: label.into(),
        status,
        available,
    }
}

pub fn run<I, S>(arguments: I) -> Result<(), &'static str>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let options = DesktopLaunchOptions::parse(arguments)?;
    let context = tauri::generate_context!();
    #[cfg(target_os = "macos")]
    let context = project_window_chrome::with_native_main_frame(context);
    let application = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let application = application.manage(project_window_chrome::MacosMainWindow::default());
    let application = application
        .plugin(project_window_chrome::init())
        .plugin(project_resource_monitor::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            window_placement::install(app, "main", (1080.0, 720.0), (820.0, 560.0), true);
            let base = app.path().app_local_data_dir()?;
            let default_root = base.clone();
            let smoke_mode = std::env::var_os("COMPATFORGE_DESKTOP_SMOKE").is_some();
            let runtime = DesktopRuntime::new(base, smoke_mode, options.clone());
            let root = runtime.acceptance_root.as_deref().unwrap_or(&default_root);
            std::fs::create_dir_all(root)?;
            app.manage(AppState::new(runtime));
            #[cfg(target_os = "macos")]
            {
                project_window_chrome::trace(format_args!("native-setup"));
                project_window_chrome::schedule_startup_fallback(app.handle());
            }
            if smoke_mode {
                println!("COMPATFORGE_TAURI_SMOKE_READY");
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(2));
                    handle.exit(0);
                });
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            project_resource_monitor::project_resource_snapshot,
            state_snapshot,
            bootstrap_runtime,
            service_call,
            clear_error,
            open_settings,
            main_window_stage,
            toggle_main_window_maximize
        ])
        .build(context)
        .map_err(|_| DESKTOP_LAUNCH_FAILED)?;

    application.run(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_main_window(app_handle),
        RunEvent::WindowEvent {
            label,
            event: WindowEvent::CloseRequested { api, .. },
            ..
        } if label == "main" => {
            let state = app_handle.state::<AppState>();
            if close_to_background_enabled(&state)
                && ensure_tray(app_handle).is_ok()
                && app_handle
                    .get_webview_window("main")
                    .is_some_and(|window| window.hide().is_ok())
            {
                if let Some(settings) = app_handle.get_webview_window("settings") {
                    let _ = settings.hide();
                }
                api.prevent_close();
            } else {
                state.shutdown();
                app_handle.exit(0);
            }
        }
        RunEvent::Exit => app_handle.state::<AppState>().shutdown(),
        _ => {}
    });
    Ok(())
}

#[cfg(test)]
mod window_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use std::os::windows::ffi::OsStringExt;

    fn crossover_arguments() -> [&'static str; 11] {
        [
            "compatforge-desktop",
            "--acceptance-root",
            "/absolute/evidence/crossover",
            "--wine-root",
            "/Applications/CrossOver.app/Contents/SharedSupport/CrossOver",
            "--wine",
            "bin/wine",
            "--wineserver",
            "bin/wineserver",
            "--version",
            "25.0",
        ]
    }

    fn assert_invalid<I, S>(arguments: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        let error = DesktopLaunchOptions::parse(arguments).unwrap_err();
        assert_eq!(error, "CompatForge 开发者验收启动参数无效");
    }

    #[test]
    fn acceptance_runtime_requires_an_exact_argument_quartet() {
        let options = DesktopLaunchOptions::parse(crossover_arguments()).unwrap();
        assert!(options.acceptance_root.is_some());
        assert!(options.runtime_override.is_some());
    }

    #[test]
    fn acceptance_runtime_is_forwarded_to_the_core_request() {
        let options = DesktopLaunchOptions::parse(crossover_arguments()).unwrap();
        let request = local_context_request(
            Path::new("/absolute/acceptance/runtime-store"),
            Path::new("/absolute/acceptance/storage"),
            options.runtime_override.as_ref(),
        )
        .unwrap();
        assert_eq!(
            request.materialized_root.as_deref(),
            Some("/Applications/CrossOver.app/Contents/SharedSupport/CrossOver")
        );
        assert_eq!(request.wine.as_deref(), Some("bin/wine"));
        assert_eq!(request.wineserver.as_deref(), Some("bin/wineserver"));
        assert_eq!(request.version.as_deref(), Some("25.0"));
    }

    #[test]
    fn normal_launch_has_no_acceptance_override() {
        let options = DesktopLaunchOptions::parse(["compatforge-desktop"]).unwrap();
        assert!(options.acceptance_root.is_none());
        assert!(options.runtime_override.is_none());

        let request = local_context_request(
            Path::new("/absolute/default/runtime-store"),
            Path::new("/absolute/default/storage"),
            options.runtime_override.as_ref(),
        )
        .unwrap();
        assert_eq!(request.materialized_root, None);
        assert_eq!(request.wine, None);
        assert_eq!(request.wineserver, None);
        assert_eq!(request.version, None);
    }

    #[test]
    fn only_posix_absolute_acceptance_and_wine_roots_are_allowed() {
        for invalid_root in [
            "relative/runtime",
            r"C:\Program Files\CrossOver",
            "C:/Program Files/CrossOver",
            r"\\server\share\CrossOver",
        ] {
            let mut acceptance_root = crossover_arguments();
            acceptance_root[2] = invalid_root;
            assert_invalid(acceptance_root);

            let mut wine_root = crossover_arguments();
            wine_root[4] = invalid_root;
            assert_invalid(wine_root);
        }
    }

    #[test]
    fn wine_and_wineserver_must_be_safe_relative_entrypoints() {
        for invalid_entrypoint in [
            "",
            "/bin/runtime",
            "../bin/runtime",
            "bin/../runtime",
            "bin/./runtime",
            "bin//runtime",
            "bin/runtime/",
            r"bin\runtime",
        ] {
            let mut wine = crossover_arguments();
            wine[6] = invalid_entrypoint;
            assert_invalid(wine);

            let mut wineserver = crossover_arguments();
            wineserver[8] = invalid_entrypoint;
            assert_invalid(wineserver);
        }
    }

    #[test]
    fn partial_duplicate_unknown_missing_and_positional_arguments_are_rejected() {
        assert_invalid(["app", "--wine", "bin/wine"]);
        assert_invalid(["app", "--acceptance-root", "relative"]);

        let mut duplicate = crossover_arguments().to_vec();
        duplicate.extend(["--wine", "bin/wine"]);
        assert_invalid(duplicate);

        assert_invalid(["app", "--unknown", "value"]);
        assert_invalid(["app", "--acceptance-root"]);
        assert_invalid(["app", "--wine", "--wineserver", "bin/wineserver"]);
        assert_invalid(["app", "positional"]);

        let mut trailing_positional = crossover_arguments().to_vec();
        trailing_positional.push("positional");
        assert_invalid(trailing_positional);
    }

    #[test]
    fn runtime_version_is_closed_and_bounded() {
        let mut vendor_version = crossover_arguments();
        vendor_version[10] = "10.0 (CrossOverFOSS 25.0.1)";
        DesktopLaunchOptions::parse(vendor_version).unwrap();

        let mut empty = crossover_arguments();
        empty[10] = "";
        assert_invalid(empty);

        let mut control_character = crossover_arguments();
        control_character[10] = "25.0\nforged";
        assert_invalid(control_character);

        let mut shell_punctuation = crossover_arguments();
        shell_punctuation[10] = "25.0;forged";
        assert_invalid(shell_punctuation);

        let long_version = "x".repeat(129);
        let mut too_long = crossover_arguments().map(str::to_owned);
        too_long[10] = long_version;
        assert_invalid(too_long);
    }

    #[test]
    fn launch_argument_errors_are_fixed_and_do_not_reflect_values() {
        let secret = "/Users/developer/private/acceptance-root";
        let error = DesktopLaunchOptions::parse(["app", "--unknown", secret]).unwrap_err();
        assert_eq!(error, "CompatForge 开发者验收启动参数无效");
        assert!(!error.contains(secret));
    }

    #[cfg(windows)]
    #[test]
    fn non_utf8_windows_arguments_are_rejected_with_the_fixed_error() {
        let mut arguments = crossover_arguments().map(OsString::from);
        arguments[1] = OsString::from_wide(&[0xD800]);
        assert_invalid(arguments);
    }

    #[test]
    fn initial_snapshot_is_not_service_ready() {
        let runtime = DesktopRuntime::new(
            PathBuf::from("/tmp/compatforge-tauri-test"),
            true,
            DesktopLaunchOptions::default(),
        );
        let snapshot = runtime.snapshot();
        assert!(snapshot.smoke_mode);
        assert!(!snapshot.runtime_ready);
        assert_eq!(snapshot.capabilities.len(), 3);
    }

    #[test]
    fn waiting_capability_cards_have_stable_ids() {
        let cards = waiting_capabilities();
        assert_eq!(
            cards.iter().map(|card| card.id.as_str()).collect::<Vec<_>>(),
            ["runtime", "rosetta", "graphics"]
        );
    }
}

mod project_resource_monitor;

mod project_window_chrome;
