//! Common frameless behavior; native decorations and mobile windows keep their own chrome.
#[cfg(desktop)]
#[path = "project_window_corners.rs"]
mod project_window_corners;

#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use tauri::Manager;
#[cfg(target_os = "macos")]
pub use project_window_corners::main_window::trace;

#[cfg(target_os = "macos")]
#[derive(Default)]
pub struct MacosMainWindow {
    frame: project_window_corners::main_window::RegularFrame,
    presenting: AtomicBool,
}

#[cfg(target_os = "macos")]
impl MacosMainWindow {
    pub fn presenting(&self) -> bool {
        self.presenting.load(Ordering::Acquire)
    }

    pub fn present<R: tauri::Runtime>(
        &self,
        window: &tauri::WebviewWindow<R>,
        reason: &'static str,
    ) -> tauri::Result<()> {
        if self.presenting.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let result = self.frame.present(window, reason);
        if result.is_err() {
            self.presenting.store(false, Ordering::Release);
        }
        result
    }

    pub fn toggle_zoom<R: tauri::Runtime>(&self, window: &tauri::WebviewWindow<R>) -> tauri::Result<()> {
        self.frame.toggle_zoom(window)
    }
}

#[cfg(target_os = "macos")]
pub fn schedule_startup_fallback<R: tauri::Runtime>(app: &tauri::AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        // If the local page fails before mounting, the app can still expose its window.
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(3));
            let _ = window
                .state::<MacosMainWindow>()
                .present(&window, "startup-fallback");
        });
    }
}

#[cfg(target_os = "macos")]
pub fn with_native_main_frame<R: tauri::Runtime>(mut context: tauri::Context<R>) -> tauri::Context<R> {
    if let Some(main) = context
        .config_mut()
        .app
        .windows
        .iter_mut()
        .find(|window| window.label == "main")
    {
        // AppKit owns the resize border. The shell presents the window after the page mounts.
        main.decorations = true;
        main.visible = false;
    }
    context
}

pub fn init<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    let builder = tauri::plugin::Builder::new("project-window-chrome");
    #[cfg(target_os = "macos")]
    let builder = builder.on_page_load(|webview, payload| {
        if webview.label() == "main" {
            trace(format_args!("webview-navigation-{:?}", payload.event()));
        }
    });
    #[cfg(desktop)]
    let builder = {
        use tauri::Manager;
        builder
            .on_window_ready(|window| {
                #[cfg(target_os = "macos")]
                if window.label() == "main" {
                    project_window_corners::hide_titlebar_buttons(&window);
                }
                project_window_corners::apply(&window);
            })
            .js_init_script(include_str!("project-window-chrome.js").replace(
                "__PROJECT_CHROME_MACOS__",
                if cfg!(target_os = "macos") { "true" } else { "false" },
            ))
            .on_event(|app, event| {
                if let tauri::RunEvent::WindowEvent { label, event, .. } = event {
                    #[cfg(target_os = "macos")]
                    if label == "main"
                        && matches!(
                            event,
                            tauri::WindowEvent::Moved(_)
                                | tauri::WindowEvent::Resized(_)
                                | tauri::WindowEvent::ScaleFactorChanged { .. }
                        )
                    {
                        if let Some(window) = app.get_webview_window(label) {
                            let _ = window.state::<MacosMainWindow>().frame.remember(&window);
                        }
                    }
                    if matches!(
                        event,
                        tauri::WindowEvent::Resized(_)
                            | tauri::WindowEvent::Focused(_)
                            | tauri::WindowEvent::ScaleFactorChanged { .. }
                    ) {
                        if let Some(window) = app.get_webview_window(label) {
                            project_window_corners::apply(&window.as_ref().window());
                            let _ = window.eval("window.dispatchEvent(new Event('project-native-window-state'))");
                        }
                    }
                }
            })
    };
    builder.build()
}
