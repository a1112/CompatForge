//! Safe application-facing boundary; native FFI lives in its dedicated bridge crate.
pub use compatforge_native_window_corners::apply;
#[cfg(target_os = "macos")]
pub use compatforge_native_window_corners::{hide_titlebar_buttons, main_window};
