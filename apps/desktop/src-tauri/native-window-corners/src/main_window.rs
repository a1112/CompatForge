use objc2::MainThreadMarker;
use objc2_app_kit::{NSScreen, NSView, NSWindow, NSWindowStyleMask};
use objc2_foundation::NSRect;
use std::fmt::Arguments;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tauri::{Runtime, WebviewWindow};

#[derive(Clone, Default)]
pub struct RegularFrame(Arc<Mutex<Option<NSRect>>>);

impl RegularFrame {
    fn record(&self, frame: NSRect, zoomed: bool) {
        if !zoomed {
            if let Ok(mut saved) = self.0.lock() {
                *saved = Some(frame);
            }
        }
    }

    fn latest(&self) -> Option<NSRect> {
        *self.0.lock().ok()?
    }

    pub fn remember<R: Runtime>(&self, window: &WebviewWindow<R>) -> tauri::Result<()> {
        let history = self.clone();
        window.with_webview(move |webview| {
            // SAFETY: Tauri owns the NSWindow throughout its main-thread callback.
            if let Some(window) = unsafe { webview.ns_window().cast::<NSWindow>().as_ref() } {
                if window.isVisible() && can_zoom(window) {
                    history.record(window.frame(), window.isZoomed());
                }
            }
        })
    }

    pub fn toggle_zoom<R: Runtime>(&self, window: &WebviewWindow<R>) -> tauri::Result<()> {
        let history = self.clone();
        window.with_webview(move |webview| {
            // SAFETY: Tauri owns the NSWindow throughout its main-thread callback.
            let Some(window) = (unsafe { webview.ns_window().cast::<NSWindow>().as_ref() }) else {
                return;
            };
            if !can_zoom(window) {
                return;
            }
            if window.isZoomed() {
                if let Some(frame) = history.latest() {
                    let frame = constrain_if_display_was_removed(window, frame);
                    trace(format_args!("restore-regular-frame {frame:?}"));
                    window.setFrame_display(frame, true);
                    return;
                }
            } else {
                history.record(window.frame(), false);
            }
            window.zoom(None);
        })
    }

    pub fn present<R: Runtime>(
        &self,
        window: &WebviewWindow<R>,
        reason: &'static str,
    ) -> tauri::Result<()> {
        let history = self.clone();
        window.with_webview(move |webview| {
            // SAFETY: WKWebView is an NSView, and Tauri owns both objects for the
            // duration of this callback on the AppKit main thread.
            let Some(window) = (unsafe { webview.ns_window().cast::<NSWindow>().as_ref() }) else {
                return;
            };
            let view = unsafe { webview.inner().cast::<NSView>().as_ref() };
            history.record(window.frame(), window.isZoomed());
            if let Some(content) = window.contentView() {
                content.setNeedsLayout(true);
                content.layoutSubtreeIfNeeded();
            }
            window.makeKeyAndOrderFront(None);
            if let Some(view) = view {
                view.setNeedsDisplay(true);
            }
            window.displayIfNeeded();
            trace(format_args!(
                "native-presented reason={reason} visible={} frame={:?} webview={:?}",
                window.isVisible(),
                window.frame(),
                view.map(NSView::frame),
            ));
        })
    }
}

fn can_zoom(window: &NSWindow) -> bool {
    !window.isMiniaturized() && !window.styleMask().contains(NSWindowStyleMask::FullScreen)
}

fn constrain_if_display_was_removed(window: &NSWindow, frame: NSRect) -> NSRect {
    let Some(main_thread) = MainThreadMarker::new() else {
        return frame;
    };
    let x = frame.origin.x + frame.size.width / 2.0;
    let y = frame.origin.y + frame.size.height / 2.0;
    if NSScreen::screens(main_thread).iter().any(|screen| {
        let bounds = screen.frame();
        x >= bounds.origin.x
            && x < bounds.origin.x + bounds.size.width
            && y >= bounds.origin.y
            && y < bounds.origin.y + bounds.size.height
    }) {
        frame
    } else {
        window.constrainFrameRect_toScreen(frame, window.screen().as_deref())
    }
}

pub fn trace(args: Arguments<'_>) -> bool {
    static START: OnceLock<Instant> = OnceLock::new();
    let enabled = std::env::var_os("COMPATFORGE_DESKTOP_WINDOW_TRACE").is_some();
    if enabled {
        let milliseconds = START.get_or_init(Instant::now).elapsed().as_millis();
        eprintln!("COMPATFORGE_WINDOW_TRACE {milliseconds}ms {args}");
    }
    enabled
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2_foundation::{NSPoint, NSSize};

    #[test]
    fn first_fill_keeps_the_last_regular_frame_without_an_app_zoom() {
        let history = RegularFrame::default();
        let before = NSRect::new(NSPoint::new(280.0, 54.0), NSSize::new(1360.0, 860.0));
        let moved = NSRect::new(NSPoint::new(460.0, 95.0), NSSize::new(1210.0, 741.0));
        let filled = NSRect::new(NSPoint::new(0.0, 30.0), NSSize::new(1920.0, 958.0));
        history.record(before, false);
        history.record(moved, false);
        history.record(filled, true);
        assert_eq!(history.latest(), Some(moved));
    }
}
