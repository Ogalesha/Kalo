//! Status-area (system tray) icon on Linux.
//!
//! Kalo keeps running in the panel when the window is closed, like other
//! background transfer apps. The tray uses the freedesktop StatusNotifierItem
//! protocol, so it works in horizontal and vertical panels that implement it
//! (KDE Plasma, Cinnamon, XFCE, and GNOME with the AppIndicator extension).

#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::mpsc::{self, Receiver, Sender};
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "linux")]
use std::time::Duration;

/// A command chosen from the tray icon.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

#[cfg(target_os = "linux")]
static ACTIONS: OnceLock<Mutex<Receiver<TrayAction>>> = OnceLock::new();
#[cfg(target_os = "linux")]
static STARTED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static HANDLE: OnceLock<Mutex<Option<ksni::blocking::Handle<KaloTray>>>> = OnceLock::new();
#[cfg(target_os = "linux")]
static LAST_STATUS: OnceLock<Mutex<String>> = OnceLock::new();

#[cfg(target_os = "linux")]
fn last_status() -> &'static Mutex<String> {
    LAST_STATUS.get_or_init(|| Mutex::new("Bluetooth file transfer · starting…".to_string()))
}

/// Start the tray icon once. Returns whether a status-area host accepted it.
///
/// The call is bounded so a desktop without a StatusNotifierWatcher cannot
/// delay startup; in that case Kalo falls back to normal window-close behavior.
#[cfg(target_os = "linux")]
pub fn start() -> bool {
    if STARTED.swap(true, Ordering::SeqCst) {
        return ACTIONS.get().is_some();
    }

    let (tx, rx) = mpsc::channel();
    let _ = ACTIONS.set(Mutex::new(rx));
    let (ready_tx, ready_rx) = mpsc::channel();

    std::thread::spawn(move || {
        use ksni::blocking::TrayMethods;

        let tray = KaloTray {
            tx,
            status: last_status().lock().expect("tray status lock").clone(),
        };
        match tray.spawn() {
            Ok(handle) => {
                // Keep the handle alive for the whole process. The tray
                // service runs on its own thread; dropping the handle would
                // shut it down.
                if let Ok(mut slot) = HANDLE.get_or_init(|| Mutex::new(None)).lock() {
                    // Replacing an existing handle (second start) is fine: the
                    // old service shuts down when its last handle drops.
                    let _ = slot.replace(handle);
                }
                let _ = ready_tx.send(true);
            }
            Err(error) => {
                eprintln!("Kalo tray icon unavailable: {error}");
                let _ = ready_tx.send(false);
            }
        }
    });

    ready_rx
        .recv_timeout(Duration::from_secs(3))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
pub fn start() -> bool {
    false
}

/// Drain actions queued by tray clicks and menu entries.
pub fn poll() -> Vec<TrayAction> {
    #[cfg(target_os = "linux")]
    {
        let Some(actions) = ACTIONS.get() else {
            return Vec::new();
        };
        actions
            .lock()
            .expect("tray actions lock")
            .try_iter()
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Update the tray tooltip with the current receiver/window state. Repeated
/// calls with the same text are ignored so the 300 ms UI tick does not spam
/// D-Bus property changes.
pub fn set_status(text: &str) {
    #[cfg(target_os = "linux")]
    {
        {
            let mut last = last_status().lock().expect("tray status lock");
            if last.as_str() == text {
                return;
            }
            last.clear();
            last.push_str(text);
        }
        let Some(handle) = HANDLE
            .get()
            .and_then(|slot| slot.lock().ok().and_then(|slot| slot.clone()))
        else {
            return;
        };
        let text = text.to_string();
        handle.update(move |tray: &mut KaloTray| tray.status = text);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = text;
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct KaloTray {
    tx: Sender<TrayAction>,
    status: String,
}

#[cfg(target_os = "linux")]
impl ksni::Tray for KaloTray {
    fn id(&self) -> String {
        "org.kalo.Kalo".into()
    }

    fn title(&self) -> String {
        "Kalo".into()
    }

    fn icon_name(&self) -> String {
        "kalo".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![tray_icon()]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: "kalo".into(),
            icon_pixmap: vec![tray_icon()],
            title: "Kalo".into(),
            description: self.status.clone(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayAction::Show);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;

        vec![
            StandardItem {
                label: "Open Kalo".into(),
                icon_name: "kalo".into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayAction::Show);
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Quit Kalo".into(),
                icon_name: "application-exit".into(),
                activate: Box::new(|tray: &mut Self| {
                    let _ = tray.tx.send(TrayAction::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

#[cfg(target_os = "linux")]
fn tray_icon() -> ksni::Icon {
    let image = image::load_from_memory(include_bytes!(
        "../packaging/common/icons/hicolor/64x64/apps/kalo.png"
    ))
    .expect("bundled tray icon is a valid PNG")
    .to_rgba8();
    let (width, height) = image.dimensions();
    let mut data = image.into_vec();
    // StatusNotifierItem expects ARGB32 in network byte order.
    let (pixels, _) = data.as_chunks_mut::<4>();
    for pixel in pixels {
        pixel.rotate_right(1);
    }
    ksni::Icon {
        width: width as i32,
        height: height as i32,
        data,
    }
}
