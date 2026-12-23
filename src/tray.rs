//! Status-area (system tray) icon on Linux and Windows.
//!
//! Kalo keeps running in the panel when the window is closed, like other
//! background transfer apps. On Linux the tray uses the freedesktop
//! StatusNotifierItem protocol, so it works in horizontal and vertical panels
//! that implement it (KDE Plasma, Cinnamon, XFCE, and GNOME with the
//! AppIndicator extension). On Windows it uses a native notification-area
//! icon with the same Open and Quit actions and status tooltip.

#[cfg(any(target_os = "linux", windows))]
use std::sync::atomic::AtomicBool;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::sync::mpsc;
#[cfg(any(target_os = "linux", windows))]
use std::sync::mpsc::{Receiver, Sender};
#[cfg(any(target_os = "linux", windows))]
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "linux")]
use std::time::Duration;

/// A command chosen from the tray icon.
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

#[cfg(any(target_os = "linux", windows))]
static ACTIONS: OnceLock<Mutex<Receiver<TrayAction>>> = OnceLock::new();
#[cfg(any(target_os = "linux", windows))]
static STARTED: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static HANDLE: OnceLock<Mutex<Option<ksni::blocking::Handle<KaloTray>>>> = OnceLock::new();
#[cfg(any(target_os = "linux", windows))]
static LAST_STATUS: OnceLock<Mutex<String>> = OnceLock::new();

#[cfg(any(target_os = "linux", windows))]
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

#[cfg(windows)]
pub fn start() -> bool {
    windows_tray::start()
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn start() -> bool {
    false
}

/// Drain actions queued by tray clicks and menu entries.
pub fn poll() -> Vec<TrayAction> {
    #[cfg(any(target_os = "linux", windows))]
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
    #[cfg(not(any(target_os = "linux", windows)))]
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
    #[cfg(windows)]
    {
        windows_tray::set_status(text);
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = text;
    }
}

/// Remove the tray icon before Kalo exits. The Linux StatusNotifierItem
/// service disappears with the process; Windows removes the icon explicitly.
pub fn shutdown() {
    #[cfg(windows)]
    windows_tray::shutdown();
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

#[cfg(windows)]
mod windows_tray {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use std::sync::{OnceLock, mpsc};

    use anyhow::{Result, anyhow};
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::Graphics::Gdi::HBRUSH;
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NIM_SETVERSION, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
        HCURSOR, HICON, IDI_APPLICATION, IMAGE_FLAGS, IMAGE_ICON, LR_LOADFROMFILE, LoadIconW,
        LoadImageW, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassExW,
        RegisterWindowMessageW, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE, WM_APP, WM_CLOSE,
        WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP,
        WNDCLASS_STYLES, WNDCLASSEXW, WS_OVERLAPPED,
    };
    use windows::core::PCWSTR;

    use super::{Sender, TrayAction, last_status};

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_UPDATE: u32 = WM_APP + 2;
    const TRAY_ICON_ID: u32 = 1;
    const MENU_OPEN: i32 = 1;
    const MENU_QUIT: i32 = 2;
    const NIN_KEYSELECT: u32 = 1025;
    const ICON_BYTES: &[u8] = include_bytes!("../packaging/windows/kalo.ico");

    static WINDOWS_TX: OnceLock<Sender<TrayAction>> = OnceLock::new();
    static HWND_VALUE: AtomicIsize = AtomicIsize::new(0);
    static TRAY_ICON: AtomicIsize = AtomicIsize::new(0);
    static ICON_OWNED: AtomicBool = AtomicBool::new(false);
    static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn ico_largest_image(data: &[u8]) -> Option<&[u8]> {
        if data.len() < 6 {
            return None;
        }
        let count = usize::from(u16::from_le_bytes([data[4], data[5]]));
        let mut best: Option<(u32, &[u8])> = None;
        for index in 0..count {
            let entry = 6 + index.checked_mul(16)?;
            let header = data.get(entry..entry.checked_add(16)?)?;
            let width = if header[0] == 0 {
                256
            } else {
                u32::from(header[0])
            };
            let height = if header[1] == 0 {
                256
            } else {
                u32::from(header[1])
            };
            let size = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(header[12..16].try_into().ok()?) as usize;
            let image = data.get(offset..offset.checked_add(size)?)?;
            if image.is_empty() {
                continue;
            }
            let area = width.saturating_mul(height);
            if best.as_ref().is_none_or(|(best_area, _)| area > *best_area) {
                best = Some((area, image));
            }
        }
        best.map(|(_, image)| image)
    }

    fn load_icon() -> Option<(HICON, bool)> {
        let embedded = ico_largest_image(ICON_BYTES).and_then(|image| unsafe {
            CreateIconFromResourceEx(image, true, 0x0003_0000, 0, 0, IMAGE_FLAGS(0)).ok()
        });
        if let Some(icon) = embedded {
            return Some((icon, true));
        }
        if let Some(directory) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.to_path_buf()))
        {
            let icon_path = directory.join("kalo.ico");
            let wide_path = wide(&icon_path.to_string_lossy());
            if let Ok(handle) = unsafe {
                LoadImageW(
                    None,
                    PCWSTR(wide_path.as_ptr()),
                    IMAGE_ICON,
                    0,
                    0,
                    LR_LOADFROMFILE,
                )
            } {
                return Some((HICON(handle.0), true));
            }
        }
        // LoadIconW returns a shared system icon; it must not be destroyed.
        unsafe {
            LoadIconW(None, IDI_APPLICATION)
                .ok()
                .map(|icon| (icon, false))
        }
    }

    fn current_status() -> String {
        last_status().lock().expect("tray status lock").clone()
    }

    fn set_tip(data: &mut NOTIFYICONDATAW, text: &str) {
        data.szTip = [0u16; 128];
        let mut length = 0;
        for character in text.chars() {
            let mut encoded = [0u16; 2];
            let units = character.encode_utf16(&mut encoded);
            if length + units.len() >= data.szTip.len() {
                break;
            }
            data.szTip[length..length + units.len()].copy_from_slice(units);
            length += units.len();
        }
    }

    fn base_icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            ..Default::default()
        }
    }

    unsafe fn add_icon(hwnd: HWND) -> bool {
        unsafe {
            let icon = TRAY_ICON.load(Ordering::SeqCst);
            if icon == 0 {
                return false;
            }
            let mut data = base_icon_data(hwnd);
            data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
            data.uCallbackMessage = WM_TRAY_CALLBACK;
            data.hIcon = HICON(icon as *mut c_void);
            set_tip(&mut data, &current_status());
            if !Shell_NotifyIconW(NIM_ADD, &data).as_bool() {
                return false;
            }
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            let _ = Shell_NotifyIconW(NIM_SETVERSION, &data);
            true
        }
    }

    unsafe fn delete_icon(hwnd: HWND) {
        unsafe {
            let data = base_icon_data(hwnd);
            let _ = Shell_NotifyIconW(NIM_DELETE, &data);
        }
    }

    unsafe fn update_tip(hwnd: HWND) {
        unsafe {
            let mut data = base_icon_data(hwnd);
            data.uFlags = NIF_TIP;
            set_tip(&mut data, &current_status());
            let _ = Shell_NotifyIconW(NIM_MODIFY, &data);
        }
    }

    fn send_action(action: TrayAction) {
        if let Some(tx) = WINDOWS_TX.get() {
            let _ = tx.send(action);
        }
    }

    unsafe fn show_menu(hwnd: HWND) {
        unsafe {
            let Ok(menu) = CreatePopupMenu() else {
                return;
            };
            let open = wide("Open Kalo");
            let quit = wide("Quit Kalo");
            let _ = AppendMenuW(menu, MF_STRING, MENU_OPEN as usize, PCWSTR(open.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING, MENU_QUIT as usize, PCWSTR(quit.as_ptr()));
            let mut point = POINT::default();
            let _ = GetCursorPos(&mut point);
            let _ = SetForegroundWindow(hwnd);
            let chosen = TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RETURNCMD,
                point.x,
                point.y,
                Some(0),
                hwnd,
                None,
            );
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(menu);
            match chosen.0 {
                MENU_OPEN => send_action(TrayAction::Show),
                MENU_QUIT => send_action(TrayAction::Quit),
                _ => {}
            }
        }
    }

    fn taskbar_created_message() -> u32 {
        TASKBAR_CREATED.load(Ordering::SeqCst)
    }

    unsafe extern "system" fn tray_window_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe {
            let taskbar_created = taskbar_created_message();
            if taskbar_created != 0 && msg == taskbar_created {
                let _ = add_icon(hwnd);
                return LRESULT(0);
            }
            match msg {
                WM_TRAY_CALLBACK => {
                    let packed = lparam.0 as usize;
                    let event = (packed & 0xFFFF) as u32;
                    let icon_id = ((packed >> 16) & 0xFFFF) as u32;
                    let is = |code: u32| {
                        (icon_id == TRAY_ICON_ID && event == code)
                            || ((wparam.0 & 0xFFFF) as u32 == TRAY_ICON_ID
                                && packed == code as usize)
                    };
                    if is(WM_CONTEXTMENU) || is(WM_RBUTTONUP) {
                        show_menu(hwnd);
                    } else if is(NIN_SELECT)
                        || is(NIN_KEYSELECT)
                        || is(WM_LBUTTONUP)
                        || is(WM_LBUTTONDBLCLK)
                    {
                        send_action(TrayAction::Show);
                    }
                    LRESULT(0)
                }
                WM_TRAY_UPDATE => {
                    update_tip(hwnd);
                    LRESULT(0)
                }
                WM_CLOSE => {
                    let _ = DestroyWindow(hwnd);
                    LRESULT(0)
                }
                WM_DESTROY => {
                    delete_icon(hwnd);
                    HWND_VALUE.store(0, Ordering::SeqCst);
                    let icon = TRAY_ICON.swap(0, Ordering::SeqCst);
                    if icon != 0 && ICON_OWNED.swap(false, Ordering::SeqCst) {
                        let _ = DestroyIcon(HICON(icon as *mut c_void));
                    }
                    PostQuitMessage(0);
                    LRESULT(0)
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    unsafe fn create_tray_window() -> Result<HWND> {
        unsafe {
            let module = GetModuleHandleW(None)
                .map_err(|error| anyhow!("read the executable module: {error}"))?;
            let instance = HINSTANCE(module.0);
            let class_name = wide("KaloTrayWindow");
            let class = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                style: WNDCLASS_STYLES(0),
                lpfnWndProc: Some(tray_window_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: instance,
                hIcon: HICON(std::ptr::null_mut()),
                hCursor: HCURSOR(std::ptr::null_mut()),
                hbrBackground: HBRUSH(std::ptr::null_mut()),
                lpszMenuName: PCWSTR::null(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                hIconSm: HICON(std::ptr::null_mut()),
            };
            if RegisterClassExW(&class) == 0 {
                return Err(anyhow!("register the notification-area window class"));
            }
            let (icon, owned) = load_icon().ok_or_else(|| anyhow!("load the tray icon"))?;
            let title = wide("Kalo tray");
            let hwnd = match CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(title.as_ptr()),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance),
                None,
            ) {
                Ok(hwnd) => hwnd,
                Err(error) => {
                    let _ = DestroyIcon(icon);
                    return Err(anyhow!("create the notification-area window: {error}"));
                }
            };
            let taskbar_name = wide("TaskbarCreated");
            let message = RegisterWindowMessageW(PCWSTR(taskbar_name.as_ptr()));
            TASKBAR_CREATED.store(message, Ordering::SeqCst);
            TRAY_ICON.store(icon.0 as isize, Ordering::SeqCst);
            ICON_OWNED.store(owned, Ordering::SeqCst);
            HWND_VALUE.store(hwnd.0 as isize, Ordering::SeqCst);
            Ok(hwnd)
        }
    }

    unsafe fn pump_messages() {
        unsafe {
            let mut message = MSG::default();
            loop {
                let result = GetMessageW(&mut message, None, 0, 0);
                if result.0 <= 0 {
                    break;
                }
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }

    fn run_window_thread(ready: mpsc::Sender<bool>) {
        match unsafe { create_tray_window() } {
            Ok(hwnd) => {
                let added = unsafe { add_icon(hwnd) };
                let _ = ready.send(added);
                if !added {
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    return;
                }
                unsafe { pump_messages() };
            }
            Err(error) => {
                eprintln!("Kalo tray icon unavailable: {error:#}");
                let _ = ready.send(false);
            }
        }
    }

    pub fn start() -> bool {
        if super::STARTED.swap(true, Ordering::SeqCst) {
            return super::ACTIONS.get().is_some();
        }
        let (tx, rx) = mpsc::channel();
        let _ = super::ACTIONS.set(std::sync::Mutex::new(rx));
        let _ = WINDOWS_TX.set(tx);
        let (ready_tx, ready_rx) = mpsc::channel();
        if std::thread::Builder::new()
            .name("kalo-tray".into())
            .spawn(move || run_window_thread(ready_tx))
            .is_err()
        {
            eprintln!("Kalo tray icon unavailable: could not start the tray thread");
            return false;
        }
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap_or(false)
    }

    pub fn set_status(text: &str) {
        {
            let mut last = last_status().lock().expect("tray status lock");
            if last.as_str() == text {
                return;
            }
            last.clear();
            last.push_str(text);
        }
        let raw = HWND_VALUE.load(Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(raw as *mut c_void)),
                    WM_TRAY_UPDATE,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }

    pub fn shutdown() {
        let raw = HWND_VALUE.load(Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                let hwnd = HWND(raw as *mut c_void);
                delete_icon(hwnd);
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn bundled_icon_selects_an_image() {
            let image = ico_largest_image(ICON_BYTES).expect("ICO image");
            assert!(!image.is_empty());
            assert!(
                image.starts_with(b"\x89PNG\r\n\x1a\n") || image.len() > 40,
                "expected a PNG or DIB icon image"
            );
        }

        #[test]
        fn malformed_icons_are_rejected() {
            assert!(ico_largest_image(&[]).is_none());
            assert!(ico_largest_image(&[0, 0, 1, 0, 1, 0]).is_none());
        }
    }
}
