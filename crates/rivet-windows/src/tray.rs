//! Interactive Windows system tray icon with dedicated message-only window thread.
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering},
    },
};
use windows::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        Graphics::Dwm::DwmExtendFrameIntoClientArea,
        System::LibraryLoader::GetModuleHandleW,
        UI::{Controls::MARGINS, Shell::*, WindowsAndMessaging::*},
    },
    core::{PCWSTR, w},
};

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_UPDATE: u32 = WM_APP + 2;
const CMD_OPEN: usize = 1001;
const CMD_EXIT: usize = 1002;
const CMD_TOGGLE_FILTER: usize = 1003;
const CMD_TOGGLE_NOTIF: usize = 1004;
const CMD_TOGGLE_SOUND: usize = 1005;
const CMD_TOGGLE_LOG: usize = 1006;
const CMD_RESCAN: usize = 1007;
const CMD_PROFILE_STD: usize = 1010;
const CMD_PROFILE_PUB: usize = 1011;
const CMD_PROFILE_VPN: usize = 1012;
const CMD_PROFILE_OFF: usize = 1013;
const CMD_TAB_LOG: usize = 1020;
const CMD_TAB_PACKETS: usize = 1021;
const CMD_TAB_CONNS: usize = 1022;
const CMD_TAB_SETTINGS: usize = 1023;

static TRAY_ENGLISH: AtomicBool = AtomicBool::new(false);

/// Switches system tray tooltip and context menu language (`true` = English, `false` = Russian).
pub fn set_english(en: bool) {
    TRAY_ENGLISH.store(en, Ordering::Relaxed);
}

#[inline]
fn tr_w(ru: PCWSTR, en: PCWSTR) -> PCWSTR {
    if TRAY_ENGLISH.load(Ordering::Relaxed) {
        en
    } else {
        ru
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ToggleFiltering,
    SetProfile(u8),
    ToggleNotifications,
    ToggleSound,
    ToggleLogging,
    OpenTab(u8),
    Rescan,
}

struct SharedTray {
    main_hwnd: AtomicIsize,
    msg_hwnd: AtomicIsize,
    exit_requested: AtomicBool,
    filtering_state: AtomicU8, // 0 = unknown, 1 = off, 2 = on
    notifications: AtomicBool,
    sound: AtomicBool,
    logging: AtomicBool,
    profile: AtomicU8, // 0 = Standard, 1 = Public, 2 = VpnOnly, 3 = Offline
    commands: Mutex<VecDeque<TrayCommand>>,
}

pub struct TrayIcon {
    shared: Arc<SharedTray>,
}

fn resource_sized(id: usize, cx: i32, cy: i32) -> HICON {
    unsafe {
        let Ok(module) = GetModuleHandleW(None) else {
            return HICON::default();
        };
        LoadImageW(
            Some(module.into()),
            PCWSTR(id as *const u16),
            IMAGE_ICON,
            cx,
            cy,
            LR_SHARED,
        )
        .map(|h| HICON(h.0))
        .unwrap_or_else(|_| {
            LoadIconW(Some(module.into()), PCWSTR(id as *const u16)).unwrap_or_default()
        })
    }
}

fn small_icon(id: usize) -> HICON {
    let (cx, cy) = unsafe { (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON)) };
    resource_sized(id, cx, cy)
}

fn big_icon(id: usize) -> HICON {
    let (cx, cy) = unsafe { (GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON)) };
    resource_sized(id, cx, cy)
}

fn encode_state(enabled: Option<bool>) -> usize {
    match enabled {
        Some(true) => 2,
        Some(false) => 3,
        None => 1,
    }
}

fn apply_main_window_icon(main_hwnd: HWND, state_id: usize) {
    let icons = [
        (ICON_SMALL, small_icon(state_id)),
        (ICON_BIG, big_icon(state_id)),
    ];
    for (size, icon) in icons {
        unsafe {
            SendMessageW(
                main_hwnd,
                WM_SETICON,
                Some(WPARAM(size as usize)),
                Some(LPARAM(icon.0 as isize)),
            );
        }
    }
}

fn update_notify_icon(msg_hwnd: HWND, op: NOTIFY_ICON_MESSAGE, state_id: usize) -> bool {
    let icon = small_icon(state_id);
    let mut data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: msg_hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
        uCallbackMessage: WM_TRAY_CALLBACK,
        hIcon: icon,
        ..Default::default()
    };
    let en = TRAY_ENGLISH.load(Ordering::Relaxed);
    let tip = match (state_id, en) {
        (2, true) => "Rivetwall — Protection active",
        (2, false) => "Rivetwall — Защита активна",
        (3, true) => "Rivetwall — Protection disabled",
        (3, false) => "Rivetwall — Защита отключена",
        (_, true) => "Rivetwall — Protection status unknown",
        (_, false) => "Rivetwall — Состояние защиты неизвестно",
    };
    for (slot, ch) in data.szTip.iter_mut().zip(tip.encode_utf16()) {
        *slot = ch;
    }
    unsafe { Shell_NotifyIconW(op, &data).as_bool() }
}

fn show_window(main_hwnd: HWND) {
    unsafe {
        let _ = ShowWindow(main_hwnd, SW_SHOW);
        let _ = ShowWindow(main_hwnd, SW_RESTORE);
        let _ = SetForegroundWindow(main_hwnd);
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const SharedTray;
    if msg == WM_TRAY_UPDATE {
        let state_id = wparam.0;
        let _ = update_notify_icon(hwnd, NIM_MODIFY, state_id);
        return LRESULT(0);
    }
    if msg == WM_TRAY_CALLBACK && !ptr.is_null() {
        let shared = unsafe { &*ptr };
        let main = HWND(shared.main_hwnd.load(Ordering::Relaxed) as *mut _);
        let mouse_msg = (lparam.0 & 0xffff) as u32;
        match mouse_msg {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                show_window(main);
                return LRESULT(0);
            }
            WM_RBUTTONUP | WM_CONTEXTMENU => {
                unsafe {
                    if let Ok(menu) = CreatePopupMenu() {
                        let fstate = shared.filtering_state.load(Ordering::Relaxed);
                        let notif_on = shared.notifications.load(Ordering::Relaxed);
                        let sound_on = shared.sound.load(Ordering::Relaxed);
                        let log_on = shared.logging.load(Ordering::Relaxed);
                        let prof = shared.profile.load(Ordering::Relaxed);

                        let _ = AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_OPEN,
                            tr_w(w!("Открыть Rivetwall"), w!("Open Rivetwall")),
                        );
                        let _ = SetMenuDefaultItem(menu, CMD_OPEN as u32, 0);
                        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());

                        let (filter_flags, filter_label) = match fstate {
                            2 => (
                                MF_STRING | MF_CHECKED,
                                tr_w(
                                    w!("Фильтрация включена (отключить)"),
                                    w!("Filtering enabled (disable)"),
                                ),
                            ),
                            1 => (
                                MF_STRING,
                                tr_w(w!("Включить фильтрацию"), w!("Enable filtering")),
                            ),
                            _ => (
                                MF_STRING,
                                tr_w(w!("Переключить фильтрацию"), w!("Toggle filtering")),
                            ),
                        };
                        let _ = AppendMenuW(menu, filter_flags, CMD_TOGGLE_FILTER, filter_label);

                        if let Ok(sub) = CreatePopupMenu() {
                            let prof_items = [
                                (0u8, CMD_PROFILE_STD, tr_w(w!("Обычный"), w!("Standard"))),
                                (
                                    1,
                                    CMD_PROFILE_PUB,
                                    tr_w(w!("Публичная сеть"), w!("Public network")),
                                ),
                                (2, CMD_PROFILE_VPN, tr_w(w!("Только VPN"), w!("VPN Only"))),
                                (
                                    3,
                                    CMD_PROFILE_OFF,
                                    tr_w(w!("Офлайн (блокировать всё)"), w!("Offline (block all)")),
                                ),
                            ];
                            for (idx, cmd, label) in prof_items {
                                let fl = if prof == idx {
                                    MF_STRING | MF_CHECKED
                                } else {
                                    MF_STRING
                                };
                                let _ = AppendMenuW(sub, fl, cmd, label);
                            }
                            let _ = AppendMenuW(
                                menu,
                                MF_POPUP,
                                sub.0 as usize,
                                tr_w(w!("Режим сети"), w!("Network profile")),
                            );
                        }

                        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING
                                | if notif_on {
                                    MF_CHECKED
                                } else {
                                    MENU_ITEM_FLAGS(0)
                                },
                            CMD_TOGGLE_NOTIF,
                            tr_w(w!("Уведомления о блокировках"), w!("Block notifications")),
                        );
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING
                                | if sound_on {
                                    MF_CHECKED
                                } else {
                                    MENU_ITEM_FLAGS(0)
                                },
                            CMD_TOGGLE_SOUND,
                            tr_w(w!("Звук уведомлений"), w!("Notification sound")),
                        );
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING
                                | if log_on {
                                    MF_CHECKED
                                } else {
                                    MENU_ITEM_FLAGS(0)
                                },
                            CMD_TOGGLE_LOG,
                            tr_w(w!("Журнал событий"), w!("Event logging")),
                        );

                        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_TAB_LOG,
                            tr_w(w!("Журнал блокировок"), w!("Block Log")),
                        );
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_TAB_PACKETS,
                            tr_w(w!("Лог пакетов"), w!("Packet Log")),
                        );
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_TAB_CONNS,
                            tr_w(w!("Соединения"), w!("Connections")),
                        );
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_TAB_SETTINGS,
                            tr_w(w!("Настройки"), w!("Settings")),
                        );

                        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
                        let _ = AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_RESCAN,
                            tr_w(w!("Обновить состояние WFP"), w!("Refresh WFP state")),
                        );
                        let _ =
                            AppendMenuW(menu, MF_STRING, CMD_EXIT, tr_w(w!("Выход"), w!("Exit")));

                        let mut pt = POINT::default();
                        let _ = GetCursorPos(&mut pt);
                        let _ = SetForegroundWindow(hwnd);
                        let cmd = TrackPopupMenu(
                            menu,
                            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                            pt.x,
                            pt.y,
                            Some(0),
                            hwnd,
                            None,
                        );
                        let _ = DestroyMenu(menu);
                        let push = |c: TrayCommand| {
                            if let Ok(mut q) = shared.commands.lock() {
                                q.push_back(c);
                            }
                        };
                        match cmd.0 as usize {
                            CMD_OPEN => show_window(main),
                            CMD_EXIT => {
                                shared.exit_requested.store(true, Ordering::SeqCst);
                                let _ = PostMessageW(Some(main), WM_CLOSE, WPARAM(0), LPARAM(0));
                            }
                            CMD_TOGGLE_FILTER => push(TrayCommand::ToggleFiltering),
                            CMD_TOGGLE_NOTIF => push(TrayCommand::ToggleNotifications),
                            CMD_TOGGLE_SOUND => push(TrayCommand::ToggleSound),
                            CMD_TOGGLE_LOG => push(TrayCommand::ToggleLogging),
                            CMD_RESCAN => push(TrayCommand::Rescan),
                            CMD_PROFILE_STD => push(TrayCommand::SetProfile(0)),
                            CMD_PROFILE_PUB => push(TrayCommand::SetProfile(1)),
                            CMD_PROFILE_VPN => push(TrayCommand::SetProfile(2)),
                            CMD_PROFILE_OFF => push(TrayCommand::SetProfile(3)),
                            CMD_TAB_LOG => {
                                show_window(main);
                                push(TrayCommand::OpenTab(0));
                            }
                            CMD_TAB_PACKETS => {
                                show_window(main);
                                push(TrayCommand::OpenTab(1));
                            }
                            CMD_TAB_CONNS => {
                                show_window(main);
                                push(TrayCommand::OpenTab(2));
                            }
                            CMD_TAB_SETTINGS => {
                                show_window(main);
                                push(TrayCommand::OpenTab(3));
                            }
                            _ => {}
                        }
                    }
                }
                return LRESULT(0);
            }
            _ => {}
        }
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

impl TrayIcon {
    pub fn create(handle: std::num::NonZeroIsize, enabled: Option<bool>) -> Result<Self, String> {
        let main_hwnd = HWND(handle.get() as _);
        let state_id = encode_state(enabled);
        unsafe {
            let _ = DwmExtendFrameIntoClientArea(
                main_hwnd,
                &MARGINS {
                    cyTopHeight: 1,
                    ..Default::default()
                },
            );
        }
        apply_main_window_icon(main_hwnd, state_id);

        let shared = Arc::new(SharedTray {
            main_hwnd: AtomicIsize::new(handle.get()),
            msg_hwnd: AtomicIsize::new(0),
            exit_requested: AtomicBool::new(false),
            filtering_state: AtomicU8::new(match enabled {
                Some(true) => 2,
                Some(false) => 1,
                None => 0,
            }),
            notifications: AtomicBool::new(true),
            sound: AtomicBool::new(true),
            logging: AtomicBool::new(true),
            profile: AtomicU8::new(0),
            commands: Mutex::new(VecDeque::new()),
        });
        let thread_shared = shared.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Result<(), String>>();

        std::thread::Builder::new()
            .name("rivet-tray".into())
            .spawn(move || unsafe {
                let Ok(module) = GetModuleHandleW(None) else {
                    let _ = tx.send(Err("GetModuleHandleW failed".into()));
                    return;
                };
                let class_name = w!("RivetwallTrayMsgWindow");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(tray_wnd_proc),
                    hInstance: module.into(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let Ok(hwnd) = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("RivetwallTray"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    Some(module.into()),
                    None,
                ) else {
                    let _ = tx.send(Err("CreateWindowExW failed".into()));
                    return;
                };
                let raw_ptr = Arc::as_ptr(&thread_shared) as isize;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr);
                thread_shared
                    .msg_hwnd
                    .store(hwnd.0 as isize, Ordering::Release);

                if !update_notify_icon(hwnd, NIM_ADD, state_id) {
                    let _ = DestroyWindow(hwnd);
                    let _ = tx.send(Err("Shell_NotifyIconW failed".into()));
                    return;
                }
                let _ = tx.send(Ok(()));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let _ = update_notify_icon(hwnd, NIM_DELETE, state_id);
                let _ = DestroyWindow(hwnd);
            })
            .map_err(|e| e.to_string())?;

        match rx.recv() {
            Ok(Ok(())) => Ok(Self { shared }),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("Tray thread exited unexpectedly".into()),
        }
    }

    pub fn set_state(&self, enabled: Option<bool>) {
        self.shared.filtering_state.store(
            match enabled {
                Some(true) => 2,
                Some(false) => 1,
                None => 0,
            },
            Ordering::Relaxed,
        );
        let state_id = encode_state(enabled);
        let main = HWND(self.shared.main_hwnd.load(Ordering::Relaxed) as *mut _);
        apply_main_window_icon(main, state_id);
        let msg = self.shared.msg_hwnd.load(Ordering::Acquire);
        if msg != 0 {
            unsafe {
                let _ = PostMessageW(
                    Some(HWND(msg as *mut _)),
                    WM_TRAY_UPDATE,
                    WPARAM(state_id),
                    LPARAM(0),
                );
            }
        }
    }

    pub fn sync_menu_state(
        &self,
        filtering: Option<bool>,
        notifications: bool,
        sound: bool,
        logging: bool,
        profile_idx: u8,
    ) {
        self.shared.filtering_state.store(
            match filtering {
                Some(true) => 2,
                Some(false) => 1,
                None => 0,
            },
            Ordering::Relaxed,
        );
        self.shared
            .notifications
            .store(notifications, Ordering::Relaxed);
        self.shared.sound.store(sound, Ordering::Relaxed);
        self.shared.logging.store(logging, Ordering::Relaxed);
        self.shared.profile.store(profile_idx, Ordering::Relaxed);
    }

    pub fn drain_commands(&self) -> Vec<TrayCommand> {
        self.shared
            .commands
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    pub fn hide_main_window(&self) {
        let main = HWND(self.shared.main_hwnd.load(Ordering::Relaxed) as *mut _);
        unsafe {
            let _ = ShowWindow(main, SW_HIDE);
        }
    }

    pub fn take_exit_requested(&self) -> bool {
        self.shared.exit_requested.swap(false, Ordering::SeqCst)
    }
}

impl Drop for TrayIcon {
    fn drop(&mut self) {
        let msg = self.shared.msg_hwnd.swap(0, Ordering::AcqRel);
        if msg != 0 {
            unsafe {
                let _ = PostMessageW(Some(HWND(msg as *mut _)), WM_QUIT, WPARAM(0), LPARAM(0));
            }
        }
    }
}
