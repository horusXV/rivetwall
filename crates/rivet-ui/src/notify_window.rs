//! Standalone compact, draggable Rivetwall network notification window with IPCheck.
use super::*;
use gpui::{
    Bounds, Context, FontWeight, Point, RenderImage, TitlebarOptions, WeakEntity, Window,
    WindowBounds, WindowControlArea, WindowHandle, WindowKind, WindowOptions, div, img, prelude::*,
    px, rgb, size,
};
use gpui_kit_assets::IconName as I;
use rivet_events::AggregatedEvent;
use rivet_policy::zone::NetworkZone;
use rivet_windows::ipcheck::IpInfo;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use theme::{dot, icon};

const POPUP_W: f32 = 492.0;
const POPUP_H: f32 = 304.0;

#[derive(Clone)]
struct QueuedAlert {
    key: String,
    app_display: String,
    /// Initial snapshot for this app — kept frozen so IP/Host/Port never jump while reading.
    event: AggregatedEvent,
    attempts: u64,
    endpoints: Vec<SocketAddr>,
}

pub(super) struct NotifyPopup {
    desktop: WeakEntity<Desktop>,
    queue: Vec<QueuedAlert>,
    active_key: Option<String>,
    last_dark: bool,
    last_accent: u32,
    last_en: bool,
    timer_menu_open: bool,
    endpoints_open: bool,
    copied_until: Option<std::time::Instant>,
    icons: HashMap<String, Option<Arc<RenderImage>>>,
    signers: HashMap<String, Option<String>>,
    sizes: HashMap<String, Option<u64>>,
    parents: HashMap<String, Option<rivet_windows::ParentProcess>>,
    hosts: HashMap<IpAddr, Option<String>>,
    ip_info: HashMap<IpAddr, Option<IpInfo>>,
    pending_apps: HashSet<String>,
    pending_hosts: HashSet<IpAddr>,
    pending_ipcheck: HashSet<IpAddr>,
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!(
            "{:.1} {}",
            bytes as f64 / (1024.0 * 1024.0),
            i18n::t("МБ", "MB")
        )
    } else if bytes >= 1024 {
        format!("{} {}", bytes / 1024, i18n::t("КБ", "KB"))
    } else {
        format!("{bytes} {}", i18n::t("Б", "B"))
    }
}

pub(super) fn well_known_port(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        80 => "http",
        110 => "pop3",
        123 => "ntp",
        135 => "epmap",
        137..=139 => "netbios",
        143 => "imap",
        443 => "https",
        445 => "smb",
        465 => "smtps",
        587 => "submission",
        853 => "dot",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1900 => "ssdp",
        3306 => "mysql",
        3389 => "rdp",
        3702 => "ws-discovery",
        5353 => "mdns",
        5355 => "llmnr",
        5432 => "postgres",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        _ => return None,
    })
}

pub(super) fn format_addr_with_service(addr: std::net::SocketAddr) -> String {
    match well_known_port(addr.port()) {
        Some(svc) => format!("{addr} ({svc})"),
        None => addr.to_string(),
    }
}

fn proto_label(proto: u8) -> String {
    match proto {
        6 => "TCP".into(),
        17 => "UDP".into(),
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        58 => "ICMPv6".into(),
        0 => "IP".into(),
        n => format!("IP/{n}"),
    }
}

fn chip(label: impl Into<gpui::SharedString>, fg: u32, bg: u32, border: u32) -> gpui::Div {
    div()
        .px_1p5()
        .h(px(19.))
        .rounded_md()
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(border))
        .flex()
        .items_center()
        .flex_shrink_0()
        .text_size(px(10.5))
        .font_weight(FontWeight::MEDIUM)
        .text_color(rgb(fg))
        .child(label.into())
}

fn direction_badge(d: Direction, p: theme::Palette) -> gpui::Div {
    let (label, fg, bg, border) = match d {
        Direction::Out => (
            i18n::t("↑ Исход.", "↑ Outbound"),
            p.accent,
            p.accent_soft,
            p.accent_border,
        ),
        Direction::In => (
            i18n::t("↓ Вход.", "↓ Inbound"),
            p.amber,
            p.amber_soft,
            p.amber_border,
        ),
        Direction::Both => (
            i18n::t("↕ Оба", "↕ Both"),
            p.text_secondary,
            p.surface,
            p.border,
        ),
    };
    chip(label, fg, bg, border)
}

fn zone_badge(zone: NetworkZone, short: bool, p: theme::Palette) -> gpui::Div {
    let (fg, bg, border) = match zone {
        NetworkZone::Wan => (p.red, p.red_soft, p.red_border),
        NetworkZone::Lan | NetworkZone::LinkLocal => (p.accent, p.accent_soft, p.accent_border),
        NetworkZone::Cgnat => (p.amber, p.amber_soft, p.amber_border),
        NetworkZone::Loopback => (p.green, p.green_soft, p.green_border),
    };
    let text = if short && zone == NetworkZone::Wan {
        "WAN"
    } else {
        log_view::zone_label(zone)
    };
    chip(text, fg, bg, border)
}

fn trust_pill(label: impl Into<gpui::SharedString>, fg: u32, bg: u32, border: u32) -> gpui::Div {
    div()
        .px_2()
        .h(px(19.))
        .rounded_full()
        .bg(rgb(bg))
        .border_1()
        .border_color(rgb(border))
        .flex()
        .items_center()
        .gap_1()
        .max_w(px(178.))
        .child(dot(fg))
        .child(
            div()
                .truncate()
                .text_size(px(10.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(fg))
                .child(label.into()),
        )
}

impl NotifyPopup {
    pub(super) fn open(
        desktop: Entity<Desktop>,
        cx: &mut App,
    ) -> gpui::Task<gpui::Result<WindowHandle<Self>>> {
        let popup_size = size(px(POPUP_W), px(POPUP_H));
        let bounds = if let Some(display) = cx.primary_display() {
            let db = display.bounds();
            let x = (db.origin.x + db.size.width - popup_size.width - px(14.)).max(db.origin.x);
            let y = (db.origin.y + db.size.height - popup_size.height - px(56.)).max(db.origin.y);
            Bounds::new(Point::new(x, y), popup_size)
        } else {
            Bounds::centered(None, popup_size, cx)
        };

        let weak_desktop = desktop.downgrade();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(popup_size),
                titlebar: Some(TitlebarOptions {
                    appears_transparent: true,
                    ..Default::default()
                }),
                focus: false,
                show: true,
                kind: WindowKind::Normal,
                is_movable: true,
                is_resizable: false,
                is_minimizable: false,
                ..Default::default()
            },
            move |window, cx| {
                window.set_window_title(i18n::t(
                    "Уведомление сети — Rivetwall",
                    "Network Alert — Rivetwall",
                ));
                if let Ok(handle) = raw_window_handle::HasWindowHandle::window_handle(window)
                    && let raw_window_handle::RawWindowHandle::Win32(win32) = handle.as_raw()
                {
                    rivet_windows::desktop::set_window_topmost(win32.hwnd);
                }
                let close_desktop = weak_desktop.clone();
                window.on_window_should_close(cx, move |_, cx| {
                    let _ = close_desktop.update(cx, |d, cx| {
                        d.notify_window = None;
                        d.dismiss_all_alerts(cx);
                    });
                    true
                });
                cx.new(|cx| {
                    let (initial_alerts, initial_palette) = {
                        let d = desktop.read(cx);
                        (d.alerts.clone(), d.palette())
                    };
                    cx.observe_window_activation(window, |this: &mut Self, w, cx| {
                        if !w.is_window_active() && (this.timer_menu_open || this.endpoints_open) {
                            this.timer_menu_open = false;
                            this.endpoints_open = false;
                            cx.notify();
                        }
                    })
                    .detach();
                    let mut popup = Self {
                        desktop: weak_desktop,
                        queue: Vec::new(),
                        active_key: None,
                        last_dark: initial_palette.dark,
                        last_accent: initial_palette.accent,
                        last_en: i18n::is_en(),
                        timer_menu_open: false,
                        endpoints_open: false,
                        copied_until: None,
                        icons: HashMap::new(),
                        signers: HashMap::new(),
                        sizes: HashMap::new(),
                        parents: HashMap::new(),
                        hosts: HashMap::new(),
                        ip_info: HashMap::new(),
                        pending_apps: HashSet::new(),
                        pending_hosts: HashSet::new(),
                        pending_ipcheck: HashSet::new(),
                    };
                    popup.sync_queue(&initial_alerts);

                    cx.observe(&desktop, |this: &mut Self, desktop, cx| {
                        let (alerts, p, enabled) = {
                            let d = desktop.read(cx);
                            (
                                d.alerts.clone(),
                                d.palette(),
                                d.settings.notifications_enabled,
                            )
                        };
                        let now_en = i18n::is_en();
                        let theme_changed = this.last_dark != p.dark
                            || this.last_accent != p.accent
                            || this.last_en != now_en;
                        this.last_dark = p.dark;
                        this.last_accent = p.accent;
                        this.last_en = now_en;
                        let queue_changed = this.sync_queue(&alerts);
                        if !enabled || alerts.is_empty() || queue_changed || theme_changed {
                            cx.notify();
                        }
                    })
                    .detach();

                    popup
                })
            },
        )
    }

    /// Synchronizes `self.queue` in stable FIFO order without reordering or replacing the pinned item.
    fn sync_queue(&mut self, alerts: &[AggregatedEvent]) -> bool {
        let mut grouped: HashMap<String, (String, AggregatedEvent, u64, Vec<SocketAddr>)> =
            HashMap::new();
        let mut first_order: Vec<String> = Vec::new();

        for ev in alerts {
            let key = log_view::alert_zone_key(ev.app.as_deref(), ev.remote.ip());
            let display = ev
                .app
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("")
                .to_owned();
            if let Some(entry) = grouped.get_mut(&key) {
                entry.2 = entry.2.saturating_add(ev.count.max(1));
                if !entry.3.contains(&ev.remote) {
                    entry.3.push(ev.remote);
                }
            } else {
                grouped.insert(
                    key.clone(),
                    (display, ev.clone(), ev.count.max(1), vec![ev.remote]),
                );
                first_order.push(key);
            }
        }

        let mut changed = false;
        let old_len = self.queue.len();
        self.queue.retain(|q| grouped.contains_key(&q.key));
        if self.queue.len() != old_len {
            changed = true;
        }

        for item in &mut self.queue {
            if let Some((_, event, attempts, eps)) = grouped.get(&item.key)
                && (item.attempts != *attempts
                    || item.endpoints != *eps
                    || item.event.protocol != event.protocol
                    || item.event.direction != event.direction)
            {
                item.event = event.clone();
                item.attempts = *attempts;
                item.endpoints = eps.clone();
                if self.active_key.as_deref() == Some(item.key.as_str()) {
                    changed = true;
                }
            }
        }

        let existing: HashSet<String> = self.queue.iter().map(|q| q.key.clone()).collect();
        for key in first_order {
            if !existing.contains(&key)
                && let Some((app_display, event, attempts, endpoints)) = grouped.remove(&key)
            {
                self.queue.push(QueuedAlert {
                    key,
                    app_display,
                    event,
                    attempts,
                    endpoints,
                });
                changed = true;
            }
        }

        let still_present = self
            .active_key
            .as_deref()
            .is_some_and(|k| self.queue.iter().any(|q| q.key == k));
        if !still_present {
            let next_key = self.queue.first().map(|q| q.key.clone());
            if next_key != self.active_key {
                self.active_key = next_key;
                self.timer_menu_open = false;
                self.endpoints_open = false;
                changed = true;
            }
        }

        changed
    }

    fn active_index(&self) -> Option<usize> {
        let key = self.active_key.as_deref()?;
        self.queue.iter().position(|q| q.key == key)
    }

    fn ensure_app_metadata(&mut self, path: &str, cx: &mut Context<Self>) {
        let key = path.to_lowercase();
        if (self.icons.contains_key(&key) && self.signers.contains_key(&key))
            || !self.pending_apps.insert(key.clone())
        {
            return;
        }
        let path_owned = path.to_owned();
        cx.spawn(async move |this, cx| {
            let (raw_icon, signer, file_size, parent) = cx
                .background_executor()
                .spawn(async move {
                    let p = std::path::Path::new(&path_owned);
                    let icon = rivet_windows::icons::extract_large(&path_owned);
                    let signer = rivet_windows::identity::signer_name(p);
                    let size = std::fs::metadata(p).ok().map(|m| m.len());
                    let parent = rivet_windows::parent_process_for_exe(&path_owned);
                    (icon, signer, size, parent)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.pending_apps.remove(&key);
                let render_img = raw_icon.and_then(|raw| {
                    let bitmap = image::RgbaImage::from_raw(32, 32, raw)?;
                    Some(Arc::new(RenderImage::new(vec![image::Frame::new(bitmap)])))
                });
                this.icons.insert(key.clone(), render_img);
                this.signers.insert(key.clone(), signer);
                this.sizes.insert(key.clone(), file_size);
                this.parents.insert(key, parent);
                cx.notify();
            });
        })
        .detach();
    }

    fn ensure_host_metadata(&mut self, ip: IpAddr, cx: &mut Context<Self>) {
        if self.hosts.contains_key(&ip) || !self.pending_hosts.insert(ip) {
            return;
        }
        cx.spawn(async move |this, cx| {
            let host = cx
                .background_executor()
                .spawn(async move { rivet_windows::desktop::reverse_dns(ip) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.pending_hosts.remove(&ip);
                this.hosts.insert(ip, host);
                cx.notify();
            });
        })
        .detach();
    }

    fn ensure_ipcheck(&mut self, ip: IpAddr, enabled: bool, cx: &mut Context<Self>) {
        if !enabled
            || NetworkZone::classify(ip) != NetworkZone::Wan
            || self.ip_info.contains_key(&ip)
            || !self.pending_ipcheck.insert(ip)
        {
            return;
        }
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { rivet_windows::ipcheck::lookup_detailed(ip) })
                .await;
            let info = match result {
                Ok(info) => Some(info),
                Err(err) => {
                    runtime::log_debug("IPCHECK", &format!("{ip}: {err}"));
                    None
                }
            };
            let _ = this.update(cx, |this, cx| {
                this.pending_ipcheck.remove(&ip);
                this.ip_info.insert(ip, info);
                cx.notify();
            });
        })
        .detach();
    }

    /// Left-aligned label + left-aligned primary value + right-aligned semantic badges.
    fn info_row(
        label: &'static str,
        value: impl IntoElement,
        trailing: impl IntoElement,
        divider: bool,
        p: theme::Palette,
    ) -> gpui::Div {
        div()
            .flex()
            .items_center()
            .gap_2()
            .h(px(24.))
            .when(divider, |d| {
                d.border_t_1().border_color(rgb(p.border_subtle))
            })
            .child(
                div()
                    .w(px(62.))
                    .flex_shrink_0()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(p.text_secondary))
                    .child(label),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .text_size(px(12.))
                    .text_color(rgb(p.text))
                    .child(value),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_1()
                    .child(trailing),
            )
    }
}

impl Render for NotifyPopup {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(desktop) = self.desktop.upgrade() else {
            window.defer(cx, |window, _| window.remove_window());
            return div().size_full();
        };

        let (p, enabled, ipcheck_enabled, alerts_empty) = {
            let d = desktop.read(cx);
            (
                d.palette(),
                d.settings.notifications_enabled,
                d.settings.ipcheck_enabled,
                d.alerts.is_empty(),
            )
        };

        if !enabled || alerts_empty || self.queue.is_empty() {
            window.defer(cx, |window, _| window.remove_window());
            return div().size_full().bg(rgb(p.surface));
        }

        let Some(idx) = self.active_index() else {
            window.defer(cx, |window, _| window.remove_window());
            return div().size_full().bg(rgb(p.surface));
        };

        let queued_apps = self.queue.len();
        let active = self.queue[idx].clone();
        let event = active.event;

        let exe_path = log_view::event_path(&event).map(str::to_owned);
        let allow_target = log_view::allow_target(&event).map(str::to_owned);
        let can_timer = exe_path.is_some();
        let can_rule = log_view::can_create_rule(&event);
        let has_allow_menu = allow_target.is_some() || can_timer || can_rule;

        if let Some(path) = exe_path.as_deref() {
            self.ensure_app_metadata(path, cx);
        }
        let remote_ip = event.remote.ip();
        self.ensure_host_metadata(remote_ip, cx);
        self.ensure_ipcheck(remote_ip, ipcheck_enabled, cx);

        let is_system_kernel = active.app_display.eq_ignore_ascii_case("System");
        let app_key = exe_path.as_deref().map(str::to_lowercase);
        let large_icon = app_key
            .as_deref()
            .and_then(|k| self.icons.get(k))
            .and_then(|v| v.clone());
        let file_size = app_key
            .as_deref()
            .and_then(|k| self.sizes.get(k))
            .and_then(|&v| v);
        let parent_proc = app_key
            .as_deref()
            .and_then(|k| self.parents.get(k))
            .and_then(|v| v.clone());

        let (title_text, origin_text) = if let Some(ref path) = exe_path {
            (basename(path).to_owned(), path.clone())
        } else if is_system_kernel {
            (
                "System".to_owned(),
                i18n::t(
                    "Ядро операционной системы Windows (PID 4)",
                    "Windows OS Kernel (PID 4)",
                )
                .to_owned(),
            )
        } else if !active.app_display.is_empty() {
            (
                active.app_display.clone(),
                i18n::t(
                    "Служба Windows или пакет UWP",
                    "Windows service or UWP package",
                )
                .to_owned(),
            )
        } else {
            (
                i18n::t("Пакет без процесса", "Processless packet").to_owned(),
                i18n::t(
                    "Сокет уже закрыт или отброшен на уровне ядра",
                    "Socket already closed or dropped at kernel level",
                )
                .to_owned(),
            )
        };

        let trust_badge: Option<gpui::AnyElement> = if is_system_kernel {
            Some(
                trust_pill(
                    i18n::t("Ядро Windows", "Windows Kernel"),
                    p.accent,
                    p.accent_soft,
                    p.accent_border,
                )
                .into_any_element(),
            )
        } else if let Some(k) = app_key.as_deref() {
            match self.signers.get(k) {
                None => Some(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(p.text_muted))
                        .child(i18n::t("Проверка…", "Checking…"))
                        .into_any_element(),
                ),
                Some(Some(name)) => Some(
                    trust_pill(name.clone(), p.green, p.green_soft, p.green_border)
                        .into_any_element(),
                ),
                Some(None) => Some(
                    trust_pill(
                        i18n::t("Не подписано", "Unsigned"),
                        p.amber,
                        p.amber_soft,
                        p.amber_border,
                    )
                    .into_any_element(),
                ),
            }
        } else {
            None
        };

        let (host_text, host_color) = match self.hosts.get(&remote_ip) {
            None => (
                i18n::t("Поиск DNS…", "Resolving DNS…").to_owned(),
                p.text_muted,
            ),
            Some(Some(host)) => (host.clone(), p.text),
            Some(None) => (
                i18n::t("нет PTR-записи", "no PTR record").to_owned(),
                p.text_muted,
            ),
        };

        let copied_now = self
            .copied_until
            .is_some_and(|t| t > std::time::Instant::now());
        let port = event.remote.port();
        let endpoint_str = if copied_now {
            i18n::t("Скопировано в буфер", "Copied to clipboard").to_owned()
        } else if port > 0 {
            match well_known_port(port) {
                Some(svc) => format!("{remote_ip}:{port} ({svc})"),
                None => format!("{remote_ip}:{port}"),
            }
        } else {
            remote_ip.to_string()
        };
        let address_copy = if port > 0 {
            format!("{remote_ip}:{port}")
        } else {
            remote_ip.to_string()
        };

        let zone = NetworkZone::classify(remote_ip);
        let ip_ver = if remote_ip.is_ipv4() { "IPv4" } else { "IPv6" };
        let more_eps = active.endpoints.len().saturating_sub(1);
        let date_text = rivet_windows::desktop::format_local_datetime(event.last_seen_ms);

        // IPCheck row content: for WAN shows Country + Hosting/ASN; for local zones shows zone description.
        let (ipcheck_value, ipcheck_trailing): (gpui::AnyElement, gpui::AnyElement) =
            if zone == NetworkZone::Wan {
                let val = if !ipcheck_enabled {
                    div()
                        .truncate()
                        .text_size(px(11.5))
                        .text_color(rgb(p.text_muted))
                        .child(i18n::t(
                            "IPCheck отключён в настройках",
                            "IPCheck is disabled in Settings",
                        ))
                        .into_any_element()
                } else {
                    match self.ip_info.get(&remote_ip) {
                        None => div()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(rgb(p.text_muted))
                            .child(i18n::t(
                                "Определение страны и хостинга…",
                                "Resolving country and hosting…",
                            ))
                            .into_any_element(),
                        Some(Some(info)) => div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .min_w_0()
                            .when_some(flags::flag_element(&info.country_code, p), |d, flag| {
                                d.child(flag)
                            })
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child(if i18n::is_en() {
                                        if info.country.is_empty() {
                                            info.country_code.clone()
                                        } else {
                                            info.country.clone()
                                        }
                                    } else {
                                        info.country_ru().to_owned()
                                    }),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_secondary))
                                    .child(format!("· {}", info.hosting_label())),
                            )
                            .into_any_element(),
                        Some(None) => div()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(rgb(p.text_muted))
                            .child(i18n::t(
                                "Страна и хостинг не определены",
                                "Country and hosting unavailable",
                            ))
                            .into_any_element(),
                    }
                };
                (val, zone_badge(zone, true, p).into_any_element())
            } else {
                let desc = match zone {
                    NetworkZone::Loopback => {
                        i18n::t("Локальный интерфейс этого ПК", "Local loopback interface")
                    }
                    NetworkZone::Lan => i18n::t("Частная локальная сеть", "Private local network"),
                    NetworkZone::LinkLocal => {
                        i18n::t("Локальный канал (Link-Local)", "Link-Local interface")
                    }
                    NetworkZone::Cgnat => i18n::t(
                        "Туннель / Mesh-VPN (100.64/10)",
                        "Tunnel / Mesh-VPN (100.64/10)",
                    ),
                    NetworkZone::Wan => "",
                };
                (
                    div()
                        .truncate()
                        .text_size(px(11.5))
                        .text_color(rgb(p.text_secondary))
                        .child(desc)
                        .into_any_element(),
                    zone_badge(zone, false, p).into_any_element(),
                )
            };

        let app_icon_el = div()
            .size(px(36.))
            .rounded_lg()
            .bg(rgb(p.surface_alt))
            .border_1()
            .border_color(rgb(p.border))
            .flex()
            .items_center()
            .justify_center()
            .flex_shrink_0()
            .child(if let Some(image) = large_icon {
                img(image).size(px(24.)).into_any_element()
            } else if is_system_kernel {
                icon(I::Shield, p.accent).into_any_element()
            } else {
                icon(I::AppWindow, p.text_secondary).into_any_element()
            });

        let title_el = {
            let reveal_path = exe_path.clone();
            let copy_name = title_text.clone();
            div()
                .id("notify-app-link")
                .truncate()
                .cursor_pointer()
                .text_size(px(14.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(p.text))
                .hover(move |s| s.text_color(rgb(p.accent)).underline())
                .child(title_text)
                .on_click(move |_, _, cx| {
                    if let Some(ref path) = reveal_path {
                        let p = std::path::Path::new(path);
                        if p.is_file() {
                            cx.reveal_path(p);
                            return;
                        }
                    }
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(copy_name.clone()));
                })
        };

        let path_el = {
            let reveal_path = exe_path.clone();
            div()
                .id("notify-path-link")
                .truncate()
                .font_family("Consolas")
                .text_size(px(11.))
                .text_color(rgb(p.text_secondary))
                .when(reveal_path.is_some(), |el| {
                    let rp = reveal_path.unwrap();
                    el.cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.accent)))
                        .on_click(move |_, _, cx| {
                            let p = std::path::Path::new(&rp);
                            if p.is_file() {
                                cx.reveal_path(p);
                            }
                        })
                })
                .child(origin_text)
        };

        let addr_value_el = div()
            .id("notify-addr-copy")
            .truncate()
            .cursor_pointer()
            .font_family("Consolas")
            .text_size(px(12.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(rgb(if copied_now { p.green } else { p.text }))
            .hover(move |s| s.text_color(rgb(p.accent)))
            .child(endpoint_str)
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.write_to_clipboard(gpui::ClipboardItem::new_string(address_copy.clone()));
                this.copied_until =
                    Some(std::time::Instant::now() + std::time::Duration::from_millis(1200));
                cx.notify();
                cx.spawn(async move |this, cx| {
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(1250))
                        .await;
                    let _ = this.update(cx, |this, cx| {
                        this.copied_until = None;
                        cx.notify();
                    });
                })
                .detach();
            }));

        let deny_event = event.clone();
        let weak_desktop = self.desktop.clone();
        let timer_open = self.timer_menu_open;
        let endpoints_open = self.endpoints_open;

        // Clickable scrollable popover listing all endpoints this app tried to reach
        let endpoints_popover = (self.endpoints_open && more_eps > 0).then(|| {
            let eps = active.endpoints.clone();
            let total_eps = eps.len();
            let mut list_el = div()
                .id("notify-eps-scroll")
                .max_h(px(148.))
                .overflow_y_scroll()
                .flex()
                .flex_col();
            for (i, ep) in eps.into_iter().enumerate() {
                let s = ep.to_string();
                let s_copy = s.clone();
                let z = NetworkZone::classify(ep.ip());
                list_el = list_el.child(
                    div()
                        .id(("notify-ep-item", i))
                        .px_2p5()
                        .py_1()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .flex_shrink_0()
                        .cursor_pointer()
                        .hover(move |st| st.bg(rgb(p.hover)))
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .font_family("Consolas")
                                .text_size(px(11.))
                                .text_color(rgb(p.text))
                                .child(s),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(10.))
                                .text_color(rgb(p.text_muted))
                                .child(if z == NetworkZone::Wan { "WAN" } else { "LAN" }),
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(s_copy.clone()));
                            this.endpoints_open = false;
                            this.copied_until = Some(
                                std::time::Instant::now() + std::time::Duration::from_millis(1200),
                            );
                            cx.notify();
                        })),
                );
            }
            div()
                .absolute()
                .bottom(px(52.))
                .occlude()
                .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                    this.endpoints_open = false;
                    cx.notify()
                }))
                .right(px(14.))
                .w(px(268.))
                .rounded_lg()
                .shadow_md()
                .border_1()
                .border_color(rgb(p.border_strong))
                .bg(rgb(p.surface))
                .py_1()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px_2p5()
                        .py_1()
                        .flex_shrink_0()
                        .text_size(px(10.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(p.text_secondary))
                        .border_b_1()
                        .border_color(rgb(p.border_subtle))
                        .child(if i18n::is_en() {
                            format!("Blocked addresses ({total_eps}) · click to copy")
                        } else {
                            format!("Заблокированные адреса ({total_eps}) · клик — копировать")
                        }),
                )
                .child(list_el)
        });

        let timer_popover = (self.timer_menu_open && has_allow_menu).then(|| {
            let path = exe_path.clone();
            let full_target = allow_target.clone();
            let ev_port = event.clone();
            let ev_addr = event.clone();
            let port_label = if i18n::is_en() {
                format!("Only *:{port} ({})", proto_label(event.protocol))
            } else {
                format!("Только *:{port} ({})", proto_label(event.protocol))
            };
            let addr_label = if i18n::is_en() {
                format!("Only {}", event.remote)
            } else {
                format!("Только {}", event.remote)
            };
            let mut menu = div()
                .absolute()
                .bottom(px(48.))
                .occlude()
                .on_mouse_down_out(cx.listener(|this, _, _, cx| {
                    this.timer_menu_open = false;
                    cx.notify()
                }))
                .right(px(14.))
                .w(px(if event.remote.is_ipv6() { 340. } else { 236. }))
                .rounded_lg()
                .shadow_md()
                .border_1()
                .border_color(rgb(p.border_strong))
                .bg(rgb(p.surface))
                .py_1()
                .flex()
                .flex_col();

            if let Some(target_all) = full_target {
                let d_all = weak_desktop.clone();
                menu = menu
                    .child(
                        div()
                            .id("notify-allow-everywhere")
                            .px_2p5()
                            .py_1()
                            .flex()
                            .items_center()
                            .gap_2()
                            .cursor_pointer()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(p.text))
                            .hover(move |s| s.bg(rgb(p.hover)))
                            .child(icon(I::Check, p.green))
                            .child(i18n::t(
                                "Разрешить везде (все сети)",
                                "Allow everywhere (all networks)",
                            ))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.timer_menu_open = false;
                                let _ = d_all.update(cx, |d, cx| {
                                    d.allow_app_from_alert(&target_all, cx);
                                });
                                cx.notify();
                            })),
                    )
                    .when(can_rule || can_timer, |m| {
                        m.child(div().h(px(1.)).my_1().bg(rgb(p.border_subtle)))
                    });
            }

            if can_rule {
                let d_port = weak_desktop.clone();
                let d_addr = weak_desktop.clone();
                menu = menu
                    .child(
                        div()
                            .id("notify-allow-port")
                            .px_2p5()
                            .py_1()
                            .flex()
                            .items_center()
                            .gap_2()
                            .cursor_pointer()
                            .text_size(px(11.5))
                            .text_color(rgb(p.text))
                            .hover(move |s| s.bg(rgb(p.hover)))
                            .child(icon(I::Network, p.accent))
                            .child(div().truncate().child(port_label))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.timer_menu_open = false;
                                let _ = d_port.update(cx, |d, cx| {
                                    d.allow_scoped_rule_from_alert(&ev_port, true, cx);
                                });
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("notify-allow-endpoint")
                            .px_2p5()
                            .py_1()
                            .flex()
                            .items_center()
                            .gap_2()
                            .cursor_pointer()
                            .text_size(px(11.5))
                            .text_color(rgb(p.text))
                            .hover(move |s| s.bg(rgb(p.hover)))
                            .child(icon(I::Globe, p.accent))
                            .child(div().truncate().child(addr_label))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.timer_menu_open = false;
                                let _ = d_addr.update(cx, |d, cx| {
                                    d.allow_scoped_rule_from_alert(&ev_addr, false, cx);
                                });
                                cx.notify();
                            })),
                    );
                if can_timer {
                    menu = menu.child(div().h(px(1.)).my_1().bg(rgb(p.border_subtle)));
                }
            }

            if can_timer {
                let items: [(&'static str, u64); 4] = [
                    (i18n::t("Временно: 5 минут", "Temporary: 5 minutes"), 5),
                    (i18n::t("Временно: 15 минут", "Temporary: 15 minutes"), 15),
                    (i18n::t("Временно: 30 минут", "Temporary: 30 minutes"), 30),
                    (i18n::t("Временно: до выхода", "Temporary: until exit"), 0),
                ];
                for (i, (label, mins)) in items.into_iter().enumerate() {
                    let p_item = path.clone();
                    let d_weak = weak_desktop.clone();
                    menu = menu.child(
                        div()
                            .id(("notify-timer-opt", i))
                            .px_2p5()
                            .py_1()
                            .flex()
                            .items_center()
                            .gap_2()
                            .cursor_pointer()
                            .text_size(px(11.5))
                            .text_color(rgb(p.text))
                            .hover(move |s| s.bg(rgb(p.hover)))
                            .child(icon(I::FileClock, p.text_secondary))
                            .child(label)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.timer_menu_open = false;
                                if let Some(ref target) = p_item {
                                    let _ = d_weak.update(cx, |d, cx| {
                                        d.allow_app_timer_from_alert(target, mins, cx);
                                    });
                                }
                                cx.notify();
                            })),
                    );
                }
            }
            menu
        });

        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(p.border_strong))
            .text_color(rgb(p.text))
            .font_family("Segoe UI")
            // 1. Compact Draggable Top Bar (30px)
            .child(
                div()
                    .h(px(30.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_between()
                    .bg(rgb(p.surface))
                    .border_b_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex_1()
                            .h_full()
                            .px_3p5()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .window_control_area(WindowControlArea::Drag)
                            .child(dot(p.red))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child(i18n::t("Блокировка сети", "Network Blocked")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child("· Rivetwall"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .h_full()
                            .when(queued_apps > 1, |v| {
                                v.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_0p5()
                                        .mr_1p5()
                                        .child(
                                            div()
                                                .id("notify-prev-btn")
                                                .h(px(20.))
                                                .w(px(20.))
                                                .rounded_md()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .cursor_pointer()
                                                .text_size(px(12.5))
                                                .text_color(rgb(p.text_secondary))
                                                .hover(move |s| {
                                                    s.bg(rgb(p.hover)).text_color(rgb(p.text))
                                                })
                                                .child("‹")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.timer_menu_open = false;
                                                    this.endpoints_open = false;
                                                    if let Some(cur) = this.active_index() {
                                                        let prev = if cur == 0 {
                                                            this.queue.len() - 1
                                                        } else {
                                                            cur - 1
                                                        };
                                                        this.active_key =
                                                            Some(this.queue[prev].key.clone());
                                                    }
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            div()
                                                .px_1p5()
                                                .h(px(18.))
                                                .rounded_full()
                                                .bg(rgb(p.surface_alt))
                                                .border_1()
                                                .border_color(rgb(p.border))
                                                .flex()
                                                .items_center()
                                                .font_family("Consolas")
                                                .text_size(px(10.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child(format!("{} / {queued_apps}", idx + 1)),
                                        )
                                        .child(
                                            div()
                                                .id("notify-next-btn")
                                                .h(px(20.))
                                                .w(px(20.))
                                                .rounded_md()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .cursor_pointer()
                                                .text_size(px(12.5))
                                                .text_color(rgb(p.text_secondary))
                                                .hover(move |s| {
                                                    s.bg(rgb(p.hover)).text_color(rgb(p.text))
                                                })
                                                .child("›")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.timer_menu_open = false;
                                                    this.endpoints_open = false;
                                                    if let Some(cur) = this.active_index() {
                                                        let next = (cur + 1) % this.queue.len();
                                                        this.active_key =
                                                            Some(this.queue[next].key.clone());
                                                    }
                                                    cx.notify();
                                                })),
                                        ),
                                )
                            })
                            .child(
                                div()
                                    .id("notify-win-close")
                                    .w(px(34.))
                                    .h_full()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(0xdc2626)).text_color(rgb(0xffffff)))
                                    .child(icon(I::X, p.text_secondary))
                                    .on_click(cx.listener({
                                        let d_weak = weak_desktop.clone();
                                        move |this, _, w, cx| {
                                            this.timer_menu_open = false;
                                            this.endpoints_open = false;
                                            let _ = d_weak.update(cx, |d, cx| {
                                                d.notify_window = None;
                                                d.dismiss_all_alerts(cx);
                                            });
                                            w.remove_window();
                                        }
                                    })),
                            ),
                    ),
            )
            // 2. Compact App Identity Block (draggable)
            .child(
                div()
                    .px_3p5()
                    .py_2()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .window_control_area(WindowControlArea::Drag)
                    .child(app_icon_el)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .min_w_0()
                                    .child(title_el)
                                    .when_some(trust_badge, |v, badge| v.child(badge))
                                    .when_some(file_size, |v, sz| {
                                        v.child(
                                            div()
                                                .flex_shrink_0()
                                                .font_family("Consolas")
                                                .text_size(px(10.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child(format_bytes(sz)),
                                        )
                                    })
                                    .when_some(parent_proc, |v, par| {
                                        v.child(
                                            div()
                                                .truncate()
                                                .text_size(px(10.5))
                                                .text_color(rgb(p.text_muted))
                                                .child(format!("↳ {}", par.parent_name)),
                                        )
                                    }),
                            )
                            .child(path_el),
                    ),
            )
            // 3. Left-Aligned, High-Readability 5-Row Telemetry Card
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .mx_3p5()
                    .mb_2()
                    .px_3()
                    .py_1p5()
                    .rounded_lg()
                    .bg(rgb(p.surface_alt))
                    .border_1()
                    .border_color(rgb(p.border))
                    .flex()
                    .flex_col()
                    .justify_between()
                    .child(Self::info_row(
                        i18n::t("Куда", "Remote"),
                        addr_value_el,
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(chip(
                                proto_label(event.protocol),
                                p.text_secondary,
                                p.surface,
                                p.border,
                            ))
                            .child(direction_badge(event.direction, p)),
                        false,
                        p,
                    ))
                    .child(Self::info_row(
                        i18n::t("Сеть", "Network"),
                        ipcheck_value,
                        ipcheck_trailing,
                        true,
                        p,
                    ))
                    .child(Self::info_row(
                        i18n::t("Хост", "Host"),
                        div()
                            .truncate()
                            .font_family("Consolas")
                            .text_size(px(11.5))
                            .text_color(rgb(host_color))
                            .child(host_text),
                        chip(ip_ver, p.text_secondary, p.surface, p.border),
                        true,
                        p,
                    ))
                    .child(Self::info_row(
                        i18n::t("Фильтр", "Filter"),
                        div()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(rgb(p.text))
                            .child(event.source_label.clone()),
                        div().when(event.filter_id != 0, |v| {
                            v.child(
                                div()
                                    .font_family("Consolas")
                                    .text_size(px(10.5))
                                    .text_color(rgb(p.text_muted))
                                    .child(format!("#{}", event.filter_id)),
                            )
                        }),
                        true,
                        p,
                    ))
                    .child(Self::info_row(
                        i18n::t("Время", "Time"),
                        div()
                            .font_family("Consolas")
                            .text_size(px(11.5))
                            .text_color(rgb(p.text_secondary))
                            .child(date_text),
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .when(more_eps > 0, |v| {
                                v.child(
                                    div()
                                        .id("notify-more-eps")
                                        .px_1p5()
                                        .h(px(19.))
                                        .rounded_md()
                                        .cursor_pointer()
                                        .bg(rgb(if self.endpoints_open {
                                            p.selected
                                        } else {
                                            p.surface
                                        }))
                                        .border_1()
                                        .border_color(rgb(p.border_strong))
                                        .hover(move |s| s.bg(rgb(p.hover)))
                                        .flex()
                                        .items_center()
                                        .font_family("Consolas")
                                        .text_size(px(10.5))
                                        .text_color(rgb(p.text))
                                        .child(if i18n::is_en() {
                                            format!("+{more_eps} addr ▾")
                                        } else {
                                            format!("+{more_eps} адр. ▾")
                                        })
                                        .on_mouse_down(
                                            gpui::MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.timer_menu_open = false;
                                                this.endpoints_open = !endpoints_open;
                                                cx.notify();
                                            }),
                                        ),
                                )
                            })
                            .when(active.attempts > 1, |v| {
                                v.child(chip(
                                    if i18n::is_en() {
                                        format!("Attempts: {}", active.attempts)
                                    } else {
                                        format!("Попыток: {}", active.attempts)
                                    },
                                    p.red,
                                    p.red_soft,
                                    p.red_border,
                                ))
                            }),
                        true,
                        p,
                    )),
            )
            // 4. Compact Footer Action Bar (46px)
            .child(
                div()
                    .h(px(46.))
                    .px_3p5()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .bg(rgb(p.surface))
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1()
                            .when(can_rule, |v| {
                                let ev = event.clone();
                                let owner = weak_desktop.clone();
                                v.child(
                                    div()
                                        .id("notify-new-rule")
                                        .size(px(28.))
                                        .justify_center()
                                        .border_1()
                                        .border_color(rgb(p.border))
                                        .rounded_md()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .cursor_pointer()
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.accent))
                                        .hover(move |s| s.bg(rgb(p.accent_soft)))
                                        .child(icon(I::ListPlus, p.accent))
                                        .on_click(cx.listener(move |_, _, _, cx| {
                                            let _ = owner.update(cx, |d, cx| {
                                                d.open_alert_editor(ev.clone(), cx)
                                            });
                                        })),
                                )
                            })
                            .when(queued_apps > 1, |v| {
                                v.child(
                                    div()
                                        .id("notify-clear-all-btn")
                                        .h(px(28.))
                                        .px_2()
                                        .rounded_md()
                                        .flex()
                                        .items_center()
                                        .cursor_pointer()
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.text_secondary))
                                        .hover(move |s| s.bg(rgb(p.hover)).text_color(rgb(p.text)))
                                        .child(i18n::t("Скрыть все", "Dismiss all"))
                                        .on_click(cx.listener({
                                            let d_weak = weak_desktop.clone();
                                            move |this, _, _, cx| {
                                                this.timer_menu_open = false;
                                                this.endpoints_open = false;
                                                let _ = d_weak.update(cx, |d, cx| {
                                                    d.dismiss_all_alerts(cx);
                                                });
                                            }
                                        })),
                                )
                            }),
                    )
                    // Right decision buttons: Block/Dismiss + Split Allow
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .id("notify-block-btn")
                                    .h(px(28.))
                                    .px_2p5()
                                    .rounded_md()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .cursor_pointer()
                                    .bg(rgb(p.surface_alt))
                                    .border_1()
                                    .border_color(rgb(p.border))
                                    .hover(move |s| {
                                        s.bg(rgb(p.red_soft))
                                            .border_color(rgb(p.red_border))
                                            .text_color(rgb(p.red))
                                    })
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child(icon(I::Ban, p.red))
                                    .child(if allow_target.is_some() {
                                        i18n::t("Запретить", "Block")
                                    } else {
                                        i18n::t("Скрыть на 10 мин", "Mute 10 min")
                                    })
                                    .on_click(cx.listener({
                                        let d_weak = weak_desktop.clone();
                                        move |this, _, _, cx| {
                                            this.timer_menu_open = false;
                                            this.endpoints_open = false;
                                            let _ = d_weak.update(cx, |d, cx| {
                                                d.decide_zone_from_alert(
                                                    &deny_event,
                                                    Action::Block,
                                                    cx,
                                                );
                                            });
                                        }
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .id("notify-allow-btn")
                                            .h(px(28.))
                                            .px_2p5()
                                            .when(has_allow_menu, |el| el.rounded_l_md())
                                            .when(!has_allow_menu, |el| el.rounded_md())
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .bg(rgb(p.accent))
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(rgb(p.accent_fg))
                                            .when(allow_target.is_some(), |el| {
                                                let d_weak = weak_desktop.clone();
                                                let ev_zone = event.clone();
                                                el.cursor_pointer()
                                                    .hover(move |s| s.bg(rgb(p.accent_hover)))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.timer_menu_open = false;
                                                        this.endpoints_open = false;
                                                        let _ = d_weak.update(cx, |d, cx| {
                                                            d.decide_zone_from_alert(
                                                                &ev_zone,
                                                                Action::Allow,
                                                                cx,
                                                            );
                                                        });
                                                    }))
                                            })
                                            .when(allow_target.is_none(), |el| el.opacity(0.4))
                                            .child(icon(I::Check, p.accent_fg))
                                            .child(match zone {
                                                NetworkZone::Loopback => i18n::t(
                                                    "Разрешить Localhost",
                                                    "Allow Localhost",
                                                ),
                                                NetworkZone::LinkLocal => i18n::t(
                                                    "Разрешить Link-Local",
                                                    "Allow Link-Local",
                                                ),
                                                NetworkZone::Lan => {
                                                    i18n::t("Разрешить LAN", "Allow LAN")
                                                }
                                                NetworkZone::Cgnat => {
                                                    i18n::t("Разрешить VPN", "Allow VPN")
                                                }
                                                NetworkZone::Wan => {
                                                    i18n::t("Разрешить Интернет", "Allow Internet")
                                                }
                                            }),
                                    )
                                    .when(has_allow_menu, |v| {
                                        v.child(
                                            div()
                                                .id("notify-timer-toggle")
                                                .h(px(28.))
                                                .w(px(24.))
                                                .rounded_r_md()
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .cursor_pointer()
                                                .bg(rgb(p.accent))
                                                .border_l_1()
                                                .border_color(rgb(p.accent_hover))
                                                .hover(move |s| s.bg(rgb(p.accent_hover)))
                                                .on_mouse_down(
                                                    gpui::MouseButton::Left,
                                                    cx.listener(move |this, _, _, cx| {
                                                        this.endpoints_open = false;
                                                        this.timer_menu_open = !timer_open;
                                                        cx.notify();
                                                    }),
                                                )
                                                .child(icon(I::ChevronDown, p.accent_fg)),
                                        )
                                    }),
                            ),
                    ),
            )
            .when_some(endpoints_popover, |v, pop| v.child(pop))
            .when_some(timer_popover, |v, menu| v.child(menu))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_well_known_ports_and_protocols() {
        assert_eq!(well_known_port(443), Some("https"));
        assert_eq!(well_known_port(53), Some("dns"));
        assert_eq!(well_known_port(51820), None);
        assert_eq!(proto_label(6), "TCP");
        assert_eq!(proto_label(17), "UDP");
        assert_eq!(format_bytes(512), "512 Б");
        assert_eq!(format_bytes(2048), "2 КБ");
        assert_eq!(format_bytes(1_572_864), "1.5 МБ");
    }
}
