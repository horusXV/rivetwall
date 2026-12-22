#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]
mod chrome;
mod editor;
mod flags;
mod i18n;
mod inventory;
mod log_view;
mod menus;
mod notify_window;
mod profiles;
mod runtime;
mod settings_view;
mod table;
mod theme;
mod updates;
mod versions;

use gpui::{
    App, Bounds, Context, Entity, Focusable, FontWeight, KeyBinding, Window, WindowBounds,
    WindowOptions, div, prelude::*, px, rgb, size, uniform_list,
};
use gpui_component::{
    Root, Sizable,
    input::{Input, InputState},
    menu::ContextMenuExt,
};
use gpui_kit_assets::IconName as I;
use rivet_core::Model;
use rivet_policy::{Action, Direction, Flow};
use rivet_storage::{Revision, Store};
use table::{AppFilter, RuleFilter, RuleSection};
use theme::{btn_ghost, btn_soft, count_pill, icon, seg_item, status_badge};

gpui::actions!(
    rivetwall,
    [
        Find,
        SaveVersion,
        ClosePanel,
        NewRule,
        OpenProfile,
        RefreshSystem,
        SelectNext,
        SelectPrev,
        SelectAll,
    ]
);

const TARGETS: [&str; 4] = [
    "192.168.1.10:443",
    "192.168.1.10:80",
    "192.168.50.18:443",
    "203.0.113.15:443",
];

const PRESETS: [(&str, &str); 4] = [
    ("HTTPS :443", "203.0.113.15:443"),
    ("HTTP :80", "203.0.113.15:80"),
    ("DNS :53", "1.1.1.1:53"),
    ("LAN :443", "192.168.1.10:443"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Apps,
    Rules,
    Log,
    Packets,
    Test,
    History,
    Windows,
    Connections,
    Settings,
}

#[derive(Clone, Copy)]
enum Row {
    Group(bool, usize),
    Entry(usize),
}

#[derive(Clone, Copy, PartialEq)]
enum DashDrag {
    Horizontal { start_x: f32, start_split: f32 },
    Vertical { start_y: f32, start_h: f32 },
}

#[derive(Default)]
struct ListScroll {
    apps: gpui::UniformListScrollHandle,
    rules: gpui::UniformListScrollHandle,
    system: [gpui::UniformListScrollHandle; 3],
    tcp: gpui::UniformListScrollHandle,
    interfaces: gpui::UniformListScrollHandle,
    plan: gpui::UniformListScrollHandle,
    log: gpui::UniformListScrollHandle,
    packets: gpui::UniformListScrollHandle,
    picker: gpui::UniformListScrollHandle,
}

fn list_area(p: theme::Palette) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .bg(rgb(p.surface))
}

fn scroll_list(list: gpui::UniformList, handle: &gpui::UniformListScrollHandle) -> gpui::Div {
    div()
        .relative()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .overflow_hidden()
        .child(list.track_scroll(handle).flex_1().min_h_0().w_full())
        .child(
            gpui_component::scroll::Scrollbar::vertical(handle)
                .mode(gpui_component::scroll::ScrollbarMode::Always)
                .viewport_from_layout(),
        )
}

struct Desktop {
    scroll: ListScroll,
    model: Model,
    settings: rivet_core::AppSettings,
    system: inventory::System,
    instance: rivet_windows::desktop::Instance,
    main_hwnd: std::num::NonZeroIsize,
    tray: Option<rivet_windows::tray::TrayIcon>,
    updater: updates::State,
    autostart: bool,
    failed_save: Option<rivet_core::Document>,
    exit_confirmed: bool,
    filtering: bool,
    personalization: rivet_windows::desktop::Personalization,
    source: Option<std::path::PathBuf>,
    inspector_open: bool,
    test_app: Option<String>,
    preview: Option<(i64, rivet_core::Document)>,
    status_known: bool,
    applied: Option<rivet_policy::Policy>,
    persistent: bool,
    timers: std::collections::BTreeMap<String, runtime::Grant>,
    newest: bool,
    missing: std::collections::HashSet<String>,
    event_sub: Option<rivet_windows::wfp_events::NetEventSubscription>,
    event_agg: rivet_events::EventAggregator,
    log_selection: Option<rivet_events::AggregatedEvent>,
    log_cleared_ms: u64,
    log_entries: Vec<rivet_events::AggregatedEvent>,
    log_paused: bool,
    log_filter: log_view::LogFilter,
    log_sort: log_view::LogSort,
    log_sort_desc: bool,
    packet_entries: Vec<rivet_events::RawNetEvent>,
    packet_selection: Option<rivet_events::RawNetEvent>,
    packet_paused: bool,
    packet_filter: log_view::PacketFilter,
    packet_sort: log_view::PacketSort,
    packet_sort_desc: bool,
    conn_filter: inventory::ConnFilter,
    conn_sort: inventory::ConnSort,
    conn_sort_desc: bool,
    conn_selection: Option<usize>,
    conn_last_refresh: std::time::Instant,
    conn_prev_bytes: std::collections::HashMap<
        (u32, std::net::SocketAddr, Option<std::net::SocketAddr>),
        (u64, u64),
    >,
    conn_prev_at: Option<std::time::Instant>,
    conn_rates: std::collections::HashMap<
        (u32, std::net::SocketAddr, Option<std::net::SocketAddr>),
        (u64, u64),
    >,
    traffic_history: std::collections::VecDeque<(u64, u64)>,
    dash_height: f32,
    dash_split: f32,
    dash_drag: Option<DashDrag>,
    last_win_net_cat: Option<rivet_windows::blocklists::WindowsNetCategory>,
    last_net_cat_check: std::time::Instant,
    last_domain_refresh: std::time::Instant,
    bl_name: Entity<InputState>,
    bl_url: Entity<InputState>,
    bl_busy: bool,
    log_ip_info:
        std::collections::HashMap<std::net::IpAddr, Option<rivet_windows::ipcheck::IpInfo>>,
    log_ip_pending: std::collections::HashSet<std::net::IpAddr>,
    app_identities: std::collections::HashMap<
        String,
        (
            rivet_windows::identity::FileIdentity,
            Option<String>,
            Option<rivet_windows::ParentProcess>,
        ),
    >,
    app_identity_pending: std::collections::HashSet<String>,
    confirm_clear: bool,
    alerts: Vec<rivet_events::AggregatedEvent>,
    muted_alerts: std::collections::HashMap<String, std::time::Instant>,
    notify_window: Option<gpui::WindowHandle<notify_window::NotifyPopup>>,
    notify_opening: bool,
    editor: Option<Entity<editor::Editor>>,
    alert_editors: Vec<gpui::WeakEntity<editor::Editor>>,
    opening: bool,
    file_input: Option<Entity<InputState>>,
    store: Result<Store, String>,
    versions: Vec<Revision>,
    version_summaries: std::collections::HashMap<i64, String>,
    title: String,
    tab: Tab,
    current: usize,
    selected_apps: std::collections::BTreeSet<usize>,
    selected_rules: std::collections::BTreeSet<usize>,
    selected_sys: std::collections::BTreeSet<usize>,
    selection_anchor: Option<usize>,
    drag_selecting: bool,
    inspect_flow: Option<(String, std::net::SocketAddr)>,
    selected_rule: Option<usize>,
    app_filter: AppFilter,
    rule_filter: RuleFilter,
    rule_section: RuleSection,
    reverse: bool,
    folded: [bool; 2],
    query: Entity<InputState>,
    settings_query: Entity<InputState>,
    settings_section: settings_view::SettingsSection,
    settings_scroll: gpui::ScrollHandle,
    target: Entity<InputState>,
    notice: String,
    notice_seen: String,
    notice_at: Option<std::time::Instant>,
    udp: bool,
    inbound: bool,
}

fn cell(width: f32, text: impl Into<gpui::SharedString>) -> gpui::Div {
    div()
        .w(px(width))
        .flex_shrink_0()
        .truncate()
        .child(text.into())
}

fn basename(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

impl Desktop {
    fn sync_notify_window(&mut self, cx: &mut Context<Self>) {
        let should_show = self.settings.notifications_enabled
            && !self.alerts.is_empty()
            && !(self.settings.fullscreen_silent && rivet_windows::sid::is_fullscreen_active());

        let open_popups: Vec<gpui::WindowHandle<notify_window::NotifyPopup>> = cx
            .windows()
            .into_iter()
            .filter_map(|w| w.downcast::<notify_window::NotifyPopup>())
            .collect();

        if should_show {
            if let Some(&first) = open_popups.first() {
                self.notify_window = Some(first);
                for extra in open_popups.into_iter().skip(1) {
                    let _ = extra.update(cx, |_, w, _| w.remove_window());
                }
            } else if !self.notify_opening {
                self.notify_opening = true;
                let task = notify_window::NotifyPopup::open(cx.entity(), cx);
                cx.spawn(async move |this, cx| {
                    let handle = task.await.ok();
                    let _ = this.update(cx, |d, cx| {
                        d.notify_opening = false;
                        d.notify_window = handle;
                        if !d.settings.notifications_enabled || d.alerts.is_empty() {
                            d.sync_notify_window(cx);
                        }
                    });
                })
                .detach();
            }
        } else {
            self.notify_window = None;
            for handle in open_popups {
                let _ = handle.update(cx, |_, w, _| w.remove_window());
            }
        }
    }

    fn switch(&mut self, tab: Tab) {
        if tab != Tab::Test {
            self.inspect_flow = None;
            self.test_app = None;
        }
        if tab != Tab::History {
            self.preview = None;
        } else {
            self.refresh_version_summaries();
        }

        self.tab = tab;
        self.confirm_clear = false;
        self.editor = None;
        self.folded = [false; 2];
        self.selected_apps.clear();
        self.selected_rules.clear();
        self.selected_sys.clear();
        self.selection_anchor = None;
        self.drag_selecting = false;
    }

    fn start_event_loop(&self, cx: &mut Context<Self>) {
        let session_start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |t| t.as_millis() as u64);
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_secs(2))
                    .await;
                let Ok(batch) = this.update(cx, |d, _| {
                    d.event_sub.as_ref().map(|sub| (sub.id(), sub.drain()))
                }) else {
                    break;
                };
                let Some((id, mut raw)) = batch else { continue };
                if !raw.is_empty() {
                    raw = cx
                        .background_executor()
                        .spawn(async move {
                            rivet_windows::wfp_events::enrich(&mut raw);
                            raw
                        })
                        .await;
                }
                if this
                    .update(cx, |this, cx| {
                        if this.event_sub.as_ref().map(|s| s.id()) == Some(id) {
                            let mut changed = false;
                            if this.settings.file_logging
                                && !raw.is_empty()
                                && let Err(e) = runtime::append_events_capped(
                                    &raw,
                                    this.settings.file_log_max_mb,
                                )
                            {
                                this.notice = e;
                                this.settings.file_logging = false;
                                this.persist_settings();
                                changed = true;
                            }
                            if !raw.is_empty() {
                                let icon_paths: Vec<String> =
                                    raw.iter().filter_map(|e| e.app.clone()).collect();
                                this.ensure_icons(&icon_paths, cx);
                            }
                            if this.settings.logging_enabled || this.settings.notifications_enabled
                            {
                                raw.retain(|e| e.timestamp_ms > this.log_cleared_ms);
                                if this.settings.logging_enabled
                                    && this.settings.packet_logging_enabled
                                    && !this.packet_paused
                                    && !raw.is_empty()
                                {
                                    let pkt_cap =
                                        this.settings.packet_max_entries.clamp(100, 100_000);
                                    this.packet_entries.extend(raw.iter().cloned());
                                    this.packet_entries
                                        .drain(..this.packet_entries.len().saturating_sub(pkt_cap));
                                    changed = true;
                                }
                                // Push block notifications immediately from raw WFP events without
                                // waiting for the 2-5s log deduplication window.
                                if this.settings.notifications_enabled && !raw.is_empty() {
                                    let now_inst = std::time::Instant::now();
                                    this.muted_alerts.retain(|_, until| *until > now_inst);
                                    let exclude_sys = this.settings.notify_exclude_system;
                                    let policy_ref =
                                        this.applied.as_ref().unwrap_or(&this.model.policy);
                                    let mut has_fresh_app = false;
                                    let mut alert_changed = false;
                                    for ev in &raw {
                                        let src = ev.source_label.as_deref().unwrap_or("");
                                        if ev.action != Action::Block
                                            || ev.timestamp_ms < session_start
                                            || !src.to_ascii_lowercase().starts_with("rivetwall")
                                        {
                                            continue;
                                        }
                                        let has_app =
                                            ev.app.as_deref().is_some_and(|s| !s.is_empty());
                                        if !has_app && exclude_sys {
                                            continue;
                                        }
                                        let key = log_view::alert_zone_key(
                                            ev.app.as_deref(),
                                            ev.remote.ip(),
                                        );
                                        if this.muted_alerts.contains_key(&key) {
                                            continue;
                                        }
                                        let agg = rivet_events::AggregatedEvent {
                                            first_seen_ms: ev.timestamp_ms,
                                            last_seen_ms: ev.timestamp_ms,
                                            count: 1,
                                            app: ev.app.clone(),
                                            direction: ev.direction,
                                            protocol: ev.protocol,
                                            local_addr: ev.local_addr,
                                            remote: ev.remote,
                                            action: ev.action,
                                            filter_id: ev.filter_id,
                                            layer_id: ev.layer_id,
                                            source_label: src.to_string(),
                                            unknown_filter: false,
                                        };
                                        if log_view::zone_denied(policy_ref, &agg) {
                                            continue;
                                        }
                                        let key_seen = this.alerts.iter().any(|a| {
                                            log_view::alert_zone_key(
                                                a.app.as_deref(),
                                                a.remote.ip(),
                                            ) == key
                                        });
                                        if let Some(existing) = this.alerts.iter_mut().find(|a| {
                                            log_view::alert_zone_key(
                                                a.app.as_deref(),
                                                a.remote.ip(),
                                            ) == key
                                                && a.remote == agg.remote
                                                && a.protocol == agg.protocol
                                                && a.direction == agg.direction
                                        }) {
                                            existing.count = existing.count.saturating_add(1);
                                            if agg.last_seen_ms > existing.last_seen_ms {
                                                existing.last_seen_ms = agg.last_seen_ms;
                                            }
                                        } else {
                                            if !key_seen {
                                                has_fresh_app = true;
                                            }
                                            this.alerts.push(agg);
                                        }
                                        alert_changed = true;
                                    }
                                    if alert_changed {
                                        this.alerts.drain(..this.alerts.len().saturating_sub(100));
                                        if has_fresh_app && this.settings.notification_sound {
                                            rivet_windows::sound::play_notification_chime();
                                        }
                                        this.sync_notify_window(cx);
                                        changed = true;
                                    }
                                }
                                let now_ms = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0);
                                let mut batch: Vec<_> = raw
                                    .into_iter()
                                    .filter_map(|ev| this.event_agg.ingest(ev))
                                    .collect();
                                batch.extend(this.event_agg.flush_expired(now_ms));
                                if !batch.is_empty() {
                                    batch.sort_by_key(|e| e.last_seen_ms);
                                    if this.settings.logging_enabled && !this.log_paused {
                                        let log_cap =
                                            this.settings.log_max_entries.clamp(100, 50_000);
                                        this.log_entries.extend(batch);
                                        this.log_entries.sort_by_key(|e| e.last_seen_ms);
                                        this.log_entries.drain(
                                            ..this.log_entries.len().saturating_sub(log_cap),
                                        );
                                    }
                                    changed = true;
                                }
                            }

                            if changed {
                                cx.notify();
                            }
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }

    fn sync_tray_menu(&self) {
        if let Some(tray) = &self.tray {
            let prof_idx = match self.model.doc.network_profile {
                rivet_policy::NetworkProfile::Public => 1,
                rivet_policy::NetworkProfile::VpnOnly => 2,
                rivet_policy::NetworkProfile::Offline => 3,
                _ => 0,
            };
            tray.sync_menu_state(
                self.status_known.then_some(self.filtering),
                self.settings.notifications_enabled,
                self.settings.notification_sound,
                self.settings.logging_enabled,
                prof_idx,
            );
        }
    }

    fn handle_tray_commands(&mut self, cx: &mut Context<Self>) -> bool {
        let cmds = self
            .tray
            .as_ref()
            .map(|t| t.drain_commands())
            .unwrap_or_default();
        if cmds.is_empty() {
            return false;
        }
        use rivet_windows::tray::TrayCommand;
        for cmd in cmds {
            match cmd {
                TrayCommand::ToggleFiltering => {
                    self.toggle_filtering();
                }
                TrayCommand::SetProfile(idx) => {
                    let (np, label) = match idx {
                        1 => (
                            rivet_policy::NetworkProfile::Public,
                            i18n::t("Публичная сеть", "Public network"),
                        ),
                        2 => (
                            rivet_policy::NetworkProfile::VpnOnly,
                            i18n::t("Только VPN", "VPN only"),
                        ),
                        3 => (
                            rivet_policy::NetworkProfile::Offline,
                            i18n::t("Офлайн", "Offline"),
                        ),
                        _ => (
                            rivet_policy::NetworkProfile::Standard,
                            i18n::t("Обычный", "Standard"),
                        ),
                    };
                    self.model.doc.network_profile = np;
                    self.model.rebuild();
                    if let Err(e) = self.save() {
                        self.notice = if i18n::is_en() {
                            format!("Network mode: {label} (draft) · {e}")
                        } else {
                            format!("Режим сети: {label} (в черновике) · {e}")
                        };
                    } else {
                        self.notice = if i18n::is_en() {
                            format!("Network mode: {label}")
                        } else {
                            format!("Режим сети: {label}")
                        };
                    }
                }
                TrayCommand::ToggleNotifications => {
                    self.settings.notifications_enabled = !self.settings.notifications_enabled;
                    if !self.settings.notifications_enabled {
                        self.alerts.clear();
                    }
                    self.sync_notify_window(cx);
                    self.persist_settings();
                }
                TrayCommand::ToggleSound => {
                    self.settings.notification_sound = !self.settings.notification_sound;
                    self.persist_settings();
                }
                TrayCommand::ToggleLogging => {
                    self.settings.logging_enabled = !self.settings.logging_enabled;
                    self.persist_settings();
                }
                TrayCommand::OpenTab(idx) => {
                    let tab = match idx {
                        0 => Tab::Log,
                        1 => Tab::Packets,
                        2 => Tab::Connections,
                        _ => Tab::Settings,
                    };
                    self.switch(tab);
                    if tab == Tab::Connections {
                        self.refresh_connections(cx);
                    }
                }
                TrayCommand::Rescan => {
                    self.rescan(cx);
                }
            }
        }
        self.sync_tray_menu();
        true
    }

    fn start_background_loop(&mut self, cx: &mut Context<Self>) {
        self.start_event_loop(cx);
        self.sync_tray_menu();
        cx.spawn(async move |this, cx| {
            let mut last_slow = std::time::Instant::now();
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(300))
                    .await;
                let keep_going = this.update(cx, |this, cx| {
                    this.instance.poll(
                        this.main_hwnd,
                        this.settings.hide_on_minimize && this.tray.is_some(),
                    );
                    let mut changed = this.handle_tray_commands(cx);
                    this.sync_tray_menu();
                    if last_slow.elapsed() < std::time::Duration::from_secs(1) {
                        if changed {
                            cx.notify();
                        }
                        return;
                    }
                    last_slow = std::time::Instant::now();
                    if this.settings.system_theme || this.settings.system_accent {
                        let current = rivet_windows::desktop::personalization();
                        if current != this.personalization {
                            this.personalization = current;
                            theme::apply_theme(this.palette(), cx);
                            changed = true;
                        }
                    }
                    if !this.timers.is_empty() {
                        this.timers.retain(|_, g| g.active());
                        changed = true;
                    }
                    let refresh_every = std::time::Duration::from_secs(
                        this.settings.conn_refresh_secs.clamp(1, 30),
                    );
                    if this.tab == Tab::Connections
                        && this.settings.auto_refresh_connections
                        && this.conn_last_refresh.elapsed() >= refresh_every
                    {
                        this.conn_last_refresh = std::time::Instant::now();
                        this.refresh_connections(cx);
                    }
                    // Auto-switch network profile when Windows switches between Public and Private/Domain networks.
                    if this.settings.auto_public_profile
                        && this.last_net_cat_check.elapsed() >= std::time::Duration::from_secs(5)
                    {
                        this.last_net_cat_check = std::time::Instant::now();
                        let cat = rivet_windows::blocklists::active_network_category();
                        if cat != this.last_win_net_cat {
                            this.last_win_net_cat = cat;
                            match cat {
                                Some(rivet_windows::blocklists::WindowsNetCategory::Public)
                                    if this.model.doc.network_profile
                                        == rivet_policy::NetworkProfile::Standard =>
                                {
                                    this.model.doc.network_profile =
                                        rivet_policy::NetworkProfile::Public;
                                    this.model.rebuild();
                                    this.notice = i18n::t(
                                        "Авторежим: включён профиль «Публичная сеть»",
                                        "Auto mode: switched to Public network profile",
                                    )
                                    .into();
                                    changed = true;
                                }
                                Some(
                                    rivet_windows::blocklists::WindowsNetCategory::Private
                                    | rivet_windows::blocklists::WindowsNetCategory::Domain,
                                ) if this.model.doc.network_profile
                                    == rivet_policy::NetworkProfile::Public =>
                                {
                                    this.model.doc.network_profile =
                                        rivet_policy::NetworkProfile::Standard;
                                    this.model.rebuild();
                                    this.notice = i18n::t(
                                        "Авторежим: возвращён «Обычный» сетевой профиль",
                                        "Auto mode: restored Standard network profile",
                                    )
                                    .into();
                                    changed = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    // Refresh DNS-based domain rules in WFP every 5 minutes while filtering is active.
                    if this.filtering
                        && this.last_domain_refresh.elapsed() >= std::time::Duration::from_secs(300)
                        && this
                            .model
                            .policy
                            .rules
                            .iter()
                            .any(|r| !r.domains.is_empty())
                    {
                        this.last_domain_refresh = std::time::Instant::now();
                        let plan = runtime::compile_live(
                            &this.model.policy,
                            this.settings.ipcheck_enabled,
                        );
                        if let Ok(mut b) = rivet_windows::wfp_live::LiveWfpBackend::open() {
                            let _ = rivet_wfp::apply_plan(&mut b, &plan);
                        }
                    }
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let expired = this.model.purge_expired_timers(now_secs);
                    if expired > 0 {
                        this.notice = if i18n::is_en() {
                            format!("Temporary rules expired: {expired}")
                        } else {
                            format!("Истекло временных правил: {expired}")
                        };
                        changed = true;
                    }
                    // Never publish an open draft (or an unrelated imported profile) on a timer tick.
                    if this.filtering
                        && let Some(policy) = &this.applied
                        && policy.rules.iter().any(|r| r.is_expired(Some(now_secs)))
                    {
                        let mut next = policy.clone();
                        next.rules.retain(|r| !r.is_expired(Some(now_secs)));
                        let plan = runtime::compile_live(&next, this.settings.ipcheck_enabled);
                        match rivet_windows::wfp_live::LiveWfpBackend::open().and_then(|mut b| {
                            rivet_wfp::apply_plan(&mut b, &plan).map_err(|e| e.to_string())
                        }) {
                            Ok(_) => this.applied = Some(next),
                            Err(e) => this.notice = e,
                        }
                        changed = true;
                    }
                    if !this.notice.is_empty() {
                        if this.notice != this.notice_seen {
                            runtime::log_debug("NOTICE", &this.notice);
                            this.notice_seen = this.notice.clone();
                            this.notice_at = Some(std::time::Instant::now());
                        } else if this
                            .notice_at
                            .is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(6))
                        {
                            this.notice.clear();
                            this.notice_seen.clear();
                            this.notice_at = None;
                            changed = true;
                        }
                    } else if this.notice_at.is_some() {
                        this.notice_seen.clear();
                        this.notice_at = None;
                    }
                    if changed {
                        cx.notify();
                    }
                });
                if keep_going.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn request_admin(&mut self, detail: &str, window: &mut Window, cx: &mut Context<Self>) {
        let answer = window.prompt(
            gpui::PromptLevel::Info,
            i18n::t(
                "Перезапустить Rivetwall с правами администратора?",
                "Restart Rivetwall as administrator?",
            ),
            Some(detail),
            &[
                i18n::t("Перезапустить", "Restart"),
                i18n::t("Отмена", "Cancel"),
            ],
            cx,
        );
        cx.spawn_in(window, async move |view, cx| {
            if !matches!(answer.await, Ok(0)) {
                return;
            }
            let _ = view.update_in(cx, |d, w, cx| {
                if d.model.dirty() || d.editor.is_some() || d.file_input.is_some() || d.opening {
                    d.notice = i18n::t(
                        "Завершите редактирование и проверьте автосохранение",
                        "Finish editing and check autosave",
                    )
                    .into()
                } else {
                    match rivet_windows::desktop::relaunch(d.source.as_deref(), true) {
                        Ok(()) => {
                            d.exit_confirmed = true;
                            w.remove_window();
                            cx.quit();
                        }
                        Err(e) => d.notice = e,
                    }
                }
                cx.notify()
            });
        })
        .detach();
    }
    fn request_protection(
        &mut self,
        persistent: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.filtering {
            return;
        }
        if self.model.dirty() || self.editor.is_some() || self.opening {
            self.notice = i18n::t(
                "Завершите редактирование и проверьте автосохранение перед включением защиты",
                "Finish editing and check autosave before enabling protection",
            )
            .into();
            cx.notify();
            return;
        }
        if !rivet_windows::desktop::elevated() {
            self.request_admin(
                i18n::t(
                    "Для управления фильтрами Windows нужны дополнительные права. После перезапуска проверьте профиль и включите защиту ещё раз.",
                    "Administrator privileges are required to manage Windows filters. After restarting, verify your profile and enable protection again.",
                ),
                window,
                cx,
            );
            return;
        }
        self.persistent = persistent;
        self.toggle_filtering();
        cx.notify()
    }
    fn toggle_filtering(&mut self) {
        if self.filtering {
            self.timers.clear();
            match rivet_windows::wfp_live::LiveWfpBackend::open().and_then(|mut b| b.clean_all()) {
                Ok(removed) => {
                    self.applied = None;
                    self.filtering = false;
                    self.status_known = true;
                    self.event_sub = None;
                    if let Some(t) = &self.tray {
                        t.set_state(Some(self.filtering));
                    }
                    self.notice = if i18n::is_en() {
                        format!("Filtering disabled · WFP filters removed: {removed}")
                    } else {
                        format!("Фильтрация отключена · удалено фильтров WFP: {removed}")
                    };
                }
                Err(e) => self.notice = e,
            }
        } else {
            if self.model.dirty() {
                self.notice = i18n::t(
                    "Не удалось сохранить изменения перед включением защиты",
                    "Failed to save changes before enabling protection",
                )
                .into();
                return;
            }
            let plan = runtime::compile_live(&self.model.policy, self.settings.ipcheck_enabled);
            match rivet_windows::wfp_live::LiveWfpBackend::enable(&plan, self.persistent) {
                Ok(report) => {
                    self.applied = Some(self.model.policy.clone());
                    self.filtering = true;
                    self.status_known = true;
                    if let Some(t) = &self.tray {
                        t.set_state(Some(self.filtering));
                    }

                    self.notice = if i18n::is_en() {
                        format!(
                            "Filtering enabled · WFP filters applied: {}",
                            report.added + report.unchanged
                        )
                    } else {
                        format!(
                            "Фильтрация включена · применено фильтров WFP: {}",
                            report.added + report.unchanged
                        )
                    };
                    self.sync_subscription();
                }
                Err(e) => self.notice = e,
            }
        }
    }

    fn save(&mut self) -> Result<(), String> {
        let result = self.persist_profile();
        self.failed_save = result.is_err().then(|| self.model.doc.clone());
        result
    }
    fn persist_profile(&mut self) -> Result<(), String> {
        let db = self.store.as_ref().map_err(Clone::clone)?;
        let id = match self.model.head {
            Some(id) if !self.model.dirty() => id,
            _ => self.model.save_with_baseline(db)?,
        };
        self.versions = db.list()?;
        if let Some(local) = profiles::default_profile_path()
            && let Some(parent) = local.parent()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            rivet_import::write_atomic(&local, &self.model.backup()?)?;
        }
        if self.filtering {
            let plan = runtime::compile_live(&self.model.policy, self.settings.ipcheck_enabled);
            let mut backend = rivet_windows::wfp_live::LiveWfpBackend::open()?;
            let report = rivet_wfp::apply_plan(&mut backend, &plan).map_err(|e| {
                if i18n::is_en() {
                    format!("Version #{id} saved. WFP error · {e}")
                } else {
                    format!("Версия №{id} сохранена. Ошибка WFP · {e}")
                }
            })?;
            self.applied = Some(self.model.policy.clone());
            self.notice = if i18n::is_en() {
                format!(
                    "Version #{id} saved and applied to WFP (+{} / -{})",
                    report.added, report.removed
                )
            } else {
                format!(
                    "Версия №{id} сохранена и применена в WFP (+{} / -{})",
                    report.added, report.removed
                )
            };
        } else {
            self.notice = if i18n::is_en() {
                format!("Saved version #{id}")
            } else {
                format!("Сохранена версия №{id}")
            };
        }
        Ok(())
    }

    fn export_current_xml(&mut self) {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join("Rivetwall");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.notice = if i18n::is_en() {
                format!("Export error: {e}")
            } else {
                format!("Ошибка экспорта: {e}")
            };
            return;
        }
        let path = dir.join("export.xml");
        let xml = rivet_import::export_xml(&self.model.to_profile());
        match rivet_import::write_atomic(&path, xml.as_bytes()) {
            Ok(()) => {
                self.notice = if i18n::is_en() {
                    format!("Exported: {}", path.display())
                } else {
                    format!("Экспортировано: {}", path.display())
                }
            }
            Err(e) => {
                self.notice = if i18n::is_en() {
                    format!("Export error: {e}")
                } else {
                    format!("Ошибка экспорта: {e}")
                }
            }
        }
    }

    fn restore(&mut self, id: Option<i64>) -> Result<(), String> {
        if self.model.dirty() {
            return Err(i18n::t(
                "Повторите сохранение или отмените правки перед восстановлением",
                "Retry saving or undo edits before restoring",
            )
            .into());
        }
        self.model.restore(self.store.as_ref().ok(), id)?;
        self.model.complete_system_catalog();
        self.current = 0;
        self.inspector_open = false;
        self.selected_rule = None;
        self.app_filter = AppFilter::All;
        self.rule_filter = RuleFilter::All;
        self.rule_section = RuleSection::User;
        self.switch(Tab::Apps);
        self.notice = if let Some(id) = id {
            if i18n::is_en() {
                format!("Restored version #{id}")
            } else {
                format!("Восстановлена версия №{id}")
            }
        } else {
            i18n::t("Исходный профиль", "Original profile").into()
        };
        Ok(())
    }

    fn simulation(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let mut wrap = div()
            .id("simulation")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .bg(rgb(p.surface));

        let Some(app) = self
            .inspect_flow
            .as_ref()
            .map(|(path, _)| path)
            .or(self.test_app.as_ref())
        else {
            let mut matches: Vec<_> = self
                .model
                .doc
                .apps
                .iter()
                .enumerate()
                .filter(|(_, path)| path.to_lowercase().contains(q))
                .map(|(i, path)| (basename(path).to_lowercase(), i))
                .collect();
            matches.sort_unstable();
            wrap = wrap
                .child(
                    div()
                        .px_4()
                        .pt_3()
                        .text_size(px(16.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(i18n::t(
                            "Выберите приложение для проверки",
                            "Select an app to check",
                        )),
                )
                .child(
                    div()
                        .text_color(rgb(p.text_secondary))
                        .px_4()
                        .pt_1()
                        .pb_3()
                        .border_b_1()
                        .border_color(rgb(p.border))
                        .child(i18n::t(
                            "Симулятор политики: выберите приложение и проверьте, разрешит ли профиль подключение к указанному IP и порту. Пакеты в сеть не отправляются.",
                            "Policy simulator: choose an app and check whether the profile allows connecting to a given IP and port. No network packets are sent.",
                        )),
                );
            if matches.is_empty() {
                return wrap.child(div().p_4().child(if q.is_empty() {
                    i18n::t(
                        "Добавьте EXE в настройках профиля или выберите соединение.",
                        "Add an EXE in profile settings or select a connection.",
                    )
                } else {
                    i18n::t(
                        "Нет приложений по этому запросу.",
                        "No apps matching this query.",
                    )
                }));
            }
            let list = uniform_list(
                "test-picker",
                matches.len(),
                cx.processor(move |d, range: std::ops::Range<usize>, _, cx| {
                    range
                        .filter_map(|pos| {
                            let i = matches.get(pos)?.1;
                            let path = d.model.doc.apps.get(i)?;
                            Some(
                                div()
                                    .id(("pick-test", i))
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .px_3()
                                    .h(px(42.))
                                    .border_b_1()
                                    .border_color(rgb(p.border_subtle))
                                    .cursor_pointer()
                                    .hover(move |s| s.bg(rgb(p.hover)))
                                    .child(d.system.app_icon(
                                        path,
                                        d.missing.contains(path),
                                        d.settings.show_app_icons,
                                        p.text_muted,
                                        p.red,
                                    ))
                                    .child(
                                        cell(175., basename(path).to_owned())
                                            .font_weight(FontWeight::MEDIUM),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .flex_1()
                                            .truncate()
                                            .text_size(px(12.))
                                            .text_color(rgb(p.text_muted))
                                            .child(path.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_color(rgb(p.accent))
                                            .child(i18n::t("Проверить →", "Check →")),
                                    )
                                    .on_click(
                                        cx.listener(move |d, _, w, cx| d.check_app(i, w, cx)),
                                    ),
                            )
                        })
                        .collect::<Vec<_>>()
                }),
            )
            .flex_1();
            return wrap.child(scroll_list(list, &self.scroll.picker));
        };

        let proto_seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg))
            .child(
                seg_item("sim-tcp", "TCP", !self.udp, p).on_click(cx.listener(|this, _, _, cx| {
                    this.udp = false;
                    cx.notify()
                })),
            )
            .child(
                seg_item("sim-udp", "UDP", self.udp, p).on_click(cx.listener(|this, _, _, cx| {
                    this.udp = true;
                    cx.notify()
                })),
            );

        let dir_seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg))
            .child(
                seg_item(
                    "sim-out",
                    i18n::t("Исходящее", "Outbound"),
                    !self.inbound,
                    p,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.inbound = false;
                    cx.notify()
                })),
            )
            .child(
                seg_item("sim-in", i18n::t("Входящее", "Inbound"), self.inbound, p).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.inbound = true;
                        cx.notify()
                    }),
                ),
            );

        wrap = wrap.child(
            div()
                .flex()
                .flex_shrink_0()
                .gap_3()
                .items_center()
                .justify_between()
                .px_4()
                .py_2()
                .bg(rgb(p.surface_alt))
                .border_b_1()
                .border_color(rgb(p.border_subtle))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.))
                        .text_color(rgb(p.text_secondary))
                        .child(if self.inspect_flow.is_some() {
                            i18n::t(
                                "По выбранному адресу · расчёт по профилю без отправки пакетов",
                                "For selected address · evaluated against profile without sending packets",
                            )
                        } else {
                            i18n::t(
                                "Из списка приложений · расчёт по профилю без отправки пакетов",
                                "From app list · evaluated against profile without sending packets",
                            )
                        }),
                )
                .child(
                    btn_soft(
                        "choose-test",
                        i18n::t("Сменить приложение", "Change app"),
                        None,
                        p,
                    ).on_click(cx.listener(
                        |d, _, w, cx| {
                            d.inspect_flow = None;
                            d.test_app = None;
                            d.clear_search(w, cx);
                            cx.notify()
                        },
                    )),
                ),
        );
        let top_card = div()
            .flex_shrink_0()
            .p_4()
            .bg(rgb(p.surface))
            .border_b_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .child(self.system.app_icon(
                        app,
                        self.missing.contains(app),
                        self.settings.show_app_icons,
                        p.accent,
                        p.red,
                    ))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text))
                                    .child(basename(app).to_owned()),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child(app.clone()),
                            ),
                    )
                    .child(proto_seg)
                    .child(dir_seg),
            )
            .when(self.inspect_flow.is_none(), |d| {
                let mut presets = div().flex().items_center().gap_1().flex_shrink_0();
                for (idx, (label, addr)) in PRESETS.into_iter().enumerate() {
                    presets = presets.child(btn_ghost(("preset", idx), label, None, p).on_click(
                        cx.listener(move |this, _, w, cx| {
                            this.udp = addr.ends_with(":53");
                            this.target
                                .update(cx, |input, cx| input.set_value(addr, w, cx));
                            cx.notify()
                        }),
                    ));
                }
                d.child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2()
                        .gap_y_1p5()
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(180.))
                                .child(Input::new(&self.target).small().cleanable(true)),
                        )
                        .child(presets),
                )
            });

        wrap = wrap.child(top_card);

        let mut targets = if let Some((_, addr)) = &self.inspect_flow {
            vec![addr.to_string()]
        } else {
            TARGETS.iter().map(|a| a.to_string()).collect()
        };
        if self.inspect_flow.is_none() {
            let value = self.target.read(cx).value();
            if !value.trim().is_empty() {
                match value.trim().parse::<std::net::SocketAddr>() {
                    Ok(addr) => targets = vec![addr.to_string()],
                    Err(_) => {
                        return wrap.child(
                            div()
                                .p_3()
                                .rounded_xl()
                                .bg(rgb(p.red_soft))
                                .border_1()
                                .border_color(rgb(p.red_border))
                                .text_color(rgb(p.red))
                                .child(i18n::t(
                                    "Укажите IP и порт, например 192.168.1.10:443 или [2001:db8::1]:443.",
                                    "Enter an IP and port, e.g. 192.168.1.10:443 or [2001:db8::1]:443.",
                                )),
                        );
                    }
                }
            }
        }

        let caption = if self.inspect_flow.is_some() {
            i18n::t("Выбранный сетевой адрес", "Selected network address")
        } else if targets.len() > 1 {
            i18n::t(
                "Примеры адресов · введите свой IP и порт для точной проверки",
                "Sample addresses · enter your own IP and port for an exact check",
            )
        } else {
            i18n::t(
                "Результат для указанного адреса",
                "Result for specified address",
            )
        };
        wrap = wrap.child(
            div()
                .px_4()
                .py_2()
                .bg(rgb(p.surface_alt))
                .text_color(rgb(p.text_secondary))
                .child(caption),
        );
        let mut shown = 0;
        let owner = cx.weak_entity();
        let app_owned = app.clone();
        let mut results = div().flex().flex_col().flex_shrink_0().bg(rgb(p.surface));

        for (i, address) in targets.into_iter().enumerate() {
            let parsed: std::net::SocketAddr = address.parse().expect("validated socket address");
            let d = self.model.policy.explain(&Flow {
                app,
                remote: parsed,
                protocol: if self.udp { 17 } else { 6 },
                direction: if self.inbound {
                    Direction::In
                } else {
                    Direction::Out
                },
            });
            let allow = d.action == Action::Allow;
            let label = if allow {
                i18n::t("Разрешено", "Allowed")
            } else {
                i18n::t("Блокировано", "Blocked")
            };
            if !format!("{address} {label} {}", d.reason)
                .to_lowercase()
                .contains(q)
            {
                continue;
            }
            shown += 1;
            let copy_addr = address.clone();
            let reason = d.reason.to_string();
            let menu_owner = owner.clone();
            let menu_app = app_owned.clone();
            results = results.child(
                div()
                    .id(("result", i))
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_4()
                    .h(px(40.))
                    .border_b_1()
                    .border_color(rgb(p.border_subtle))
                    .hover(move |s| s.bg(rgb(p.hover)))
                    .child(
                        cell(220., address)
                            .font_family("Consolas")
                            .text_size(px(12.5))
                            .text_color(rgb(p.text)),
                    )
                    .child(div().w(px(136.)).flex().child(if allow {
                        status_badge(label, p.green, p.green_soft, p.green_border)
                    } else {
                        status_badge(label, p.red, p.red_soft, p.red_border)
                    }))
                    .child(
                        div()
                            .flex_1()
                            .truncate()
                            .text_color(rgb(p.text_secondary))
                            .child(d.reason.to_owned()),
                    )
                    .context_menu(move |menu, _, _| {
                        let file = menu_app.clone();
                        menu.min_w(px(236.))
                            .item(menus::command(
                                &menu_owner,
                                i18n::t("Создать правило для адреса…", "Create rule for address…"),
                                I::Plus,
                                move |this, w, cx| this.draft_for(&file, Some(parsed), w, cx),
                            ))
                            .separator()
                            .item(menus::copy(
                                i18n::t("Копировать адрес", "Copy address"),
                                copy_addr.clone(),
                            ))
                            .item(menus::copy(
                                i18n::t("Копировать основание", "Copy reason"),
                                reason.clone(),
                            ))
                    }),
            );
        }

        if shown == 0 {
            return wrap.child(div().p_4().child(i18n::t(
                "Нет результатов по этому запросу",
                "No results matching this query",
            )));
        }
        wrap.child(results)
    }
}

impl Render for Desktop {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let q = self.query.read(cx).value().trim().to_lowercase();
        let body = match self.tab {
            Tab::Connections => self.tcp_view(&q, cx).into_any_element(),
            Tab::Windows => self.windows_view(&q, cx).into_any_element(),
            Tab::Apps | Tab::Rules => self
                .table(&q, window.viewport_size().width, cx)
                .into_any_element(),
            Tab::Log => self.log_view(&q, cx).into_any_element(),
            Tab::Packets => self.packet_log_view(&q, cx).into_any_element(),
            Tab::Test => self.simulation(&q, cx).into_any_element(),
            Tab::History => self.history(&q, cx).into_any_element(),
            Tab::Settings => self.settings_page(cx).into_any_element(),
        };
        let overlay = if self.file_input.is_some() {
            Some(self.open_view(cx).into_any_element())
        } else {
            self.editor
                .as_ref()
                .map(|form| form.clone().into_any_element())
        };

        let content_area = div()
            .flex_1()
            .min_w_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(p.canvas))
            .child(self.page_header(
                window.is_maximized(),
                window.viewport_size().width < px(1180.),
                cx,
            ))
            .when(!self.notice.is_empty(), |v| {
                let lower = self.notice.to_lowercase();
                let is_err = lower.contains("ошибк")
                    || lower.contains("не удалось")
                    || lower.contains("нужны права")
                    || lower.contains("error")
                    || lower.contains("failed")
                    || lower.contains("administrator");
                let (bg, fg, brd) = if is_err {
                    (p.red_soft, p.red, p.red_border)
                } else {
                    (p.accent_soft, p.accent, p.accent_border)
                };
                v.child(
                    div()
                        .id("status")
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .px_4()
                        .py_1p5()
                        .bg(rgb(bg))
                        .border_b_1()
                        .border_color(rgb(brd))
                        .text_color(rgb(fg))
                        .text_size(px(12.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(self.notice.clone()),
                        )
                        .child(
                            btn_ghost("dismiss-notice", "", Some(I::X), p)
                                .size(px(22.))
                                .px_0()
                                .on_click(cx.listener(|d, _, _, cx| {
                                    d.notice.clear();
                                    d.notice_seen.clear();
                                    d.notice_at = None;
                                    cx.notify()
                                })),
                        ),
                )
            })
            .child(body);

        div()
            .relative()
            .size_full()
            .flex()
            .font_family("Segoe UI")
            .text_size(px(13.))
            .text_color(rgb(p.text))
            .bg(rgb(p.canvas))
            .on_action(cx.listener(|this, _: &Find, window, cx| {
                if this.file_input.is_none() && this.editor.is_none() {
                    if this.tab == Tab::Settings {
                        this.settings_query
                            .read(cx)
                            .focus_handle(cx)
                            .focus(window, cx);
                    } else {
                        this.query.read(cx).focus_handle(cx).focus(window, cx);
                    }
                }
            }))
            .on_action(cx.listener(|this, _: &SaveVersion, _, cx| {
                if this.file_input.is_none() && this.editor.is_none() && this.model.dirty() {
                    match this.save() {
                        Ok(()) => {}
                        Err(e) => this.notice = e,
                    }
                    cx.notify()
                }
            }))
            .on_action(cx.listener(|this, _: &NewRule, window, cx| {
                if this.file_input.is_none() && this.editor.is_none() {
                    this.edit(false, window, cx)
                }
            }))
            .on_action(cx.listener(|this, _: &OpenProfile, window, cx| {
                if this.file_input.is_none()
                    && this.editor.is_none()
                    && !this.model.dirty()
                    && !this.opening
                {
                    this.show_open(window, cx)
                }
            }))
            .on_action(cx.listener(|this, _: &RefreshSystem, _, cx| {
                if this.file_input.is_none() && this.editor.is_none() {
                    this.rescan(cx);
                    cx.notify()
                }
            }))
            .on_action(cx.listener(|this, _: &SelectNext, _, cx| {
                if this.file_input.is_none() && this.editor.is_none() {
                    let q = this.query.read(cx).value().trim().to_lowercase();
                    this.move_selection(1, &q);
                    cx.notify()
                }
            }))
            .on_action(cx.listener(|this, _: &SelectPrev, _, cx| {
                if this.file_input.is_none() && this.editor.is_none() {
                    let q = this.query.read(cx).value().trim().to_lowercase();
                    this.move_selection(-1, &q);
                    cx.notify()
                }
            }))
            .on_action(cx.listener(|this, _: &SelectAll, _, cx| {
                if this.file_input.is_none() && this.editor.is_none() {
                    match this.tab {
                        Tab::Apps => {
                            this.select_all_visible_apps(cx);
                            cx.notify();
                        }
                        Tab::Rules => {
                            this.select_all_visible_rules(cx);
                            cx.notify();
                        }
                        Tab::Windows if this.system.section <= 2 => {
                            this.select_all_visible_sys(cx);
                            cx.notify();
                        }
                        _ => {}
                    }
                }
            }))
            .on_action(cx.listener(|this, _: &ClosePanel, w, cx| {
                if this.editor.is_some() {
                    this.cancel_edit(cx)
                } else if this.file_input.is_some() {
                    this.file_input = None;
                    this.notice.clear()
                } else if this.tab == Tab::Apps && this.selected_apps.len() > 1 {
                    this.selected_apps.clear();
                    this.selection_anchor = None;
                    this.drag_selecting = false;
                } else if this.tab == Tab::Rules && this.selected_rules.len() > 1 {
                    this.selected_rules.clear();
                    this.selection_anchor = None;
                    this.drag_selecting = false;
                } else if this.tab == Tab::Windows && !this.selected_sys.is_empty() {
                    this.selected_sys.clear();
                    this.selection_anchor = None;
                    this.drag_selecting = false;
                } else if this.tab == Tab::Log && this.log_selection.is_some() {
                    this.log_selection = None;
                } else if matches!(this.tab, Tab::Apps | Tab::Rules)
                    && this.inspector_open
                    && this.query.read(cx).value().is_empty()
                {
                    this.inspector_open = false
                } else {
                    this.clear_search(w, cx)
                }
                cx.notify()
            }))
            .child(self.sidebar(cx))
            .child(content_area)
            .when_some(overlay, |v, content| {
                v.child(
                    div()
                        .absolute()
                        .inset_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .occlude()
                        .bg(gpui::rgba(p.overlay_scrim))
                        .child(
                            div()
                                .w(px(680.))
                                .rounded_xl()
                                .border_1()
                                .border_color(rgb(p.border_strong))
                                .bg(rgb(p.surface))
                                .shadow_lg()
                                .child(content),
                        ),
                )
            })
    }
}

fn main() -> Result<(), String> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.iter().any(|a| a == "--mcp") {
        return rivet_mcp::run_stdio();
    }
    let skip_uac = args.iter().any(|a| a == "--no-uac");
    let restarting = args.iter().any(|a| a == "--restart-elevated");
    let update_id = args
        .iter()
        .find_map(|arg| arg.to_str()?.strip_prefix("--updated=").map(str::to_owned));
    let file = args
        .into_iter()
        .find(|a| {
            a != "--no-uac"
                && a != "--restart-elevated"
                && !a.to_string_lossy().starts_with("--updated=")
        })
        .map(std::path::PathBuf::from);
    if !skip_uac && !rivet_windows::desktop::elevated() {
        if rivet_windows::desktop::relaunch(file.as_deref(), false).is_ok() {
            return Ok(());
        }
        runtime::log_debug(
            "INFO",
            "Запрос UAC отменён пользователем — запуск без прав администратора",
        );
    }
    // ShellExecute may start the elevated child before the original window exits.
    let mut instance = if skip_uac && file.is_some() {
        Some(rivet_windows::desktop::Instance::acquire_isolated()?)
    } else {
        rivet_windows::desktop::Instance::acquire()?
    };
    if update_id.is_some() || (restarting && rivet_windows::desktop::elevated()) {
        for _ in 0..200 {
            if instance.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            instance = rivet_windows::desktop::Instance::acquire()?;
        }
    }
    let Some(instance) = instance else {
        return Ok(());
    };
    runtime::log_debug(
        "INFO",
        &format!(
            "Запуск Rivetwall UI (elevated={})",
            rivet_windows::desktop::elevated()
        ),
    );
    let settings = rivet_core::AppSettings::default_path()
        .map(|p| rivet_core::AppSettings::load(&p))
        .unwrap_or_default();
    i18n::set_lang(i18n::resolve(&settings.language));
    let local_profile = file.is_none();
    let profiles::Loaded {
        model,
        store,
        versions,
        source,
        title,
        notice,
    } = profiles::load(file)?;
    let personalization = rivet_windows::desktop::personalization();

    gpui_platform::application()
        .with_assets(gpui_kit_assets::AllAssets)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            theme::apply_theme(theme::Palette::resolve(&settings, personalization), cx);
            cx.bind_keys([
                KeyBinding::new("ctrl-f", Find, None),
                KeyBinding::new("ctrl-s", SaveVersion, None),
                KeyBinding::new("ctrl-n", NewRule, None),
                KeyBinding::new("ctrl-o", OpenProfile, None),
                KeyBinding::new("f5", RefreshSystem, None),
                KeyBinding::new("down", SelectNext, None),
                KeyBinding::new("up", SelectPrev, None),
                KeyBinding::new("ctrl-a", SelectAll, None),
                KeyBinding::new("escape", ClosePanel, None),
            ]);
            let bounds = Bounds::centered(None, size(px(1180.), px(680.)), cx);
            cx.on_window_closed(|cx, _| {
                if cx.windows().is_empty() {
                    cx.quit()
                }
            })
            .detach();
            cx.open_window(
                WindowOptions {
                    titlebar: Some(gpui::TitlebarOptions {
                        appears_transparent: true,
                        ..Default::default()
                    }),
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(960.), px(520.))),
                    ..Default::default()
                },
                move |window, cx| {
                    window.set_window_title("Rivetwall");
                    let query = cx.new(|cx| {
                        InputState::new(window, cx)
                            .placeholder(i18n::t("Найти…  Ctrl+F", "Search…  Ctrl+F"))
                    });
                    let settings_query = cx.new(|cx| {
                        InputState::new(window, cx)
                            .placeholder(i18n::t("Поиск параметров", "Search settings"))
                    });
                    let bl_name = cx.new(|cx| {
                        InputState::new(window, cx)
                            .placeholder(i18n::t("Название (напр. FireHOL)", "Name (e.g. FireHOL)"))
                    });
                    let bl_url = cx.new(|cx| {
                        InputState::new(window, cx)
                            .placeholder("https://raw.githubusercontent.com/.../list.txt")
                    });
                    let target = cx.new(|cx| {
                        InputState::new(window, cx).placeholder(i18n::t(
                            "192.168.1.10:443 или [2001:db8::1]:443",
                            "192.168.1.10:443 or [2001:db8::1]:443",
                        ))
                    });
                    let mode = rivet_windows::wfp_live::LiveWfpBackend::active_mode();
                    let filtering = matches!(mode, Ok(Some(_)));
                    let persistent = matches!(mode, Ok(Some(true)));
                    let status_known = mode.is_ok();
                    let mut notice = if let Err(e) = mode {
                        if e.contains("0x00000005") { notice } else { e }
                    } else {
                        notice
                    };
                    let mut applied=None;
                    if filtering && local_profile {
                        let plan=runtime::compile_live(&model.policy,settings.ipcheck_enabled);
                        if !skip_uac && rivet_windows::desktop::elevated()
                            && plan.filters.iter().any(|f|f.app.as_ref().is_some_and(|a|!a.is_ascii())){
                            match rivet_windows::wfp_live::LiveWfpBackend::open().and_then(|mut b|
                                rivet_wfp::transaction::upgrade_unicode_ids(&mut b,&plan).map_err(|e|e.to_string())) {
                                Ok(0)=>{},
                                Ok(n) => {
                                    notice = if i18n::is_en() {
                                        format!("Updated filters for Unicode paths: {n}")
                                    } else {
                                        format!("Обновлены фильтры для путей Unicode: {n}")
                                    }
                                }
                                Err(e) => {
                                    notice = if i18n::is_en() {
                                        format!("Failed to update filters · {e}")
                                    } else {
                                        format!("Не удалось обновить фильтры · {e}")
                                    }
                                }
                            }
                        }
                        if rivet_windows::wfp_live::LiveWfpBackend::matches_plan(&plan){applied=Some(model.policy.clone());}
                    }
                    let event_sub = None;
                    let raw_window_handle::RawWindowHandle::Win32(handle) =
                        raw_window_handle::HasWindowHandle::window_handle(window)
                            .expect("Windows handle").as_raw() else { unreachable!() };
                    let main_hwnd = handle.hwnd;
                    let tray = if settings.show_tray_icon {
                        rivet_windows::tray::TrayIcon::create(main_hwnd, status_known.then_some(filtering)).ok()
                    } else {
                        None
                    };
                    let dedup_ms = settings.log_dedup_secs.clamp(1, 10) * 1_000;
                    let view = cx.new(|cx| {
                        // Notifications also run when the main window is hidden. An editor
                        // owns a separate form until Apply commits it to the model.
                        cx.observe_self(|d: &mut Desktop, _| {
                            if d.model.dirty()
                                && d.failed_save.as_ref() != Some(&d.model.doc)
                                && let Err(error) = d.save()
                            {
                                d.notice = error;
                            }
                        }).detach();
                        cx.observe(&target, |_, _, cx| cx.notify()).detach();
                        cx.observe(&query, |_, _, cx| cx.notify()).detach();
                        cx.observe(&settings_query, |_, _, cx| cx.notify()).detach();
                        cx.observe(&bl_name, |_, _, cx| cx.notify()).detach();
                        cx.observe(&bl_url, |_, _, cx| cx.notify()).detach();
                        let mut d = Desktop {
                            settings,
                            system: Default::default(),
                            instance, main_hwnd, tray,
                            updater: updates::State::Idle,
                            autostart: false,
                            exit_confirmed: false, failed_save: None,
                            filtering,
                            personalization,
                            source,
                            inspector_open: false,
                            test_app: None,
                            preview: None,
                            status_known,
                            applied,
                            model,
                            event_sub,
                            event_agg: rivet_events::EventAggregator::new(dedup_ms),
                            log_selection: None,
                            log_cleared_ms: 0,
                            scroll: ListScroll::default(),
                            log_entries: Vec::new(),
                            log_paused: false,
                            log_filter: log_view::LogFilter::All,
                            log_sort: log_view::LogSort::Time,
                            log_sort_desc: true,
                            packet_entries: Vec::new(),
                            packet_selection: None,
                            packet_paused: false,
                            packet_filter: log_view::PacketFilter::All,
                            packet_sort: log_view::PacketSort::Time,
                            packet_sort_desc: true,
                            conn_filter: inventory::ConnFilter::All,
                            conn_sort: inventory::ConnSort::App,
                            conn_sort_desc: false,
                            conn_selection: None,
                            conn_last_refresh: std::time::Instant::now(),
                            conn_prev_bytes: std::collections::HashMap::new(),
                            conn_prev_at: None,
                            conn_rates: std::collections::HashMap::new(),
                            traffic_history: std::collections::VecDeque::with_capacity(48),
                            dash_height: 122.0,
                            dash_split: 0.62,
                            dash_drag: None,
                            last_win_net_cat: None,
                            last_net_cat_check: std::time::Instant::now(),
                            last_domain_refresh: std::time::Instant::now(),
                            bl_name,
                            bl_url,
                            bl_busy: false,
                            log_ip_info: std::collections::HashMap::new(),
                            log_ip_pending: std::collections::HashSet::new(),
                            app_identities: std::collections::HashMap::new(),
                            app_identity_pending: std::collections::HashSet::new(),
                            confirm_clear: false,
                            persistent,
                            timers: Default::default(),
                            newest: false,
                            missing: Default::default(),
                            alerts: vec![],
                            muted_alerts: std::collections::HashMap::new(),
                            notify_window: None,
                            notify_opening: false,
                            editor: None,
                            alert_editors: Vec::new(),
                            opening: false,
                            file_input: None,
                            store,
                            versions,
                            version_summaries: std::collections::HashMap::new(),
                            title,
                            tab: Tab::Apps,
                            current: 0,
                            selected_apps: std::collections::BTreeSet::new(),
                            selected_rules: std::collections::BTreeSet::new(),
                            selected_sys: std::collections::BTreeSet::new(),
                            selection_anchor: None,
                            drag_selecting: false,
                            inspect_flow: None,
                            selected_rule: None,
                            app_filter: AppFilter::All,
                            rule_filter: RuleFilter::All,
                            rule_section:RuleSection::User,
                            reverse: false,
                            folded: [false; 2],
                            query,
                            settings_query,
                            settings_section: settings_view::SettingsSection::Appearance,
                            settings_scroll: gpui::ScrollHandle::new(),
                            target,
                            notice,
                            notice_seen: String::new(),
                            notice_at: None,
                            udp: false,
                            inbound: false,
                        };
                        if let Some(id) = update_id.as_deref() {
                            rivet_windows::updates::finish_restart(id);
                            d.notice = if i18n::is_en() {
                                format!(
                                    "Rivetwall updated to version {}",
                                    rivet_windows::updates::CURRENT
                                )
                            } else {
                                format!(
                                    "Rivetwall обновлён до версии {}",
                                    rivet_windows::updates::CURRENT
                                )
                            };
                        }
                        d.sync_subscription();
                        d.refresh(cx);
                        d.start_background_loop(cx);
                        if d.settings.check_updates_on_start { d.check_updates(cx); }
                        cx.spawn(async move |this, cx| {
                            let enabled = cx
                                .background_executor()
                                .spawn(async { rivet_windows::desktop::autostart_enabled() })
                                .await;
                            let _ = this.update(cx, |d, cx| {
                                d.autostart = enabled;
                                cx.notify();
                            });
                        })
                        .detach();
                        d
                    });
                    let weak_view = view.downgrade();
                    window.on_window_should_close(cx, move |w, cx| {
                        let mut should_close = true;
                        let _ = weak_view.update(cx, |d, cx| {
                            if d.exit_confirmed {
                                if let Some(handle) = d.notify_window.take() {
                                    let _ = handle.update(cx, |_, nw, _| nw.remove_window());
                                }
                                return;
                            }
                            let tray_exit = d
                                .tray
                                .as_ref()
                                .is_some_and(|t| t.take_exit_requested());
                            if !tray_exit && d.settings.minimize_to_tray && let Some(tray) = &d.tray {
                                tray.hide_main_window();
                                should_close = false;
                                return;
                            }
                            if d.model.dirty() && let Err(e) = d.save() {
                                d.notice = e;
                                cx.notify();
                                should_close = false;
                                return;
                            }
                            if d.filtering && d.settings.confirm_exit_while_filtering {
                                should_close = false;
                                let answer = w.prompt(
                                    gpui::PromptLevel::Warning,
                                    i18n::t(
                                        "Настроенные фильтры продолжат свою работу даже после завершения программы, выйти?",
                                        "Configured filters will continue working even after the app exits. Exit?",
                                    ),
                                    Some(i18n::t(
                                        "Фильтры WFP останутся активными в Windows, но журнал, уведомления и временные таймеры остановятся до следующего запуска Rivetwall.",
                                        "WFP filters will remain active in Windows, but logging, notifications, and temporary timers will pause until Rivetwall is launched again.",
                                    )),
                                    &[
                                        i18n::t("Да", "Yes"),
                                        i18n::t(
                                            "Больше не спрашивать и выйти",
                                            "Don't ask again and exit",
                                        ),
                                        i18n::t("Нет", "No"),
                                    ],
                                    cx,
                                );
                                cx.spawn_in(w, async move |view, cx| {
                                    match answer.await {
                                        Ok(0) => {
                                            let _ = view.update_in(cx, |d, w, cx| {
                                                d.exit_confirmed = true;
                                                if let Some(handle) = d.notify_window.take() {
                                                    let _ = handle.update(cx, |_, nw, _| {
                                                        nw.remove_window()
                                                    });
                                                }
                                                w.remove_window();
                                            });
                                        }
                                        Ok(1) => {
                                            let _ = view.update_in(cx, |d, w, cx| {
                                                d.settings.confirm_exit_while_filtering = false;
                                                d.persist_settings();
                                                d.exit_confirmed = true;
                                                if let Some(handle) = d.notify_window.take() {
                                                    let _ = handle.update(cx, |_, nw, _| {
                                                        nw.remove_window()
                                                    });
                                                }
                                                w.remove_window();
                                            });
                                        }
                                        _ => {}
                                    }
                                })
                                .detach();
                                return;
                            }
                            if let Some(handle) = d.notify_window.take() {
                                let _ = handle.update(cx, |_, nw, _| nw.remove_window());
                            }
                        });
                        should_close
                    });
                    cx.new(|cx| Root::new(view, window, cx))
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
    Ok(())
}
