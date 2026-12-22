//! Live WFP packet event log and anti-spam blocked toast (100% Dark & Light theme aware).
use super::*;
use gpui_component::menu::ContextMenuExt;
use gpui_component::{button::Button, menu::DropdownMenu};
use menus::{command, copy};
use theme::{btn_ghost, btn_soft, count_pill, icon, status_badge};

use rivet_events::AggregatedEvent as Event;
use rivet_policy::Rule;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LogSort {
    Time,
    App,
    Proto,
    Remote,
    Count,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PacketSort {
    Time,
    App,
    Proto,
    Remote,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PacketFilter {
    All,
    Tcp,
    Udp,
    Out,
    In,
    Wan,
    Local,
}

impl PacketFilter {
    fn matches(self, e: &rivet_events::RawNetEvent) -> bool {
        let zone = rivet_policy::zone::NetworkZone::classify(e.remote.ip());
        match self {
            Self::All => true,
            Self::Tcp => e.protocol == 6,
            Self::Udp => e.protocol == 17,
            Self::Out => e.direction == Direction::Out,
            Self::In => e.direction == Direction::In,
            Self::Wan => zone == rivet_policy::zone::NetworkZone::Wan,
            Self::Local => zone != rivet_policy::zone::NetworkZone::Wan,
        }
    }
}

fn clock_ms(ms: u64) -> String {
    format!("{}.{:03}", clock(ms), ms % 1000)
}

pub(super) fn zone_label(zone: rivet_policy::zone::NetworkZone) -> &'static str {
    match zone {
        rivet_policy::zone::NetworkZone::Loopback => "Localhost",
        rivet_policy::zone::NetworkZone::Lan => {
            i18n::t("Локальная сеть (LAN)", "Local Network (LAN)")
        }
        rivet_policy::zone::NetworkZone::LinkLocal => "Link-Local",
        rivet_policy::zone::NetworkZone::Cgnat => "CGNAT / Mesh-VPN",
        rivet_policy::zone::NetworkZone::Wan => i18n::t("Интернет (WAN)", "Internet (WAN)"),
    }
}

fn ip_country_label(info: &rivet_windows::ipcheck::IpInfo) -> &str {
    if i18n::is_en() {
        if info.country.is_empty() {
            info.country_code.as_str()
        } else {
            info.country.as_str()
        }
    } else {
        info.country_ru()
    }
}

fn packet_source(e: &rivet_events::RawNetEvent) -> String {
    e.source_label.clone().unwrap_or_else(|| {
        if i18n::is_en() {
            format!("Filter #{}", e.filter_id)
        } else {
            format!("Фильтр #{}", e.filter_id)
        }
    })
}

fn matches_packet(e: &rivet_events::RawNetEvent, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    let src = packet_source(e);
    let zone = rivet_policy::zone::NetworkZone::classify(e.remote.ip());
    let local_str = e
        .local_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| format!(":{}", e.local_port));
    let searchable = format!(
        "{} {} {} {} {} {} {} #{} {}",
        e.app.as_deref().unwrap_or(""),
        local_str,
        e.remote,
        src,
        protocol(e.protocol),
        direction(e.direction),
        zone_label(zone),
        e.filter_id,
        clock_ms(e.timestamp_ms)
    )
    .to_lowercase();
    q.split_whitespace().all(|term| match term.split_once(':') {
        Some(("port", p)) => {
            p.parse::<u16>() == Ok(e.remote.port()) || p.parse::<u16>() == Ok(e.local_port)
        }
        Some(("filter", id)) => id.parse::<u64>() == Ok(e.filter_id),
        Some(("dir", d)) => matches!(
            (d, e.direction),
            ("in", Direction::In) | ("out", Direction::Out)
        ),
        Some(("app", s)) => e.app.as_ref().is_some_and(|a| a.to_lowercase().contains(s)),
        Some(("source", s)) => src.to_lowercase().contains(s),
        Some(("zone", s)) => {
            zone_label(zone).to_lowercase().contains(s) || zone.label().to_lowercase().contains(s)
        }
        Some(("proto", s)) => {
            protocol(e.protocol).eq_ignore_ascii_case(s) || s.parse::<u8>() == Ok(e.protocol)
        }
        _ => searchable.contains(term),
    })
}

fn raw_to_agg(e: &rivet_events::RawNetEvent) -> Event {
    Event {
        first_seen_ms: e.timestamp_ms,
        last_seen_ms: e.timestamp_ms,
        count: 1,
        app: e.app.clone(),
        direction: e.direction,
        protocol: e.protocol,
        local_addr: e.local_addr,
        remote: e.remote,
        action: e.action,
        filter_id: e.filter_id,
        layer_id: e.layer_id,
        source_label: packet_source(e),
        unknown_filter: e.source_label.is_none(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LogFilter {
    All,
    Tcp,
    Udp,
    Out,
    In,
}

impl LogFilter {
    fn matches(self, e: &Event) -> bool {
        match self {
            Self::All => true,
            Self::Tcp => e.protocol == 6,
            Self::Udp => e.protocol == 17,
            Self::Out => e.direction == Direction::Out,
            Self::In => e.direction == Direction::In,
        }
    }
}

fn clock(ms: u64) -> String {
    let local = rivet_windows::desktop::format_local_datetime(ms);
    local.rsplit(' ').next().unwrap_or_default().to_owned()
}

fn protocol(n: u8) -> String {
    match n {
        6 => "TCP".into(),
        17 => "UDP".into(),
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        58 => "ICMPv6".into(),
        0 => "—".into(),
        _ => n.to_string(),
    }
}

fn direction(d: Direction) -> &'static str {
    match d {
        Direction::Out => i18n::t("Исход.", "Out"),
        Direction::In => i18n::t("Вход.", "In"),
        Direction::Both => i18n::t("Оба", "Both"),
    }
}

fn matches_event(e: &Event, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    let searchable = format!(
        "{} {} {} {} {} {} #{} {}",
        e.app.as_deref().unwrap_or(""),
        e.remote,
        e.source_label,
        e.protocol,
        protocol(e.protocol),
        direction(e.direction),
        e.filter_id,
        clock(e.last_seen_ms)
    )
    .to_lowercase();
    q.split_whitespace().all(|term| match term.split_once(':') {
        Some(("port", p)) => p.parse::<u16>() == Ok(e.remote.port()),
        Some(("filter", id)) => id.parse::<u64>() == Ok(e.filter_id),
        Some(("dir", d)) => matches!(
            (d, e.direction),
            ("in", Direction::In) | ("out", Direction::Out)
        ),
        Some(("app", s)) => e.app.as_ref().is_some_and(|a| a.to_lowercase().contains(s)),
        Some(("source", s)) => e.source_label.to_lowercase().contains(s),
        Some(("proto", s)) => {
            protocol(e.protocol).eq_ignore_ascii_case(s) || s.parse::<u8>() == Ok(e.protocol)
        }
        _ => searchable.contains(term),
    })
}

pub(super) fn event_path(e: &Event) -> Option<&str> {
    e.app.as_deref().filter(|s| {
        std::path::Path::new(s).is_absolute()
            && !s.contains(['*', '?', '|', '\0'])
            && !s.starts_with(r"\\")
    })
}

/// Target that can be permanently allowed in the profile (EXE path, `System`, UWP SID, or service name).
pub(super) fn allow_target(e: &Event) -> Option<&str> {
    if let Some(p) = event_path(e) {
        return Some(p);
    }
    let s = e.app.as_deref()?;
    if s.eq_ignore_ascii_case("System") {
        return Some("System");
    }
    if s.starts_with("S-1-15-2-")
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
    {
        return Some(s);
    }
    if !s.is_empty()
        && !s.contains(['\\', '/', ':', '%', '*', '?', '|', ' ', '\0'])
        && !s.starts_with("PID ")
    {
        return Some(s);
    }
    None
}

pub(super) fn can_check(e: &Event) -> bool {
    matches!(e.protocol, 6 | 17)
        && e.remote.port() != 0
        && !e.remote.ip().is_unspecified()
        && e.direction != Direction::Both
        && event_path(e).is_some()
}

pub(super) fn can_create_rule(e: &Event) -> bool {
    allow_target(e).is_some()
        && matches!(e.protocol, 6 | 17)
        && e.remote.port() != 0
        && !e.remote.ip().is_unspecified()
        && e.direction != Direction::Both
}

fn event_rule(e: &Event) -> Option<Rule> {
    if !can_check(e) {
        return None;
    }
    let path = event_path(e)?;
    Some(Rule {
        name: format!("{} · {} {}", basename(path), protocol(e.protocol), e.remote),
        apps: vec![path.to_owned()],
        remote: rivet_core::parse_remote(&e.remote.to_string()).ok()?,
        action: Action::Block,
        protocol: Some(e.protocol),
        direction: e.direction,
        ..Rule::default_empty()
    })
}

pub(super) fn alert_rule(e: &Event) -> Option<Rule> {
    if !can_create_rule(e) {
        return None;
    }
    let target = allow_target(e)?;
    Some(Rule {
        name: format!(
            "{} · {} {}",
            basename(target),
            protocol(e.protocol),
            e.remote
        ),
        apps: vec![target.to_owned()],
        remote: rivet_core::parse_remote(&e.remote.to_string()).ok()?,
        action: Action::Allow,
        protocol: Some(e.protocol),
        direction: e.direction,
        ..Rule::default_empty()
    })
}

fn scoped_alert_rule(e: &Event, port_only: bool) -> Option<Rule> {
    let mut rule = alert_rule(e)?;
    if port_only {
        rule.remote = rivet_core::parse_remote(&e.remote.port().to_string()).ok()?;
        rule.name = format!(
            "{} · {} *:{}",
            basename(&rule.apps[0]),
            protocol(e.protocol),
            e.remote.port()
        );
    }
    Some(rule)
}

fn same_alert_rule(existing: &Rule, candidate: &Rule) -> bool {
    if existing.apps.len() != 1
        || candidate.apps.len() != 1
        || !rivet_policy::same_app(&existing.apps[0], &candidate.apps[0])
    {
        return false;
    }
    let mut normalized = candidate.clone();
    normalized.apps.clone_from(&existing.apps);
    normalized.name.clone_from(&existing.name);
    normalized.comment.clone_from(&existing.comment);
    &normalized == existing
}

fn empty_message(
    filtered: bool,
    logging: bool,
    protection: Option<bool>,
    active_sub: bool,
) -> (&'static str, &'static str) {
    if filtered {
        (
            i18n::t("Совпадений нет", "No matches"),
            i18n::t(
                "Измените запрос или очистите поиск клавишей Esc.",
                "Adjust your query or press Esc to clear the search.",
            ),
        )
    } else if !logging {
        (
            i18n::t("Журнал выключен", "Logging is disabled"),
            i18n::t(
                "В настройках включите запись событий в журнал.",
                "Enable event logging in Settings.",
            ),
        )
    } else if protection.is_none() {
        (
            i18n::t("Статус защиты неизвестен", "Protection status unknown"),
            i18n::t(
                "Windows не предоставила доступ к WFP. Проверьте права администратора.",
                "Windows denied access to WFP. Check administrator privileges.",
            ),
        )
    } else if protection == Some(false) {
        (
            i18n::t("Защита не активна", "Protection is inactive"),
            i18n::t(
                "Для сбора блокировок WFP включите защиту с правами администратора.",
                "Enable protection with administrator privileges to capture WFP blocks.",
            ),
        )
    } else if !active_sub {
        (
            i18n::t("Не удалось подключиться к WFP", "Failed to connect to WFP"),
            i18n::t(
                "Проверьте права администратора и обновите состояние защиты.",
                "Check administrator privileges and refresh protection status.",
            ),
        )
    } else {
        (
            i18n::t("Ожидание блокировок", "Waiting for blocked events"),
            i18n::t(
                "Здесь появятся отклонённые подключения. Повторные попытки объединяются за 3 секунды.",
                "Blocked connections will appear here. Repeated attempts are aggregated over 3 seconds.",
            ),
        )
    }
}

pub(super) fn zone_denied(policy: &rivet_policy::Policy, e: &Event) -> bool {
    e.app
        .as_deref()
        .and_then(|a| policy.app_zones.get(&a.to_lowercase()))
        .and_then(|zones| zones.get(&rivet_policy::NetworkZone::classify(e.remote.ip())))
        == Some(&Action::Block)
}

pub(super) fn alert_zone_key(app: Option<&str>, ip: std::net::IpAddr) -> String {
    let base = app
        .filter(|s| !s.is_empty())
        .unwrap_or("system-unresolved")
        .to_lowercase();
    let z = match rivet_policy::zone::NetworkZone::classify(ip) {
        rivet_policy::zone::NetworkZone::Loopback => "lo",
        rivet_policy::zone::NetworkZone::Lan => "lan",
        rivet_policy::NetworkZone::LinkLocal => "link",
        rivet_policy::zone::NetworkZone::Cgnat => "vpn",
        rivet_policy::zone::NetworkZone::Wan => "wan",
    };
    format!("{base}#{z}")
}

impl Desktop {
    fn check_event(&mut self, e: &Event, w: &mut Window, cx: &mut Context<Self>) {
        if !can_check(e) {
            return;
        }
        self.clear_search(w, cx);
        self.switch(Tab::Test);
        self.inspect_flow = e.app.clone().map(|app| (app, e.remote));
        self.test_app = None;
        self.udp = e.protocol == 17;
        self.inbound = e.direction == Direction::In;
        cx.notify();
    }

    pub(super) fn edit_event(&mut self, e: &Event, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(rule) = event_rule(e) {
            self.open_editor(None, rule, w, cx);
        }
    }

    pub(super) fn allow_app_from_alert(&mut self, path: &str, cx: &mut Context<Self>) {
        if let Err(err) = self.model.add_app(path).and_then(|i| {
            self.toggle(i, true);
            self.save()
        }) {
            self.notice = err;
            cx.notify();
            return;
        }
        let base = path.to_lowercase();
        let until = std::time::Instant::now()
            + std::time::Duration::from_secs(self.settings.notify_mute_secs.clamp(5, 300));
        for z in ["lo", "lan", "link", "vpn", "wan"] {
            self.muted_alerts.insert(format!("{base}#{z}"), until);
        }
        self.alerts.retain(|e| {
            !e.app
                .as_deref()
                .is_some_and(|a| rivet_policy::same_app(a, path))
        });
        self.sync_notify_window(cx);
        cx.notify();
    }

    pub(super) fn decide_zone_from_alert(
        &mut self,
        e: &Event,
        action: Action,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = allow_target(e) else {
            self.dismiss_alert_app(e.app.as_deref(), e.remote.ip(), cx);
            return;
        };
        let zone = rivet_policy::NetworkZone::classify(e.remote.ip());
        match self
            .model
            .set_app_zone(target, zone, action)
            .and_then(|_| self.save())
        {
            Ok(()) => {
                let key = alert_zone_key(e.app.as_deref(), e.remote.ip());
                self.muted_alerts.insert(
                    key.clone(),
                    std::time::Instant::now()
                        + std::time::Duration::from_secs(
                            self.settings.notify_mute_secs.clamp(5, 300),
                        ),
                );
                self.alerts
                    .retain(|ev| alert_zone_key(ev.app.as_deref(), ev.remote.ip()) != key);
                self.folded[usize::from(action == Action::Allow)] = false;
                self.sync_notify_window(cx);
            }
            Err(err) => self.notice = err,
        }
        cx.notify();
    }

    pub(super) fn allow_scoped_rule_from_alert(
        &mut self,
        e: &Event,
        port_only: bool,
        cx: &mut Context<Self>,
    ) {
        let Some(rule) = scoped_alert_rule(e, port_only) else {
            return;
        };
        let result = if let Some(i) = self
            .model
            .doc
            .rules
            .iter()
            .position(|r| same_alert_rule(r, &rule))
        {
            self.model.doc.flags[self.model.doc.apps.len() + i] = true;
            self.model.rebuild();
            Ok(())
        } else {
            self.model.add_scoped_rule(rule).map(|_| ())
        };
        match result.and_then(|_| self.save()) {
            Ok(()) => {
                self.alerts.retain(|other| {
                    !(other.app.as_deref().is_some_and(|a| {
                        rivet_policy::same_app(a, allow_target(e).unwrap_or_default())
                    }) && other.protocol == e.protocol
                        && other.direction == e.direction
                        && other.remote.port() == e.remote.port()
                        && (port_only || other.remote == e.remote))
                });
                self.sync_notify_window(cx);
            }
            Err(err) => self.notice = err,
        }
        cx.notify();
    }

    pub(super) fn allow_app_timer_from_alert(
        &mut self,
        path: &str,
        minutes: u64,
        cx: &mut Context<Self>,
    ) {
        self.alerts.retain(|e| {
            !e.app
                .as_deref()
                .is_some_and(|a| rivet_policy::same_app(a, path))
        });
        self.change_timer(path, Some(minutes), cx);
        self.sync_notify_window(cx);
        cx.notify();
    }

    pub(super) fn dismiss_alert_app(
        &mut self,
        app: Option<&str>,
        ip: std::net::IpAddr,
        cx: &mut Context<Self>,
    ) {
        let key = alert_zone_key(app, ip);
        self.muted_alerts.insert(
            key.clone(),
            std::time::Instant::now() + std::time::Duration::from_secs(600),
        );
        self.alerts
            .retain(|e| alert_zone_key(e.app.as_deref(), e.remote.ip()) != key);
        self.sync_notify_window(cx);
        cx.notify();
    }

    pub(super) fn dismiss_all_alerts(&mut self, cx: &mut Context<Self>) {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(600);
        for e in &self.alerts {
            let key = alert_zone_key(e.app.as_deref(), e.remote.ip());
            self.muted_alerts.insert(key, until);
        }
        self.alerts.clear();
        self.sync_notify_window(cx);
        cx.notify();
    }

    pub(super) fn push_test_alert(&mut self, cx: &mut Context<Self>) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let sys32 = std::env::var_os("SystemRoot")
            .map(|root| std::path::PathBuf::from(root).join("System32"))
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32"));
        let cmd_path = sys32.join("cmd.exe").to_string_lossy().into_owned();
        let notepad_path = sys32.join("notepad.exe").to_string_lossy().into_owned();
        let already_has_cmd = self.alerts.iter().any(|e| {
            e.app
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&cmd_path))
        });
        let (sample_app, remote) = if already_has_cmd {
            (
                notepad_path,
                std::net::SocketAddr::from(([8, 8, 8, 8], 443)),
            )
        } else {
            (cmd_path, std::net::SocketAddr::from(([1, 1, 1, 1], 443)))
        };
        self.muted_alerts
            .remove(&alert_zone_key(Some(&sample_app), remote.ip()));
        self.alerts.push(rivet_events::AggregatedEvent {
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            app: Some(sample_app),
            direction: Direction::Out,
            protocol: 6,
            local_addr: None,
            remote,
            action: Action::Block,
            filter_id: 0,
            layer_id: 48,
            source_label: r"Rivetwall\BlockOutbound".into(),
            unknown_filter: false,
            count: 1,
        });
        if self.settings.notification_sound {
            rivet_windows::sound::play_preview();
        }
        self.sync_notify_window(cx);
        cx.notify();
    }

    pub(super) fn lookup_log_ip(&mut self, ip: std::net::IpAddr, cx: &mut Context<Self>) {
        if !self.settings.ipcheck_enabled
            || rivet_policy::zone::NetworkZone::classify(ip) != rivet_policy::zone::NetworkZone::Wan
            || self.log_ip_info.contains_key(&ip)
            || !self.log_ip_pending.insert(ip)
        {
            return;
        }
        cx.spawn(async move |this, cx| {
            let info = cx
                .background_executor()
                .spawn(async move { rivet_windows::ipcheck::lookup(ip) })
                .await;
            let _ = this.update(cx, |d, cx| {
                d.log_ip_pending.remove(&ip);
                d.log_ip_info.insert(ip, info);
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn export_log_csv(&mut self) {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join("Rivetwall");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.notice = if i18n::is_en() {
                format!("Log export error: {e}")
            } else {
                format!("Ошибка экспорта журнала: {e}")
            };
            return;
        }
        let path = dir.join("events.csv");
        let mut csv = String::from(
            "timestamp_ms,app,direction,protocol,local,remote,action,count,filter_id,layer,source\n",
        );
        for ev in &self.log_entries {
            let app = ev.app.as_deref().unwrap_or("");
            let local = ev.local_addr.map(|a| a.to_string()).unwrap_or_default();
            let layer = rivet_events::layer_name(ev.layer_id);
            csv.push_str(&format!(
                "{},\"{}\",{:?},{},{},{},{:?},{},{},{},\"{}\"\n",
                ev.last_seen_ms,
                app.replace('"', "\"\""),
                ev.direction,
                ev.protocol,
                local,
                ev.remote,
                ev.action,
                ev.count,
                ev.filter_id,
                layer,
                ev.source_label.replace('"', "\"\"")
            ));
        }
        match rivet_import::write_atomic(&path, csv.as_bytes()) {
            Ok(()) => {
                self.notice = if i18n::is_en() {
                    format!("Log saved: {}", path.display())
                } else {
                    format!("Журнал сохранён: {}", path.display())
                }
            }
            Err(e) => {
                self.notice = if i18n::is_en() {
                    format!("Log export error: {e}")
                } else {
                    format!("Ошибка экспорта журнала: {e}")
                }
            }
        }
    }

    pub(super) fn export_log_json(&mut self) {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join("Rivetwall");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.notice = if i18n::is_en() {
                format!("Log export error: {e}")
            } else {
                format!("Ошибка экспорта журнала: {e}")
            };
            return;
        }
        let path = dir.join("events.json");
        match serde_json::to_vec_pretty(&self.log_entries)
            .map_err(|e| e.to_string())
            .and_then(|bytes| rivet_import::write_atomic(&path, &bytes))
        {
            Ok(()) => {
                self.notice = if i18n::is_en() {
                    format!("JSON log saved: {}", path.display())
                } else {
                    format!("Журнал JSON сохранён: {}", path.display())
                }
            }
            Err(e) => {
                self.notice = if i18n::is_en() {
                    format!("Log export error: {e}")
                } else {
                    format!("Ошибка экспорта журнала: {e}")
                }
            }
        }
    }

    pub(super) fn log_view(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let dropped = self
            .event_sub
            .as_ref()
            .map(|s| s.dropped_total())
            .unwrap_or(0);
        let active_sub = self.event_sub.is_some();

        let mut log_seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg));
        for (idx, (f, label)) in [
            (LogFilter::All, i18n::t("Все", "All")),
            (LogFilter::Tcp, "TCP"),
            (LogFilter::Udp, "UDP"),
            (LogFilter::Out, i18n::t("Исход.", "Out")),
            (LogFilter::In, i18n::t("Вход.", "In")),
        ]
        .into_iter()
        .enumerate()
        {
            log_seg = log_seg.child(
                seg_item(("lf", idx), label, self.log_filter == f, p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.log_filter = f;
                        cx.notify()
                    },
                )),
            );
        }

        let file_owner = cx.weak_entity();
        let file_on = self.settings.file_logging;
        let count_text = if dropped > 0 {
            if i18n::is_en() {
                format!("{} · dropped: {dropped}", self.log_entries.len())
            } else {
                format!("{} · потерь: {dropped}", self.log_entries.len())
            }
        } else if i18n::is_en() {
            format!("Entries: {}", self.log_entries.len())
        } else {
            format!("Записей: {}", self.log_entries.len())
        };
        let status_bar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .gap_y_1p5()
            .px_5()
            .py_2p5()
            .border_b_1()
            .border_color(rgb(p.border))
            .flex_shrink_0()
            .child(log_seg)
            .child(if self.log_paused {
                status_badge(
                    i18n::t("На паузе", "Paused"),
                    p.amber,
                    p.amber_soft,
                    p.amber_border,
                )
            } else if active_sub && self.settings.logging_enabled {
                status_badge(
                    i18n::t("WFP активен", "WFP active"),
                    p.green,
                    p.green_soft,
                    p.green_border,
                )
            } else if !self.settings.logging_enabled {
                status_badge(
                    i18n::t("Журнал выкл.", "Log off"),
                    p.amber,
                    p.amber_soft,
                    p.amber_border,
                )
            } else {
                status_badge(
                    i18n::t("Нет подписки WFP", "No WFP subscription"),
                    p.text_muted,
                    p.surface_alt,
                    p.border,
                )
            })
            .child(count_pill(count_text, p.text_secondary, p.surface_alt))
            .child(div().flex_1().min_w(px(8.)))
            .child(
                btn_soft(
                    "log-pause",
                    if self.log_paused {
                        i18n::t("Продолжить", "Resume")
                    } else {
                        i18n::t("Пауза", "Pause")
                    },
                    None,
                    p,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.log_paused = !this.log_paused;
                    cx.notify()
                })),
            )
            .child(
                btn_ghost("log-clear", i18n::t("Очистить", "Clear"), Some(I::Trash), p).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.event_agg.flush_all();
                        this.log_selection = None;
                        this.log_cleared_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |t| t.as_millis() as u64);
                        this.log_entries.clear();
                        this.alerts.clear();
                        this.notice = i18n::t("Журнал очищен", "Log cleared").into();
                        cx.notify()
                    }),
                ),
            )
            .child(
                Button::new("log-file-menu")
                    .small()
                    .label(if file_on {
                        i18n::t("Файл · вкл ▾", "File · on ▾")
                    } else {
                        i18n::t("Файл · выкл ▾", "File · off ▾")
                    })
                    .dropdown_menu(move |mut menu, _, _| {
                        menu = menu.item(command(
                            &file_owner,
                            if file_on {
                                i18n::t("Отключить запись в файл", "Disable file logging")
                            } else {
                                i18n::t("Включить запись в файл", "Enable file logging")
                            },
                            I::FileText,
                            |d, _, cx| {
                                d.settings.file_logging = !d.settings.file_logging;
                                if d.settings.file_logging
                                    && let Err(e) = runtime::append_events(&[])
                                {
                                    d.settings.file_logging = false;
                                    d.notice = e;
                                }
                                d.confirm_clear = false;
                                d.persist_settings();
                                cx.notify()
                            },
                        ));
                        if file_on {
                            menu = menu
                                .separator()
                                .item(command(
                                    &file_owner,
                                    i18n::t("Открыть файл (events.log)", "Open file (events.log)"),
                                    I::FolderOpen,
                                    |d, _, cx| {
                                        if let Err(e) = runtime::log_path().and_then(|path| {
                                            std::process::Command::new("notepad.exe")
                                                .arg(path)
                                                .spawn()
                                                .map_err(|e| e.to_string())
                                        }) {
                                            d.notice = e;
                                        }
                                        cx.notify()
                                    },
                                ))
                                .item(command(
                                    &file_owner,
                                    i18n::t("Очистить файл журнала", "Clear log file"),
                                    I::Trash,
                                    |d, _, cx| {
                                        d.notice = runtime::log_path()
                                            .and_then(|path| {
                                                std::fs::write(path, []).map_err(|e| e.to_string())
                                            })
                                            .map(|_| {
                                                i18n::t("Файл журнала очищен", "Log file cleared")
                                                    .into()
                                            })
                                            .unwrap_or_else(|e| e);
                                        d.confirm_clear = false;
                                        cx.notify()
                                    },
                                ));
                        }
                        menu
                    }),
            )
            .child({
                let cols_owner = cx.weak_entity();
                let cols = self.settings.columns.clone();
                Button::new("log-cols")
                    .small()
                    .label(i18n::t("Столбцы ▾", "Columns ▾"))
                    .dropdown_menu(move |menu, _, _| {
                        let chk = |on: bool, name: &str| {
                            if on {
                                format!("✓  {name}")
                            } else {
                                format!("     {name}")
                            }
                        };
                        menu.item(command(
                            &cols_owner,
                            chk(cols.log_time, i18n::t("Время", "Time")),
                            I::FileClock,
                            |d, _, cx| {
                                d.settings.columns.log_time = !d.settings.columns.log_time;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.log_proto, i18n::t("Протокол", "Protocol")),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.log_proto = !d.settings.columns.log_proto;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.log_dir, i18n::t("Направление", "Direction")),
                            I::ArrowDownUp,
                            |d, _, cx| {
                                d.settings.columns.log_dir = !d.settings.columns.log_dir;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(
                                cols.log_remote,
                                i18n::t("Удалённый адрес", "Remote address"),
                            ),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.log_remote = !d.settings.columns.log_remote;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.log_count, i18n::t("Повторы (Раз)", "Repeats (Count)")),
                            I::ListChecks,
                            |d, _, cx| {
                                d.settings.columns.log_count = !d.settings.columns.log_count;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.log_filter, i18n::t("Фильтр WFP", "WFP Filter")),
                            I::Shield,
                            |d, _, cx| {
                                d.settings.columns.log_filter = !d.settings.columns.log_filter;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                    })
            });
        let mut visible: Vec<_> = self
            .log_entries
            .iter()
            .enumerate()
            .filter(|(_, e)| self.log_filter.matches(e) && matches_event(e, q))
            .map(|(i, _)| i)
            .collect();
        let lsort = self.log_sort;
        let ldesc = self.log_sort_desc;
        visible.sort_by(|&a, &b| {
            let ea = &self.log_entries[a];
            let eb = &self.log_entries[b];
            let ord = match lsort {
                LogSort::Time => ea.last_seen_ms.cmp(&eb.last_seen_ms),
                LogSort::App => {
                    let no_path = i18n::t("без пути", "no path");
                    let na = ea
                        .app
                        .as_deref()
                        .map(basename)
                        .unwrap_or(no_path)
                        .to_ascii_lowercase();
                    let nb = eb
                        .app
                        .as_deref()
                        .map(basename)
                        .unwrap_or(no_path)
                        .to_ascii_lowercase();
                    na.cmp(&nb)
                        .then_with(|| ea.last_seen_ms.cmp(&eb.last_seen_ms))
                }
                LogSort::Proto => ea.protocol.cmp(&eb.protocol),
                LogSort::Remote => ea.remote.cmp(&eb.remote),
                LogSort::Count => ea.count.cmp(&eb.count),
            };
            if ldesc { ord.reverse() } else { ord }
        });
        let empty = visible.is_empty();
        let selected = self.log_selection.as_ref().filter(|e| {
            self.log_filter.matches(e) && matches_event(e, q) && self.log_entries.contains(e)
        });
        let lhdr = |base: &str, col: LogSort| {
            if self.log_sort == col {
                format!("{base} {}", if self.log_sort_desc { "▼" } else { "▲" })
            } else {
                base.to_owned()
            }
        };
        let lc = &self.settings.columns;
        let header = div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .h(px(28.))
            .flex_shrink_0()
            .bg(rgb(p.surface_alt))
            .border_b_1()
            .border_color(rgb(p.border))
            .text_size(px(11.5))
            .text_color(rgb(p.text_secondary))
            .when(lc.log_time, |h| {
                h.child(
                    cell(68., lhdr(i18n::t("Время", "Time"), LogSort::Time))
                        .id("log-hdr-time")
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.log_sort == LogSort::Time {
                                d.log_sort_desc = !d.log_sort_desc;
                            } else {
                                d.log_sort = LogSort::Time;
                                d.log_sort_desc = true;
                            }
                            cx.notify()
                        })),
                )
            })
            .child(
                cell(154., lhdr(i18n::t("Приложение", "App"), LogSort::App))
                    .id("log-hdr-app")
                    .cursor_pointer()
                    .hover(move |s| s.text_color(rgb(p.text)))
                    .on_click(cx.listener(|d, _, _, cx| {
                        if d.log_sort == LogSort::App {
                            d.log_sort_desc = !d.log_sort_desc;
                        } else {
                            d.log_sort = LogSort::App;
                            d.log_sort_desc = false;
                        }
                        cx.notify()
                    })),
            )
            .when(lc.log_proto, |h| {
                h.child(
                    cell(52., lhdr(i18n::t("Прот.", "Proto"), LogSort::Proto))
                        .id("log-hdr-proto")
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.log_sort == LogSort::Proto {
                                d.log_sort_desc = !d.log_sort_desc;
                            } else {
                                d.log_sort = LogSort::Proto;
                                d.log_sort_desc = false;
                            }
                            cx.notify()
                        })),
                )
            })
            .when(lc.log_dir, |h| h.child(cell(50., i18n::t("Напр.", "Dir."))))
            .when(lc.log_remote, |h| {
                h.child(
                    div()
                        .id("log-hdr-remote")
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .child(lhdr(
                            i18n::t("Удалённый адрес", "Remote address"),
                            LogSort::Remote,
                        ))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.log_sort == LogSort::Remote {
                                d.log_sort_desc = !d.log_sort_desc;
                            } else {
                                d.log_sort = LogSort::Remote;
                                d.log_sort_desc = false;
                            }
                            cx.notify()
                        })),
                )
            })
            .when(lc.log_count, |h| {
                h.child(
                    cell(48., lhdr(i18n::t("Раз", "Count"), LogSort::Count))
                        .id("log-hdr-cnt")
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.log_sort == LogSort::Count {
                                d.log_sort_desc = !d.log_sort_desc;
                            } else {
                                d.log_sort = LogSort::Count;
                                d.log_sort_desc = true;
                            }
                            cx.notify()
                        })),
                )
            })
            .when(lc.log_filter, |h| {
                h.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(i18n::t("Фильтр WFP", "WFP Filter")),
                )
            });
        let list = uniform_list(
            "log-list",
            visible.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                let p = this.palette();
                range
                    .filter_map(|pos| {
                        let idx = *visible.get(pos)?;
                        let e = this.log_entries.get(idx)?;
                        let active = this.log_selection.as_ref() == Some(e);
                        let owner = cx.weak_entity();
                        let clicked = e.clone();
                        let item = e.clone();
                        let own_filter =
                            e.source_label.to_ascii_lowercase().starts_with("rivetwall");
                        let remote_display = if this.settings.show_port_services {
                            notify_window::format_addr_with_service(e.remote)
                        } else {
                            e.remote.to_string()
                        };
                        let lc = &this.settings.columns;
                        let app_icon = e
                            .app
                            .as_deref()
                            .map(|path| {
                                this.system.app_icon_sized(
                                    path,
                                    false,
                                    this.settings.show_app_icons,
                                    p.text_muted,
                                    p.red,
                                    14.,
                                )
                            })
                            .unwrap_or_else(|| icon(I::Shield, p.text_muted).into_any_element());
                        Some(
                            div()
                                .id(("log-row", idx))
                                .relative()
                                .flex()
                                .items_center()
                                .gap_2()
                                .px_3()
                                .h(px(26.))
                                .w_full()
                                .cursor_pointer()
                                .bg(rgb(if active { p.accent_soft } else { p.surface }))
                                .border_b_1()
                                .border_color(rgb(p.border_subtle))
                                .hover(move |s| {
                                    s.bg(rgb(if active { p.accent_soft } else { p.hover }))
                                })
                                .when(this.settings.show_status_stripes, |d| {
                                    d.child(
                                        div()
                                            .absolute()
                                            .left_0()
                                            .top_0()
                                            .bottom_0()
                                            .w(px(3.))
                                            .bg(rgb(if own_filter { p.red } else { p.amber })),
                                    )
                                })
                                .text_size(px(11.5))
                                .text_color(rgb(p.text_secondary))
                                .when(lc.log_time, |d| {
                                    d.child(
                                        cell(68., clock(e.last_seen_ms)).font_family("Consolas"),
                                    )
                                })
                                .child(
                                    div()
                                        .w(px(154.))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap_1p5()
                                        .min_w_0()
                                        .child(app_icon)
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(p.text))
                                                .child(
                                                    e.app
                                                        .as_deref()
                                                        .map(basename)
                                                        .unwrap_or(i18n::t("Без пути", "No path"))
                                                        .to_owned(),
                                                ),
                                        ),
                                )
                                .when(lc.log_proto, |d| d.child(cell(52., protocol(e.protocol))))
                                .when(lc.log_dir, |d| d.child(cell(50., direction(e.direction))))
                                .when(lc.log_remote, |d| {
                                    d.child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_family("Consolas")
                                            .text_color(rgb(p.text))
                                            .child(remote_display),
                                    )
                                })
                                .when(lc.log_count, |d| {
                                    d.child(cell(48., format!("×{}", e.count)))
                                })
                                .when(lc.log_filter, |d| {
                                    d.child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .child(e.source_label.clone()),
                                    )
                                })
                                .on_click(cx.listener(move |d, _, _, cx| {
                                    d.log_selection = (!active).then(|| clicked.clone());
                                    if !active {
                                        d.lookup_log_ip(clicked.remote.ip(), cx);
                                    }
                                    cx.notify()
                                }))
                                .context_menu(move |menu, _, _| {
                                    let mut menu = menu.min_w(px(236.));
                                    if can_check(&item) {
                                        let check = item.clone();
                                        let draft = item.clone();
                                        menu = menu
                                            .item(command(
                                                &owner,
                                                i18n::t("Проверить правила", "Check rules"),
                                                I::Search,
                                                move |d, w, cx| d.check_event(&check, w, cx),
                                            ))
                                            .item(command(
                                                &owner,
                                                i18n::t(
                                                    "Создать правило для адреса…",
                                                    "Create rule for address…",
                                                ),
                                                I::Plus,
                                                move |d, w, cx| d.edit_event(&draft, w, cx),
                                            ))
                                            .separator();
                                    }
                                    if let Some(path) = &item.app {
                                        menu = menu.item(copy(
                                            i18n::t("Копировать путь", "Copy path"),
                                            path.clone(),
                                        ));
                                    }
                                    menu.item(copy(
                                        i18n::t("Копировать адрес", "Copy address"),
                                        item.remote.to_string(),
                                    ))
                                    .item(copy(
                                        i18n::t("Копировать источник", "Copy source"),
                                        item.source_label.clone(),
                                    ))
                                    .item(copy(
                                        i18n::t("Копировать ID фильтра", "Copy filter ID"),
                                        item.filter_id.to_string(),
                                    ))
                                })
                                .into_any_element(),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1()
        .min_h_0();

        let (title, hint) = empty_message(
            !self.log_entries.is_empty(),
            self.settings.logging_enabled,
            self.status_known.then_some(self.filtering),
            active_sub,
        );
        let card = list_area(p)
            .child(header)
            .when(empty, |v| {
                v.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap_1p5()
                        .py_10()
                        .text_color(rgb(p.text_muted))
                        .child(icon(I::FileText, p.text_muted))
                        .child(title)
                        .child(div().text_size(px(12.)).child(hint)),
                )
            })
            .child(scroll_list(list, &self.scroll.log))
            .when_some(selected, |card, e| {
                let check = e.clone();
                let draft = e.clone();
                card.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_shrink_0()
                        .gap_1()
                        .px_3()
                        .py_2()
                        .bg(rgb(p.surface_alt))
                        .border_t_1()
                        .border_color(rgb(p.border))
                        .text_size(px(12.))
                        .text_color(rgb(p.text_secondary))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .gap_y_1()
                                .child(status_badge(
                                    i18n::t("Блокировка", "Blocked"),
                                    p.red,
                                    p.red_soft,
                                    p.red_border,
                                ))
                                .child(format!(
                                    "#{} · {}–{} · ×{}",
                                    e.filter_id,
                                    clock(e.first_seen_ms),
                                    clock(e.last_seen_ms),
                                    e.count
                                ))
                                .child(div().flex_1())
                                .when(can_check(e), |bar| {
                                    bar.child(
                                        btn_soft(
                                            "check-log",
                                            i18n::t("Проверить", "Check"),
                                            Some(I::Search),
                                            p,
                                        )
                                        .on_click(
                                            cx.listener(move |d, _, w, cx| {
                                                d.check_event(&check, w, cx)
                                            }),
                                        ),
                                    )
                                    .child(
                                        btn_soft(
                                            "rule-log",
                                            i18n::t("Правило…", "Rule…"),
                                            Some(I::Plus),
                                            p,
                                        )
                                        .on_click(
                                            cx.listener(move |d, _, w, cx| {
                                                d.edit_event(&draft, w, cx)
                                            }),
                                        ),
                                    )
                                })
                                .child(btn_ghost("close-log", "", Some(I::X), p).on_click(
                                    cx.listener(|d, _, _, cx| {
                                        d.log_selection = None;
                                        cx.notify()
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .gap_y_1()
                                .truncate()
                                .text_color(rgb(p.text))
                                .child(e.source_label.clone())
                                .child({
                                    let ip = e.remote.ip();
                                    let zone = rivet_policy::zone::NetworkZone::classify(ip);
                                    if zone == rivet_policy::zone::NetworkZone::Wan
                                        && self.settings.ipcheck_enabled
                                    {
                                        match self.log_ip_info.get(&ip) {
                                            Some(Some(info)) => div()
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child("·")
                                                .when_some(
                                                    flags::flag_element(&info.country_code, p),
                                                    |d, flag| d.child(flag),
                                                )
                                                .child(format!(
                                                    "{} · {}",
                                                    ip_country_label(info),
                                                    info.hosting_label()
                                                ))
                                                .into_any_element(),
                                            None if self.log_ip_pending.contains(&ip) => div()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child("· IPCheck…")
                                                .into_any_element(),
                                            _ => div()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child(format!("· {}", zone_label(zone)))
                                                .into_any_element(),
                                        }
                                    } else {
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(rgb(p.text_secondary))
                                            .child(format!("· {}", zone_label(zone)))
                                            .into_any_element()
                                    }
                                }),
                        )
                        .child(div().truncate().child(e.app.clone().unwrap_or_else(|| {
                            i18n::t(
                                "Путь к приложению недоступен",
                                "Application path unavailable",
                            )
                            .into()
                        })))
                        .child(div().font_family("Consolas").child({
                            let flow = match e.local_addr {
                                Some(local) => format!("{local} → {}", e.remote),
                                None => e.remote.to_string(),
                            };
                            let layer = rivet_events::layer_name(e.layer_id);
                            if layer.is_empty() {
                                format!(
                                    "{} · {} · {flow}",
                                    direction(e.direction),
                                    protocol(e.protocol),
                                )
                            } else {
                                format!(
                                    "{} · {} · {flow} · {layer}",
                                    direction(e.direction),
                                    protocol(e.protocol),
                                )
                            }
                        })),
                )
            });

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(status_bar)
            .when(self.settings.show_section_hints, |d| {
                d.child(
                    div()
                        .px_5()
                        .py_1p5()
                        .bg(rgb(p.surface_alt))
                        .border_b_1()
                        .border_color(rgb(p.border_subtle))
                        .text_size(px(12.))
                        .text_color(rgb(p.text_muted))
                        .child(i18n::t(
                            "Подключения, заблокированные файрволом (WFP) за текущий сеанс. Показывает, какой именно фильтр остановил пакет. Поиск поддерживает port:, proto:, dir:, filter:, app:, source:.",
                            "Connections blocked by the firewall (WFP) during the current session. Shows which filter stopped the packet. Search supports port:, proto:, dir:, filter:, app:, source:.",
                        )),
                )
            })
            .child(card)
    }

    pub(super) fn export_packets_csv(&mut self) {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join("Rivetwall");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.notice = if i18n::is_en() {
                format!("Packet log export error: {e}")
            } else {
                format!("Ошибка экспорта лога пакетов: {e}")
            };
            return;
        }
        let path = dir.join("packets.csv");
        let mut csv = String::from(
            "timestamp_ms,app,direction,protocol,local,remote,zone,filter_id,layer,source\n",
        );
        for ev in &self.packet_entries {
            let app = ev.app.as_deref().unwrap_or("");
            let local = ev
                .local_addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| format!(":{}", ev.local_port));
            let zone = zone_label(rivet_policy::zone::NetworkZone::classify(ev.remote.ip()));
            let layer = rivet_events::layer_name(ev.layer_id);
            let src = packet_source(ev);
            csv.push_str(&format!(
                "{},\"{}\",{:?},{},{},{},\"{}\",{},{},\"{}\"\n",
                ev.timestamp_ms,
                app.replace('"', "\"\""),
                ev.direction,
                ev.protocol,
                local,
                ev.remote,
                zone,
                ev.filter_id,
                layer,
                src.replace('"', "\"\"")
            ));
        }
        match rivet_import::write_atomic(&path, csv.as_bytes()) {
            Ok(()) => {
                self.notice = if i18n::is_en() {
                    format!("Packet log saved: {}", path.display())
                } else {
                    format!("Лог пакетов сохранён: {}", path.display())
                }
            }
            Err(e) => {
                self.notice = if i18n::is_en() {
                    format!("Packet log export error: {e}")
                } else {
                    format!("Ошибка экспорта лога пакетов: {e}")
                }
            }
        }
    }

    pub(super) fn packet_log_view(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let active_sub = self.event_sub.is_some();

        let mut seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg));
        for (idx, (f, label)) in [
            (PacketFilter::All, i18n::t("Все", "All")),
            (PacketFilter::Tcp, "TCP"),
            (PacketFilter::Udp, "UDP"),
            (PacketFilter::Out, i18n::t("Исход.", "Out")),
            (PacketFilter::In, i18n::t("Вход.", "In")),
            (PacketFilter::Wan, "WAN"),
            (PacketFilter::Local, i18n::t("Локальные", "Local")),
        ]
        .into_iter()
        .enumerate()
        {
            seg = seg.child(
                seg_item(("pf", idx), label, self.packet_filter == f, p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.packet_filter = f;
                        cx.notify()
                    },
                )),
            );
        }

        let toolbar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .gap_y_1p5()
            .px_5()
            .py_2p5()
            .border_b_1()
            .border_color(rgb(p.border))
            .flex_shrink_0()
            .child(seg)
            .child(if self.packet_paused {
                status_badge(
                    i18n::t("На паузе", "Paused"),
                    p.amber,
                    p.amber_soft,
                    p.amber_border,
                )
            } else if active_sub && self.settings.logging_enabled {
                status_badge(
                    i18n::t("Поток WFP", "WFP stream"),
                    p.green,
                    p.green_soft,
                    p.green_border,
                )
            } else {
                status_badge(
                    i18n::t("Остановлен", "Stopped"),
                    p.text_muted,
                    p.surface_alt,
                    p.border,
                )
            })
            .child(count_pill(
                if i18n::is_en() {
                    format!("Packets: {}", self.packet_entries.len())
                } else {
                    format!("Пакетов: {}", self.packet_entries.len())
                },
                p.text_secondary,
                p.surface_alt,
            ))
            .child(div().flex_1().min_w(px(8.)))
            .child(
                btn_soft(
                    "pkt-pause",
                    if self.packet_paused {
                        i18n::t("Продолжить", "Resume")
                    } else {
                        i18n::t("Пауза", "Pause")
                    },
                    None,
                    p,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.packet_paused = !this.packet_paused;
                    cx.notify()
                })),
            )
            .child(
                btn_ghost("pkt-clear", i18n::t("Очистить", "Clear"), Some(I::Trash), p).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.packet_entries.clear();
                        this.packet_selection = None;
                        this.notice = i18n::t("Лог пакетов очищен", "Packet log cleared").into();
                        cx.notify()
                    }),
                ),
            )
            .child({
                let cols_owner = cx.weak_entity();
                let cols = self.settings.columns.clone();
                Button::new("pkt-cols")
                    .small()
                    .label(i18n::t("Столбцы ▾", "Columns ▾"))
                    .dropdown_menu(move |menu, _, _| {
                        let chk = |on: bool, name: &str| {
                            if on {
                                format!("✓  {name}")
                            } else {
                                format!("     {name}")
                            }
                        };
                        menu.item(command(
                            &cols_owner,
                            chk(cols.pkt_time, i18n::t("Время", "Time")),
                            I::FileClock,
                            |d, _, cx| {
                                d.settings.columns.pkt_time = !d.settings.columns.pkt_time;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.pkt_proto, i18n::t("Протокол", "Protocol")),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.pkt_proto = !d.settings.columns.pkt_proto;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.pkt_dir, i18n::t("Направление", "Direction")),
                            I::ArrowDownUp,
                            |d, _, cx| {
                                d.settings.columns.pkt_dir = !d.settings.columns.pkt_dir;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.pkt_local, i18n::t("Локальный адрес", "Local address")),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.pkt_local = !d.settings.columns.pkt_local;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(
                                cols.pkt_remote,
                                i18n::t("Удалённый адрес", "Remote address"),
                            ),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.pkt_remote = !d.settings.columns.pkt_remote;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.pkt_zone, i18n::t("Зона сети", "Network zone")),
                            I::Shield,
                            |d, _, cx| {
                                d.settings.columns.pkt_zone = !d.settings.columns.pkt_zone;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.pkt_filter, i18n::t("Фильтр WFP", "WFP Filter")),
                            I::Shield,
                            |d, _, cx| {
                                d.settings.columns.pkt_filter = !d.settings.columns.pkt_filter;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                    })
            });

        let mut visible: Vec<usize> = self
            .packet_entries
            .iter()
            .enumerate()
            .filter(|(_, e)| self.packet_filter.matches(e) && matches_packet(e, q))
            .map(|(i, _)| i)
            .collect();
        let psort = self.packet_sort;
        let pdesc = self.packet_sort_desc;
        visible.sort_by(|&a, &b| {
            let ea = &self.packet_entries[a];
            let eb = &self.packet_entries[b];
            let ord = match psort {
                PacketSort::Time => ea.timestamp_ms.cmp(&eb.timestamp_ms),
                PacketSort::App => {
                    let no_path = i18n::t("без пути", "no path");
                    let na = ea
                        .app
                        .as_deref()
                        .map(basename)
                        .unwrap_or(no_path)
                        .to_ascii_lowercase();
                    let nb = eb
                        .app
                        .as_deref()
                        .map(basename)
                        .unwrap_or(no_path)
                        .to_ascii_lowercase();
                    na.cmp(&nb)
                        .then_with(|| ea.timestamp_ms.cmp(&eb.timestamp_ms))
                }
                PacketSort::Proto => ea.protocol.cmp(&eb.protocol),
                PacketSort::Remote => ea.remote.cmp(&eb.remote),
            };
            if pdesc { ord.reverse() } else { ord }
        });
        let empty = visible.is_empty();
        let selected = self
            .packet_selection
            .as_ref()
            .filter(|e| self.packet_filter.matches(e) && matches_packet(e, q));

        let phdr = |base: &str, col: PacketSort| {
            if self.packet_sort == col {
                format!("{base} {}", if self.packet_sort_desc { "▼" } else { "▲" })
            } else {
                base.to_owned()
            }
        };
        let pc = &self.settings.columns;
        let header = div()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .h(px(28.))
            .flex_shrink_0()
            .bg(rgb(p.surface_alt))
            .border_b_1()
            .border_color(rgb(p.border))
            .text_size(px(11.5))
            .text_color(rgb(p.text_secondary))
            .when(pc.pkt_time, |h| {
                h.child(
                    cell(88., phdr(i18n::t("Время", "Time"), PacketSort::Time))
                        .id("pkt-hdr-time")
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.packet_sort == PacketSort::Time {
                                d.packet_sort_desc = !d.packet_sort_desc;
                            } else {
                                d.packet_sort = PacketSort::Time;
                                d.packet_sort_desc = true;
                            }
                            cx.notify()
                        })),
                )
            })
            .child(
                cell(150., phdr(i18n::t("Приложение", "App"), PacketSort::App))
                    .id("pkt-hdr-app")
                    .cursor_pointer()
                    .hover(move |s| s.text_color(rgb(p.text)))
                    .on_click(cx.listener(|d, _, _, cx| {
                        if d.packet_sort == PacketSort::App {
                            d.packet_sort_desc = !d.packet_sort_desc;
                        } else {
                            d.packet_sort = PacketSort::App;
                            d.packet_sort_desc = false;
                        }
                        cx.notify()
                    })),
            )
            .when(pc.pkt_proto, |h| {
                h.child(
                    cell(50., phdr(i18n::t("Прот.", "Proto"), PacketSort::Proto))
                        .id("pkt-hdr-proto")
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.packet_sort == PacketSort::Proto {
                                d.packet_sort_desc = !d.packet_sort_desc;
                            } else {
                                d.packet_sort = PacketSort::Proto;
                                d.packet_sort_desc = false;
                            }
                            cx.notify()
                        })),
                )
            })
            .when(pc.pkt_dir, |h| h.child(cell(50., i18n::t("Напр.", "Dir."))))
            .when(pc.pkt_local, |h| {
                h.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(i18n::t("Локальный адрес", "Local address")),
                )
            })
            .when(pc.pkt_remote, |h| {
                h.child(
                    div()
                        .id("pkt-hdr-remote")
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .child(phdr(
                            i18n::t("Удалённый адрес", "Remote address"),
                            PacketSort::Remote,
                        ))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.packet_sort == PacketSort::Remote {
                                d.packet_sort_desc = !d.packet_sort_desc;
                            } else {
                                d.packet_sort = PacketSort::Remote;
                                d.packet_sort_desc = false;
                            }
                            cx.notify()
                        })),
                )
            })
            .when(pc.pkt_zone, |h| h.child(cell(58., i18n::t("Зона", "Zone"))))
            .when(pc.pkt_filter, |h| {
                h.child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(i18n::t("Фильтр WFP", "WFP Filter")),
                )
            });

        let list = uniform_list(
            "packet-list",
            visible.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                let p = this.palette();
                range
                    .filter_map(|pos| {
                        let idx = *visible.get(pos)?;
                        let e = this.packet_entries.get(idx)?;
                        let active = this.packet_selection.as_ref() == Some(e);
                        let zone = rivet_policy::zone::NetworkZone::classify(e.remote.ip());
                        let (z_label, z_fg, z_bg) = match zone {
                            rivet_policy::zone::NetworkZone::Wan => ("WAN", p.red, p.red_soft),
                            rivet_policy::zone::NetworkZone::Lan
                            | rivet_policy::zone::NetworkZone::LinkLocal => {
                                ("LAN", p.accent, p.accent_soft)
                            }
                            rivet_policy::zone::NetworkZone::Cgnat => {
                                ("VPN", p.amber, p.amber_soft)
                            }
                            rivet_policy::zone::NetworkZone::Loopback => {
                                ("Local", p.green, p.green_soft)
                            }
                        };
                        let local_str = e
                            .local_addr
                            .map(|a| {
                                if this.settings.show_port_services {
                                    notify_window::format_addr_with_service(a)
                                } else {
                                    a.to_string()
                                }
                            })
                            .unwrap_or_else(|| format!(":{}", e.local_port));
                        let src = packet_source(e);
                        let clicked = e.clone();
                        let agg = raw_to_agg(e);
                        let owner = cx.weak_entity();
                        let own_filter = src.to_ascii_lowercase().starts_with("rivetwall");
                        let remote_display = if this.settings.show_port_services {
                            notify_window::format_addr_with_service(e.remote)
                        } else {
                            e.remote.to_string()
                        };
                        let pc = &this.settings.columns;
                        let app_icon = e
                            .app
                            .as_deref()
                            .map(|path| {
                                this.system.app_icon_sized(
                                    path,
                                    false,
                                    this.settings.show_app_icons,
                                    p.text_muted,
                                    p.red,
                                    14.,
                                )
                            })
                            .unwrap_or_else(|| icon(I::Layers, p.text_muted).into_any_element());
                        Some(
                            div()
                                .id(("pkt-row", idx))
                                .relative()
                                .flex()
                                .items_center()
                                .gap_2()
                                .px_3()
                                .h(px(26.))
                                .w_full()
                                .cursor_pointer()
                                .bg(rgb(if active { p.accent_soft } else { p.surface }))
                                .border_b_1()
                                .border_color(rgb(p.border_subtle))
                                .hover(move |s| {
                                    s.bg(rgb(if active { p.accent_soft } else { p.hover }))
                                })
                                .when(this.settings.show_status_stripes, |d| {
                                    d.child(
                                        div()
                                            .absolute()
                                            .left_0()
                                            .top_0()
                                            .bottom_0()
                                            .w(px(3.))
                                            .bg(rgb(if own_filter { p.red } else { p.amber })),
                                    )
                                })
                                .text_size(px(11.5))
                                .text_color(rgb(p.text_secondary))
                                .when(pc.pkt_time, |d| {
                                    d.child(
                                        cell(88., clock_ms(e.timestamp_ms)).font_family("Consolas"),
                                    )
                                })
                                .child(
                                    div()
                                        .w(px(150.))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap_1p5()
                                        .min_w_0()
                                        .child(app_icon)
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(px(12.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(p.text))
                                                .child(
                                                    e.app
                                                        .as_deref()
                                                        .map(basename)
                                                        .unwrap_or(i18n::t("Без пути", "No path"))
                                                        .to_owned(),
                                                ),
                                        ),
                                )
                                .when(pc.pkt_proto, |d| d.child(cell(50., protocol(e.protocol))))
                                .when(pc.pkt_dir, |d| d.child(cell(50., direction(e.direction))))
                                .when(pc.pkt_local, |d| {
                                    d.child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_family("Consolas")
                                            .text_color(rgb(p.text_secondary))
                                            .child(local_str),
                                    )
                                })
                                .when(pc.pkt_remote, |d| {
                                    d.child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .font_family("Consolas")
                                            .text_color(rgb(p.text))
                                            .child(remote_display),
                                    )
                                })
                                .when(pc.pkt_zone, |d| {
                                    d.child(
                                        div()
                                            .w(px(58.))
                                            .flex_shrink_0()
                                            .child(count_pill(z_label, z_fg, z_bg)),
                                    )
                                })
                                .when(pc.pkt_filter, |d| {
                                    d.child(div().flex_1().min_w_0().truncate().child(src.clone()))
                                })
                                .on_click(cx.listener(move |d, _, _, cx| {
                                    d.packet_selection = (!active).then(|| clicked.clone());
                                    if !active {
                                        d.lookup_log_ip(clicked.remote.ip(), cx);
                                    }
                                    cx.notify()
                                }))
                                .context_menu(move |menu, _, _| {
                                    let mut menu = menu.min_w(px(236.));
                                    if can_check(&agg) {
                                        let check = agg.clone();
                                        let draft = agg.clone();
                                        menu = menu
                                            .item(command(
                                                &owner,
                                                i18n::t("Проверить правила", "Check rules"),
                                                I::Search,
                                                move |d, w, cx| d.check_event(&check, w, cx),
                                            ))
                                            .item(command(
                                                &owner,
                                                i18n::t(
                                                    "Создать правило для адреса…",
                                                    "Create rule for address…",
                                                ),
                                                I::Plus,
                                                move |d, w, cx| d.edit_event(&draft, w, cx),
                                            ))
                                            .separator();
                                    }
                                    if let Some(path) = &agg.app {
                                        menu = menu.item(copy(
                                            i18n::t("Копировать путь", "Copy path"),
                                            path.clone(),
                                        ));
                                    }
                                    menu.item(copy(
                                        i18n::t(
                                            "Копировать удалённый адрес",
                                            "Copy remote address",
                                        ),
                                        agg.remote.to_string(),
                                    ))
                                    .item(copy(
                                        i18n::t("Копировать источник", "Copy source"),
                                        src.clone(),
                                    ))
                                    .item(copy(
                                        i18n::t("Копировать ID фильтра", "Copy filter ID"),
                                        agg.filter_id.to_string(),
                                    ))
                                })
                                .into_any_element(),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1()
        .min_h_0();

        let (title, hint) = empty_message(
            !self.packet_entries.is_empty(),
            self.settings.logging_enabled,
            self.status_known.then_some(self.filtering),
            active_sub,
        );
        let card = list_area(p)
            .child(header)
            .when(empty, |v| {
                v.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap_1p5()
                        .py_10()
                        .text_color(rgb(p.text_muted))
                        .child(icon(I::Layers, p.text_muted))
                        .child(title)
                        .child(div().text_size(px(12.)).child(hint)),
                )
            })
            .child(scroll_list(list, &self.scroll.packets))
            .when_some(selected, |card, e| {
                let agg = raw_to_agg(e);
                let check = agg.clone();
                let draft = agg.clone();
                let ip = e.remote.ip();
                let zone = rivet_policy::zone::NetworkZone::classify(ip);
                let local = e
                    .local_addr
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| format!(":{}", e.local_port));
                let layer = rivet_events::layer_name(e.layer_id);
                card.child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_shrink_0()
                        .gap_1()
                        .px_3()
                        .py_2()
                        .bg(rgb(p.surface_alt))
                        .border_t_1()
                        .border_color(rgb(p.border))
                        .text_size(px(12.))
                        .text_color(rgb(p.text_secondary))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .gap_y_1()
                                .child(status_badge(
                                    i18n::t("Пакет", "Packet"),
                                    p.red,
                                    p.red_soft,
                                    p.red_border,
                                ))
                                .child(format!(
                                    "#{} · {} · {layer}",
                                    e.filter_id,
                                    clock_ms(e.timestamp_ms)
                                ))
                                .child(div().flex_1())
                                .when(can_check(&agg), |bar| {
                                    bar.child(
                                        btn_soft(
                                            "pkt-check",
                                            i18n::t("Проверить", "Check"),
                                            Some(I::Search),
                                            p,
                                        )
                                        .on_click(
                                            cx.listener(move |d, _, w, cx| {
                                                d.check_event(&check, w, cx)
                                            }),
                                        ),
                                    )
                                    .child(
                                        btn_soft(
                                            "pkt-rule",
                                            i18n::t("Правило…", "Rule…"),
                                            Some(I::Plus),
                                            p,
                                        )
                                        .on_click(
                                            cx.listener(move |d, _, w, cx| {
                                                d.edit_event(&draft, w, cx)
                                            }),
                                        ),
                                    )
                                })
                                .child(btn_ghost("close-pkt", "", Some(I::X), p).on_click(
                                    cx.listener(|d, _, _, cx| {
                                        d.packet_selection = None;
                                        cx.notify()
                                    }),
                                )),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .truncate()
                                .text_color(rgb(p.text))
                                .child(packet_source(e))
                                .child({
                                    if zone == rivet_policy::zone::NetworkZone::Wan
                                        && self.settings.ipcheck_enabled
                                    {
                                        match self.log_ip_info.get(&ip) {
                                            Some(Some(info)) => div()
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child("·")
                                                .when_some(
                                                    flags::flag_element(&info.country_code, p),
                                                    |d, flag| d.child(flag),
                                                )
                                                .child(format!(
                                                    "{} · {}",
                                                    ip_country_label(info),
                                                    info.hosting_label()
                                                ))
                                                .into_any_element(),
                                            None if self.log_ip_pending.contains(&ip) => div()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child("· IPCheck…")
                                                .into_any_element(),
                                            _ => div()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_secondary))
                                                .child(format!("· {}", zone_label(zone)))
                                                .into_any_element(),
                                        }
                                    } else {
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(rgb(p.text_secondary))
                                            .child(format!("· {}", zone_label(zone)))
                                            .into_any_element()
                                    }
                                }),
                        )
                        .child(div().truncate().child(e.app.clone().unwrap_or_else(|| {
                            i18n::t(
                                "Путь к приложению недоступен",
                                "Application path unavailable",
                            )
                            .into()
                        })))
                        .child(div().font_family("Consolas").child(format!(
                            "{} · {} · {local} → {}",
                            direction(e.direction),
                            protocol(e.protocol),
                            e.remote
                        ))),
                )
            });

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(toolbar)
            .when(self.settings.show_section_hints, |d| {
                d.child(
                    div()
                        .px_5()
                        .py_1p5()
                        .bg(rgb(p.surface_alt))
                        .border_b_1()
                        .border_color(rgb(p.border_subtle))
                        .text_size(px(12.))
                        .text_color(rgb(p.text_muted))
                        .child(i18n::t(
                            "Неагрегированный поток пакетов WFP в реальном времени (как «Лог пакетов» в simplewall). Поиск поддерживает port:, proto:, dir:, zone:, filter:, app:, source:.",
                            "Unaggregated real-time WFP packet stream (like simplewall's Packet Log). Search supports port:, proto:, dir:, zone:, filter:, app:, source:.",
                        )),
                )
            })
            .child(card)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_wfp_does_not_imply_disabled_protection() {
        assert_eq!(
            empty_message(false, true, None, false).0,
            "Статус защиты неизвестен"
        );
        assert_eq!(
            empty_message(false, true, Some(false), false).0,
            "Защита не активна"
        );
        assert_eq!(
            empty_message(false, true, Some(true), true).0,
            "Ожидание блокировок"
        );
        assert_eq!(empty_message(true, true, None, false).0, "Совпадений нет");
    }
    fn sample_event() -> Event {
        Event {
            first_seen_ms: 45_300_100,
            last_seen_ms: 45_302_100,
            count: 4,
            app: Some(r"C:\Program Files\Example\resolver.exe".into()),
            direction: Direction::In,
            protocol: 17,
            local_addr: None,
            remote: "[2001:db8::1]:53".parse().unwrap(),
            action: Action::Block,
            filter_id: 721,
            layer_id: 46,
            source_label: "Rivetwall · DNS".into(),
            unknown_filter: false,
        }
    }
    #[test]
    fn alert_editor_preserves_scope_and_only_dismisses_the_matching_endpoint() {
        let e = sample_event();
        let draft = alert_rule(&e).unwrap();
        assert_eq!(draft.remote[0].input(), "[2001:db8::1]:53");
        assert_eq!(draft.apps, [e.app.clone().unwrap()]);
        assert_eq!((draft.protocol, draft.direction), (Some(17), Direction::In));
        let mut other = e.clone();
        other.app.as_mut().unwrap().make_ascii_uppercase();
        other.count += 1;
        assert!(editor::same_endpoint(&e, &other));
        other.direction = Direction::Out;
        assert!(!editor::same_endpoint(&e, &other));
        other.direction = e.direction;
        other.protocol = 6;
        assert!(!editor::same_endpoint(&e, &other));
        other.protocol = e.protocol;
        other.remote.set_port(443);
        assert!(!editor::same_endpoint(&e, &other));
        other.remote.set_port(0);
        assert!(alert_rule(&other).is_none());
        other.remote = e.remote;
        other.app = None;
        assert!(alert_rule(&other).is_none());
    }

    #[test]
    fn cyrillic_notifications_group_by_path_and_zone() {
        let disk = r"C:\YandexMusic\Яндекс Музыка.exe";
        let ip = "127.0.0.1".parse().unwrap();
        let key = alert_zone_key(Some(disk), ip);
        assert_eq!(key, alert_zone_key(Some(&disk.to_lowercase()), ip));
        assert_ne!(
            key,
            alert_zone_key(Some(disk), "203.0.113.1".parse().unwrap())
        );
    }
    #[test]
    fn duplicate_endpoint_ignores_path_case_and_title_but_keeps_scope() {
        let event = sample_event();
        let rule = scoped_alert_rule(&event, false).unwrap();
        let mut existing = rule.clone();
        existing.apps[0].make_ascii_uppercase();
        existing.name = "DNS".into();
        assert!(same_alert_rule(&existing, &rule));
        assert!(!same_alert_rule(
            &existing,
            &scoped_alert_rule(&event, true).unwrap()
        ));
        existing.direction = Direction::Out;
        assert!(!same_alert_rule(&existing, &rule));
    }
    #[test]
    fn notification_scopes_keep_the_target_and_protocol() {
        let mut e = sample_event();
        let exact = scoped_alert_rule(&e, false).unwrap();
        let port = scoped_alert_rule(&e, true).unwrap();
        assert_eq!(exact.apps, vec![e.app.clone().unwrap()]);
        assert_eq!(port.apps, exact.apps);
        assert_eq!(port.protocol, Some(17));
        assert_eq!(port.direction, Direction::In);
        assert_eq!(port.remote[0].input(), "53");
        assert_eq!(exact.remote[0].network().unwrap().addr(), e.remote.ip());
        e.app = None;
        assert!(scoped_alert_rule(&e, true).is_none());
        assert!(scoped_alert_rule(&e, false).is_none());
    }
    #[test]
    fn exact_filters_combine_with_ipv6_and_text() {
        let e = sample_event();
        assert!(matches_event(
            &e,
            "dir:in proto:udp port:53 filter:721 app:resolver source:dns 2001:db8::1"
        ));
        for q in [
            "dir:out",
            "proto:tcp",
            "port:5",
            "filter:72",
            "app:dns",
            "port:65536",
        ] {
            assert!(!matches_event(&e, q), "{q}");
        }
    }
    #[test]
    fn inbound_udp_round_trips_editor() {
        let e = sample_event();
        let draft = event_rule(&e).unwrap();
        assert_eq!(draft.direction, Direction::In);
        assert_eq!(draft.protocol, Some(17));
        assert_eq!(draft.apps, vec![e.app.unwrap()]);
        assert_eq!(draft.remote[0].input(), "[2001:db8::1]:53");
        assert_eq!(
            rivet_core::parse_remote(&draft.remote[0].input()).unwrap(),
            draft.remote
        );
    }
    #[test]
    fn no_broad_draft_when_event_is_incomplete() {
        let mut e = sample_event();
        e.protocol = 58;
        assert!(event_rule(&e).is_none());
        e.protocol = 6;
        e.remote.set_port(0);
        assert!(event_rule(&e).is_none());
        e.remote.set_port(443);
        e.app = Some(r"\Device\HarddiskVolume9\a.exe".into());
        assert!(event_rule(&e).is_none());
        e.app = None;
        assert!(event_rule(&e).is_none());
    }
    #[test]
    fn logs_use_windows_local_time_and_keep_milliseconds() {
        for ms in [86_399_999, 86_400_000, 1_700_000_000_042] {
            let local = rivet_windows::desktop::format_local_datetime(ms);
            assert!(local.ends_with(&clock(ms)));
            assert_eq!(clock_ms(ms), format!("{}.{:03}", &local[11..], ms % 1000));
        }
    }
}
