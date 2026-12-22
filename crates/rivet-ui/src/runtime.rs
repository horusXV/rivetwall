use super::*;
use rivet_windows::wfp_live::LiveWfpBackend;
use std::{
    io::Write,
    time::{Duration, Instant},
};
pub(super) struct Grant {
    _session: Option<LiveWfpBackend>,
    deadline: Option<Instant>,
    processes: Option<rivet_windows::RunningApp>,
}
impl Grant {
    pub fn active(&self) -> bool {
        self.deadline.is_none_or(|d| Instant::now() < d)
            && self.processes.as_ref().is_none_or(|p| p.running())
    }
    pub fn label(&self) -> String {
        self.deadline
            .map(|d| {
                let mins = d
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    .div_ceil(60);
                if i18n::is_en() {
                    format!("{mins} min")
                } else {
                    format!("{mins} мин")
                }
            })
            .unwrap_or_else(|| i18n::t("До выхода", "Until exit").into())
    }
}
pub fn debug_log_path() -> Option<std::path::PathBuf> {
    Some(profiles::default_profile_path()?.with_file_name("debug.log"))
}

pub fn log_debug(level: &str, msg: &str) {
    let Some(path) = debug_log_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "[{ts}] [{level}] {msg}");
    }
}

pub fn compile_live(
    policy: &rivet_policy::Policy,
    allow_self_ipcheck: bool,
) -> rivet_wfp::FilterPlan {
    let (mut resolved, skipped) = policy.prepare_for_live(
        |pattern| {
            rivet_windows::watcher::resolve_wildcard_paths(pattern)
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect()
        },
        |path| std::path::Path::new(path).is_file(),
    );
    // Allow Rivetwall's own executable when IPCheck is enabled so geolocation lookups
    // are never blocked by Rivetwall's own default-deny WFP filters.
    if allow_self_ipcheck
        && let Ok(exe) = std::env::current_exe()
        && let Some(exe_str) = exe.to_str()
        && !resolved
            .allowed_apps
            .iter()
            .any(|a| a.eq_ignore_ascii_case(exe_str))
    {
        resolved.allowed_apps.push(exe_str.to_owned());
    }
    if !skipped.is_empty() {
        log_debug(
            "WARN",
            &format!(
                "Пропущено отсутствующих/нераскрытых путей при сборке WFP: {} (например: {})",
                skipped.len(),
                skipped
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    let is_valid_entry = |entry: &str| {
        if entry.eq_ignore_ascii_case("System")
            || entry.to_ascii_uppercase().starts_with("S-1-15-2-")
            || entry.contains(['\\', '/', ':'])
        {
            true
        } else {
            let ok = rivet_windows::sid::service_sid_string(entry).is_ok();
            if !ok {
                log_debug(
                    "WARN",
                    &format!("Пропущена неустановленная служба: {entry}"),
                );
            }
            ok
        }
    };
    resolved.app_zones.retain(|a, _| is_valid_entry(a));
    resolved.allowed_apps.retain(|a| is_valid_entry(a));
    resolved
        .allowed_services
        .retain(|s| rivet_windows::sid::service_sid_string(s).is_ok());
    resolved.rules.retain_mut(|r| {
        if r.apps.is_empty() {
            return true;
        }
        r.apps.retain(|a| is_valid_entry(a));
        !r.apps.is_empty()
    });
    // Expand domain-based rules via OS DNS resolver (never widens on empty DNS).
    if resolved.rules.iter().any(|r| !r.domains.is_empty()) {
        resolved.expand_domains(rivet_windows::blocklists::resolve_domain);
    }
    // Inject enabled custom URL blocklist subscriptions from local cache.
    if let Some(settings_path) = rivet_core::AppSettings::default_path() {
        let cfg = rivet_core::AppSettings::load(&settings_path);
        for bl in cfg.custom_blocklists.into_iter().filter(|b| b.enabled) {
            let eps = rivet_windows::blocklists::load_cached(&bl.name);
            if !eps.is_empty() {
                resolved.rules.push(rivet_policy::Rule {
                    name: format!("Blocklist: {}", bl.name),
                    direction: rivet_policy::Direction::Out,
                    protocol: None,
                    remote: eps,
                    action: rivet_policy::Action::Block,
                    ..rivet_policy::Rule::default_empty()
                });
            }
        }
    }
    rivet_wfp::compile(&resolved)
}

pub fn log_path() -> Result<std::path::PathBuf, String> {
    let path = profiles::default_profile_path()
        .ok_or("Нет LOCALAPPDATA")?
        .with_file_name("events.log");
    std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
    Ok(path)
}
pub fn append_events(events: &[rivet_events::RawNetEvent]) -> Result<(), String> {
    append_to(&log_path()?, events)
}
pub fn append_events_capped(
    events: &[rivet_events::RawNetEvent],
    max_mb: u64,
) -> Result<(), String> {
    let path = log_path()?;
    if max_mb > 0
        && let Ok(meta) = std::fs::metadata(&path)
        && meta.len() >= max_mb * 1024 * 1024
    {
        let backup = path.with_extension("log.old");
        let _ = std::fs::remove_file(&backup);
        let _ = std::fs::rename(&path, &backup);
    }
    append_to(&path, events)
}
fn append_to(path: &std::path::Path, events: &[rivet_events::RawNetEvent]) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    let mut data = String::new();
    for ev in events {
        data.push_str(&format!(
            "{}\t{:?}\t{:?}\t{}\t{}\t{:?}\t{}\t{}\n",
            ev.timestamp_ms,
            ev.action,
            ev.direction,
            ev.protocol,
            ev.remote,
            ev.app.as_deref().unwrap_or(""),
            ev.filter_id,
            ev.source_label
                .as_deref()
                .unwrap_or("")
                .replace(['\n', '\r', '\t'], " ")
        ));
    }
    file.write_all(data.as_bytes()).map_err(|e| e.to_string())
}
impl Desktop {
    pub(super) fn timer_for(&self, path: &str) -> Option<&Grant> {
        self.timers
            .iter()
            .find(|(k, g)| rivet_policy::same_app(k, path) && g.active())
            .map(|(_, g)| g)
    }

    pub(super) fn change_timer(
        &mut self,
        path: &str,
        minutes: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        if let Some(min) = minutes {
            if let Err(e) = self.grant(path, min) {
                self.notice = e;
            }
        } else {
            self.timers
                .retain(|key, _| !rivet_policy::same_app(key, path));
            self.notice = if i18n::is_en() {
                format!("Timer cancelled · {}", basename(path))
            } else {
                format!("Таймер отменён · {}", basename(path))
            };
        }
        cx.notify();
    }

    pub fn grant(&mut self, path: &str, minutes: u64) -> Result<(), String> {
        if !self.filtering {
            return Err(i18n::t("Сначала включите защиту", "Enable protection first").into());
        }
        if self.timer_for(path).is_some() {
            return Err(i18n::t(
                "Сначала отмените текущий таймер",
                "Cancel the active timer first",
            )
            .into());
        }
        if self
            .model
            .policy
            .allowed_apps
            .iter()
            .any(|a| rivet_policy::same_app(a, path))
        {
            return Err(i18n::t(
                "Общий доступ уже разрешён",
                "General access is already allowed",
            )
            .into());
        }
        let processes = if minutes == 0 {
            Some(rivet_windows::RunningApp::capture(path)?)
        } else {
            None
        };
        let session = LiveWfpBackend::temporary(path)?;
        self.timers.insert(
            path.into(),
            Grant {
                _session: Some(session),
                deadline: (minutes > 0).then(|| Instant::now() + Duration::from_secs(minutes * 60)),
                processes,
            },
        );
        self.notice = if i18n::is_en() {
            format!("Temporary access · {}", basename(path))
        } else {
            format!("Временный доступ · {}", basename(path))
        };
        Ok(())
    }
    pub fn sync_subscription(&mut self) {
        let want = self.filtering
            && (self.settings.logging_enabled
                || self.settings.file_logging
                || self.settings.notifications_enabled);
        if !want {
            self.event_sub = None;
        } else if self.event_sub.is_none() {
            match rivet_windows::wfp_events::NetEventSubscription::start(1024) {
                Ok(s) => self.event_sub = Some(s),
                Err(e) => {
                    self.notice = if i18n::is_en() {
                        format!("WFP event subscription unavailable · {e}")
                    } else {
                        format!("Нет подписки WFP · {e}")
                    }
                }
            }
        }
    }
    pub fn rescan(&mut self, cx: &mut Context<Self>) {
        self.refresh(cx);
        let was_active = self.filtering;
        match LiveWfpBackend::active_mode() {
            Ok(mode) => {
                self.status_known = true;
                self.filtering = mode.is_some();
                self.persistent = mode.unwrap_or(false);
                if !self.filtering {
                    self.timers.clear();
                    self.applied = None;
                }
                if let Some(t) = &self.tray {
                    t.set_state(Some(self.filtering))
                }
            }
            Err(e) => {
                self.notice = e;
                return;
            }
        }
        self.sync_subscription();
        if !was_active {
            return;
        }
        if !self.filtering {
            return;
        }
        if self.model.dirty() {
            self.notice = i18n::t(
                "Сканирование прервано из-за ошибки автосохранения",
                "Rescan cancelled due to autosave error",
            )
            .into();
            return;
        }
        let plan = compile_live(&self.model.policy, self.settings.ipcheck_enabled);
        self.notice = match LiveWfpBackend::open().and_then(|mut b| {
            rivet_wfp::transaction::reapply(&mut b, &plan).map_err(|e| e.to_string())
        }) {
            Ok(report) => {
                self.applied = Some(self.model.policy.clone());
                if i18n::is_en() {
                    format!("Filters refreshed: {}", report.added)
                } else {
                    format!("Обновлено фильтров: {}", report.added)
                }
            }
            Err(e) => e,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_logging_appends_one_line_per_event() {
        let root = std::env::temp_dir().join(format!(
            "rivet-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("events.log");
        let event = rivet_events::RawNetEvent {
            timestamp_ms: 42,
            app: Some("one\ntwo".into()),
            direction: Direction::Out,
            protocol: 6,
            local_port: 0,
            local_addr: None,
            remote: "192.0.2.1:443".parse().unwrap(),
            action: Action::Block,
            filter_id: 7,
            layer_id: 0,
            source_label: Some("DNS\nfilter\tblock".into()),
        };
        for _ in 0..2 {
            append_to(&path, std::slice::from_ref(&event)).unwrap()
        }
        let data = std::fs::read_to_string(&path).unwrap();
        assert_eq!(data.lines().count(), 2);
        assert!(
            data.lines()
                .all(|l| l.ends_with("\t7\tDNS filter block") && l.split('\t').count() == 8)
        );
        assert!(data.contains("192.0.2.1:443"));
        assert!(append_to(&root, &[]).is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
