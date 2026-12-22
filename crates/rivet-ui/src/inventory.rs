//! Windows live inventory (EXE, Services with SID switches, UWP with switches, TCP, WFP Plan).
use super::*;
use gpui::{RenderImage, img};
use gpui_component::menu::ContextMenuExt;
use gpui_component::{button::Button, menu::DropdownMenu};
use menus::{command, copy};
use rivet_windows::{Inventory, Items};
use std::sync::Arc;
use theme::{
    btn_ghost, btn_primary, btn_soft, count_pill, icon, seg_item, status_badge, toggle_switch,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnSort {
    App,
    Pid,
    State,
    Remote,
    Speed,
    Traffic,
}

fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "—".into();
    }
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if i18n::is_en() {
        if b >= GB {
            format!("{:.2} GB", b / GB)
        } else if b >= MB {
            format!("{:.1} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    } else if b >= GB {
        format!("{:.2} ГБ", b / GB)
    } else if b >= MB {
        format!("{:.1} МБ", b / MB)
    } else if b >= KB {
        format!("{:.1} КБ", b / KB)
    } else {
        format!("{bytes} Б")
    }
}

fn format_speed(bps: u64) -> String {
    if bps == 0 {
        return "0".into();
    }
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let b = bps as f64;
    if i18n::is_en() {
        if b >= MB {
            format!("{:.1}M/s", b / MB)
        } else if b >= KB {
            format!("{:.0}K/s", b / KB)
        } else {
            format!("{bps}B/s")
        }
    } else if b >= MB {
        format!("{:.1}М/с", b / MB)
    } else if b >= KB {
        format!("{:.0}К/с", b / KB)
    } else {
        format!("{bps}Б/с")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConnFilter {
    All,
    Tcp,
    Udp,
    Established,
    Listening,
    Wan,
    Local,
}

impl ConnFilter {
    fn matches(self, r: &rivet_windows::tcp::Connection) -> bool {
        use rivet_policy::zone::NetworkZone;
        use rivet_windows::tcp::TcpState;
        match self {
            Self::All => true,
            Self::Tcp => r.state.is_tcp(),
            Self::Udp => r.state == TcpState::Udp,
            Self::Established => r.state == TcpState::Established,
            Self::Listening => r.state == TcpState::Listen,
            Self::Wan => r.remote.is_some_and(|a| {
                !a.ip().is_unspecified() && NetworkZone::classify(a.ip()) == NetworkZone::Wan
            }),
            Self::Local => r.remote.is_some_and(|a| {
                !a.ip().is_unspecified() && NetworkZone::classify(a.ip()) != NetworkZone::Wan
            }),
        }
    }
}

#[derive(Default)]
pub(super) struct System {
    pub snapshot: Option<Inventory>,
    icons: std::collections::HashMap<String, Option<Arc<RenderImage>>>,
    icon_pending: std::collections::HashSet<String>,
    pub loading: bool,
    pub(super) section: usize,
    polling: bool,
}

impl System {
    pub(super) fn app_icon(
        &self,
        path: &str,
        missing: bool,
        show_icons: bool,
        col: u32,
        red: u32,
    ) -> gpui::AnyElement {
        self.app_icon_sized(path, missing, show_icons, col, red, 18.)
    }

    pub(super) fn app_icon_sized(
        &self,
        path: &str,
        missing: bool,
        show_icons: bool,
        col: u32,
        red: u32,
        size: f32,
    ) -> gpui::AnyElement {
        if missing {
            return icon(I::Ban, red).into_any_element();
        }
        if show_icons && let Some(Some(image)) = self.icons.get(&path.to_lowercase()) {
            return img(image.clone())
                .size(px(size))
                .flex_shrink_0()
                .into_any_element();
        }
        icon(I::AppWindow, col).into_any_element()
    }

    fn items(&self) -> Option<&Items> {
        let s = self.snapshot.as_ref()?;
        Some(match self.section {
            0 => &s.programs,
            1 => &s.services,
            _ => &s.packages,
        })
    }

    fn section_count(&self, idx: usize) -> Option<usize> {
        let s = self.snapshot.as_ref()?;
        match idx {
            0 => s.programs.as_ref().ok().map(Vec::len),
            1 => s.services.as_ref().ok().map(Vec::len),
            2 => s.packages.as_ref().ok().map(Vec::len),
            3 => s.interfaces.as_ref().ok().map(Vec::len),
            _ => None,
        }
    }
}

impl Desktop {
    pub(super) fn ensure_icons(&mut self, paths: &[String], cx: &mut Context<Self>) {
        if !self.settings.show_app_icons {
            return;
        }
        let mut todo = Vec::new();
        for p in paths {
            if !std::path::Path::new(p).is_absolute() {
                continue;
            }
            let key = p.to_lowercase();
            if self.system.icons.contains_key(&key) || !self.system.icon_pending.insert(key.clone())
            {
                continue;
            }
            todo.push((key, p.clone()));
            if todo.len() >= 24 {
                break;
            }
        }
        if todo.is_empty() {
            return;
        }
        cx.spawn(async move |this, cx| {
            let loaded = cx
                .background_executor()
                .spawn(async move {
                    todo.into_iter()
                        .map(|(k, p)| (k, rivet_windows::icons::extract(&p)))
                        .collect::<Vec<_>>()
                })
                .await;
            let _ = this.update(cx, |d, cx| {
                for (key, raw) in loaded {
                    d.system.icon_pending.remove(&key);
                    let img = raw
                        .and_then(|bytes| image::RgbaImage::from_raw(16, 16, bytes))
                        .map(|bm| Arc::new(RenderImage::new(vec![image::Frame::new(bm)])));
                    d.system.icons.insert(key, img);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn refresh_connections(&mut self, cx: &mut Context<Self>) {
        if self.system.polling || self.system.snapshot.is_none() {
            return;
        }
        self.system.polling = true;
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async { rivet_windows::tcp::snapshot(true) })
                .await;
            let _ = this.update(cx, |d, cx| {
                d.system.polling = false;
                if let Ok(ref rows) = result {
                    let now = std::time::Instant::now();
                    let dt = d
                        .conn_prev_at
                        .map(|t| now.saturating_duration_since(t).as_secs_f64())
                        .unwrap_or(0.0);
                    let mut next_prev = std::collections::HashMap::with_capacity(rows.len());
                    let mut next_rates = std::collections::HashMap::with_capacity(rows.len());
                    let mut paths = Vec::new();
                    for r in rows {
                        let key = (r.pid, r.local, r.remote);
                        if dt >= 0.2
                            && let Some(&(prev_in, prev_out)) = d.conn_prev_bytes.get(&key)
                        {
                            let rx = (r.bytes_in.saturating_sub(prev_in) as f64 / dt) as u64;
                            let tx = (r.bytes_out.saturating_sub(prev_out) as f64 / dt) as u64;
                            if rx > 0 || tx > 0 {
                                next_rates.insert(key, (rx, tx));
                            }
                        }
                        if r.bytes_in > 0 || r.bytes_out > 0 {
                            next_prev.insert(key, (r.bytes_in, r.bytes_out));
                        }
                        if let Some(p) = &r.path {
                            paths.push(p.clone());
                        }
                    }
                    d.conn_prev_bytes = next_prev;
                    d.conn_prev_at = Some(now);
                    d.conn_rates = next_rates;
                    let (total_rx, total_tx) = d
                        .conn_rates
                        .values()
                        .fold((0u64, 0u64), |(rx, tx), &(r, t)| {
                            (rx.saturating_add(r), tx.saturating_add(t))
                        });
                    while d.traffic_history.len() >= 48 {
                        d.traffic_history.pop_front();
                    }
                    d.traffic_history.push_back((total_rx, total_tx));
                    d.ensure_icons(&paths, cx);
                }
                if let Some(s) = &mut d.system.snapshot {
                    s.connections = result;
                }
                cx.notify()
            });
        })
        .detach()
    }
    pub(super) fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.system.loading {
            return;
        }
        self.system.loading = true;
        let paths = self.model.doc.apps.clone();
        let cached: std::collections::HashSet<String> = self.system.icons.keys().cloned().collect();
        cx.spawn(async move |this, cx| {
            let (mut snapshot, missing, profile_icons) = cx
                .background_executor()
                .spawn(async move {
                    let snapshot = rivet_windows::inspect(true);
                    let mut missing = std::collections::HashSet::new();
                    let mut profile_icons = Vec::new();
                    for path in &paths {
                        if Model::missing_exe(path) {
                            missing.insert(path.clone());
                            continue;
                        }
                        let key = path.to_lowercase();
                        if !cached.contains(&key) {
                            profile_icons.push((key, rivet_windows::icons::extract(path)));
                        }
                    }
                    (snapshot, missing, profile_icons)
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.missing = missing;
                let to_image = |raw: Option<Vec<u8>>| {
                    let bitmap = image::RgbaImage::from_raw(16, 16, raw?)?;
                    Some(Arc::new(RenderImage::new(vec![image::Frame::new(bitmap)])))
                };
                if let Ok(programs) = &mut snapshot.programs {
                    for p in programs.iter_mut() {
                        if let Some(raw) = p.icon.take() {
                            this.system
                                .icons
                                .insert(p.identity.to_lowercase(), to_image(Some(raw)));
                        }
                    }
                }
                for (key, raw) in profile_icons {
                    this.system.icons.insert(key, to_image(raw));
                }
                this.system.snapshot = Some(snapshot);
                this.system.loading = false;
                if this.tab == Tab::Connections {
                    this.refresh_connections(cx)
                }
                cx.notify()
            });
        })
        .detach();
    }

    pub(super) fn visible_sys_indices(&self, cx: &App) -> Vec<usize> {
        let q = self.query.read(cx).value().trim().to_lowercase();
        let Some(Ok(rows)) = self.system.items() else {
            return Vec::new();
        };
        rows.iter()
            .enumerate()
            .filter(|(_, r)| {
                q.is_empty()
                    || r.name.to_lowercase().contains(&q)
                    || r.identity.to_lowercase().contains(&q)
                    || r.state.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn select_sys_range(&mut self, from: usize, to: usize, visible: &[usize]) {
        self.selected_sys.clear();
        if let (Some(a), Some(b)) = (
            visible.iter().position(|&x| x == from),
            visible.iter().position(|&x| x == to),
        ) {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            for &idx in &visible[lo..=hi] {
                self.selected_sys.insert(idx);
            }
        } else {
            self.selected_sys.insert(to);
        }
    }

    pub(super) fn select_all_visible_sys(&mut self, cx: &App) {
        let visible = self.visible_sys_indices(cx);
        self.selected_sys = visible.iter().copied().collect();
        self.selection_anchor = visible.first().copied();
        self.drag_selecting = false;
    }

    fn add_selected_sys_programs(&mut self) {
        let Some(Ok(rows)) = self.system.items() else {
            return;
        };
        let paths: Vec<String> = self
            .selected_sys
            .iter()
            .filter_map(|&i| rows.get(i).map(|r| r.identity.clone()))
            .collect();
        let mut added = 0usize;
        for path in &paths {
            let known = self
                .model
                .doc
                .apps
                .iter()
                .any(|a| a.eq_ignore_ascii_case(path));
            if !known && self.model.add_app(path).is_ok() {
                added += 1;
            }
        }
        self.selected_sys.clear();
        self.selection_anchor = None;
        self.drag_selecting = false;
        self.notice = if added > 0 {
            if i18n::is_en() {
                format!("Apps added to profile: {added}")
            } else {
                format!("Добавлено приложений в профиль: {added}")
            }
        } else {
            i18n::t(
                "Все выбранные приложения уже есть в профиле",
                "All selected apps are already in the profile",
            )
            .into()
        };
    }

    fn set_selected_sys_allowed(&mut self, allowed: bool) {
        let section = self.system.section;
        let Some(Ok(rows)) = self.system.items() else {
            return;
        };
        let ids: Vec<String> = self
            .selected_sys
            .iter()
            .filter_map(|&i| rows.get(i).map(|r| r.identity.clone()))
            .collect();
        if ids.is_empty() {
            return;
        }
        for id in &ids {
            if section == 1 {
                self.model.toggle_service(id, allowed);
            } else if section == 2 {
                self.model.toggle_package(id, allowed);
            }
        }
        self.notice = if i18n::is_en() {
            let kind = if section == 1 {
                "services"
            } else {
                "UWP packages"
            };
            if allowed {
                format!("Allowed {kind}: {}", ids.len())
            } else {
                format!("Revoked {kind}: {}", ids.len())
            }
        } else {
            let kind = if section == 1 {
                "служб"
            } else {
                "UWP-пакетов"
            };
            if allowed {
                format!("Разрешено {kind}: {}", ids.len())
            } else {
                format!("Снято разрешение у {kind}: {}", ids.len())
            }
        };
    }

    pub(super) fn windows_view(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let plan_count = rivet_wfp::compile(&self.model.policy).filters.len();

        let mut seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg));
        for (i, name) in [
            "EXE",
            i18n::t("Службы", "Services"),
            "UWP",
            i18n::t("Интерфейсы", "Interfaces"),
            i18n::t("План WFP", "WFP Plan"),
        ]
        .into_iter()
        .enumerate()
        {
            let count = if i == 4 {
                Some(plan_count)
            } else {
                self.system.section_count(i)
            };
            let label = match count {
                Some(n) => format!("{name} ({n})"),
                None => name.into(),
            };
            seg = seg.child(
                seg_item(("win-sec", i), label, self.system.section == i, p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.system.section = i;
                        this.selected_sys.clear();
                        this.selection_anchor = None;
                        this.drag_selecting = false;
                        cx.notify()
                    },
                )),
            );
        }

        let wfp_badge = match self.system.snapshot.as_ref().map(|s| s.wfp) {
            Some(Ok(())) => status_badge(
                i18n::t("WFP доступен", "WFP available"),
                p.green,
                p.green_soft,
                p.green_border,
            ),
            Some(Err(e)) => status_badge(
                if i18n::is_en() {
                    format!("WFP · error {e}")
                } else {
                    format!("WFP · ошибка {e}")
                },
                p.red,
                p.red_soft,
                p.red_border,
            ),
            None => status_badge(
                i18n::t("Проверка WFP…", "Checking WFP…"),
                p.amber,
                p.amber_soft,
                p.amber_border,
            ),
        };

        let controls = div()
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
            .child(div().flex_1().min_w(px(8.)))
            .child(wfp_badge);

        let section_hint = match self.system.section {
            0 => i18n::t(
                "Запущенные сейчас программы Windows. Нажмите «Добавить», чтобы перенести EXE в профиль.",
                "Currently running Windows programs. Click “Add” to add an EXE to the profile.",
            ),
            1 => i18n::t(
                "Системные службы Windows (Service SID). Позволяют точечно разрешать службы внутри svchost.exe.",
                "Windows system services (Service SID). Allows granularly allowing services inside svchost.exe.",
            ),
            2 => i18n::t(
                "Приложения из Microsoft Store (Package SID). Правила сохраняются даже после обновления пакетов.",
                "Microsoft Store apps (Package SID). Rules persist even after package updates.",
            ),
            3 => i18n::t(
                "Сетевые адаптеры Windows (Ethernet, Wi-Fi, VPN/Wintun, WSL2/Hyper-V) и их LUID для условий WFP.",
                "Windows network adapters (Ethernet, Wi-Fi, VPN/Wintun, WSL2/Hyper-V) and their LUIDs for WFP conditions.",
            ),
            _ => i18n::t(
                "Низкоуровневые фильтры Windows Filtering Platform (WFP), скомпилированные из текущего профиля.",
                "Low-level Windows Filtering Platform (WFP) filters compiled from the current profile.",
            ),
        };
        let mut body = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(controls)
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
                        .child(section_hint),
                )
            });
        if self.system.section == 3 {
            return body.child(self.interfaces_view(q, cx));
        }
        if self.system.section == 4 {
            return body.child(self.wfp_plan_view(q, cx));
        }

        let rows = match self.system.items() {
            None => {
                return body.child(div().p_6().text_color(rgb(p.text_muted)).child(i18n::t(
                    "Чтение локальных данных Windows…",
                    "Reading local Windows data…",
                )));
            }
            Some(Err(e)) => {
                return body.child(div().p_6().text_color(rgb(p.red)).child(e.clone()));
            }
            Some(Ok(rows)) => rows,
        };
        let visible: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                q.is_empty()
                    || r.name.to_lowercase().contains(q)
                    || r.identity.to_lowercase().contains(q)
                    || r.state.to_lowercase().contains(q)
            })
            .map(|(i, _)| i)
            .collect();
        let section = self.system.section;

        let list = uniform_list(
            ("system", section),
            visible.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                let p = this.palette();
                let Some(Ok(items)) = this.system.items() else {
                    return vec![];
                };
                range
                    .filter_map(|pos| {
                        let i = *visible.get(pos)?;
                        let row = items.get(i)?;
                        let picture = if section == 0 {
                            this.system.app_icon(
                                &row.identity,
                                false,
                                this.settings.show_app_icons,
                                p.text_muted,
                                p.red,
                            )
                        } else {
                            icon(
                                [I::AppWindow, I::Settings, I::Layers][section],
                                p.text_muted,
                            )
                            .into_any_element()
                        };
                        let selected = this.selected_sys.contains(&i);
                        let mut line = div()
                            .id(("sys", i))
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .px_4()
                            .h(px(42.))
                            .w_full()
                            .cursor_pointer()
                            .bg(rgb(if selected { p.selected } else { p.surface }))
                            .border_b_1()
                            .border_color(rgb(p.border_subtle))
                            .hover(move |s| {
                                s.bg(rgb(if selected { p.selected_hover } else { p.hover }))
                            })
                            .on_mouse_down(
                                gpui::MouseButton::Left,
                                cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                                    if event.modifiers.shift {
                                        let vis = this.visible_sys_indices(cx);
                                        let anchor = this.selection_anchor.unwrap_or(i);
                                        this.select_sys_range(anchor, i, &vis);
                                        this.drag_selecting = false;
                                    } else if event.modifiers.control {
                                        if !this.selected_sys.remove(&i) {
                                            this.selected_sys.insert(i);
                                        }
                                        this.selection_anchor = Some(i);
                                        this.drag_selecting = false;
                                    } else {
                                        this.selected_sys.clear();
                                        this.selected_sys.insert(i);
                                        this.selection_anchor = Some(i);
                                        this.drag_selecting = true;
                                    }
                                    cx.notify();
                                }),
                            )
                            .on_mouse_move(cx.listener(
                                move |this, event: &gpui::MouseMoveEvent, _, cx| {
                                    if !this.drag_selecting {
                                        return;
                                    }
                                    if event.pressed_button == Some(gpui::MouseButton::Left) {
                                        let vis = this.visible_sys_indices(cx);
                                        let anchor = this.selection_anchor.unwrap_or(i);
                                        this.select_sys_range(anchor, i, &vis);
                                        cx.notify();
                                    } else {
                                        this.drag_selecting = false;
                                    }
                                },
                            ))
                            .child(picture)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .truncate()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(rgb(p.text))
                                            .child(row.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .font_family("Consolas")
                                            .text_size(px(11.))
                                            .text_color(rgb(p.text_muted))
                                            .child(row.identity.clone()),
                                    ),
                            )
                            .child(
                                cell(110., row.state.clone())
                                    .font_family("Consolas")
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted)),
                            );
                        if section == 0 {
                            let path = row.identity.clone();
                            let dbl_path = path.clone();
                            let known = this
                                .model
                                .doc
                                .apps
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(&path));
                            line = line
                                .cursor_pointer()
                                .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, w, cx| {
                                    if ev.click_count() == 2 {
                                        this.choose_program(&dbl_path, w, cx);
                                        cx.notify()
                                    }
                                }))
                                .child(div().w(px(108.)).flex().justify_end().child(if known {
                                    div()
                                        .id(("open-known", i))
                                        .cursor_pointer()
                                        .child(count_pill(
                                            i18n::t("В профиле", "In profile"),
                                            p.accent,
                                            p.accent_soft,
                                        ))
                                        .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                            cx.stop_propagation()
                                        })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            cx.stop_propagation();
                                            this.choose_program(&path, window, cx);
                                            cx.notify()
                                        }))
                                        .into_any_element()
                                } else {
                                    btn_soft(
                                        ("add-sys", i),
                                        i18n::t("Добавить", "Add"),
                                        Some(I::Plus),
                                        p,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation()
                                    })
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        cx.stop_propagation();
                                        this.choose_program(&path, window, cx);
                                        cx.notify()
                                    }))
                                    .into_any_element()
                                }));
                        } else if section == 1 {
                            let svc_name = row.identity.clone();
                            let allowed = this.model.is_service_allowed(&svc_name);
                            line = line.child(
                                div()
                                    .w(px(108.))
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap_2()
                                    .child(
                                        toggle_switch(("svc-sw", i), allowed, p)
                                            .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation()
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.model.toggle_service(&svc_name, !allowed);
                                                this.notice = if !allowed {
                                                    if i18n::is_en() {
                                                        format!("Service allowed: {svc_name}")
                                                    } else {
                                                        format!("Служба разрешена: {svc_name}")
                                                    }
                                                } else if i18n::is_en() {
                                                    format!("Service revoked: {svc_name}")
                                                } else {
                                                    format!("Служба снята: {svc_name}")
                                                };
                                                cx.notify()
                                            })),
                                    ),
                            );
                        } else if section == 2 {
                            let pkg_name = row.identity.clone();
                            let allowed = this.model.is_package_allowed(&pkg_name);
                            line = line.child(
                                div()
                                    .w(px(108.))
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap_2()
                                    .child(
                                        toggle_switch(("pkg-sw", i), allowed, p)
                                            .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                                                cx.stop_propagation()
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.model.toggle_package(&pkg_name, !allowed);
                                                this.notice = if !allowed {
                                                    i18n::t(
                                                        "UWP-пакет разрешён",
                                                        "UWP package allowed",
                                                    )
                                                    .into()
                                                } else {
                                                    i18n::t(
                                                        "Разрешение UWP-пакета снято",
                                                        "UWP package permission revoked",
                                                    )
                                                    .into()
                                                };
                                                cx.notify()
                                            })),
                                    ),
                            );
                        }
                        let owner = cx.weak_entity();
                        let name = row.name.clone();
                        let identity = row.identity.clone();
                        Some(
                            line.context_menu(move |menu, _, _| {
                                let mut menu =
                                    menu.min_w(px(236.)).max_w(px(356.)).label(name.clone());
                                if section == 0 {
                                    let path = identity.clone();
                                    let file = identity.clone();
                                    menu = menu
                                        .item(command(
                                            &owner,
                                            i18n::t("Открыть в профиле", "Open in profile"),
                                            I::AppWindow,
                                            move |this, w, cx| {
                                                this.choose_program(&path, w, cx);
                                            },
                                        ))
                                        .item(command(
                                            &owner,
                                            i18n::t("Создать правило…", "Create rule…"),
                                            I::Plus,
                                            move |this, w, cx| this.draft_for(&file, None, w, cx),
                                        ))
                                        .item(menus::reveal(identity.clone()))
                                        .separator();
                                }
                                menu.item(copy(
                                    i18n::t("Копировать название", "Copy name"),
                                    name.clone(),
                                ))
                                .item(copy(
                                    [
                                        i18n::t("Копировать путь", "Copy path"),
                                        i18n::t("Копировать имя службы", "Copy service name"),
                                        i18n::t(
                                            "Копировать семейство пакета",
                                            "Copy package family",
                                        ),
                                    ][section],
                                    identity.clone(),
                                ))
                                .separator()
                                .item(command(
                                    &owner,
                                    i18n::t("Обновить (F5)", "Refresh (F5)"),
                                    I::RefreshCw,
                                    |this, _, cx| this.refresh(cx),
                                ))
                            })
                            .into_any_element(),
                        )
                    })
                    .collect::<Vec<gpui::AnyElement>>()
            }),
        )
        .flex_1();

        let mut sys_pane = list_area(p)
            .on_mouse_up(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, _| {
                    this.drag_selecting = false;
                }),
            )
            .on_mouse_up_out(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, _| {
                    this.drag_selecting = false;
                }),
            );
        let sys_selected = self
            .selected_sys
            .iter()
            .filter(|&&idx| idx < rows.len())
            .count();
        if sys_selected > 1 {
            let actions = if section == 0 {
                div().flex().items_center().gap_1p5().child(
                    btn_primary(
                        "sys-bulk-add",
                        if i18n::is_en() {
                            format!("Add to profile ({sys_selected})")
                        } else {
                            format!("Добавить в профиль ({sys_selected})")
                        },
                        Some(I::Plus),
                        p,
                    )
                    .h(px(28.))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.add_selected_sys_programs();
                        cx.notify();
                    })),
                )
            } else {
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(
                        btn_primary(
                            "sys-bulk-allow",
                            if i18n::is_en() {
                                format!("Allow ({sys_selected})")
                            } else {
                                format!("Разрешить ({sys_selected})")
                            },
                            Some(I::Check),
                            p,
                        )
                        .h(px(28.))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_selected_sys_allowed(true);
                            cx.notify();
                        })),
                    )
                    .child(
                        btn_soft(
                            "sys-bulk-block",
                            if i18n::is_en() {
                                format!("Block ({sys_selected})")
                            } else {
                                format!("Запретить ({sys_selected})")
                            },
                            Some(I::Ban),
                            p,
                        )
                        .h(px(28.))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.set_selected_sys_allowed(false);
                            cx.notify();
                        })),
                    )
            };
            sys_pane = sys_pane.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .gap_y_1p5()
                    .px_4()
                    .py_2()
                    .flex_shrink_0()
                    .bg(rgb(p.accent_soft))
                    .border_b_1()
                    .border_color(rgb(p.accent_border))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.accent))
                                    .child(if i18n::is_en() {
                                        format!("Selected: {sys_selected}")
                                    } else {
                                        format!("Выбрано: {sys_selected}")
                                    }),
                            )
                            .child(
                                btn_ghost(
                                    "sys-bulk-all",
                                    i18n::t("Выбрать все", "Select all"),
                                    None,
                                    p,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.select_all_visible_sys(cx);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                btn_ghost("sys-bulk-clear", i18n::t("Снять", "Clear"), None, p)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.selected_sys.clear();
                                        this.selection_anchor = None;
                                        this.drag_selecting = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(actions),
            );
        }
        body = body.child(sys_pane.child(scroll_list(list, &self.scroll.system[section])));
        body
    }

    pub(super) fn tcp_view(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        use rivet_policy::zone::NetworkZone;
        use rivet_windows::tcp::TcpState;
        let p = self.palette();
        let Some(snapshot) = &self.system.snapshot else {
            return div()
                .p_6()
                .text_color(rgb(p.text_muted))
                .child(i18n::t("Загрузка…", "Loading…"));
        };
        let rows = match &snapshot.connections {
            Ok(rows) => rows,
            Err(e) => return div().p_6().text_color(rgb(p.red)).child(e.clone()),
        };
        let estab_total = rows
            .iter()
            .filter(|r| r.state == TcpState::Established)
            .count();
        let listen_total = rows.iter().filter(|r| r.state == TcpState::Listen).count();
        let total_rx_bps: u64 = self.conn_rates.values().map(|(rx, _)| *rx).sum();
        let total_tx_bps: u64 = self.conn_rates.values().map(|(_, tx)| *tx).sum();
        let total_traffic: u64 = rows
            .iter()
            .map(|r| r.bytes_in.saturating_add(r.bytes_out))
            .sum();
        let mut indices: Vec<_> = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                self.conn_filter.matches(r)
                    && (q.is_empty()
                        || format!(
                            "{} {} {} {} {} {}",
                            r.path.as_deref().unwrap_or_default(),
                            r.pid,
                            r.state.label(),
                            if r.local.is_ipv4() { "ipv4" } else { "ipv6" },
                            r.local,
                            r.remote
                                .map(|a| format!(
                                    "TCP {a} {}",
                                    NetworkZone::classify(a.ip()).label()
                                ))
                                .unwrap_or_else(|| "UDP".into())
                        )
                        .to_lowercase()
                        .contains(q))
            })
            .map(|(i, _)| i)
            .collect();

        let sort_col = self.conn_sort;
        let sort_desc = self.conn_sort_desc;
        indices.sort_by(|&a, &b| {
            let ra = &rows[a];
            let rb = &rows[b];
            let ord = match sort_col {
                ConnSort::App => {
                    let na = ra
                        .path
                        .as_deref()
                        .map(basename)
                        .unwrap_or(i18n::t("система", "system"))
                        .to_lowercase();
                    let nb = rb
                        .path
                        .as_deref()
                        .map(basename)
                        .unwrap_or(i18n::t("система", "system"))
                        .to_lowercase();
                    na.cmp(&nb).then_with(|| ra.pid.cmp(&rb.pid))
                }
                ConnSort::Pid => ra.pid.cmp(&rb.pid),
                ConnSort::State => ra.state.label().cmp(rb.state.label()),
                ConnSort::Remote => ra.remote.cmp(&rb.remote),
                ConnSort::Speed => {
                    let sa = self
                        .conn_rates
                        .get(&(ra.pid, ra.local, ra.remote))
                        .map(|(rx, tx)| rx.saturating_add(*tx))
                        .unwrap_or(0);
                    let sb = self
                        .conn_rates
                        .get(&(rb.pid, rb.local, rb.remote))
                        .map(|(rx, tx)| rx.saturating_add(*tx))
                        .unwrap_or(0);
                    sa.cmp(&sb)
                }
                ConnSort::Traffic => ra
                    .bytes_in
                    .saturating_add(ra.bytes_out)
                    .cmp(&rb.bytes_in.saturating_add(rb.bytes_out)),
            };
            if sort_desc { ord.reverse() } else { ord }
        });

        let mut seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg));
        for (idx, (f, label)) in [
            (ConnFilter::All, i18n::t("Все", "All")),
            (ConnFilter::Established, i18n::t("Активные", "Active")),
            (ConnFilter::Listening, i18n::t("Слушают", "Listening")),
            (ConnFilter::Tcp, "TCP"),
            (ConnFilter::Udp, "UDP"),
            (ConnFilter::Wan, "WAN"),
            (ConnFilter::Local, i18n::t("Локальные", "Local")),
        ]
        .into_iter()
        .enumerate()
        {
            seg = seg.child(
                seg_item(("cf", idx), label, self.conn_filter == f, p).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.conn_filter = f;
                        this.conn_selection = None;
                        cx.notify()
                    },
                )),
            );
        }

        let cols_owner = cx.weak_entity();
        let cols = self.settings.columns.clone();
        let toolbar = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_2()
            .gap_y_1p5()
            .px_5()
            .py_2()
            .border_b_1()
            .border_color(rgb(p.border))
            .flex_shrink_0()
            .child(seg)
            .child(div().flex_1().min_w(px(8.)))
            .when(
                total_rx_bps > 0 || total_tx_bps > 0 || total_traffic > 0,
                |t| {
                    t.child(count_pill(
                        format!(
                            "↓ {} · ↑ {} · {}",
                            format_speed(total_rx_bps),
                            format_speed(total_tx_bps),
                            format_bytes(total_traffic)
                        ),
                        p.accent,
                        p.accent_soft,
                    ))
                },
            )
            .child(count_pill(
                if i18n::is_en() {
                    format!(
                        "Total: {} · Active: {estab_total} · Listen: {listen_total}",
                        rows.len()
                    )
                } else {
                    format!(
                        "Всего: {} · Актив.: {estab_total} · Слуш.: {listen_total}",
                        rows.len()
                    )
                },
                p.text_secondary,
                p.surface_alt,
            ))
            .child(
                Button::new("conn-cols")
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
                            chk(cols.conn_pid, "PID"),
                            I::Settings,
                            |d, _, cx| {
                                d.settings.columns.conn_pid = !d.settings.columns.conn_pid;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.conn_proto, i18n::t("Протокол", "Protocol")),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.conn_proto = !d.settings.columns.conn_proto;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.conn_state, i18n::t("Состояние", "State")),
                            I::ListChecks,
                            |d, _, cx| {
                                d.settings.columns.conn_state = !d.settings.columns.conn_state;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.conn_local, i18n::t("Локальный адрес", "Local address")),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.conn_local = !d.settings.columns.conn_local;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(
                                cols.conn_remote,
                                i18n::t("Удалённый адрес", "Remote address"),
                            ),
                            I::Network,
                            |d, _, cx| {
                                d.settings.columns.conn_remote = !d.settings.columns.conn_remote;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(
                                cols.conn_speed,
                                i18n::t("Скорость (↓ / ↑)", "Speed (↓ / ↑)"),
                            ),
                            I::ArrowDownUp,
                            |d, _, cx| {
                                d.settings.columns.conn_speed = !d.settings.columns.conn_speed;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.conn_traffic, i18n::t("Общий трафик", "Total traffic")),
                            I::Download,
                            |d, _, cx| {
                                d.settings.columns.conn_traffic = !d.settings.columns.conn_traffic;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.conn_zone, i18n::t("Зона сети", "Network zone")),
                            I::Shield,
                            |d, _, cx| {
                                d.settings.columns.conn_zone = !d.settings.columns.conn_zone;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                        .item(command(
                            &cols_owner,
                            chk(cols.conn_policy, i18n::t("Политика", "Policy")),
                            I::Shield,
                            |d, _, cx| {
                                d.settings.columns.conn_policy = !d.settings.columns.conn_policy;
                                d.persist_settings();
                                cx.notify()
                            },
                        ))
                    }),
            );

        let count = indices.len();
        let selected_conn = self
            .conn_selection
            .filter(|i| indices.contains(i))
            .and_then(|i| rows.get(i));

        let list = uniform_list(
            "tcp",
            indices.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                let p = this.palette();
                let rows = this
                    .system
                    .snapshot
                    .as_ref()
                    .and_then(|s| s.connections.as_ref().ok());
                range
                    .filter_map(|pos| {
                        let i = *indices.get(pos)?;
                        let row = rows?.get(i)?;
                        let active = this.conn_selection == Some(i);
                        let proto_ver = format!(
                            "{} {}",
                            if row.state.is_tcp() { "TCP" } else { "UDP" },
                            if row.local.is_ipv4() { "v4" } else { "v6" }
                        );
                        let (st_fg, st_bg) = match row.state {
                            TcpState::Established => (p.green, p.green_soft),
                            TcpState::Listen => (p.accent, p.accent_soft),
                            TcpState::Udp => (p.text_muted, p.surface_alt),
                            _ => (p.amber, p.amber_soft),
                        };
                        let zone_el = if let Some(rem) = row.remote
                            && !rem.ip().is_unspecified()
                        {
                            let (zl, zf, zb) = match NetworkZone::classify(rem.ip()) {
                                NetworkZone::Wan => ("WAN", p.red, p.red_soft),
                                NetworkZone::Lan | NetworkZone::LinkLocal => {
                                    ("LAN", p.accent, p.accent_soft)
                                }
                                NetworkZone::Cgnat => ("VPN", p.amber, p.amber_soft),
                                NetworkZone::Loopback => ("Local", p.green, p.green_soft),
                            };
                            count_pill(zl, zf, zb).into_any_element()
                        } else {
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(p.text_muted))
                                .child("—")
                                .into_any_element()
                        };
                        let policy_el = if let (Some(path), Some(addr)) = (&row.path, row.remote)
                            && !addr.ip().is_unspecified()
                        {
                            let d = this.model.policy.explain(&Flow {
                                app: path,
                                remote: addr,
                                protocol: if row.state.is_tcp() { 6 } else { 17 },
                                direction: Direction::Out,
                            });
                            if d.action == Action::Allow {
                                count_pill(i18n::t("Разреш.", "Allow"), p.green, p.green_soft)
                                    .into_any_element()
                            } else {
                                count_pill(i18n::t("Блок", "Block"), p.red, p.red_soft)
                                    .into_any_element()
                            }
                        } else {
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(p.text_muted))
                                .child("—")
                                .into_any_element()
                        };
                        let remote_for_lookup = row.remote.map(|a| a.ip());
                        let path_dbl = row.path.clone();
                        let remote_dbl = row.remote;
                        let rail_color = if let Some(rem) = row.remote
                            && !rem.ip().is_unspecified()
                        {
                            Some(match NetworkZone::classify(rem.ip()) {
                                NetworkZone::Wan => p.red,
                                NetworkZone::Cgnat => p.amber,
                                NetworkZone::Lan | NetworkZone::LinkLocal => p.accent,
                                NetworkZone::Loopback => p.green,
                            })
                        } else if row.state == TcpState::Listen {
                            Some(p.accent_border)
                        } else {
                            None
                        };
                        let show_svc = this.settings.show_port_services;
                        let local_display = if show_svc {
                            notify_window::format_addr_with_service(row.local)
                        } else {
                            row.local.to_string()
                        };
                        let remote_display = row
                            .remote
                            .map(|a| {
                                if show_svc {
                                    notify_window::format_addr_with_service(a)
                                } else {
                                    a.to_string()
                                }
                            })
                            .unwrap_or_else(|| "—".into());
                        let (rx_bps, tx_bps) = this
                            .conn_rates
                            .get(&(row.pid, row.local, row.remote))
                            .copied()
                            .unwrap_or((0, 0));
                        let speed_display = if rx_bps > 0 || tx_bps > 0 {
                            format!("↓{} ↑{}", format_speed(rx_bps), format_speed(tx_bps))
                        } else {
                            "—".into()
                        };
                        let traffic_total = row.bytes_in.saturating_add(row.bytes_out);
                        let traffic_display = format_bytes(traffic_total);
                        let c = &this.settings.columns;
                        let line = div()
                            .id(("tcp", i))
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
                            .when_some(
                                this.settings
                                    .show_status_stripes
                                    .then_some(rail_color)
                                    .flatten(),
                                |d, col| {
                                    d.child(
                                        div()
                                            .absolute()
                                            .left_0()
                                            .top_0()
                                            .bottom_0()
                                            .w(px(3.))
                                            .bg(rgb(col)),
                                    )
                                },
                            )
                            .on_click(cx.listener(move |this, ev: &gpui::ClickEvent, w, cx| {
                                if ev.click_count() == 2
                                    && let (Some(path), Some(addr)) = (&path_dbl, remote_dbl)
                                    && !addr.ip().is_unspecified()
                                {
                                    this.inspect_flow = Some((path.clone(), addr));
                                    this.udp = false;
                                    this.inbound = false;
                                    this.clear_search(w, cx);
                                    this.switch(Tab::Test);
                                    cx.notify();
                                    return;
                                }
                                this.conn_selection = (!active).then_some(i);
                                if !active
                                    && let Some(ip) = remote_for_lookup
                                {
                                    this.lookup_log_ip(ip, cx);
                                }
                                cx.notify()
                            }))
                            .child(
                                row.path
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
                                    .unwrap_or_else(|| {
                                        icon(I::Network, p.text_muted).into_any_element()
                                    }),
                            )
                            .child(
                                cell(
                                    128.,
                                    row.path
                                        .as_deref()
                                        .map(basename)
                                        .unwrap_or(i18n::t("Система", "System"))
                                        .to_owned(),
                                )
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(if row.path.is_some() {
                                    p.text
                                } else {
                                    p.text_muted
                                })),
                            )
                            .when(c.conn_pid, |d| {
                                d.child(
                                    cell(48., row.pid.to_string())
                                        .font_family("Consolas")
                                        .text_size(px(11.))
                                        .text_color(rgb(p.text_muted)),
                                )
                            })
                            .when(c.conn_proto, |d| {
                                d.child(
                                    cell(52., proto_ver)
                                        .font_family("Consolas")
                                        .text_size(px(11.))
                                        .text_color(rgb(p.text_secondary)),
                                )
                            })
                            .when(c.conn_state, |d| {
                                d.child(
                                    div()
                                        .w(px(76.))
                                        .flex_shrink_0()
                                        .child(count_pill(row.state.label(), st_fg, st_bg)),
                                )
                            })
                            .when(c.conn_local, |d| {
                                d.child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family("Consolas")
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.text_secondary))
                                        .child(local_display),
                                )
                            })
                            .when(c.conn_remote, |d| {
                                d.child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .font_family("Consolas")
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.text))
                                        .child(remote_display),
                                )
                            })
                            .when(c.conn_speed, |d| {
                                d.child(
                                    cell(104., speed_display)
                                        .font_family("Consolas")
                                        .text_size(px(11.))
                                        .text_color(rgb(if rx_bps > 0 || tx_bps > 0 {
                                            p.accent
                                        } else {
                                            p.text_muted
                                        })),
                                )
                            })
                            .when(c.conn_traffic, |d| {
                                d.child(
                                    cell(64., traffic_display)
                                        .font_family("Consolas")
                                        .text_size(px(11.))
                                        .text_color(rgb(if traffic_total > 0 {
                                            p.text_secondary
                                        } else {
                                            p.text_muted
                                        })),
                                )
                            })
                            .when(c.conn_zone, |d| {
                                d.child(div().w(px(52.)).flex_shrink_0().child(zone_el))
                            })
                            .when(c.conn_policy, |d| {
                                d.child(div().w(px(68.)).flex_shrink_0().child(policy_el))
                            });

                        let owner = cx.weak_entity();
                        let (path, remote, local, pid, state) =
                            (row.path.clone(), row.remote, row.local, row.pid, row.state);
                        Some(
                            line.context_menu(move |menu, _, _| {
                                let mut menu = menu
                                    .min_w(px(244.))
                                    .label(format!("{} · PID {pid}", state.label()));
                                if let Some(addr) = remote
                                    && !addr.ip().is_unspecified()
                                {
                                    if let Some(path) = path.clone() {
                                        let file = path.clone();
                                        menu = menu.item(command(
                                            &owner,
                                            i18n::t("Проверить адрес", "Check address"),
                                            I::Network,
                                            move |this, w, cx| {
                                                this.inspect_flow = Some((path.clone(), addr));
                                                this.udp = false;
                                                this.inbound = false;
                                                this.clear_search(w, cx);
                                                this.switch(Tab::Test)
                                            },
                                        ));
                                        if !matches!(addr, std::net::SocketAddr::V6(v) if v.scope_id() != 0)
                                        {
                                            menu = menu.item(command(
                                                &owner,
                                                i18n::t(
                                                    "Создать правило для адреса…",
                                                    "Create rule for address…",
                                                ),
                                                I::Plus,
                                                move |this, w, cx| {
                                                    this.draft_for(&file, Some(addr), w, cx)
                                                },
                                            ));
                                        }
                                        menu = menu.separator();
                                    }
                                    menu = menu
                                        .item(copy(
                                            i18n::t("Копировать удалённый IP", "Copy remote IP"),
                                            addr.ip().to_string(),
                                        ))
                                        .item(copy(
                                            i18n::t("Копировать IP и порт", "Copy IP and port"),
                                            addr.to_string(),
                                        ));
                                } else if state == TcpState::Udp
                                    && let Some(file) = path.clone()
                                {
                                    menu = menu.item(command(
                                        &owner,
                                        i18n::t(
                                            "Правило для локального порта UDP…",
                                            "Rule for local UDP port…",
                                        ),
                                        I::Plus,
                                        move |d, w, cx| d.draft_udp(&file, local.port(), w, cx),
                                    ));
                                }
                                if let Some(file) = path.clone() {
                                    menu = menu.item(copy(
                                        i18n::t("Копировать путь EXE", "Copy EXE path"),
                                        file,
                                    ));
                                }
                                menu.item(copy(
                                    i18n::t("Копировать локальный адрес", "Copy local address"),
                                    local.to_string(),
                                ))
                                .item(copy(
                                    i18n::t("Копировать PID", "Copy PID"),
                                    pid.to_string(),
                                ))
                            })
                            .into_any_element(),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1();

        let hdr_label = |base: &str, col: ConnSort| {
            if self.conn_sort == col {
                format!("{base} {}", if self.conn_sort_desc { "▼" } else { "▲" })
            } else {
                base.to_owned()
            }
        };
        let c = &self.settings.columns;
        let card = list_area(p)
            .child(
                div()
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
                    .child(
                        cell(
                            150.,
                            hdr_label(
                                &if i18n::is_en() {
                                    format!("App · {count}")
                                } else {
                                    format!("Приложение · {count}")
                                },
                                ConnSort::App,
                            ),
                        )
                        .id("conn-hdr-app")
                        .cursor_pointer()
                        .hover(move |s| s.text_color(rgb(p.text)))
                        .on_click(cx.listener(|d, _, _, cx| {
                            if d.conn_sort == ConnSort::App {
                                d.conn_sort_desc = !d.conn_sort_desc;
                            } else {
                                d.conn_sort = ConnSort::App;
                                d.conn_sort_desc = false;
                            }
                            cx.notify()
                        })),
                    )
                    .when(c.conn_pid, |h| {
                        h.child(
                            cell(48., hdr_label("PID", ConnSort::Pid))
                                .id("conn-hdr-pid")
                                .cursor_pointer()
                                .hover(move |s| s.text_color(rgb(p.text)))
                                .on_click(cx.listener(|d, _, _, cx| {
                                    if d.conn_sort == ConnSort::Pid {
                                        d.conn_sort_desc = !d.conn_sort_desc;
                                    } else {
                                        d.conn_sort = ConnSort::Pid;
                                        d.conn_sort_desc = false;
                                    }
                                    cx.notify()
                                })),
                        )
                    })
                    .when(c.conn_proto, |h| {
                        h.child(cell(52., i18n::t("Прот.", "Proto")))
                    })
                    .when(c.conn_state, |h| {
                        h.child(
                            cell(
                                76.,
                                hdr_label(i18n::t("Состояние", "State"), ConnSort::State),
                            )
                            .id("conn-hdr-state")
                            .cursor_pointer()
                            .hover(move |s| s.text_color(rgb(p.text)))
                            .on_click(cx.listener(|d, _, _, cx| {
                                if d.conn_sort == ConnSort::State {
                                    d.conn_sort_desc = !d.conn_sort_desc;
                                } else {
                                    d.conn_sort = ConnSort::State;
                                    d.conn_sort_desc = false;
                                }
                                cx.notify()
                            })),
                        )
                    })
                    .when(c.conn_local, |h| {
                        h.child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(i18n::t("Локальный адрес", "Local address")),
                        )
                    })
                    .when(c.conn_remote, |h| {
                        h.child(
                            div()
                                .id("conn-hdr-remote")
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .cursor_pointer()
                                .hover(move |s| s.text_color(rgb(p.text)))
                                .child(hdr_label(
                                    i18n::t("Удалённый адрес", "Remote address"),
                                    ConnSort::Remote,
                                ))
                                .on_click(cx.listener(|d, _, _, cx| {
                                    if d.conn_sort == ConnSort::Remote {
                                        d.conn_sort_desc = !d.conn_sort_desc;
                                    } else {
                                        d.conn_sort = ConnSort::Remote;
                                        d.conn_sort_desc = false;
                                    }
                                    cx.notify()
                                })),
                        )
                    })
                    .when(c.conn_speed, |h| {
                        h.child(
                            cell(
                                104.,
                                hdr_label(i18n::t("Скорость ↓/↑", "Speed ↓/↑"), ConnSort::Speed),
                            )
                            .id("conn-hdr-speed")
                            .cursor_pointer()
                            .hover(move |s| s.text_color(rgb(p.text)))
                            .on_click(cx.listener(|d, _, _, cx| {
                                if d.conn_sort == ConnSort::Speed {
                                    d.conn_sort_desc = !d.conn_sort_desc;
                                } else {
                                    d.conn_sort = ConnSort::Speed;
                                    d.conn_sort_desc = true;
                                }
                                cx.notify()
                            })),
                        )
                    })
                    .when(c.conn_traffic, |h| {
                        h.child(
                            cell(
                                64.,
                                hdr_label(i18n::t("Трафик", "Traffic"), ConnSort::Traffic),
                            )
                            .id("conn-hdr-traffic")
                            .cursor_pointer()
                            .hover(move |s| s.text_color(rgb(p.text)))
                            .on_click(cx.listener(|d, _, _, cx| {
                                if d.conn_sort == ConnSort::Traffic {
                                    d.conn_sort_desc = !d.conn_sort_desc;
                                } else {
                                    d.conn_sort = ConnSort::Traffic;
                                    d.conn_sort_desc = true;
                                }
                                cx.notify()
                            })),
                        )
                    })
                    .when(c.conn_zone, |h| h.child(cell(52., i18n::t("Зона", "Zone"))))
                    .when(c.conn_policy, |h| {
                        h.child(cell(68., i18n::t("Политика", "Policy")))
                    }),
            )
            .when(count == 0, |v| {
                v.child(div().p_4().child(i18n::t(
                    "Нет соединений по этому запросу",
                    "No connections matching this query",
                )))
            })
            .child(scroll_list(list, &self.scroll.tcp))
            .when_some(selected_conn, |card, r| {
                let path_opt = r.path.clone();
                let remote_opt = r.remote;
                let local = r.local;
                let verdict_text = if let (Some(path), Some(addr)) = (&r.path, r.remote)
                    && !addr.ip().is_unspecified()
                {
                    let d = self.model.policy.explain(&Flow {
                        app: path,
                        remote: addr,
                        protocol: if r.state.is_tcp() { 6 } else { 17 },
                        direction: Direction::Out,
                    });
                    Some((d.action == Action::Allow, d.reason.to_owned()))
                } else {
                    None
                };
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
                                    r.state.label(),
                                    if r.state == TcpState::Established {
                                        p.green
                                    } else {
                                        p.accent
                                    },
                                    if r.state == TcpState::Established {
                                        p.green_soft
                                    } else {
                                        p.accent_soft
                                    },
                                    if r.state == TcpState::Established {
                                        p.green_border
                                    } else {
                                        p.accent_border
                                    },
                                ))
                                .child(format!(
                                    "PID {} · {} {}",
                                    r.pid,
                                    if r.state.is_tcp() { "TCP" } else { "UDP" },
                                    if local.is_ipv4() { "IPv4" } else { "IPv6" }
                                ))
                                .when(r.bytes_in > 0 || r.bytes_out > 0, |bar| {
                                    let (rx, tx) = self
                                        .conn_rates
                                        .get(&(r.pid, r.local, r.remote))
                                        .copied()
                                        .unwrap_or((0, 0));
                                    bar.child(count_pill(
                                        format!(
                                            "↓ {} ({}) · ↑ {} ({})",
                                            format_bytes(r.bytes_in),
                                            format_speed(rx),
                                            format_bytes(r.bytes_out),
                                            format_speed(tx),
                                        ),
                                        p.accent,
                                        p.accent_soft,
                                    ))
                                })
                                .when_some(verdict_text, |bar, (allow, reason)| {
                                    bar.child(status_badge(
                                        if allow {
                                            i18n::t("Разрешено", "Allowed")
                                        } else {
                                            i18n::t("Блок", "Blocked")
                                        },
                                        if allow { p.green } else { p.red },
                                        if allow { p.green_soft } else { p.red_soft },
                                        if allow { p.green_border } else { p.red_border },
                                    ))
                                    .child(div().truncate().child(reason))
                                })
                                .child(div().flex_1())
                                .when_some(
                                    path_opt
                                        .clone()
                                        .zip(remote_opt)
                                        .filter(|(_, a)| !a.ip().is_unspecified()),
                                    |bar, (path, addr)| {
                                        let p_check = path.clone();
                                        bar.child(
                                            btn_soft(
                                                "conn-check",
                                                i18n::t("Проверить", "Check"),
                                                Some(I::Search),
                                                p,
                                            )
                                            .on_click(
                                                cx.listener(move |d, _, w, cx| {
                                                    d.inspect_flow = Some((p_check.clone(), addr));
                                                    d.udp = false;
                                                    d.inbound = false;
                                                    d.clear_search(w, cx);
                                                    d.switch(Tab::Test);
                                                    cx.notify()
                                                }),
                                            ),
                                        )
                                        .child(
                                            btn_soft(
                                                "conn-rule",
                                                i18n::t("Правило…", "Rule…"),
                                                Some(I::Plus),
                                                p,
                                            )
                                            .on_click(
                                                cx.listener(move |d, _, w, cx| {
                                                    d.draft_for(&path, Some(addr), w, cx);
                                                }),
                                            ),
                                        )
                                    },
                                )
                                .child(btn_ghost("close-conn", "", Some(I::X), p).on_click(
                                    cx.listener(|d, _, _, cx| {
                                        d.conn_selection = None;
                                        cx.notify()
                                    }),
                                )),
                        )
                        .child(div().truncate().text_color(rgb(p.text)).child(
                            r.path.clone().unwrap_or_else(|| {
                                i18n::t(
                                    "Системный процесс (путь недоступен)",
                                    "System process (path unavailable)",
                                )
                                .into()
                            }),
                        ))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .font_family("Consolas")
                                .child(match remote_opt {
                                    Some(rem) => format!("{local} → {rem}"),
                                    None => {
                                        if i18n::is_en() {
                                            format!("{local} (listening)")
                                        } else {
                                            format!("{local} (прослушивание)")
                                        }
                                    }
                                })
                                .when_some(
                                    remote_opt.filter(|a| !a.ip().is_unspecified()),
                                    |row_el, rem| {
                                        let ip = rem.ip();
                                        let zone = NetworkZone::classify(ip);
                                        if zone == NetworkZone::Wan && self.settings.ipcheck_enabled
                                        {
                                            match self.log_ip_info.get(&ip) {
                                                Some(Some(info)) => row_el
                                                    .child("·")
                                                    .when_some(
                                                        flags::flag_element(&info.country_code, p),
                                                        |d, f| d.child(f),
                                                    )
                                                    .child(format!(
                                                        "{} · {}",
                                                        if i18n::is_en() {
                                                            info.country.as_str()
                                                        } else {
                                                            info.country_ru()
                                                        },
                                                        info.hosting_label()
                                                    )),
                                                None if self.log_ip_pending.contains(&ip) => {
                                                    row_el.child("· IPCheck…")
                                                }
                                                _ => row_el.child(format!("· {}", zone.label())),
                                            }
                                        } else {
                                            row_el.child(format!("· {}", zone.label()))
                                        }
                                    },
                                ),
                        ),
                )
            });

        let dash_h = self.dash_height.clamp(88.0, 360.0);
        let dash_split = self.dash_split.clamp(0.22, 0.78);
        let spark_h = (dash_h - 54.0).clamp(32.0, 290.0);
        let top_max_rows = (((dash_h - 52.0) / 18.0).floor() as usize).clamp(2, 16);
        let dragging_h = matches!(self.dash_drag, Some(DashDrag::Horizontal { .. }));
        let dragging_v = matches!(self.dash_drag, Some(DashDrag::Vertical { .. }));

        let peak_bps = self
            .traffic_history
            .iter()
            .map(|&(rx, tx)| rx.saturating_add(tx))
            .max()
            .unwrap_or(0)
            .max(total_rx_bps.saturating_add(total_tx_bps));
        let scale = peak_bps.max(1024) as f32;
        const SPARK_BARS: usize = 48;
        let pad = SPARK_BARS.saturating_sub(self.traffic_history.len());
        let mut sparkline = div().flex().items_end().gap(px(2.)).h(px(spark_h)).w_full();
        for _ in 0..pad {
            sparkline = sparkline.child(
                div()
                    .flex_1()
                    .h(px(2.))
                    .rounded(px(1.))
                    .bg(rgb(p.border_subtle)),
            );
        }
        for &(rx, tx) in self.traffic_history.iter().take(SPARK_BARS) {
            if rx == 0 && tx == 0 {
                sparkline = sparkline.child(
                    div()
                        .flex_1()
                        .h(px(2.))
                        .rounded(px(1.))
                        .bg(rgb(p.border_subtle)),
                );
            } else {
                let mut rx_h = if rx > 0 {
                    ((rx as f32 / scale) * spark_h).clamp(2.0, spark_h)
                } else {
                    0.0
                };
                let mut tx_h = if tx > 0 {
                    ((tx as f32 / scale) * spark_h).clamp(2.0, spark_h)
                } else {
                    0.0
                };
                if rx_h > 0.0 && tx_h > 0.0 && rx_h + tx_h > spark_h {
                    let sum = rx_h + tx_h;
                    rx_h = (rx_h * spark_h / sum).max(2.0);
                    tx_h = (spark_h - rx_h).max(2.0);
                }
                let mut col = div().flex_1().h_full().flex().flex_col().justify_end();
                if tx_h > 0.0 {
                    col = col.child(div().w_full().h(px(tx_h)).rounded(px(1.)).bg(rgb(p.green)));
                }
                if rx_h > 0.0 {
                    col = col.child(div().w_full().h(px(rx_h)).rounded(px(1.)).bg(rgb(p.accent)));
                }
                sparkline = sparkline.child(col);
            }
        }

        let traffic_card = div()
            .w(gpui::relative(dash_split))
            .min_w(px(180.))
            .h_full()
            .overflow_hidden()
            .flex()
            .flex_col()
            .justify_between()
            .gap_1p5()
            .px_3()
            .py_2()
            .rounded_xl()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(p.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(p.text))
                            .child(i18n::t("Живой трафик", "Live Traffic")),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .font_family("Consolas")
                            .text_size(px(11.5))
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.accent))
                                    .child(format!("↓ {}", format_speed(total_rx_bps))),
                            )
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.green))
                                    .child(format!("↑ {}", format_speed(total_tx_bps))),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(format!(
                                        "{}: {}",
                                        i18n::t("Пик", "Peak"),
                                        format_speed(peak_bps)
                                    )),
                            ),
                    ),
            )
            .child(sparkline);

        let mut app_totals: std::collections::HashMap<String, (String, String, u64, u64, usize)> =
            std::collections::HashMap::new();
        for r in rows {
            let Some(path) = r.path.as_deref() else {
                continue;
            };
            let name = basename(path);
            if name.is_empty() {
                continue;
            }
            let (rx, tx) = self
                .conn_rates
                .get(&(r.pid, r.local, r.remote))
                .copied()
                .unwrap_or((0, 0));
            let speed = rx.saturating_add(tx);
            let bytes = r.bytes_in.saturating_add(r.bytes_out);
            let entry = app_totals
                .entry(name.to_lowercase())
                .or_insert_with(|| (name.to_owned(), path.to_owned(), 0, 0, 0));
            entry.2 = entry.2.saturating_add(speed);
            entry.3 = entry.3.saturating_add(bytes);
            entry.4 += 1;
        }
        let mut top_apps: Vec<(String, String, u64, u64, usize)> =
            app_totals.into_values().collect();
        top_apps.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| b.4.cmp(&a.4))
                .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
        });
        top_apps.truncate(top_max_rows);

        let mut blocked_map: std::collections::HashMap<String, (String, u64)> =
            std::collections::HashMap::new();
        for ev in &self.log_entries {
            if ev.action != Action::Block {
                continue;
            }
            let Some(name) = ev.app.as_deref().map(basename).filter(|s| !s.is_empty()) else {
                continue;
            };
            let entry = blocked_map
                .entry(name.to_lowercase())
                .or_insert_with(|| (name.to_owned(), 0));
            entry.1 = entry.1.saturating_add(ev.count);
        }
        let mut top_blocked: Vec<(String, u64)> = blocked_map.into_values().collect();
        top_blocked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
        });
        top_blocked.truncate(2);

        let mut top_list = div().flex().flex_col().gap(px(1.));
        if top_apps.is_empty() {
            top_list = top_list.child(
                div()
                    .text_size(px(11.))
                    .text_color(rgb(p.text_muted))
                    .child(i18n::t("Нет активных приложений", "No active applications")),
            );
        } else {
            for (idx, (name, path, speed, bytes, conns)) in top_apps.into_iter().enumerate() {
                let is_filtered = !q.is_empty() && q == name.to_lowercase();
                let filter_name = name.clone();
                let metric_el = if speed > 0 {
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .flex_shrink_0()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .child(
                            div()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(p.accent))
                                .child(format_speed(speed)),
                        )
                        .when(bytes > 0, |d| {
                            d.child(
                                div()
                                    .text_color(rgb(p.text_muted))
                                    .child(format_bytes(bytes)),
                            )
                        })
                        .into_any_element()
                } else if bytes > 0 {
                    div()
                        .flex_shrink_0()
                        .font_family("Consolas")
                        .text_size(px(11.))
                        .text_color(rgb(p.text_secondary))
                        .child(format_bytes(bytes))
                        .into_any_element()
                } else {
                    div()
                        .flex_shrink_0()
                        .font_family("Consolas")
                        .text_size(px(10.5))
                        .text_color(rgb(p.text_muted))
                        .child(if i18n::is_en() {
                            format!("{conns} conn")
                        } else {
                            format!("{conns} соед.")
                        })
                        .into_any_element()
                };
                top_list = top_list.child(
                    div()
                        .id(("top-app", idx))
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .px_1p5()
                        .h(px(17.))
                        .rounded_md()
                        .cursor_pointer()
                        .bg(rgb(if is_filtered {
                            p.accent_soft
                        } else {
                            p.surface
                        }))
                        .hover(move |s| {
                            s.bg(rgb(if is_filtered { p.accent_soft } else { p.hover }))
                        })
                        .on_click(cx.listener(move |this, _, w, cx| {
                            this.query.update(cx, |input, cx| {
                                input.set_value(filter_name.clone(), w, cx)
                            });
                            cx.notify();
                        }))
                        .child(self.system.app_icon_sized(
                            &path,
                            false,
                            self.settings.show_app_icons,
                            p.text_muted,
                            p.red,
                            12.,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(11.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(if is_filtered { p.accent } else { p.text }))
                                .child(name),
                        )
                        .child(metric_el),
                );
            }
        }

        let blocked_line = if top_blocked.is_empty() {
            div()
                .flex()
                .items_center()
                .gap_1()
                .text_size(px(10.5))
                .text_color(rgb(p.text_muted))
                .truncate()
                .child(i18n::t("Блок.: нет", "Blocked: none"))
        } else {
            let summary = top_blocked
                .into_iter()
                .map(|(n, c)| format!("{n} ({c})"))
                .collect::<Vec<_>>()
                .join(", ");
            div()
                .flex()
                .items_center()
                .gap_1()
                .text_size(px(10.5))
                .child(
                    div()
                        .flex_shrink_0()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(p.red))
                        .child(i18n::t("Блок.:", "Blocked:")),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(rgb(p.text_secondary))
                        .child(summary),
                )
        };

        let top_apps_card = div()
            .flex_1()
            .min_w(px(180.))
            .h_full()
            .overflow_hidden()
            .flex()
            .flex_col()
            .justify_between()
            .gap(px(2.))
            .px_3()
            .py_1p5()
            .rounded_xl()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(p.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(p.text))
                            .child(i18n::t("Топ приложений", "Top Apps")),
                    )
                    .child(
                        div()
                            .text_size(px(10.5))
                            .text_color(rgb(p.text_muted))
                            .child(i18n::t("клик — фильтр", "click to filter")),
                    ),
            )
            .child(top_list)
            .child(blocked_line);

        let split_h_handle = div()
            .id("dash-split-h")
            .w(px(10.))
            .h_full()
            .flex_shrink_0()
            .cursor_col_resize()
            .flex()
            .items_center()
            .justify_center()
            .group("dash-h")
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|d, ev: &gpui::MouseDownEvent, _, cx| {
                    if ev.click_count == 2 {
                        d.dash_split = 0.62;
                        d.dash_drag = None;
                    } else {
                        d.dash_drag = Some(DashDrag::Horizontal {
                            start_x: f32::from(ev.position.x),
                            start_split: d.dash_split,
                        });
                    }
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px(3.))
                    .h(px(32.))
                    .rounded_full()
                    .bg(rgb(if dragging_h {
                        p.accent
                    } else {
                        p.border_strong
                    }))
                    .group_hover("dash-h", move |s| s.bg(rgb(p.accent))),
            );

        let split_v_handle = div()
            .id("dash-split-v")
            .h(px(10.))
            .w_full()
            .flex_shrink_0()
            .cursor_row_resize()
            .flex()
            .items_center()
            .justify_center()
            .bg(rgb(p.surface_alt))
            .border_b_1()
            .border_color(rgb(p.border))
            .group("dash-v")
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|d, ev: &gpui::MouseDownEvent, _, cx| {
                    if ev.click_count == 2 {
                        d.dash_height = 122.0;
                        d.dash_drag = None;
                    } else {
                        d.dash_drag = Some(DashDrag::Vertical {
                            start_y: f32::from(ev.position.y),
                            start_h: d.dash_height,
                        });
                    }
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px(44.))
                    .h(px(3.))
                    .rounded_full()
                    .bg(rgb(if dragging_v {
                        p.accent
                    } else {
                        p.border_strong
                    }))
                    .group_hover("dash-v", move |s| s.bg(rgb(p.accent))),
            );

        let live_strip = div()
            .flex()
            .items_stretch()
            .px_4()
            .pt_2()
            .pb_1()
            .h(px(dash_h))
            .flex_shrink_0()
            .overflow_hidden()
            .bg(rgb(p.surface_alt))
            .child(traffic_card)
            .child(split_h_handle)
            .child(top_apps_card);

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .on_mouse_move(cx.listener(|d, ev: &gpui::MouseMoveEvent, window, cx| {
                match d.dash_drag {
                    Some(DashDrag::Horizontal {
                        start_x,
                        start_split,
                    }) => {
                        let avail_w = (f32::from(window.viewport_size().width) - 240.0).max(320.0);
                        let delta = (f32::from(ev.position.x) - start_x) / avail_w;
                        d.dash_split = (start_split + delta).clamp(0.22, 0.78);
                        cx.notify();
                    }
                    Some(DashDrag::Vertical { start_y, start_h }) => {
                        let delta = f32::from(ev.position.y) - start_y;
                        d.dash_height = (start_h + delta).clamp(88.0, 360.0);
                        cx.notify();
                    }
                    None => {}
                }
            }))
            .on_mouse_up(
                gpui::MouseButton::Left,
                cx.listener(|d, _, _, cx| {
                    if d.dash_drag.is_some() {
                        d.dash_drag = None;
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                gpui::MouseButton::Left,
                cx.listener(|d, _, _, cx| {
                    if d.dash_drag.is_some() {
                        d.dash_drag = None;
                        cx.notify();
                    }
                }),
            )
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
                            "Все TCP-соединения (ESTAB, LISTEN, TIME_WAIT и др.) и открытые UDP-порты с зоной сети и вердиктом политики. Клик открывает подробности и IPCheck.",
                            "All TCP connections (ESTAB, LISTEN, TIME_WAIT, etc.) and open UDP ports with network zone and policy verdict. Click to view details and IPCheck.",
                        )),
                )
            })
            .child(live_strip)
            .child(split_v_handle)
            .child(card)
    }

    fn interfaces_view(&self, q: &str, cx: &mut Context<Self>) -> gpui::Div {
        let p = self.palette();
        let items = match self.system.snapshot.as_ref().map(|s| &s.interfaces) {
            None => {
                return list_area(p).child(div().p_6().text_color(rgb(p.text_muted)).child(
                    i18n::t(
                        "Чтение сетевых интерфейсов Windows…",
                        "Reading Windows network interfaces…",
                    ),
                ));
            }
            Some(Err(e)) => {
                return list_area(p).child(div().p_6().text_color(rgb(p.red)).child(e.clone()));
            }
            Some(Ok(items)) => items,
        };
        let visible: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, it)| {
                q.is_empty()
                    || it.alias.to_lowercase().contains(q)
                    || it.description.to_lowercase().contains(q)
                    || it.kind.to_lowercase().contains(q)
                    || format!("0x{:x}", it.luid).contains(q)
            })
            .map(|(i, _)| i)
            .collect();

        let list = uniform_list(
            "interfaces-list",
            visible.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                let p = this.palette();
                let Some(Ok(items)) = this.system.snapshot.as_ref().map(|s| &s.interfaces) else {
                    return Vec::new();
                };
                range
                    .filter_map(|pos| {
                        let idx = *visible.get(pos)?;
                        let it = items.get(idx)?;
                        let luid_hex = format!("0x{:016x}", it.luid);
                        let luid_copy = luid_hex.clone();
                        let alias_copy = it.alias.clone();
                        Some(
                            div()
                                .id(("iface-row", idx))
                                .flex()
                                .items_center()
                                .gap_3()
                                .px_4()
                                .h(px(46.))
                                .w_full()
                                .bg(rgb(p.surface))
                                .border_b_1()
                                .border_color(rgb(p.border_subtle))
                                .hover(move |s| s.bg(rgb(p.hover)))
                                .child(
                                    div()
                                        .w(px(96.))
                                        .flex_shrink_0()
                                        .child(if it.up {
                                            status_badge(
                                                i18n::t("Активен", "Active"),
                                                p.green,
                                                p.green_soft,
                                                p.green_border,
                                            )
                                        } else {
                                            count_pill(
                                                i18n::t("Отключён", "Disabled"),
                                                p.text_muted,
                                                p.surface_alt,
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .truncate()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(p.text))
                                                .child(it.alias.clone()),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_muted))
                                                .child(it.description.clone()),
                                        ),
                                )
                                .child(
                                    div()
                                        .w(px(100.))
                                        .flex_shrink_0()
                                        .child(count_pill(it.kind, p.accent, p.accent_soft)),
                                )
                                .child(
                                    div()
                                        .id(("iface-luid", idx))
                                        .w(px(154.))
                                        .flex_shrink_0()
                                        .cursor_pointer()
                                        .font_family("Consolas")
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.text_secondary))
                                        .hover(move |s| s.text_color(rgb(p.accent)))
                                        .child(luid_hex)
                                        .on_click(cx.listener(move |d, _, _, cx| {
                                            cx.write_to_clipboard(
                                                gpui::ClipboardItem::new_string(luid_copy.clone()),
                                            );
                                            d.notice = if i18n::is_en() {
                                                format!(
                                                    "Interface “{alias_copy}” LUID copied: {luid_copy}"
                                                )
                                            } else {
                                                format!(
                                                    "LUID интерфейса «{alias_copy}» скопирован: {luid_copy}"
                                                )
                                            };
                                            cx.notify();
                                        })),
                                )
                                .into_any_element(),
                        )
                    })
                    .collect()
            }),
        )
        .flex_1();

        list_area(p)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_4()
                    .h(px(30.))
                    .flex_shrink_0()
                    .bg(rgb(p.surface_alt))
                    .text_size(px(12.))
                    .text_color(rgb(p.text_secondary))
                    .child(cell(96., i18n::t("Статус", "Status")))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(i18n::t("Интерфейс и адаптер", "Interface and adapter")),
                    )
                    .child(cell(100., i18n::t("Тип", "Type")))
                    .child(cell(
                        154.,
                        i18n::t("LUID (клик — копировать)", "LUID (click to copy)"),
                    )),
            )
            .child(scroll_list(list, &self.scroll.interfaces))
    }

    fn wfp_plan_view(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let plan = rivet_wfp::compile(&self.model.policy);
        let filters = std::sync::Arc::new(plan.filters);
        let visible: Vec<usize> = filters
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                q.is_empty()
                    || format!("{} {} {} {}", f.layer.name(), f.summary(), f.source, f.key)
                        .to_lowercase()
                        .contains(q)
            })
            .map(|(i, _)| i)
            .collect();
        let rows_ref = filters.clone();
        let list = uniform_list(
            "wfp-plan",
            visible.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, _| {
                let p = this.palette();
                range
                    .filter_map(|pos| {
                        let idx = *visible.get(pos)?;
                        let f = rows_ref.get(idx)?;
                        let allow = f.action == Action::Allow;
                        let summary = f.summary();
                        let source = f.source.to_string();
                        let key = f.key.to_string();
                        let layer = f.layer.name();
                        Some(
                            div()
                                .id(("wfp-row", idx))
                                .flex()
                                .items_center()
                                .gap_2p5()
                                .px_4()
                                .h(px(34.))
                                .w_full()
                                .bg(rgb(p.surface))
                                .border_b_1()
                                .border_color(rgb(p.border_subtle))
                                .hover(move |s| s.bg(rgb(p.hover)))
                                .child(count_pill(
                                    format!("w{:02}", f.weight),
                                    p.text_muted,
                                    p.surface_alt,
                                ))
                                .child(
                                    cell(184., layer)
                                        .font_family("Consolas")
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.text_secondary)),
                                )
                                .child(div().w(px(112.)).flex().items_center().child(if allow {
                                    status_badge(
                                        i18n::t("Разрешить", "Allow"),
                                        p.green,
                                        p.green_soft,
                                        p.green_border,
                                    )
                                } else {
                                    status_badge(
                                        i18n::t("Блокировать", "Block"),
                                        p.red,
                                        p.red_soft,
                                        p.red_border,
                                    )
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .truncate()
                                        .font_family("Consolas")
                                        .text_size(px(12.))
                                        .text_color(rgb(p.text))
                                        .child(summary.clone()),
                                )
                                .child(
                                    cell(200., source.clone())
                                        .text_size(px(12.))
                                        .text_color(rgb(p.text_muted)),
                                )
                                .context_menu(move |menu, _, _| {
                                    menu.min_w(px(236.))
                                        .label(layer.to_owned())
                                        .item(copy(
                                            i18n::t("Копировать GUID фильтра", "Copy filter GUID"),
                                            key.clone(),
                                        ))
                                        .item(copy(
                                            i18n::t("Копировать условия", "Copy conditions"),
                                            summary.clone(),
                                        ))
                                        .item(copy(
                                            i18n::t("Копировать источник", "Copy source"),
                                            source.clone(),
                                        ))
                                })
                                .into_any_element(),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1();

        list_area(p).child(scroll_list(list, &self.scroll.plan))
    }

    fn choose_program(&mut self, path: &str, w: &mut Window, cx: &mut Context<Self>) {
        let size = self.model.doc.apps.len();
        match self.model.add_app(path) {
            Ok(index) => {
                self.current = index;
                self.inspector_open = true;
                self.selected_rule = None;
                self.app_filter = table::AppFilter::All;
                self.clear_search(w, cx);
                self.switch(Tab::Apps);
                self.notice = if size == self.model.doc.apps.len() {
                    i18n::t("Уже в профиле", "Already in profile")
                } else {
                    i18n::t("Добавлено в профиль", "Added to profile")
                }
                .into();
            }
            Err(e) => self.notice = e,
        }
    }
}
