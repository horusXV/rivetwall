//! Modern sidebar shell, protection shield card, and clean page headers (100% Dark + Light aware).
use super::*;
use gpui::WindowControlArea as Area;
use gpui_component::{button::Button, menu::DropdownMenu};
use menus::command;
fn brand_icon() -> impl IntoElement {
    use std::sync::{Arc, OnceLock};
    static IMAGE: OnceLock<Arc<gpui::RenderImage>> = OnceLock::new();
    let image = IMAGE.get_or_init(|| {
        let mut bitmap = image::load_from_memory(include_bytes!("../assets/brand.png"))
            .expect("shield")
            .into_rgba8();
        for px in bitmap.pixels_mut() {
            px.0.swap(0, 2)
        }
        Arc::new(gpui::RenderImage::new(vec![image::Frame::new(bitmap)]))
    });
    gpui::img(image.clone()).size(px(33.)).flex_shrink_0()
}

use theme::{Palette, btn_danger, btn_ghost, btn_primary, btn_soft, count_pill, icon};

impl Desktop {
    pub(super) fn palette(&self) -> Palette {
        Palette::resolve(&self.settings, self.personalization)
    }

    pub(super) fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let filtering = self.filtering;
        let apps_count = self.model.doc.apps.len();
        let rules_count = self
            .model
            .doc
            .rules
            .iter()
            .filter(|r| r.blocklist_category().is_none())
            .count();
        let win_count = self
            .system
            .snapshot
            .as_ref()
            .and_then(|s| s.programs.as_ref().ok())
            .map(Vec::len);
        let log_count = self.log_entries.len();
        let packet_count = self.packet_entries.len();

        let allowed_apps = self.model.policy.allowed_app_count();

        let brand = div()
            .flex()
            .items_center()
            .justify_between()
            .px_3p5()
            .h(px(52.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .flex_1()
                    .h_full()
                    .window_control_area(Area::Drag)
                    .child(brand_icon())
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(p.text))
                            .child("Rivetwall"),
                    ),
            );

        let owner = cx.weak_entity();
        let shield_card = div()
            .mx_3()
            .mb_3()
            .p_3()
            .rounded_xl()
            .bg(rgb(p.surface))
            .border_1()
            .border_color(rgb(if filtering { p.green_border } else { p.border }))
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div().flex().items_center().gap_2().child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(if filtering { p.green } else { p.text }))
                        .child(if !self.status_known {
                            i18n::t("Статус неизвестен", "Status unknown")
                        } else if filtering {
                            i18n::t("Защита активна", "Protection active")
                        } else {
                            i18n::t("Защита отключена", "Protection disabled")
                        }),
                ),
            )
            .child(
                div()
                    .text_size(px(11.5))
                    .text_color(rgb(p.text_muted))
                    .child(if filtering {
                        if self.persistent {
                            i18n::t("Постоянный режим (WFP)", "Persistent mode (WFP)")
                        } else {
                            i18n::t("До перезагрузки", "Until reboot")
                        }
                    } else if self.status_known {
                        i18n::t("Фильтры Rivetwall выключены", "Rivetwall filters are off")
                    } else {
                        i18n::t("Нужны права администратора", "Administrator rights required")
                    }),
            )
            .child(
                div()
                    .flex()
                    .gap_1()
                    .items_center()
                    .when(filtering, |d| {
                        d.child(
                            btn_danger(
                                "shield-toggle",
                                i18n::t("Отключить защиту", "Disable protection"),
                                None,
                                p,
                            )
                                .flex_1()
                                .on_click(cx.listener(|this, _, w, cx| {
                                    if this.settings.confirm_protection_toggle {
                                        let answer = w.prompt(
                                            gpui::PromptLevel::Warning,
                                            i18n::t(
                                                "Отключить защиту Rivetwall?",
                                                "Disable Rivetwall protection?",
                                            ),
                                            Some(i18n::t(
                                                "Все фильтры Rivetwall будут удалены из WFP, и приложения получат свободный доступ к сети.",
                                                "All Rivetwall filters will be removed from WFP, and apps will have unrestricted network access.",
                                            )),
                                            &[
                                                i18n::t("Отключить", "Disable"),
                                                i18n::t("Отмена", "Cancel"),
                                            ],
                                            cx,
                                        );
                                        cx.spawn(async move |view, cx| {
                                            if matches!(answer.await, Ok(0)) {
                                                let _ = view.update(cx, |d, cx| {
                                                    d.toggle_filtering();
                                                    cx.notify();
                                                });
                                            }
                                        })
                                        .detach();
                                    } else {
                                        this.toggle_filtering();
                                        cx.notify();
                                    }
                                })),
                        )
                    })
                    .when(!filtering, |d| {
                        d.child(
                            btn_primary(
                                "shield-toggle",
                                i18n::t("Включить защиту", "Enable protection"),
                                None,
                                p,
                            )
                                .px_1()
                                .flex_1()
                                .on_click(
                                    cx.listener(|d, _, w, cx| d.request_protection(true, w, cx)),
                                ),
                        )
                        .child(
                            Button::new("shield-mode").label("▾").dropdown_menu(
                                move |menu, _, _| {
                                    menu.item(command(
                                        &owner,
                                        i18n::t(
                                            "Постоянно (как simplewall)",
                                            "Persistent (like simplewall)",
                                        ),
                                        I::Shield,
                                        |d, w, cx| d.request_protection(true, w, cx),
                                    ))
                                    .item(command(
                                        &owner,
                                        i18n::t("До перезагрузки", "Until reboot"),
                                        I::FileClock,
                                        |d, w, cx| d.request_protection(false, w, cx),
                                    ))
                                },
                            ),
                        )
                    }),
            );

        let nav_items: [(Tab, I, &'static str, Option<usize>); 7] = [
            (
                Tab::Apps,
                I::AppWindow,
                i18n::t("Приложения", "Apps"),
                Some(apps_count),
            ),
            (
                Tab::Rules,
                I::ListChecks,
                i18n::t("Правила", "Rules"),
                Some(rules_count),
            ),
            (
                Tab::Log,
                I::FileText,
                i18n::t("Журнал блокировок", "Block Log"),
                (log_count > 0).then_some(log_count),
            ),
            (
                Tab::Packets,
                I::Layers,
                i18n::t("Лог пакетов", "Packet Log"),
                (packet_count > 0).then_some(packet_count),
            ),
            (
                Tab::Connections,
                I::Network,
                i18n::t("Соединения", "Connections"),
                None,
            ),
            (
                Tab::Windows,
                I::Monitor,
                i18n::t("Обзор системы", "System Overview"),
                win_count,
            ),
            (
                Tab::Test,
                I::Search,
                i18n::t("Проверка доступа", "Access Check"),
                None,
            ),
        ];

        let mut nav = div()
            .id("side-scroll")
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_0p5()
            .px_2p5()
            .flex_1();
        for (idx, (tab, ic, label, count)) in nav_items.into_iter().enumerate() {
            let active = self.tab == tab;
            let mut row = div()
                .id(("nav", idx))
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap_1p5()
                .h(px(34.))
                .px_2p5()
                .rounded_lg()
                .cursor_pointer()
                .bg(rgb(if active { p.accent_soft } else { p.sidebar }))
                .hover(move |s| if active { s } else { s.bg(rgb(p.hover)) })
                .child(icon(ic, if active { p.accent } else { p.text_muted }))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(13.))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(rgb(if active { p.text } else { p.text_secondary }))
                        .child(label),
                );
            if self.settings.show_sidebar_counts
                && let Some(n) = count
            {
                row = row.child(
                    count_pill(
                        n.to_string(),
                        if active { p.accent } else { p.text_muted },
                        if active { p.surface } else { p.surface_alt },
                    )
                    .w(px(40.))
                    .flex_shrink_0(),
                );
            }
            nav = nav.child(row.on_click(cx.listener(move |this, _, w, cx| {
                if this.tab != tab {
                    this.clear_search(w, cx)
                }
                if tab == Tab::Test {
                    this.test_app = None;
                    this.inspect_flow = None;
                }
                this.switch(tab);
                if tab == Tab::Connections {
                    this.refresh_connections(cx)
                }
                if tab == Tab::Windows && this.system.snapshot.is_none() {
                    this.refresh(cx)
                }
                cx.notify()
            })));
        }

        let settings_active = self.tab == Tab::Settings;
        let timer_owner = cx.weak_entity();
        let timed_rule_count = self
            .model
            .doc
            .rules
            .iter()
            .zip(&self.model.doc.flags[self.model.doc.apps.len()..])
            .filter(|(r, enabled)| **enabled && r.expires_at.is_some())
            .count();
        let total_timers = self.timers.len() + timed_rule_count;
        let footer = div()
            .when(total_timers > 0, |d| {
                d.child(
                    Button::new("timers")
                        .small()
                        .label(if i18n::is_en() {
                            format!("Timers · {total_timers}")
                        } else {
                            format!("Таймеры · {total_timers}")
                        })
                        .dropdown_menu(move |mut menu, _, cx| {
                            if let Some(view) = timer_owner.upgrade() {
                                let d = view.read(cx);
                                for (path, g) in &d.timers {
                                    let file = path.clone();
                                    menu = menu.item(
                                        gpui_component::menu::PopupMenuItem::new(
                                            if i18n::is_en() {
                                                format!(
                                                    "Cancel · {} · {}",
                                                    basename(path),
                                                    g.label()
                                                )
                                            } else {
                                                format!(
                                                    "Отменить · {} · {}",
                                                    basename(path),
                                                    g.label()
                                                )
                                            },
                                        )
                                        .on_click({
                                            let weak = timer_owner.clone();
                                            move |_, _, cx| {
                                                let _ = weak.update(cx, |d, cx| {
                                                    d.change_timer(&file, None, cx);
                                                    cx.notify()
                                                });
                                            }
                                        }),
                                    );
                                }
                                let now_secs = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|t| t.as_secs())
                                    .unwrap_or(0);
                                let offset = d.model.doc.apps.len();
                                for (idx, r) in d.model.doc.rules.iter().enumerate() {
                                    let flag_idx = offset + idx;
                                    if !d.model.doc.flags.get(flag_idx).copied().unwrap_or(false) {
                                        continue;
                                    }
                                    let Some(exp) = r.expires_at else {
                                        continue;
                                    };
                                    let rem_mins = exp.saturating_sub(now_secs).div_ceil(60);
                                    menu = menu.item(
                                        gpui_component::menu::PopupMenuItem::new(
                                            if i18n::is_en() {
                                                format!(
                                                    "Disable rule · {} · {rem_mins} min",
                                                    r.name
                                                )
                                            } else {
                                                format!(
                                                    "Отключить правило · {} · {rem_mins} мин",
                                                    r.name
                                                )
                                            },
                                        )
                                        .on_click({
                                            let weak = timer_owner.clone();
                                            move |_, _, cx| {
                                                let _ = weak.update(cx, |d, cx| {
                                                    d.toggle(flag_idx, false);
                                                    cx.notify()
                                                });
                                            }
                                        }),
                                    );
                                }
                                menu = menu.separator().item(
                                    gpui_component::menu::PopupMenuItem::new(i18n::t(
                                        "Удалить все таймеры",
                                        "Clear all timers",
                                    ))
                                    .icon(I::Trash)
                                    .danger()
                                    .on_click({
                                        let weak = timer_owner.clone();
                                        move |_, _, cx| {
                                            let _ = weak.update(cx, |d, cx| {
                                                d.clear_all_timers(cx);
                                                cx.notify()
                                            });
                                        }
                                    }),
                                );
                            }
                            menu
                        }),
                )
            })
            .flex()
            .flex_col()
            .gap_1()
            .p_2p5()
            .border_t_1()
            .border_color(rgb(p.border))
            .child(
                div()
                    .id("nav-settings")
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .h(px(34.))
                    .px_2p5()
                    .rounded_lg()
                    .cursor_pointer()
                    .bg(rgb(if settings_active {
                        p.accent_soft
                    } else {
                        p.sidebar
                    }))
                    .hover(move |s| {
                        if settings_active {
                            s
                        } else {
                            s.bg(rgb(p.hover))
                        }
                    })
                    .child(icon(
                        I::Settings,
                        if settings_active {
                            p.accent
                        } else {
                            p.text_muted
                        },
                    ))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(13.))
                            .font_weight(if settings_active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(rgb(if settings_active {
                                p.text
                            } else {
                                p.text_secondary
                            }))
                            .child(i18n::t("Настройки", "Settings")),
                    )
                    .when(self.updater.available(), |el| {
                        el.child(count_pill(
                            i18n::t("Обновление", "Update"),
                            p.accent,
                            p.accent_soft,
                        ))
                    })
                    .on_click(cx.listener(|this, _, w, cx| {
                        this.clear_search(w, cx);
                        this.switch(Tab::Settings);
                        cx.notify()
                    })),
            )
            .child(
                div()
                    .px_2p5()
                    .py_1()
                    .text_size(px(11.5))
                    .text_color(rgb(p.text_muted))
                    .child(if i18n::is_en() {
                        format!(
                            "Allowed: {allowed_apps}/{apps_count} · Rules: {}",
                            self.model.policy.rules.len()
                        )
                    } else {
                        format!(
                            "Разрешено: {allowed_apps}/{apps_count} · Правил: {}",
                            self.model.policy.rules.len()
                        )
                    }),
            );

        div()
            .w(px(232.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(p.sidebar))
            .border_r_1()
            .border_color(rgb(p.border))
            .child(brand)
            .child(shield_card)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_5()
                    .pb_2()
                    .text_size(px(12.))
                    .child(if self.settings.notifications_enabled {
                        i18n::t("Уведомления", "Notifications")
                    } else {
                        i18n::t("Тихий режим", "Silent mode")
                    })
                    .child(
                        theme::toggle_switch(
                            "quick-notify",
                            self.settings.notifications_enabled,
                            p,
                        )
                        .on_click(cx.listener(|d, _, _, cx| {
                            d.settings.notifications_enabled = !d.settings.notifications_enabled;
                            d.alerts.clear();
                            d.persist_settings();
                            cx.notify()
                        })),
                    ),
            )
            .child(nav)
            .child(footer)
    }

    pub(super) fn page_header(
        &self,
        maximized: bool,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let p = self.palette();
        let dirty = self.failed_save.is_some();
        let title = match self.tab {
            Tab::Connections => i18n::t("Соединения", "Connections"),
            Tab::Apps => i18n::t("Приложения", "Apps"),
            Tab::Rules => i18n::t("Правила", "Rules"),
            Tab::Log => {
                if compact {
                    i18n::t("Журнал", "Log")
                } else {
                    i18n::t("Журнал блокировок", "Block Log")
                }
            }
            Tab::Packets => i18n::t("Лог пакетов", "Packet Log"),
            Tab::Windows => i18n::t("Обзор системы", "System Overview"),
            Tab::Test => i18n::t("Проверка доступа", "Access Check"),
            Tab::History => i18n::t("Версии профиля", "Profile Versions"),
            Tab::Settings => i18n::t("Настройки", "Settings"),
        };

        let mut header = div()
            .flex()
            .items_center()
            .gap_1p5()
            .pl_4()
            .h(px(52.))
            .flex_shrink_0()
            .bg(rgb(p.canvas))
            .border_b_1()
            .border_color(rgb(p.border_subtle))
            .child(
                div()
                    .window_control_area(Area::Drag)
                    .h_full()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .truncate()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(p.text))
                    .child(title),
            );

        header = header.child(div().flex_1().h_full().window_control_area(Area::Drag));

        if self.model.dirty() && dirty {
            header = header.child(
                btn_ghost(
                    "hdr-undo",
                    if compact {
                        ""
                    } else {
                        i18n::t("Отменить", "Undo")
                    },
                    Some(I::Undo),
                    p,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.model.undo();
                    this.failed_save = None;
                    this.current = 0;
                    this.selected_rule = None;
                    this.inspect_flow = None;
                    this.notice = i18n::t("Правки отменены", "Changes undone").into();
                    cx.notify()
                })),
            );
        }
        if dirty {
            header = header.child(
                btn_primary(
                    "hdr-save",
                    if compact {
                        ""
                    } else {
                        i18n::t("Повторить", "Retry")
                    },
                    Some(I::Save),
                    p,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Err(e) = this.save() {
                        this.notice = e;
                    }
                    cx.notify()
                })),
            );
        }

        if matches!(self.tab, Tab::Apps | Tab::Connections) && !(compact && dirty) {
            header = header.child(
                btn_soft("scan", "", Some(I::RefreshCw), p)
                    .size(px(30.))
                    .px_0()
                    .gap_0()
                    .on_click(cx.listener(|d, _, _, cx| {
                        d.rescan(cx);
                        cx.notify()
                    })),
            );
        }
        if self.tab != Tab::Settings {
            header = header.child(
                div()
                    .w(px(if compact || dirty { 130. } else { 195. }))
                    .min_w(px(88.))
                    .child(
                        Input::new(&self.query)
                            .small()
                            .cleanable(true)
                            .prefix(icon(I::Search, p.text_muted)),
                    ),
            );
        }

        match self.tab {
            Tab::Rules => {
                header = header.child(
                    btn_primary(
                        "hdr-new-rule",
                        if compact || dirty {
                            i18n::t("Правило", "Rule")
                        } else {
                            i18n::t("Новое правило", "New Rule")
                        },
                        Some(I::Plus),
                        p,
                    )
                    .on_click(cx.listener(|this, _, w, cx| this.edit(false, w, cx))),
                );
            }
            Tab::Windows => {
                header = header.child(
                    btn_soft("hdr-refresh", "", Some(I::RefreshCw), p)
                        .size(px(30.))
                        .px_0()
                        .gap_0()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.rescan(cx);
                            cx.notify()
                        })),
                );
            }
            Tab::Log => {
                let log_owner = cx.weak_entity();
                let live_on = self.settings.logging_enabled;
                header = header
                    .child(
                        btn_soft(
                            "live-toggle",
                            if live_on {
                                i18n::t("Сеанс · вкл", "Session · on")
                            } else {
                                i18n::t("Сеанс · выкл", "Session · off")
                            },
                            None,
                            p,
                        )
                        .on_click(cx.listener(|d, _, _, cx| {
                            d.settings.logging_enabled = !d.settings.logging_enabled;
                            d.persist_settings();
                            cx.notify()
                        })),
                    )
                    .child(
                        Button::new("hdr-log-export")
                            .small()
                            .label(i18n::t("Экспорт ▾", "Export ▾"))
                            .dropdown_menu(move |menu, _, _| {
                                menu.item(command(
                                    &log_owner,
                                    i18n::t("Экспорт в CSV", "Export to CSV"),
                                    I::Download,
                                    |d, _, cx| {
                                        d.export_log_csv();
                                        cx.notify()
                                    },
                                ))
                                .item(command(
                                    &log_owner,
                                    i18n::t("Экспорт в JSON", "Export to JSON"),
                                    I::Download,
                                    |d, _, cx| {
                                        d.export_log_json();
                                        cx.notify()
                                    },
                                ))
                            }),
                    );
            }
            Tab::Packets => {
                header = header.child(
                    btn_soft("hdr-pkt-csv", "CSV", Some(I::Download), p).on_click(cx.listener(
                        |d, _, _, cx| {
                            d.export_packets_csv();
                            cx.notify()
                        },
                    )),
                );
            }
            Tab::History => {
                header = header.child(
                    btn_soft(
                        "back-to-settings",
                        i18n::t("Настройки", "Settings"),
                        Some(I::Settings),
                        p,
                    )
                    .on_click(cx.listener(|d, _, w, cx| {
                        d.clear_search(w, cx);
                        d.switch(Tab::Settings);
                        cx.notify()
                    })),
                );
            }
            _ => {}
        }

        let mut controls = div().flex().h_full().flex_shrink_0();
        for (i, (area, glyph)) in [
            (Area::Min, "\u{e921}"),
            (Area::Max, if maximized { "\u{e923}" } else { "\u{e922}" }),
            (Area::Close, "\u{e8bb}"),
        ]
        .into_iter()
        .enumerate()
        {
            controls = controls.child(
                div()
                    .id(("caption", i))
                    .w(px(42.))
                    .h_full()
                    .flex()
                    .items_center()
                    .justify_center()
                    .font_family("Segoe MDL2 Assets")
                    .text_size(px(11.))
                    .window_control_area(area)
                    .hover(move |s| {
                        if i == 2 {
                            s.bg(rgb(0xc42b1c)).text_color(rgb(0xffffff))
                        } else {
                            s.bg(rgb(p.hover))
                        }
                    })
                    .child(glyph),
            )
        }
        header.child(controls)
    }

    pub(super) fn clear_all_timers(&mut self, cx: &mut Context<Self>) {
        let app_paths: Vec<String> = self.timers.keys().cloned().collect();
        for path in app_paths {
            self.change_timer(&path, None, cx);
        }
        let offset = self.model.doc.apps.len();
        let timed_rules: Vec<usize> = self
            .model
            .doc
            .rules
            .iter()
            .enumerate()
            .filter_map(|(idx, r)| {
                let flag_idx = offset + idx;
                (r.expires_at.is_some()
                    && self.model.doc.flags.get(flag_idx).copied().unwrap_or(false))
                .then_some(flag_idx)
            })
            .collect();
        for flag_idx in timed_rules {
            self.toggle(flag_idx, false);
        }
        self.notice = i18n::t("Все таймеры удалены", "All timers cleared").into();
    }

    pub(super) fn clear_search(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        self.query
            .update(cx, |query, cx| query.set_value("", w, cx))
    }

    pub(super) fn check_app(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        self.current = i;
        self.test_app = self.model.doc.apps.get(i).cloned();
        self.inspect_flow = None;
        self.clear_search(w, cx);
        self.switch(Tab::Test);
        cx.notify()
    }
}
