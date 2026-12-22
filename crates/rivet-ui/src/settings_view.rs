//! Categorized full-page Settings view with left navigation rail, live search,
//! and 100% Dark & Light theme support.
use super::*;
use theme::{Palette, btn_danger, btn_soft, icon, seg_item, toggle_switch};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SettingsSection {
    Appearance,
    Window,
    Network,
    Monitoring,
    Behavior,
    AiAccess,
    Profile,
    Updates,
}

impl SettingsSection {
    pub(crate) const ALL: [Self; 8] = [
        Self::Appearance,
        Self::Window,
        Self::Network,
        Self::Monitoring,
        Self::Behavior,
        Self::AiAccess,
        Self::Profile,
        Self::Updates,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Appearance => "Внешний вид",
            Self::Window => "Окно и автозапуск",
            Self::Network => "Сеть и политика",
            Self::Monitoring => "Журнал и уведомления",
            Self::Behavior => "Поведение и безопасность",
            Self::AiAccess => "Доступ для ИИ (MCP)",
            Self::Profile => "Профиль и обслуживание",
            Self::Updates => "Обновления",
        }
    }

    pub(crate) fn icon_name(self) -> I {
        match self {
            Self::Appearance => I::Monitor,
            Self::Window => I::AppWindow,
            Self::Network => I::Shield,
            Self::Monitoring => I::FileText,
            Self::Behavior => I::SlidersHorizontal,
            Self::AiAccess => I::Network,
            Self::Profile => I::FolderOpen,
            Self::Updates => I::Download,
        }
    }
}

fn matches_query(q: &str, title: &str, desc: &str, keywords: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    let hay = format!("{title} {desc} {keywords}").to_lowercase();
    q.split_whitespace().all(|token| hay.contains(token))
}

struct SettingEntry {
    search_text: String,
    element: gpui::AnyElement,
}

impl SettingEntry {
    fn new(title: &str, desc: &str, keywords: &str, element: impl IntoElement + 'static) -> Self {
        Self {
            search_text: format!("{title} {desc} {keywords}").to_lowercase(),
            element: element.into_any_element(),
        }
    }

    fn matches(&self, q: &str) -> bool {
        if q.is_empty() {
            return true;
        }
        q.split_whitespace()
            .all(|token| self.search_text.contains(token))
    }
}

fn setting_card(p: Palette) -> gpui::Div {
    div()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap_2()
        .px_4()
        .py_3()
        .rounded_xl()
        .bg(rgb(p.surface))
        .border_1()
        .border_color(rgb(p.border))
}

fn row_header(title: &'static str, desc: &'static str, p: Palette) -> gpui::Div {
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .text_size(px(13.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(p.text))
                .child(title),
        )
        .child(
            div()
                .text_size(px(11.5))
                .text_color(rgb(p.text_muted))
                .child(desc),
        )
}

impl Desktop {
    pub(super) fn persist_settings(&mut self) {
        self.sync_subscription();
        if let Some(path) = rivet_core::AppSettings::default_path()
            && let Err(e) = self.settings.save(&path)
        {
            self.notice = format!("Ошибка сохранения настроек: {e}");
        }
    }

    fn update_appearance(&mut self, cx: &mut Context<Self>) {
        self.personalization = rivet_windows::desktop::personalization();
        theme::apply_theme(self.palette(), cx);
        self.persist_settings();
        cx.notify();
    }

    fn build_section_entries(
        &self,
        section: SettingsSection,
        p: Palette,
        cx: &mut Context<Self>,
    ) -> Vec<SettingEntry> {
        let s = &self.settings;

        type ToggleFn = Box<dyn Fn(&mut Desktop, bool, &mut Context<Desktop>) + 'static>;
        let switch_card = |id: &'static str,
                           title: &'static str,
                           desc: &'static str,
                           keywords: &'static str,
                           on: bool,
                           handler: ToggleFn,
                           cx: &mut Context<Self>| {
            let el = setting_card(p).child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(row_header(title, desc, p))
                    .child(toggle_switch(id, on, p).on_click(cx.listener(
                        move |this, _, _, cx| {
                            handler(this, !on, cx);
                        },
                    ))),
            );
            SettingEntry::new(title, desc, keywords, el)
        };

        match section {
            SettingsSection::Appearance => {
                let mut modes = div()
                    .flex()
                    .items_center()
                    .p(px(3.))
                    .gap_1()
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for (idx, (label, value)) in [
                    ("Как в Windows", None),
                    ("Светлая", Some(false)),
                    ("Тёмная", Some(true)),
                ]
                .into_iter()
                .enumerate()
                {
                    let active = if s.system_theme {
                        value.is_none()
                    } else {
                        value == Some(s.dark_theme)
                    };
                    modes = modes.child(seg_item(("mode", idx), label, active, p).on_click(
                        cx.listener(move |d, _, _, cx| {
                            d.settings.system_theme = value.is_none();
                            if let Some(dark) = value {
                                d.settings.dark_theme = dark;
                            }
                            d.update_appearance(cx)
                        }),
                    ));
                }

                let mut colors = div().flex().items_center().gap_2();
                for (i, color) in [
                    None,
                    Some(0x0891b2),
                    Some(0x059669),
                    Some(0xea580c),
                    Some(0xe11d48),
                    Some(0x7c3aed),
                    Some(0x64748b),
                ]
                .into_iter()
                .enumerate()
                {
                    let chosen = !s.system_accent && s.accent_rgb == color;
                    colors = colors.child(
                        div()
                            .id(("accent", i))
                            .size(px(27.))
                            .rounded_full()
                            .border_2()
                            .border_color(rgb(if chosen { p.text } else { p.surface }))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .hover(move |h| h.border_color(rgb(p.text_secondary)))
                            .child(
                                div()
                                    .size(px(19.))
                                    .rounded_full()
                                    .bg(rgb(color.unwrap_or(0x3478ed))),
                            )
                            .on_click(cx.listener(move |d, _, _, cx| {
                                d.settings.accent_rgb = color;
                                d.settings.system_accent = false;
                                d.update_appearance(cx)
                            })),
                    );
                }

                let theme_card = setting_card(p)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(row_header(
                                "Тема оформления",
                                "Светлая, тёмная или синхронизация с темой Windows",
                                p,
                            ))
                            .child(modes),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .pt_2()
                            .border_t_1()
                            .border_color(rgb(p.border_subtle))
                            .child(row_header(
                                "Акцентный цвет",
                                "Основной цвет активных кнопок и выделений",
                                p,
                            ))
                            .child(div().flex().items_center().gap_3().child(colors).child(
                                seg_item("accent-win", "Как в Windows", s.system_accent, p)
                                    .on_click(cx.listener(|d, _, _, cx| {
                                        d.settings.system_accent = true;
                                        d.update_appearance(cx)
                                    })),
                            )),
                    )
                    .when(
                        (s.system_theme && self.personalization.dark.is_none())
                            || (s.system_accent && self.personalization.accent.is_none()),
                        |v| {
                            v.child(div().text_size(px(11.5)).text_color(rgb(p.amber)).child(
                                "Настройки Windows недоступны. Используется сохранённое оформление.",
                            ))
                        },
                    );

                vec![
                    SettingEntry::new(
                        "Тема оформления Акцентный цвет",
                        "Светлая тёмная Windows цвет палитра",
                        "theme dark light accent appearance оформление",
                        theme_card,
                    ),
                    switch_card(
                        "set-filenames",
                        "Компактный список приложений",
                        "Уменьшать высоту строк и показывать только имена .exe без полных путей",
                        "compact exe paths таблица",
                        s.show_filenames_only,
                        Box::new(|this, v, cx| {
                            this.settings.show_filenames_only = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-icons",
                        "Значки приложений в списке",
                        "Показывать системные иконки .exe (отключение ускоряет работу по RDP)",
                        "icons rdp иконки",
                        s.show_app_icons,
                        Box::new(|this, v, cx| {
                            this.settings.show_app_icons = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-hints",
                        "Пояснения в шапке разделов",
                        "Показывать краткие подсказки о назначении вкладок",
                        "hints шапка подсказки",
                        s.show_section_hints,
                        Box::new(|this, v, cx| {
                            this.settings.show_section_hints = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-counts",
                        "Счётчики в боковой панели",
                        "Отображать количество приложений, правил и событий рядом с названиями разделов",
                        "sidebar counters бейджи",
                        s.show_sidebar_counts,
                        Box::new(|this, v, cx| {
                            this.settings.show_sidebar_counts = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-stripes",
                        "Цветовые индикаторы статуса у строк",
                        "Показывать тонкую 3px цветную полоску у левого края строки в таблицах",
                        "stripes цвета таблица",
                        s.show_status_stripes,
                        Box::new(|this, v, cx| {
                            this.settings.show_status_stripes = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-port-svc",
                        "Подписи известных сервисов у портов",
                        "Отображать названия протоколов рядом с портами (:443 (https), :5353 (mdns), :53 (dns))",
                        "ports https dns mdns",
                        s.show_port_services,
                        Box::new(|this, v, cx| {
                            this.settings.show_port_services = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                ]
            }

            SettingsSection::Window => {
                let tray_card = setting_card(p).child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(row_header(
                            "Иконка в системном трее",
                            "Показывать индикатор состояния защиты в области уведомлений Windows",
                            p,
                        ))
                        .child(toggle_switch("set-tray", s.show_tray_icon, p).on_click(
                            cx.listener(|this, _, _, cx| {
                                let next = !this.settings.show_tray_icon;
                                if next {
                                    match rivet_windows::tray::TrayIcon::create(
                                        this.main_hwnd,
                                        this.status_known.then_some(this.filtering),
                                    ) {
                                        Ok(tray) => this.tray = Some(tray),
                                        Err(e) => {
                                            this.notice =
                                                format!("Не удалось создать значок в трее · {e}");
                                            cx.notify();
                                            return;
                                        }
                                    }
                                } else {
                                    this.tray = None;
                                }
                                this.settings.show_tray_icon = next;
                                this.persist_settings();
                                cx.notify();
                            }),
                        )),
                );

                vec![
                    switch_card(
                        "set-autostart",
                        "Запускать вместе с Windows (без UAC)",
                        "Создаёт задачу в Планировщике заданий Windows для автоматического старта с повышенными правами",
                        "autostart автозагрузка windows планировщик uac",
                        self.autostart,
                        Box::new(|_this, v, cx| {
                            cx.spawn(async move |view, cx| {
                                let res = cx
                                    .background_executor()
                                    .spawn(async move { rivet_windows::desktop::set_autostart(v) })
                                    .await;
                                let _ = view.update(cx, |d, cx| {
                                    match res {
                                        Ok(()) => {
                                            d.autostart = v;
                                            d.notice = if v {
                                                "Автозапуск с Windows включён".into()
                                            } else {
                                                "Автозапуск с Windows отключён".into()
                                            };
                                        }
                                        Err(e) => d.notice = format!("Ошибка автозапуска · {e}"),
                                    }
                                    cx.notify();
                                });
                            })
                            .detach();
                        }),
                        cx,
                    ),
                    SettingEntry::new(
                        "Иконка в системном трее",
                        "Показывать индикатор состояния защиты в области уведомлений Windows",
                        "tray трей значок область уведомлений",
                        tray_card,
                    ),
                    switch_card(
                        "set-min-tray",
                        "При закрытии убирать окно в трей",
                        "Крестик скрывает окно. Для выхода выберите «Выход» в меню значка.",
                        "close крестик трей закрытие",
                        s.minimize_to_tray,
                        Box::new(|this, v, cx| {
                            this.settings.minimize_to_tray = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-hide-minimized",
                        "При сворачивании убирать окно в трей",
                        "Вместо кнопки на панели задач останется значок в трее. Для обоих действий нужен включённый значок.",
                        "minimize сворачивание трей панель задач",
                        s.hide_on_minimize,
                        Box::new(|this, v, cx| {
                            this.settings.hide_on_minimize = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                ]
            }

            SettingsSection::Network => {
                let active_profile = self.model.doc.network_profile;
                let profile_modes = [
                    (rivet_policy::NetworkProfile::Standard, "Обычный"),
                    (rivet_policy::NetworkProfile::Public, "Публичная"),
                    (rivet_policy::NetworkProfile::VpnOnly, "Только VPN"),
                    (rivet_policy::NetworkProfile::Offline, "Офлайн"),
                ];
                let profile_desc = match active_profile {
                    rivet_policy::NetworkProfile::Public => {
                        "Действует поверх ваших правил: блокирует все входящие подключения извне (кроме Loopback). Исходящие работают по правилам."
                    }
                    rivet_policy::NetworkProfile::VpnOnly => {
                        "Действует поверх ваших правил: блокирует прямой выход в интернет (WAN), оставляя LAN, Loopback и VPN/CGNAT (100.64.0.0/10)."
                    }
                    rivet_policy::NetworkProfile::Offline => {
                        "Действует поверх всех правил: полностью перекрывает сетевой трафик (аварийная блокировка)."
                    }
                    _ => {
                        "Ограничения профиля выключены — действуют ваши правила и разрешения приложений."
                    }
                };
                let mut net_seg = div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for (idx, (np, label)) in profile_modes.into_iter().enumerate() {
                    let selected = active_profile == np
                        || (np == rivet_policy::NetworkProfile::Standard
                            && matches!(
                                active_profile,
                                rivet_policy::NetworkProfile::Home
                                    | rivet_policy::NetworkProfile::Work
                            ));
                    net_seg =
                        net_seg.child(seg_item(("netprof", idx), label, selected, p).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.model.doc.network_profile = np;
                                this.model.rebuild();
                                this.notice = format!("Режим сети: {label}");
                                cx.notify();
                            }),
                        ));
                }

                let profile_mode_card = setting_card(p).child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(row_header(
                            "Режим ограничений (поверх правил)",
                            profile_desc,
                            p,
                        ))
                        .child(net_seg),
                );

                vec![
                    SettingEntry::new(
                        "Режим ограничений сетевой профиль",
                        profile_desc,
                        "network profile vpn public offline обычный публичная офлайн",
                        profile_mode_card,
                    ),
                    switch_card(
                        "pol-block-out",
                        "Блокировать неизвестные исходящие подключения",
                        "Режим белого списка: программы без разрешения не могут выйти в сеть",
                        "outbound whitelist исходящие белый список",
                        self.model.doc.block_outbound,
                        Box::new(|this, v, cx| {
                            this.model.doc.block_outbound = v;
                            this.model.rebuild();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "pol-block-in",
                        "Блокировать неизвестные входящие подключения",
                        "Запрещать входящие соединения для программ без явного разрешения",
                        "inbound входящие",
                        self.model.doc.block_inbound,
                        Box::new(|this, v, cx| {
                            this.model.doc.block_inbound = v;
                            this.model.rebuild();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "pol-allow-lo",
                        "Разрешать локальный трафик (Loopback)",
                        "Всегда пропускать подключения на 127.0.0.0/8 и ::1 между локальными процессами",
                        "loopback localhost 127.0.0.1 локальный",
                        self.model.doc.allow_loopback,
                        Box::new(|this, v, cx| {
                            this.model.doc.allow_loopback = v;
                            this.model.rebuild();
                            cx.notify();
                        }),
                        cx,
                    ),
                ]
            }

            SettingsSection::Monitoring => {
                let mut log_limit_seg = div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for limit in [500usize, 1000, 2000, 5000, 10000] {
                    log_limit_seg = log_limit_seg.child(
                        seg_item(
                            ("log-lim", limit),
                            if limit >= 1000 {
                                format!("{}k", limit / 1000)
                            } else {
                                limit.to_string()
                            },
                            s.log_max_entries == limit,
                            p,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.log_max_entries = limit;
                            this.log_entries
                                .drain(..this.log_entries.len().saturating_sub(limit));
                            this.persist_settings();
                            cx.notify();
                        })),
                    );
                }

                let mut pkt_limit_seg = div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for limit in [1000usize, 2000, 4000, 10000, 20000] {
                    pkt_limit_seg = pkt_limit_seg.child(
                        seg_item(
                            ("pkt-lim", limit),
                            format!("{}k", limit / 1000),
                            s.packet_max_entries == limit,
                            p,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.packet_max_entries = limit;
                            this.packet_entries
                                .drain(..this.packet_entries.len().saturating_sub(limit));
                            this.persist_settings();
                            cx.notify();
                        })),
                    );
                }

                let mut file_limit_seg = div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for (mb, label) in [
                    (5u64, "5 МБ"),
                    (10, "10 МБ"),
                    (50, "50 МБ"),
                    (0, "Без лим."),
                ] {
                    file_limit_seg = file_limit_seg.child(
                        seg_item(("file-lim", mb as usize), label, s.file_log_max_mb == mb, p)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.settings.file_log_max_mb = mb;
                                this.persist_settings();
                                cx.notify();
                            })),
                    );
                }

                let mut mute_seg = div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for secs in [10u64, 15, 30, 60] {
                    mute_seg = mute_seg.child(
                        seg_item(
                            ("mute-sec", secs as usize),
                            format!("{secs} с"),
                            s.notify_mute_secs == secs,
                            p,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.notify_mute_secs = secs;
                            this.persist_settings();
                            cx.notify();
                        })),
                    );
                }

                let mut dedup_seg = div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for secs in [2u64, 3, 5] {
                    dedup_seg = dedup_seg.child(
                        seg_item(
                            ("dedup", secs as usize),
                            format!("{secs} с"),
                            s.log_dedup_secs == secs,
                            p,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.log_dedup_secs = secs;
                            this.event_agg = rivet_events::EventAggregator::new(secs * 1_000);
                            this.persist_settings();
                            cx.notify();
                        })),
                    );
                }

                let seg_card = |title: &'static str,
                                desc: &'static str,
                                keywords: &'static str,
                                control: gpui::Div| {
                    let el = setting_card(p).child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(row_header(title, desc, p))
                            .child(control),
                    );
                    SettingEntry::new(title, desc, keywords, el)
                };

                let test_notif_card = setting_card(p).child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(row_header(
                            "Проверить окно уведомления",
                            "Открыть пример всплывающего окна сети без реальной блокировки",
                            p,
                        ))
                        .child(
                            btn_soft("set-test-notif", "Показать тест", Some(I::AppWindow), p)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if !this.settings.notifications_enabled {
                                        this.settings.notifications_enabled = true;
                                        this.persist_settings();
                                    }
                                    this.push_test_alert(cx);
                                })),
                        ),
                );

                vec![
                    switch_card(
                        "set-notif",
                        "Уведомления о блокировках",
                        "Показывать отдельное окно уведомления фиксированного размера при блокировке приложения",
                        "notifications popup уведомления блокировка",
                        s.notifications_enabled,
                        Box::new(|this, v, cx| {
                            this.settings.notifications_enabled = v;
                            this.alerts.clear();
                            this.sync_notify_window(cx);
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-notif-sound",
                        "Звук уведомлений",
                        "Мягкий ненавязчивый звуковой сигнал при появлении нового уведомления (не чаще раза в 3 секунды)",
                        "sound audio звук",
                        s.notification_sound,
                        Box::new(|this, v, cx| {
                            this.settings.notification_sound = v;
                            this.persist_settings();
                            if v {
                                rivet_windows::sound::play_preview();
                            }
                            cx.notify();
                        }),
                        cx,
                    ),
                    seg_card(
                        "Пауза повторных уведомлений",
                        "Сколько секунд не показывать повторное уведомление после действия пользователя",
                        "mute cooldown пауза уведомления",
                        mute_seg,
                    ),
                    SettingEntry::new(
                        "Проверить окно уведомления",
                        "Открыть пример всплывающего окна сети без реальной блокировки",
                        "test notification тест",
                        test_notif_card,
                    ),
                    switch_card(
                        "set-fs",
                        "Тихий режим в играх и полноэкранных приложениях",
                        "Не показывать уведомления, пока активно полноэкранное окно",
                        "fullscreen games игры тихий режим",
                        s.fullscreen_silent,
                        Box::new(|this, v, cx| {
                            this.settings.fullscreen_silent = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-excl-sys",
                        "Скрывать уведомления без пути EXE",
                        "Не показывать всплывающие уведомления для системных событий ядра без исполняемого файла",
                        "system kernel exe ядро",
                        s.notify_exclude_system,
                        Box::new(|this, v, cx| {
                            this.settings.notify_exclude_system = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-log",
                        "Журнал сетевых событий WFP",
                        "Показывать блокировки за текущий сеанс в разделе «Журнал блокировок»",
                        "log wfp журнал блокировок",
                        s.logging_enabled,
                        Box::new(|this, v, cx| {
                            this.settings.logging_enabled = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-pkt-log",
                        "Сбор неагрегированного «Лога пакетов»",
                        "Записывать каждый отдельный пакет WFP во вкладку «Лог пакетов» (отключите для экономии памяти)",
                        "packets лог пакетов память",
                        s.packet_logging_enabled,
                        Box::new(|this, v, cx| {
                            this.settings.packet_logging_enabled = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    seg_card(
                        "Лимит записей журнала блокировок",
                        "Максимальное число строк в памяти для вкладки «Журнал блокировок»",
                        "limit log лимит",
                        log_limit_seg,
                    ),
                    seg_card(
                        "Лимит записей лога пакетов",
                        "Максимальное число пакетов в памяти для вкладки «Лог пакетов»",
                        "limit packets лимит",
                        pkt_limit_seg,
                    ),
                    seg_card(
                        "Окно группировки повторов",
                        "Объединять одинаковые блокировки в одну запись за выбранный интервал",
                        "dedup группировка повторы",
                        dedup_seg,
                    ),
                    switch_card(
                        "set-file-log",
                        "Запись журнала в файл",
                        "Дописывать сетевые события в events.log для последующего разбора",
                        "events.log файл журнал",
                        s.file_logging,
                        Box::new(|this, v, cx| {
                            this.settings.file_logging = v;
                            if v && let Err(e) = runtime::append_events(&[]) {
                                this.settings.file_logging = false;
                                this.notice = e;
                            }
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    seg_card(
                        "Лимит размера файла events.log",
                        "При превышении файл автоматически переименовывается в events.log.old",
                        "rotation events.log размер ротация",
                        file_limit_seg,
                    ),
                    switch_card(
                        "set-ipcheck",
                        "Определять страну и хостинг внешних IP (IPCheck)",
                        "Асинхронно определять страну и провайдера/ASN для публичных интернет-адресов (WAN)",
                        "ipcheck asn geoip страна провайдер",
                        s.ipcheck_enabled,
                        Box::new(|this, v, cx| {
                            this.settings.ipcheck_enabled = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                ]
            }

            SettingsSection::Behavior => {
                let mut refresh_seg = div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg));
                for secs in [1u64, 2, 5, 10] {
                    refresh_seg = refresh_seg.child(
                        seg_item(
                            ("conn-ref", secs as usize),
                            format!("{secs} с"),
                            s.conn_refresh_secs == secs,
                            p,
                        )
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.settings.conn_refresh_secs = secs;
                            this.persist_settings();
                            cx.notify();
                        })),
                    );
                }

                let refresh_card = setting_card(p).child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(row_header(
                            "Интервал обновления соединений",
                            "Частота опроса таблицы соединений и расчёта входящей/исходящей скорости",
                            p,
                        ))
                        .child(refresh_seg),
                );

                vec![
                    switch_card(
                        "set-confirm-off",
                        "Подтверждать отключение защиты",
                        "Запрашивать подтверждение перед снятием всех фильтров WFP",
                        "confirm wfp защита подтверждение",
                        s.confirm_protection_toggle,
                        Box::new(|this, v, cx| {
                            this.settings.confirm_protection_toggle = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-confirm-exit",
                        "Предупреждать при выходе с активной защитой",
                        "Показывать напоминание о том, что настроенные фильтры WFP продолжат работу после выхода",
                        "exit выход wfp",
                        s.confirm_exit_while_filtering,
                        Box::new(|this, v, cx| {
                            this.settings.confirm_exit_while_filtering = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    switch_card(
                        "set-auto-conn",
                        "Автообновление вкладки «Соединения»",
                        "Периодически обновлять список активных TCP/UDP-подключений и скоростей трафика",
                        "connections tcp udp автообновление скорость",
                        s.auto_refresh_connections,
                        Box::new(|this, v, cx| {
                            this.settings.auto_refresh_connections = v;
                            this.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                    SettingEntry::new(
                        "Интервал обновления соединений",
                        "Частота опроса таблицы соединений и расчёта входящей/исходящей скорости",
                        "interval refresh скорость соединения",
                        refresh_card,
                    ),
                ]
            }

            SettingsSection::AiAccess => {
                let mcp_exe = std::env::current_exe()
                    .unwrap_or_else(|_| std::path::PathBuf::from("Rivetwall.exe"));
                let mcp_cmd = format!("\"{}\" --mcp", mcp_exe.display());
                let mcp_json = rivet_mcp::client_config_snippet(&mcp_exe);
                let mcp_json_copy = mcp_json.clone();
                let mcp_cmd_copy = mcp_cmd.clone();

                let rw_on = s.mcp_read_write;
                let (badge_bg, badge_fg, badge_brd, badge_label) = if rw_on {
                    (p.amber_soft, p.amber, p.amber_border, "Чтение и запись")
                } else {
                    (p.green_soft, p.green, p.green_border, "Только чтение")
                };

                let rw_card = setting_card(p)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(row_header(
                                "Разрешить режим чтения и записи (Read-Write) для MCP",
                                "По умолчанию нейросети могут только просматривать данные. Включите, чтобы разрешить ИИ менять доступ приложений, зоны, пользовательские правила и сетевой профиль.",
                                p,
                            ))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .flex_shrink_0()
                                    .child(
                                        div()
                                            .px_2p5()
                                            .py_0p5()
                                            .rounded_full()
                                            .bg(rgb(badge_bg))
                                            .border_1()
                                            .border_color(rgb(badge_brd))
                                            .text_size(px(11.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(rgb(badge_fg))
                                            .child(badge_label),
                                    )
                                    .child(toggle_switch("set-mcp-rw", rw_on, p).on_click(
                                        cx.listener(|this, _, _, cx| {
                                            this.settings.mcp_read_write =
                                                !this.settings.mcp_read_write;
                                            this.persist_settings();
                                            this.notice = if this.settings.mcp_read_write {
                                                "MCP: включён режим чтения и записи (на ваш страх и риск)"
                                                    .into()
                                            } else {
                                                "MCP: возвращён безопасный режим «Только чтение»"
                                                    .into()
                                            };
                                            cx.notify();
                                        }),
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .px_3()
                            .py_2()
                            .rounded_lg()
                            .bg(rgb(if rw_on { p.amber_soft } else { p.surface_alt }))
                            .border_1()
                            .border_color(rgb(if rw_on {
                                p.amber_border
                            } else {
                                p.border_subtle
                            }))
                            .text_size(px(11.5))
                            .text_color(rgb(if rw_on { p.amber } else { p.text_muted }))
                            .child(if rw_on {
                                "Внимание: режим записи включён на ваш страх и риск. Подключённая нейросеть получает 7 инструментов изменения (доступ приложений, зоны, правила, режим сети). Каждое изменение автоматически сохраняет новую ревизию в «Версиях профиля»."
                            } else {
                                "Включается на страх и риск пользователя. Пока переключатель выключен, доступны только 10 инструментов чтения, а любые вызовы записи отклоняются сервером."
                            }),
                    );

                let connect_card = setting_card(p)
                    .child(row_header(
                        "Подключение MCP-сервера",
                        "Поддерживаются Claude Desktop, Cursor, T3 Code, Codex и любые другие MCP-клиенты (stdio JSON-RPC 2.0).",
                        p,
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .p_2p5()
                            .rounded_lg()
                            .bg(rgb(p.surface_alt))
                            .border_1()
                            .border_color(rgb(p.border_subtle))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_secondary))
                                    .child(mcp_cmd),
                            )
                            .child(
                                btn_soft("copy-mcp-cmd", "Команда", Some(I::Copy), p).on_click(
                                    cx.listener(move |d, _, _, cx| {
                                        cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                            mcp_cmd_copy.clone(),
                                        ));
                                        d.notice = "Команда запуска MCP скопирована".into();
                                        cx.notify();
                                    }),
                                ),
                            )
                            .child(
                                theme::btn_primary(
                                    "copy-mcp-json",
                                    "Копировать JSON",
                                    Some(I::Copy),
                                    p,
                                )
                                .on_click(cx.listener(move |d, _, _, cx| {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        mcp_json_copy.clone(),
                                    ));
                                    d.notice = "JSON-конфиг MCP скопирован в буфер обмена".into();
                                    cx.notify();
                                })),
                            ),
                    );

                vec![
                    SettingEntry::new(
                        "Разрешить режим чтения и записи Read-Write для MCP",
                        "нейросети ИИ AI чтение запись страх риск инструменты",
                        "mcp read-write rw ai llm claude cursor codex",
                        rw_card,
                    ),
                    SettingEntry::new(
                        "Подключение MCP-сервера",
                        "Claude Desktop Cursor T3 Code Codex stdio JSON конфиг команда",
                        "mcp json command config ai нейросеть",
                        connect_card,
                    ),
                ]
            }

            SettingsSection::Profile => {
                let profile_card =
                    setting_card(p)
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .items_center()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(13.))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(p.text))
                                                .child("Текущий профиль"),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(11.5))
                                                .text_color(rgb(p.text_muted))
                                                .child(format!(
                                                    "{} · {} приложений · {} правил",
                                                    self.title,
                                                    self.model.doc.apps.len(),
                                                    self.model.doc.rules.len()
                                                )),
                                        ),
                                )
                                .child(
                                    btn_soft(
                                        "profile-versions",
                                        format!("Версии ({})", self.versions.len()),
                                        Some(I::FileClock),
                                        p,
                                    )
                                    .on_click(cx.listener(
                                        |d, _, w, cx| {
                                            d.clear_search(w, cx);
                                            d.switch(Tab::History);
                                            cx.notify()
                                        },
                                    )),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap_2()
                                .pt_2()
                                .border_t_1()
                                .border_color(rgb(p.border_subtle))
                                .child(
                                    theme::btn_primary("add-app", "Добавить EXE", Some(I::Plus), p)
                                        .on_click(cx.listener(|d, _, w, cx| d.add_exe_file(w, cx))),
                                )
                                .child(
                                    btn_soft("import", "Импорт…", Some(I::FolderOpen), p).on_click(
                                        cx.listener(|d, _, w, cx| {
                                            if d.model.dirty() || d.opening {
                                                d.notice =
                                            "Дождитесь завершения импорта или повторите сохранение"
                                                .into()
                                            } else {
                                                d.show_open(w, cx)
                                            }
                                            cx.notify()
                                        }),
                                    ),
                                )
                                .child(
                                    btn_soft("export", "Экспорт XML", Some(I::Download), p)
                                        .on_click(cx.listener(|d, _, _, cx| {
                                            d.export_current_xml();
                                            cx.notify()
                                        })),
                                )
                                .child(
                                    btn_soft("backup", "Резервная копия", Some(I::Save), p)
                                        .on_click(cx.listener(|d, _, _, cx| {
                                            d.backup();
                                            cx.notify()
                                        })),
                                ),
                        );

                let maintenance_card = setting_card(p)
                    .child(row_header(
                        "Обслуживание профиля и WFP",
                        "Очистка несуществующих EXE, сброс истёкших таймеров, сброс столбцов и полная очистка фильтров WFP",
                        p,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .pt_2()
                            .border_t_1()
                            .border_color(rgb(p.border_subtle))
                            .child(
                                btn_soft("purge-unused", "Удалить отсутствующие", Some(I::Trash), p)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let n = this.model.purge_unused();
                                        this.current = 0;
                                        this.notice =
                                            format!("Удалено отсутствующих приложений: {n}");
                                        cx.notify()
                                    })),
                            )
                            .child(
                                btn_soft(
                                    "purge-timers",
                                    "Сбросить истёкшие таймеры",
                                    Some(I::FileClock),
                                    p,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let now = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0);
                                    let n = this.model.purge_expired_timers(now);
                                    this.notice = format!("Отключено истёкших правил: {n}");
                                    cx.notify()
                                })),
                            )
                            .child(
                                btn_soft("reset-cols", "Сбросить столбцы", Some(I::RefreshCw), p)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.settings.columns = rivet_core::TableColumns::default();
                                        this.persist_settings();
                                        this.notice =
                                            "Видимость столбцов всех таблиц сброшена".into();
                                        cx.notify()
                                    })),
                            )
                            .child(div().flex_1())
                            .child(
                                btn_danger("clean-wfp-btn", "Очистить WFP", Some(I::Ban), p)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.timers.clear();
                                        match rivet_windows::wfp_live::LiveWfpBackend::open()
                                            .and_then(|mut b| b.clean_all())
                                        {
                                            Ok(n) => {
                                                this.applied = None;
                                                this.filtering = false;
                                                this.status_known = true;
                                                this.event_sub = None;
                                                if let Some(t) = &this.tray {
                                                    t.set_state(Some(false));
                                                }
                                                this.notice =
                                                    format!("WFP очищен · удалено фильтров: {n}");
                                            }
                                            Err(e) => this.notice = e,
                                        }
                                        cx.notify()
                                    })),
                            ),
                    );

                vec![
                    SettingEntry::new(
                        "Текущий профиль импорт экспорт резервная копия версии добавить exe",
                        "simplewall xml backup history",
                        "profile import export backup versions",
                        profile_card,
                    ),
                    SettingEntry::new(
                        "Обслуживание профиля и WFP",
                        "удалить отсутствующие сбросить таймеры столбцы очистить wfp",
                        "maintenance purge clean wfp columns",
                        maintenance_card,
                    ),
                ]
            }

            SettingsSection::Updates => {
                let check_card = setting_card(p).child(self.update_controls(cx));
                vec![
                    SettingEntry::new(
                        "Обновления Rivetwall",
                        "Проверить и установить новую версию с GitHub",
                        "update github release версия обновить",
                        check_card,
                    ),
                    switch_card(
                        "update-launch",
                        "Проверять при запуске",
                        "Искать стабильные выпуски на GitHub. Установка начнётся только после нажатия «Обновить».",
                        "update startup github запуск",
                        s.check_updates_on_start,
                        Box::new(|d, v, cx| {
                            d.settings.check_updates_on_start = v;
                            d.persist_settings();
                            cx.notify();
                        }),
                        cx,
                    ),
                ]
            }
        }
    }

    pub(super) fn settings_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let q = self.settings_query.read(cx).value().trim().to_lowercase();
        let searching = !q.is_empty();

        // Build all sections up-front so we can display match counts in the nav rail
        // and filter across all categories when searching.
        let mut built: Vec<(SettingsSection, Vec<SettingEntry>)> = SettingsSection::ALL
            .into_iter()
            .map(|sec| {
                let entries: Vec<SettingEntry> = self
                    .build_section_entries(sec, p, cx)
                    .into_iter()
                    .filter(|e| {
                        !searching || e.matches(&q) || matches_query(&q, sec.label(), "", "")
                    })
                    .collect();
                (sec, entries)
            })
            .collect();

        // Left navigation rail
        let mut nav = div()
            .w(px(236.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .gap_3()
            .px_3()
            .py_4()
            .bg(rgb(p.canvas))
            .border_r_1()
            .border_color(rgb(p.border))
            .child(
                Input::new(&self.settings_query)
                    .small()
                    .cleanable(true)
                    .prefix(icon(I::Search, p.text_muted)),
            );

        let mut nav_list = div().flex_1().min_h_0().flex().flex_col().gap_0p5();
        for (sec, entries) in &built {
            let sec = *sec;
            let count = entries.len();
            let active = !searching && self.settings_section == sec;
            let dimmed = searching && count == 0;
            let fg = if active {
                p.accent
            } else if dimmed {
                p.text_muted
            } else {
                p.text_secondary
            };
            nav_list = nav_list.child(
                div()
                    .id(("set-nav", sec as usize))
                    .h(px(34.))
                    .px_2p5()
                    .rounded_lg()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .bg(rgb(if active { p.selected } else { p.canvas }))
                    .text_color(rgb(fg))
                    .text_size(px(13.))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .hover(move |h| {
                        h.bg(rgb(if active { p.selected_hover } else { p.hover }))
                            .text_color(rgb(if active { p.accent } else { p.text }))
                    })
                    .child(icon(sec.icon_name(), fg))
                    .child(div().flex_1().min_w_0().truncate().child(sec.label()))
                    .when(searching && count > 0, |v| {
                        v.child(
                            div()
                                .px_1p5()
                                .rounded_full()
                                .bg(rgb(p.accent_soft))
                                .text_size(px(11.))
                                .text_color(rgb(p.accent))
                                .child(count.to_string()),
                        )
                    })
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.settings_section = sec;
                        if !this.settings_query.read(cx).value().is_empty() {
                            this.settings_query
                                .update(cx, |inp, cx| inp.set_value("", w, cx));
                        }
                        this.settings_scroll.scroll_to_top_of_item(sec as usize);
                        cx.notify();
                    })),
            );
        }
        nav = nav.child(nav_list);

        // Right continuous scrollable list: each section is a direct child so
        // `settings_scroll.scroll_to_top_of_item(sec as usize)` jumps straight to it.
        let mut scroller = div()
            .id("settings-content")
            .track_scroll(&self.settings_scroll)
            .flex_1()
            .min_h_0()
            .min_w_0()
            .overflow_y_scroll()
            .px_6()
            .py_5()
            .flex()
            .flex_col()
            .gap_6();

        let mut total_shown = 0usize;
        for (sec, entries) in built.drain(..) {
            if entries.is_empty() {
                continue;
            }
            total_shown += entries.len();
            let mut group = div()
                .w_full()
                .max_w(px(860.))
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .text_size(px(15.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(p.text))
                        .pb_0p5()
                        .child(sec.label()),
                );
            for entry in entries {
                group = group.child(entry.element);
            }
            scroller = scroller.child(group);
        }

        if searching && total_shown == 0 {
            scroller = scroller.child(
                setting_card(p)
                    .w_full()
                    .max_w(px(860.))
                    .items_center()
                    .py_8()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(p.text))
                            .child(format!("Ничего не найдено по запросу «{q}»")),
                    )
                    .child(
                        btn_soft("clear-set-search", "Сбросить поиск", Some(I::X), p).on_click(
                            cx.listener(|this, _, w, cx| {
                                this.settings_query
                                    .update(cx, |inp, cx| inp.set_value("", w, cx));
                                cx.notify();
                            }),
                        ),
                    ),
            );
        } else {
            scroller = scroller.child(div().h(px(32.)).flex_shrink_0());
        }

        div()
            .id("settings-page")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .bg(rgb(p.canvas))
            .child(nav)
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    .child(scroller)
                    .child(
                        gpui_component::scroll::Scrollbar::vertical(&self.settings_scroll)
                            .mode(gpui_component::scroll::ScrollbarMode::Always)
                            .viewport_from_layout(),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_search_matches_cyrillic_and_keywords() {
        assert!(matches_query("", "Тема", "Светлая", ""));
        assert!(matches_query(
            "mcp записи",
            "Доступ для ИИ",
            "режим записи",
            "mcp rw"
        ));
        assert!(matches_query(
            "трей",
            "При закрытии убирать окно в трей",
            "",
            ""
        ));
        assert!(!matches_query("несуществующий", "Тема", "Светлая", "theme"));
    }
}
