//! Full-page modern Settings view (100% Dark & Light theme aware).
use super::*;
use theme::{Palette, btn_danger, btn_soft, seg_item, toggle_switch};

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

    pub(super) fn settings_page(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let s = &self.settings;

        let card = |title: &'static str, p: Palette| {
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap_2()
                .p_4()
                .bg(rgb(p.surface))
                .border_b_1()
                .border_color(rgb(p.border))
                .child(
                    div()
                        .text_size(px(13.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(p.text))
                        .pb_1()
                        .child(title),
                )
        };

        type ToggleFn = Box<dyn Fn(&mut Desktop, bool, &mut Context<Desktop>) + 'static>;
        let switch_row = |id: &'static str,
                          title: &'static str,
                          desc: &'static str,
                          on: bool,
                          handler: ToggleFn,
                          cx: &mut Context<Self>| {
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_4()
                .py_1p5()
                .border_t_1()
                .border_color(rgb(p.border_subtle))
                .child(
                    div()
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
                        ),
                )
                .child(
                    toggle_switch(id, on, p).on_click(cx.listener(move |this, _, _, cx| {
                        handler(this, !on, cx);
                    })),
                )
        };

        let profile = card("Профиль", p)
            .child(
                div()
                    .flex()
                    .gap_2()
                    .items_center()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_color(rgb(p.text_secondary))
                            .child(format!(
                                "{} · {} приложений · {} правил",
                                self.title,
                                self.model.doc.apps.len(),
                                self.model.doc.rules.len()
                            )),
                    )
                    .child(
                        btn_soft(
                            "profile-versions",
                            format!("Версии ({})", self.versions.len()),
                            Some(I::FileClock),
                            p,
                        )
                        .on_click(cx.listener(|d, _, w, cx| {
                            d.clear_search(w, cx);
                            d.switch(Tab::History);
                            cx.notify()
                        })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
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
                        btn_soft("export", "Экспорт XML", Some(I::Download), p).on_click(
                            cx.listener(|d, _, _, cx| {
                                d.export_current_xml();
                                cx.notify()
                            }),
                        ),
                    )
                    .child(
                        btn_soft("backup", "Резервная копия", Some(I::Save), p).on_click(
                            cx.listener(|d, _, _, cx| {
                                d.backup();
                                cx.notify()
                            }),
                        ),
                    ),
            );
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
            modes = modes.child(
                seg_item(("mode", idx), label, active, p).on_click(cx.listener(
                    move |d, _, _, cx| {
                        d.settings.system_theme = value.is_none();
                        if let Some(dark) = value {
                            d.settings.dark_theme = dark;
                        }
                        d.update_appearance(cx)
                    },
                )),
            )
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
            )
        }
        let appearance = card("Оформление", p)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child("Тема")
                    .child(modes),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child("Акцентный цвет")
                    .child(div().flex().items_center().gap_3().child(colors).child(
                        seg_item("accent-win", "Как в Windows", s.system_accent, p).on_click(
                            cx.listener(|d, _, _, cx| {
                                d.settings.system_accent = true;
                                d.update_appearance(cx)
                            }),
                        ),
                    )),
            )
            .when(
                (s.system_theme && self.personalization.dark.is_none())
                    || (s.system_accent && self.personalization.accent.is_none()),
                |v| {
                    v.child(div().text_color(rgb(p.amber)).child(
                        "Настройки Windows недоступны. Используется сохранённое оформление.",
                    ))
                },
            )
            .child(switch_row(
                "set-filenames",
                "Компактный список приложений",
                "Уменьшать высоту строк и показывать только имена .exe без полных путей",
                s.show_filenames_only,
                Box::new(|this, v, cx| {
                    this.settings.show_filenames_only = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-icons",
                "Значки приложений в списке",
                "Показывать системные иконки .exe (отключение ускоряет работу по RDP)",
                s.show_app_icons,
                Box::new(|this, v, cx| {
                    this.settings.show_app_icons = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-hints",
                "Пояснения в шапке разделов",
                "Показывать краткие подсказки о назначении вкладок",
                s.show_section_hints,
                Box::new(|this, v, cx| {
                    this.settings.show_section_hints = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-counts",
                "Счётчики в боковой панели",
                "Отображать количество приложений, правил и событий рядом с названиями разделов",
                s.show_sidebar_counts,
                Box::new(|this, v, cx| {
                    this.settings.show_sidebar_counts = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-stripes",
                "Цветовые индикаторы статуса у строк",
                "Показывать тонкую 3px цветную полоску у левого края строки в таблицах",
                s.show_status_stripes,
                Box::new(|this, v, cx| {
                    this.settings.show_status_stripes = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-port-svc",
                "Подписи известных сервисов у портов",
                "Отображать названия протоколов рядом с портами (:443 (https), :5353 (mdns), :53 (dns))",
                s.show_port_services,
                Box::new(|this, v, cx| {
                    this.settings.show_port_services = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ));

        let window_behavior = card("Закрытие и сворачивание", p)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Иконка в системном трее"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Показывать индикатор состояния защиты в области уведомлений Windows"),
                            ),
                    )
                    .child(
                        toggle_switch("set-tray", s.show_tray_icon, p).on_click(cx.listener(
                            |this, _, _, cx| {
                                let next = !this.settings.show_tray_icon;
                                if next {
                                    match rivet_windows::tray::TrayIcon::create(
                                        this.main_hwnd,
                                        this.status_known.then_some(this.filtering),
                                    ) {
                                        Ok(tray) => this.tray = Some(tray),
                                        Err(e) => {
                                            this.notice = format!("Не удалось создать значок в трее · {e}");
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
                            },
                        )),
                    ),
            )
            .child(switch_row(
                "set-min-tray",
                "При закрытии убирать окно в трей",
                "Крестик скрывает окно. Для выхода выберите «Выход» в меню значка.",
                s.minimize_to_tray,
                Box::new(|this, v, cx| {
                    this.settings.minimize_to_tray = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-hide-minimized",
                "При сворачивании убирать окно в трей",
                "Вместо кнопки на панели задач останется значок в трее. Для обоих действий нужен включённый значок.",
                s.hide_on_minimize,
                Box::new(|this, v, cx| {
                    this.settings.hide_on_minimize = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ));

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
            _ => "Ограничения профиля выключены — действуют ваши правила и разрешения приложений.",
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
                        rivet_policy::NetworkProfile::Home | rivet_policy::NetworkProfile::Work
                    ));
            net_seg = net_seg.child(seg_item(("netprof", idx), label, selected, p).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.model.doc.network_profile = np;
                    this.model.rebuild();
                    this.notice = format!("Режим сети: {label}");
                    cx.notify();
                }),
            ));
        }

        let policy_card = card("Режим сети и базовая политика", p)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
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
                                    .child("Режим ограничений (поверх правил)"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child(profile_desc),
                            ),
                    )
                    .child(net_seg),
            )
            .child(switch_row(
                "pol-block-out",
                "Блокировать неизвестные исходящие подключения",
                "Режим белого списка: программы без разрешения не могут выйти в сеть",
                self.model.doc.block_outbound,
                Box::new(|this, v, cx| {
                    this.model.doc.block_outbound = v;
                    this.model.rebuild();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "pol-block-in",
                "Блокировать неизвестные входящие подключения",
                "Запрещать входящие соединения для программ без явного разрешения",
                self.model.doc.block_inbound,
                Box::new(|this, v, cx| {
                    this.model.doc.block_inbound = v;
                    this.model.rebuild();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "pol-allow-lo",
                "Разрешать локальный трафик (Loopback)",
                "Всегда пропускать подключения на 127.0.0.0/8 и ::1 между локальными процессами",
                self.model.doc.allow_loopback,
                Box::new(|this, v, cx| {
                    this.model.doc.allow_loopback = v;
                    this.model.rebuild();
                    cx.notify();
                }),
                cx,
            ));

        let behavior = card("Поведение и безопасность", p)
            .child(switch_row(
                "set-confirm-off",
                "Подтверждать отключение защиты",
                "Запрашивать подтверждение перед снятием всех фильтров WFP",
                s.confirm_protection_toggle,
                Box::new(|this, v, cx| {
                    this.settings.confirm_protection_toggle = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-auto-conn",
                "Автообновление вкладки «Соединения»",
                "Периодически обновлять список активных TCP/UDP-подключений и скоростей трафика",
                s.auto_refresh_connections,
                Box::new(|this, v, cx| {
                    this.settings.auto_refresh_connections = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child({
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
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Интервал обновления соединений"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Частота опроса таблицы соединений и расчёта входящей/исходящей скорости"),
                            ),
                    )
                    .child(refresh_seg)
            })
            .child(switch_row(
                "set-confirm-exit",
                "Предупреждать при выходе с активной защитой",
                "Показывать напоминание о том, что настроенные фильтры WFP продолжат работу после выхода (как в simplewall)",
                s.confirm_exit_while_filtering,
                Box::new(|this, v, cx| {
                    this.settings.confirm_exit_while_filtering = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-autostart",
                "Запускать вместе с Windows (без UAC)",
                "Создаёт задачу в Планировщике заданий Windows для автоматического старта с повышенными правами",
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
            ));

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
                seg_item(("file-lim", mb as usize), label, s.file_log_max_mb == mb, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.settings.file_log_max_mb = mb;
                        this.persist_settings();
                        cx.notify();
                    }),
                ),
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

        let monitoring = card("Журнал и уведомления", p)
            .child(switch_row(
                "set-log",
                "Журнал сетевых событий WFP",
                "Показывать блокировки за текущий сеанс в разделе «Журнал блокировок»",
                s.logging_enabled,
                Box::new(|this, v, cx| {
                    this.settings.logging_enabled = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-pkt-log",
                "Сбор неагрегированного «Лога пакетов»",
                "Записывать каждый отдельный пакет WFP во вкладку «Лог пакетов» (отключите для экономии памяти)",
                s.packet_logging_enabled,
                Box::new(|this, v, cx| {
                    this.settings.packet_logging_enabled = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Лимит записей журнала блокировок"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Максимальное число строк в памяти для вкладки «Журнал блокировок»"),
                            ),
                    )
                    .child(log_limit_seg),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Лимит записей лога пакетов"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Максимальное число пакетов в памяти для вкладки «Лог пакетов»"),
                            ),
                    )
                    .child(pkt_limit_seg),
            )
            .child(switch_row(
                "set-file-log",
                "Запись журнала в файл",
                "Дописывать сетевые события в events.log для последующего разбора",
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
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Лимит размера файла events.log"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("При превышении файл автоматически переименовывается в events.log.old"),
                            ),
                    )
                    .child(file_limit_seg),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Пауза повторных уведомлений"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Сколько секунд не показывать повторное уведомление после действия пользователя"),
                            ),
                    )
                    .child(mute_seg),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Окно группировки повторов"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Объединять одинаковые блокировки в одну запись за выбранный интервал"),
                            ),
                    )
                    .child(dedup_seg),
            )
            .child(switch_row(
                "set-notif",
                "Уведомления о блокировках",
                "Показывать отдельное окно уведомления фиксированного размера при блокировке приложения",
                s.notifications_enabled,
                Box::new(|this, v, cx| {
                    this.settings.notifications_enabled = v;
                    this.alerts.clear();
                    this.sync_notify_window(cx);
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-notif-sound",
                "Звук уведомлений",
                "Мягкий ненавязчивый звуковой сигнал при появлении нового уведомления (не чаще раза в 3 секунды)",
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
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .py_1p5()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Проверить окно уведомления"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_muted))
                                    .child("Открыть пример всплывающего окна сети без реальной блокировки"),
                            ),
                    )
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
            )
            .child(switch_row(
                "set-fs",
                "Тихий режим в играх и полноэкранных приложениях",
                "Не показывать уведомления, пока активно полноэкранное окно",
                s.fullscreen_silent,
                Box::new(|this, v, cx| {
                    this.settings.fullscreen_silent = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-excl-sys",
                "Скрывать уведомления без пути EXE",
                "Не показывать всплывающие уведомления для системных событий ядра без исполняемого файла",
                s.notify_exclude_system,
                Box::new(|this, v, cx| {
                    this.settings.notify_exclude_system = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ))
            .child(switch_row(
                "set-ipcheck",
                "Определять страну и хостинг внешних IP (IPCheck)",
                "Асинхронно определять страну и провайдера/ASN для публичных интернет-адресов (WAN)",
                s.ipcheck_enabled,
                Box::new(|this, v, cx| {
                    this.settings.ipcheck_enabled = v;
                    this.persist_settings();
                    cx.notify();
                }),
                cx,
            ));

        let maintenance = card("Обслуживание профиля и WFP", p).child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .pt_2()
                .border_t_1()
                .border_color(rgb(p.border_subtle))
                .child(
                    btn_soft("purge-unused", "Удалить отсутствующие", Some(I::Trash), p).on_click(
                        cx.listener(|this, _, _, cx| {
                            let n = this.model.purge_unused();
                            this.current = 0;
                            this.notice = format!("Удалено отсутствующих приложений: {n}");
                            cx.notify()
                        }),
                    ),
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
                    btn_soft("reset-cols", "Сбросить столбцы", Some(I::RefreshCw), p).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.settings.columns = rivet_core::TableColumns::default();
                            this.persist_settings();
                            this.notice = "Видимость столбцов всех таблиц сброшена".into();
                            cx.notify()
                        }),
                    ),
                )
                .child(div().flex_1())
                .child(
                    btn_danger("clean-wfp-btn", "Очистить WFP", Some(I::Ban), p).on_click(
                        cx.listener(|this, _, _, cx| {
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
                                    this.notice = format!("WFP очищен · удалено фильтров: {n}");
                                }
                                Err(e) => this.notice = e,
                            }
                            cx.notify()
                        }),
                    ),
                ),
        );

        div()
            .id("settings-page")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .bg(rgb(p.surface))
            .flex()
            .flex_col()
            .child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .child(profile)
                    .child(
                        card("Обновления Rivetwall", p)
                            .child(self.update_controls(cx))
                            .child(switch_row(
                                "update-launch",
                                "Проверять при запуске",
                                "Искать стабильные выпуски на GitHub. Файлы загружаются только по вашему выбору.",
                                s.check_updates_on_start,
                                Box::new(|d,v,cx|{
                                    d.settings.check_updates_on_start=v;
                                    d.persist_settings();
                                    cx.notify();
                                }),
                                cx,
                            )),
                    )
                    .child(policy_card)
                    .child(appearance)
                    .child(window_behavior)
                    .child(behavior)
                    .child(monitoring)
                    .child(maintenance),
            )
    }
}
