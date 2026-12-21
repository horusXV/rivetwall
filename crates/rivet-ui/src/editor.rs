//! Modern Rule Editor modal (100% Dark & Light theme aware).
use super::*;
use gpui_component::{button::Button, menu::DropdownMenu};
use rivet_policy::{Family, NetworkZone, Rule};
use theme::{Palette, btn_danger, btn_ghost, btn_primary, btn_soft, icon, seg_item};

pub(super) struct Editor {
    index: Option<usize>,
    draft: Rule,
    scope_app: Option<String>,
    apps_input: Entity<InputState>,
    name: Entity<InputState>,
    remote: Entity<InputState>,
    local: Entity<InputState>,
    comment: Entity<InputState>,
    timer_mins: Option<u64>,
    timer_changed: bool,
    app_picker_open: bool,
    deleting: bool,
    error: String,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Desktop {
    pub(super) fn edit(&mut self, existing: bool, window: &mut Window, cx: &mut Context<Self>) {
        let index = if existing {
            self.selected_rule
                .and_then(|i| i.checked_sub(self.model.doc.apps.len()))
        } else {
            None
        };
        let draft = match index {
            Some(i) => self.model.doc.rules[i].clone(),
            None => {
                let app = self.model.doc.apps.get(self.current).cloned();
                let (name, apps) = match app {
                    Some(path) => (format!("{} · HTTPS", basename(&path)), vec![path]),
                    None => ("Новое правило · HTTPS".into(), Vec::new()),
                };
                Rule {
                    name,
                    apps,
                    protocol: Some(6),
                    direction: Direction::Out,
                    family: Family::Any,
                    remote: vec!["443".parse().unwrap()],
                    action: Action::Block,
                    ..Rule::default_empty()
                }
            }
        };
        self.open_editor(index, draft, window, cx);
    }

    pub(super) fn draft_udp(
        &mut self,
        path: &str,
        port: u16,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Ok(local) = rivet_core::parse_remote(&port.to_string()) else {
            return;
        };
        self.open_editor(
            None,
            Rule {
                name: format!("{} · UDP :{port}", basename(path)),
                apps: vec![path.into()],
                protocol: Some(17),
                local,
                direction: Direction::Both,
                action: Action::Block,
                ..Rule::default_empty()
            },
            window,
            cx,
        )
    }
    pub(super) fn draft_for(
        &mut self,
        path: &str,
        endpoint: Option<std::net::SocketAddr>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let addr = endpoint.map_or_else(|| "443".into(), |addr| addr.to_string());
        let Ok(remote) = rivet_core::parse_remote(&addr) else {
            return;
        };
        let draft = Rule {
            name: format!("{} · {}", basename(path), addr),
            apps: vec![path.to_owned()],
            remote,
            action: Action::Block,
            protocol: Some(if self.tab == Tab::Test && self.udp {
                17
            } else {
                6
            }),
            direction: if self.tab == Tab::Test && self.inbound {
                Direction::In
            } else {
                Direction::Out
            },
            family: Family::Any,
            ..Rule::default_empty()
        };
        self.open_editor(None, draft, window, cx)
    }

    pub(super) fn apply_app_preset(&mut self, index: usize, preset: rivet_policy::AppPreset) {
        let Some(path) = self.model.doc.apps.get(index).cloned() else {
            return;
        };
        let rule = preset.build(&path);
        match self.model.put_rule(None, rule) {
            Ok(i) => {
                self.selected_rule = Some(i + self.model.doc.apps.len());
                self.switch(Tab::Rules);
                self.notice = "Пресет правила добавлен".into();
            }
            Err(e) => self.notice = e,
        }
    }

    pub(super) fn open_editor(
        &mut self,
        index: Option<usize>,
        draft: Rule,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let addr = draft
            .remote
            .iter()
            .map(|e| e.input())
            .collect::<Vec<_>>()
            .join(";");
        let local_addr = draft
            .local
            .iter()
            .map(|e| e.input())
            .collect::<Vec<_>>()
            .join(";");
        let scope_app = draft
            .apps
            .first()
            .cloned()
            .or_else(|| self.model.doc.apps.get(self.current).cloned());
        let timer_mins = draft
            .expires_at
            .and_then(|exp| exp.checked_sub(now_unix()))
            .map(|secs| (secs / 60).max(1));
        let apps_str = draft.apps.join("|");
        self.editor = Some(Editor {
            index,
            scope_app,
            apps_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Путь к .exe, маска C:\\...\\*.exe, System или несколько через | (пусто — все)")
                    .default_value(apps_str)
            }),
            name: cx.new(|cx| InputState::new(window, cx).default_value(draft.name.clone())),
            remote: cx.new(|cx| InputState::new(window, cx).default_value(addr)),
            local: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Необязательно, например 10808;10809 или 127.0.0.1:8080")
                    .default_value(local_addr)
            }),
            comment: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Необязательная заметка")
                    .default_value(draft.comment.clone())
            }),
            timer_mins,
            timer_changed:false,
            app_picker_open: false,
            draft,
            deleting: false,
            error: String::new(),
        });
        cx.notify()
    }

    fn apply_edit(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Result<(), String> {
        let Some(form) = self.editor.as_ref() else {
            return Ok(());
        };
        if form.deleting {
            self.model
                .remove_rule(form.index.ok_or("Выберите правило")?)?;
            self.selected_rule = None;
            self.notice = "Правило удалено".into();
        } else {
            let mut r = form.draft.clone();
            r.name = form.name.read(cx).value().trim().to_owned();
            let apps_raw = form.apps_input.read(cx).value();
            r.apps = apps_raw
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            let local_raw = form.local.read(cx).value();
            r.local = if local_raw.trim().is_empty() {
                Vec::new()
            } else {
                rivet_core::parse_remote(&local_raw)?
            };
            let remote_raw = form.remote.read(cx).value();
            r.remote = if remote_raw.trim().is_empty() && !r.local.is_empty() {
                vec![rivet_policy::Endpoint::default()]
            } else {
                rivet_core::parse_remote(&remote_raw)?
            };
            r.comment = form.comment.read(cx).value().trim().to_owned();
            if form.timer_changed {
                r.expires_at = form.timer_mins.map(|m| now_unix().saturating_add(m * 60));
            }
            let (first_app, i) = self.model.put_rule_auto_apps(form.index, r)?;
            if let Some(app) = first_app {
                self.current = app;
            }
            self.selected_rule = Some(i + self.model.doc.apps.len());
            self.notice = "Правило в черновике · сохраните изменения".into();
        }
        self.query
            .update(cx, |query, cx| query.set_value("", window, cx));
        self.switch(Tab::Rules);
        Ok(())
    }

    pub(super) fn cancel_edit(&mut self) {
        if let Some(editor) = &mut self.editor
            && editor.deleting
        {
            editor.deleting = false
        } else {
            self.editor = None
        }
    }

    pub(super) fn confirm_delete(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        self.selected_rule = Some(i);
        self.edit(true, w, cx);
        if let Some(editor) = &mut self.editor {
            editor.deleting = true
        }
    }

    pub(super) fn duplicate(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        self.selected_rule = Some(i);
        self.edit(true, w, cx);
        if let Some(editor) = &mut self.editor {
            editor.index = None;
            let name = format!("{} · копия", editor.draft.name);
            editor
                .name
                .update(cx, |field, cx| field.set_value(name, w, cx));
        }
    }

    fn browse_editor_app(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let response = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Выберите исполняемый файл (.exe)".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = response.await
                && !paths.is_empty()
            {
                let path = paths.remove(0).to_string_lossy().into_owned();
                let _ = this.update_in(cx, |d, w, cx| {
                    if let Some(ed) = &mut d.editor {
                        ed.scope_app = Some(path.clone());
                        ed.draft.apps = vec![path.clone()];
                        ed.apps_input
                            .update(cx, |inp, cx| inp.set_value(path.clone(), w, cx));
                        if ed.index.is_none() {
                            let cur_name = ed.name.read(cx).value();
                            if cur_name.trim().is_empty() || cur_name.ends_with(" · HTTPS") {
                                let next_name = format!("{} · HTTPS", basename(&path));
                                ed.name
                                    .update(cx, |inp, cx| inp.set_value(next_name, w, cx));
                            }
                        }
                        cx.notify();
                    }
                });
            }
        })
        .detach();
    }

    pub(super) fn editor_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let f = self.editor.as_ref().unwrap();
        let r = &f.draft;
        let title = if f.deleting {
            "Удаление правила"
        } else if f.index.is_some() {
            "Изменить правило"
        } else {
            "Новое правило"
        };

        let header = div()
            .flex()
            .items_center()
            .gap_2p5()
            .px_5()
            .h(px(50.))
            .rounded_t_xl()
            .bg(rgb(p.surface_alt))
            .border_b_1()
            .border_color(rgb(p.border))
            .child(icon(
                if f.deleting {
                    I::Trash
                } else {
                    I::SlidersHorizontal
                },
                if f.deleting { p.red } else { p.accent },
            ))
            .child(
                div()
                    .text_size(px(14.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(p.text))
                    .child(title),
            )
            .child(div().flex_1())
            .child(
                btn_ghost("close-editor", "", Some(I::X), p)
                    .size(px(28.))
                    .px_0()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.editor = None;
                        cx.notify()
                    })),
            );

        let mut body = div()
            .id("edit-form")
            .max_h(px(560.))
            .overflow_y_scroll()
            .px_5()
            .py_4()
            .bg(rgb(p.surface))
            .flex()
            .flex_col()
            .gap_3();

        if f.deleting {
            body = body.child(
                div()
                    .flex_shrink_0()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(p.red_soft))
                    .border_1()
                    .border_color(rgb(p.red_border))
                    .text_color(rgb(p.text))
                    .child(format!(
                        "Удалить правило «{}» из профиля? Изменение можно отменить до сохранения.",
                        r.name
                    )),
            );
        } else {
            let seg_box = |p: Palette| {
                div()
                    .flex()
                    .items_center()
                    .gap_0p5()
                    .p(px(3.))
                    .rounded_lg()
                    .bg(rgb(p.segment_bg))
            };
            let labeled = |title: &'static str, p: Palette| {
                div().flex().flex_col().gap_1().child(
                    div()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(p.text_secondary))
                        .child(title),
                )
            };

            let apps_val = f.apps_input.read(cx).value();
            let cur_parts: Vec<String> = apps_val
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let is_global = cur_parts.is_empty();
            let single_app = (cur_parts.len() == 1).then(|| cur_parts[0].clone());
            let selected_app_label = match cur_parts.as_slice() {
                [] => "Все приложения (глобальное)".to_owned(),
                [one] => basename(one).to_owned(),
                many => format!("Выбрано приложений: {}", many.len()),
            };
            let trigger_icon = if let Some(ref path) = single_app {
                self.system.app_icon_sized(
                    path,
                    self.missing.contains(path),
                    self.settings.show_app_icons,
                    p.accent,
                    p.red,
                    16.,
                )
            } else {
                icon(I::Globe, p.accent).into_any_element()
            };

            let picker_panel = f.app_picker_open.then(|| {
                let mut apps: Vec<String> = self.model.doc.apps.clone();
                apps.sort_by_key(|a| basename(a).to_lowercase());
                let cur_lower: Vec<String> = cur_parts.iter().map(|s| s.to_lowercase()).collect();

                let mut list = div()
                    .id("editor-app-picker-scroll")
                    .max_h(px(210.))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .id("ed-pick-global")
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_2p5()
                            .h(px(30.))
                            .cursor_pointer()
                            .bg(rgb(if is_global { p.accent_soft } else { p.surface }))
                            .hover(move |s| s.bg(rgb(p.hover)))
                            .child(icon(I::Globe, p.accent))
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child("Все приложения (глобальное правило)"),
                            )
                            .when(is_global, |d| d.child(icon(I::Check, p.accent)))
                            .on_click(cx.listener(|this, _, w, cx| {
                                if let Some(ed) = &mut this.editor {
                                    ed.draft.apps.clear();
                                    ed.app_picker_open = false;
                                    ed.apps_input.update(cx, |inp, cx| inp.set_value("", w, cx));
                                    cx.notify();
                                }
                            })),
                    );

                for (idx, path) in apps.into_iter().enumerate() {
                    let picked = cur_lower.iter().any(|c| c == &path.to_lowercase());
                    let chosen = path.clone();
                    let dir_hint = std::path::Path::new(&path)
                        .parent()
                        .map(|d| d.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    list = list.child(
                        div()
                            .id(("ed-pick-app", idx))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_2p5()
                            .h(px(30.))
                            .cursor_pointer()
                            .border_t_1()
                            .border_color(rgb(p.border_subtle))
                            .bg(rgb(if picked { p.accent_soft } else { p.surface }))
                            .hover(move |s| s.bg(rgb(if picked { p.accent_soft } else { p.hover })))
                            .child(self.system.app_icon_sized(
                                &path,
                                self.missing.contains(&path),
                                self.settings.show_app_icons,
                                p.text_muted,
                                p.red,
                                16.,
                            ))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(p.text))
                                    .child(basename(&path).to_owned()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(px(10.5))
                                    .text_color(rgb(p.text_muted))
                                    .child(dir_hint),
                            )
                            .when(picked, |d| d.child(icon(I::Check, p.accent)))
                            .on_click(cx.listener(move |this, _, w, cx| {
                                if let Some(ed) = &mut this.editor {
                                    ed.scope_app = Some(chosen.clone());
                                    ed.draft.apps = vec![chosen.clone()];
                                    ed.app_picker_open = false;
                                    ed.apps_input
                                        .update(cx, |inp, cx| inp.set_value(chosen.clone(), w, cx));
                                    if ed.index.is_none() {
                                        let cur_name = ed.name.read(cx).value();
                                        if cur_name.trim().is_empty()
                                            || cur_name.ends_with(" · HTTPS")
                                        {
                                            let next_name =
                                                format!("{} · HTTPS", basename(&chosen));
                                            ed.name.update(cx, |inp, cx| {
                                                inp.set_value(next_name, w, cx)
                                            });
                                        }
                                    }
                                    cx.notify();
                                }
                            })),
                    );
                }

                div()
                    .mt_1()
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(p.border_strong))
                    .bg(rgb(p.surface))
                    .shadow_md()
                    .overflow_hidden()
                    .child(list)
            });

            let action_seg = seg_box(p)
                .child(
                    seg_item("act-deny", "Блокировать", r.action == Action::Block, p).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.editor.as_mut().unwrap().draft.action = Action::Block;
                            cx.notify()
                        }),
                    ),
                )
                .child(
                    seg_item("act-allow", "Разрешить", r.action == Action::Allow, p).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.editor.as_mut().unwrap().draft.action = Action::Allow;
                            cx.notify()
                        }),
                    ),
                );

            let target_card = div()
                .flex_shrink_0()
                .p_3()
                .rounded_lg()
                .bg(rgb(p.surface_alt))
                .border_1()
                .border_color(rgb(p.border))
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    labeled("Приложение", p)
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    div()
                                        .id("editor-pick-app-btn")
                                        .flex_1()
                                        .min_w_0()
                                        .h(px(30.))
                                        .px_2p5()
                                        .rounded_md()
                                        .cursor_pointer()
                                        .bg(rgb(p.surface))
                                        .border_1()
                                        .border_color(rgb(if f.app_picker_open {
                                            p.accent
                                        } else {
                                            p.border_strong
                                        }))
                                        .hover(move |s| s.bg(rgb(p.hover)))
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(trigger_icon)
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .truncate()
                                                .text_size(px(12.5))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(p.text))
                                                .child(selected_app_label),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(rgb(p.text_muted))
                                                .child(if f.app_picker_open {
                                                    "▴"
                                                } else {
                                                    "▾"
                                                }),
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(ed) = &mut this.editor {
                                                ed.app_picker_open = !ed.app_picker_open;
                                                cx.notify();
                                            }
                                        })),
                                )
                                .child(
                                    btn_soft(
                                        "editor-browse-app",
                                        "Обзор .exe…",
                                        Some(I::FolderOpen),
                                        p,
                                    )
                                    .h(px(30.))
                                    .on_click(cx.listener(
                                        |this, _, w, cx| {
                                            if let Some(ed) = &mut this.editor {
                                                ed.app_picker_open = false;
                                            }
                                            this.browse_editor_app(w, cx);
                                        },
                                    )),
                                )
                                .child(btn_ghost("scope-all", "Все", None, p).h(px(30.)).on_click(
                                    cx.listener(|this, _, window, cx| {
                                        let ed = this.editor.as_mut().unwrap();
                                        ed.draft.apps.clear();
                                        ed.app_picker_open = false;
                                        ed.apps_input
                                            .update(cx, |inp, cx| inp.set_value("", window, cx));
                                        cx.notify()
                                    }),
                                )),
                        )
                        .when_some(picker_panel, |col, panel| col.child(panel))
                        .child(Input::new(&f.apps_input).small().cleanable(true)),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap_3()
                        .child(
                            labeled("Название правила", p)
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&f.name).small()),
                        )
                        .child(labeled("Действие", p).flex_shrink_0().child(action_seg)),
                );

            let mut proto_seg = seg_box(p);
            for (id, label, value) in [
                ("p-any", "Любой", None),
                ("p-tcp", "TCP", Some(6)),
                ("p-udp", "UDP", Some(17)),
                ("p-icmp", "ICMP", Some(1)),
                ("p-icmp6", "ICMPv6", Some(58)),
            ] {
                proto_seg = proto_seg.child(seg_item(id, label, r.protocol == value, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.editor.as_mut().unwrap().draft.protocol = value;
                        cx.notify()
                    }),
                ));
            }

            let mut fam_seg = seg_box(p);
            for (id, label, value) in [
                ("f-any", "Любое", Family::Any),
                ("f-v4", "IPv4", Family::V4),
                ("f-v6", "IPv6", Family::V6),
            ] {
                fam_seg = fam_seg.child(seg_item(id, label, r.family == value, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.editor.as_mut().unwrap().draft.family = value;
                        cx.notify()
                    }),
                ));
            }

            let mut dir_seg = seg_box(p);
            for (id, label, value) in [
                ("d-out", "Исход.", Direction::Out),
                ("d-in", "Вход.", Direction::In),
                ("d-both", "Любое", Direction::Both),
            ] {
                dir_seg = dir_seg.child(seg_item(id, label, r.direction == value, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.editor.as_mut().unwrap().draft.direction = value;
                        cx.notify()
                    }),
                ));
            }

            let mut zone_seg = seg_box(p);
            for (id, label, value) in [
                ("z-any", "Любая", None),
                ("z-wan", "WAN", Some(NetworkZone::Wan)),
                ("z-lan", "LAN", Some(NetworkZone::Lan)),
                ("z-lo", "localhost", Some(NetworkZone::Loopback)),
                ("z-link", "Link-Local", Some(NetworkZone::LinkLocal)),
                ("z-vpn", "VPN", Some(NetworkZone::Cgnat)),
            ] {
                zone_seg =
                    zone_seg.child(seg_item(id, label, r.zone == value, p).px_1p5().on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.editor.as_mut().unwrap().draft.zone = value;
                            cx.notify()
                        }),
                    ));
            }

            let mut timer_seg = seg_box(p);
            for (id, label, mins) in [
                ("t-perm", "Постоянно", None),
                ("t-15", "15м", Some(15)),
                ("t-60", "1ч", Some(60)),
                ("t-1440", "24ч", Some(1440)),
            ] {
                timer_seg = timer_seg.child(seg_item(id, label, f.timer_mins == mins, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        let editor = this.editor.as_mut().unwrap();
                        editor.timer_mins = mins;
                        editor.timer_changed = true;
                        cx.notify()
                    }),
                ));
            }

            let iface_label = match r.interface_luid {
                None => "Любой интерфейс ▾".to_owned(),
                Some(luid) => format!("{} ▾", self.interface_label(luid)),
            };
            let iface_owner = cx.weak_entity();
            let iface_ctrl = div()
                .flex()
                .items_center()
                .gap_1p5()
                .child(
                    Button::new("editor-iface")
                        .small()
                        .label(iface_label)
                        .dropdown_menu(move |mut menu, _, cx| {
                            let weak = iface_owner.clone();
                            menu = menu.item(
                                gpui_component::menu::PopupMenuItem::new("Любой интерфейс")
                                    .on_click(move |_, _, cx| {
                                        let _ = weak.update(cx, |d, cx| {
                                            if let Some(ed) = &mut d.editor {
                                                ed.draft.interface_luid = None;
                                                cx.notify();
                                            }
                                        });
                                    }),
                            );
                            if let Some(view) = iface_owner.upgrade() {
                                let d = view.read(cx);
                                if let Some(Ok(ifaces)) =
                                    d.system.snapshot.as_ref().map(|s| &s.interfaces)
                                {
                                    if !ifaces.is_empty() {
                                        menu = menu.separator();
                                    }
                                    for iface in ifaces {
                                        let luid = iface.luid;
                                        let state = if iface.up { "●" } else { "○" };
                                        let label =
                                            format!("{state} {} · {}", iface.alias, iface.kind);
                                        let weak = iface_owner.clone();
                                        menu = menu.item(
                                            gpui_component::menu::PopupMenuItem::new(label)
                                                .on_click(move |_, _, cx| {
                                                    let _ = weak.update(cx, |d, cx| {
                                                        if let Some(ed) = &mut d.editor {
                                                            ed.draft.interface_luid = Some(luid);
                                                            cx.notify();
                                                        }
                                                    });
                                                }),
                                        );
                                    }
                                }
                            }
                            menu
                        }),
                )
                .when(r.interface_luid.is_some(), |d| {
                    d.child(
                        btn_ghost("editor-iface-clear", "×", None, p).on_click(cx.listener(
                            |this, _, _, cx| {
                                if let Some(ed) = &mut this.editor {
                                    ed.draft.interface_luid = None;
                                    cx.notify();
                                }
                            },
                        )),
                    )
                });

            let network_grid = div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap_2p5()
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(
                            labeled("Удалённый адрес / порт", p)
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&f.remote).small()),
                        )
                        .child(
                            labeled("Локальный адрес / порт", p)
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&f.local).small()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_3()
                        .child(labeled("Протокол", p).child(proto_seg))
                        .child(labeled("Направление", p).child(dir_seg)),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_3()
                        .child(labeled("Сетевая зона", p).child(zone_seg))
                        .child(labeled("Семейство IP", p).child(fam_seg)),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_3()
                        .child(labeled("Сетевой интерфейс", p).child(iface_ctrl))
                        .child(
                            labeled(
                                if !f.timer_changed && r.expires_at.is_some() {
                                    "Срок действия · без изменений"
                                } else {
                                    "Срок действия"
                                },
                                p,
                            )
                            .child(timer_seg),
                        ),
                );

            body = body.child(target_card).child(network_grid).child(
                labeled("Комментарий", p)
                    .flex_shrink_0()
                    .child(Input::new(&f.comment).small()),
            );
            // Live diagnostics for the draft rule (duplicates, shadowed allows, broad allows, missing EXE)
            let mut preview = r.clone();
            let raw_apps = f.apps_input.read(cx).value();
            preview.apps = raw_apps
                .split('|')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            let raw_name = f.name.read(cx).value();
            if !raw_name.trim().is_empty() {
                preview.name = raw_name.trim().to_owned();
            }
            if let Ok(rem) = rivet_core::parse_remote(&f.remote.read(cx).value()) {
                preview.remote = rem;
            }
            let raw_loc = f.local.read(cx).value();
            if raw_loc.trim().is_empty() {
                preview.local.clear();
            } else if let Ok(loc) = rivet_core::parse_remote(&raw_loc) {
                preview.local = loc;
            }
            let diags =
                rivet_core::analyze_draft(&self.model.doc, f.index, &preview, Some(now_unix()));
            if !diags.is_empty() {
                let mut diag_box = div()
                    .flex_shrink_0()
                    .px_3()
                    .py_2()
                    .rounded_lg()
                    .bg(rgb(p.amber_soft))
                    .border_1()
                    .border_color(rgb(p.amber_border))
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .text_size(px(11.5))
                    .text_color(rgb(p.amber));
                for d in diags.into_iter().take(3) {
                    diag_box = diag_box.child(format!("• {}", d.message));
                }
                body = body.child(diag_box);
            }
        }

        if !f.error.is_empty() {
            body = body.child(
                div()
                    .flex_shrink_0()
                    .px_3()
                    .py_2()
                    .rounded_lg()
                    .bg(rgb(p.red_soft))
                    .border_1()
                    .border_color(rgb(p.red_border))
                    .text_size(px(12.))
                    .text_color(rgb(p.red))
                    .child(f.error.clone()),
            );
        }

        let footer =
            div()
                .flex()
                .gap_2()
                .items_center()
                .px_5()
                .py_3()
                .rounded_b_xl()
                .bg(rgb(p.surface_alt))
                .border_t_1()
                .border_color(rgb(p.border))
                .child(
                    btn_primary(
                        "apply",
                        if f.deleting {
                            "Подтвердить удаление"
                        } else {
                            "Применить"
                        },
                        None,
                        p,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        if let Err(e) = this.apply_edit(window, cx) {
                            this.editor.as_mut().unwrap().error = e
                        }
                        cx.notify()
                    })),
                )
                .child(btn_ghost("cancel", "Отмена", None, p).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.cancel_edit();
                        cx.notify()
                    },
                )))
                .child(div().flex_1())
                .when(f.index.is_some() && !f.deleting, |v| {
                    v.child(btn_danger("remove", "Удалить", Some(I::Trash), p).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.editor.as_mut().unwrap().deleting = true;
                            cx.notify()
                        }),
                    ))
                });

        div()
            .flex()
            .flex_col()
            .child(header)
            .child(body)
            .child(footer)
    }
}
