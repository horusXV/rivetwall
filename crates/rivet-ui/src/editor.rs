//! Modern Rule Editor modal (100% Dark & Light theme aware).
use super::*;
use gpui_component::input::{Textarea, TextareaState};
use gpui_component::{button::Button, menu::DropdownMenu};
use rivet_policy::{Family, NetworkZone, Rule};
use theme::{Palette, btn_danger, btn_ghost, btn_primary, btn_soft, icon, seg_item};

pub(super) struct Editor {
    desktop: gpui::WeakEntity<Desktop>,
    alert: Option<rivet_events::AggregatedEvent>,
    window: gpui::AnyWindowHandle,
    index: Option<usize>,
    draft: Rule,
    scope_app: Option<String>,
    apps_input: Entity<InputState>,
    name: Entity<InputState>,
    remote: Entity<TextareaState>,
    remote_ports: Entity<TextareaState>,
    local: Entity<TextareaState>,
    domains: Entity<TextareaState>,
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
                    None => (
                        i18n::t("Новое правило · HTTPS", "New rule · HTTPS").into(),
                        Vec::new(),
                    ),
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
                self.rule_section = RuleSection::of(&self.model.doc.rules[i]);
                self.rule_filter = RuleFilter::All;
                self.selected_rule = Some(i + self.model.doc.apps.len());
                self.switch(Tab::Rules);
                self.notice = i18n::t("Пресет правила добавлен", "Rule preset added").into();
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
        let desktop = cx.weak_entity();
        let fallback = self.model.doc.apps.get(self.current).cloned();
        self.editor =
            Some(cx.new(|cx| Editor::new(desktop, None, index, draft, fallback, window, cx)));
        cx.notify()
    }

    pub(super) fn open_alert_editor(
        &mut self,
        event: rivet_events::AggregatedEvent,
        cx: &mut Context<Self>,
    ) {
        let Some(draft) = log_view::alert_rule(&event) else {
            return;
        };
        self.alert_editors.retain(|e| e.upgrade().is_some());
        for editor in self.alert_editors.iter().filter_map(|e| e.upgrade()) {
            let form = editor.read(cx);
            if form
                .alert
                .as_ref()
                .is_some_and(|old| same_endpoint(old, &event))
            {
                let handle = form.window;
                if handle.update(cx, |_, w, _| w.activate_window()).is_ok() {
                    return;
                }
            }
        }
        let desktop = cx.entity();
        let bounds = Bounds::centered(None, size(px(680.), px(640.)), cx);
        let task = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(650.), px(440.))),
                titlebar: Some(gpui::TitlebarOptions {
                    appears_transparent: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |window, cx| {
                window
                    .set_window_title(i18n::t("Новое правило — Rivetwall", "New Rule — Rivetwall"));
                let form = cx.new(|cx| {
                    cx.observe_release_in(&desktop, window, |_, _, w, _| w.remove_window())
                        .detach();
                    Editor::new(
                        desktop.downgrade(),
                        Some(event),
                        None,
                        draft,
                        None,
                        window,
                        cx,
                    )
                });
                desktop.update(cx, |d, _| d.alert_editors.push(form.downgrade()));
                cx.new(|cx| Root::new(form, window, cx))
            },
        );
        task.detach_and_log_err(cx);
    }

    fn apply_edit(
        &mut self,
        form: &Editor,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        if form.deleting {
            self.model.remove_rule(
                form.index
                    .ok_or(i18n::t("Выберите правило", "Select a rule"))?,
            )?;
            self.selected_rule = None;
            self.notice = i18n::t("Правило удалено", "Rule deleted").into();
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
                rivet_core::parse_remote_list(&local_raw)?
            };
            let domains_raw = form.domains.read(cx).value();
            r.domains = rivet_policy::parse_domains(&domains_raw)?;
            let remote_raw = form.remote.read(cx).value();
            let remote_ports_raw = form.remote_ports.read(cx).value();
            r.remote = rivet_core::combine_remote_inputs(
                &remote_raw,
                &remote_ports_raw,
                !r.local.is_empty() || !r.domains.is_empty(),
            )?;
            r.comment = form.comment.read(cx).value().trim().to_owned();
            if form.timer_changed {
                r.expires_at = form.timer_mins.map(|m| now_unix().saturating_add(m * 60));
            }
            // A failed disk write or WFP transaction can leave the rule in memory.
            // Reuse that entry if the user retries the same alert.
            let index = if form.alert.is_some() {
                self.model
                    .doc
                    .rules
                    .iter()
                    .position(|existing| existing == &r)
            } else {
                form.index
            };
            let (first_app, i) = self.model.put_rule_auto_apps(index, r)?;
            if form.alert.is_some() && index.is_some() {
                self.model.doc.flags[self.model.doc.apps.len() + i] = true;
                self.model.rebuild();
            }
            if let Some(ev) = &form.alert {
                self.save()?;
                self.alerts.retain(|other| !same_endpoint(other, ev));
                self.sync_notify_window(cx);
                return Ok(());
            }
            if let Some(app) = first_app {
                self.current = app;
            }
            self.rule_section = RuleSection::of(&self.model.doc.rules[i]);
            self.rule_filter = RuleFilter::All;
            self.selected_rule = Some(i + self.model.doc.apps.len());
            self.notice = i18n::t("Правило применено", "Rule applied").into();
        }
        self.query
            .update(cx, |query, cx| query.set_value("", window, cx));
        self.switch(Tab::Rules);
        Ok(())
    }

    pub(super) fn cancel_edit(&mut self, cx: &mut Context<Self>) {
        if let Some(editor) = &self.editor
            && editor.update(cx, |ed, cx| ed.dismiss_layer(cx))
        {
            return;
        }
        self.editor = None;
    }

    pub(super) fn confirm_delete(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = i.checked_sub(self.model.doc.apps.len())
            && self
                .model
                .doc
                .rules
                .get(id)
                .is_some_and(|r| r.is_system && r.blocklist.is_none())
        {
            self.notice = i18n::t(
                "Системные правила нельзя удалять",
                "System rules cannot be deleted",
            )
            .into();
            cx.notify();
            return;
        }
        self.selected_rule = Some(i);
        self.edit(true, w, cx);
        if let Some(editor) = &mut self.editor {
            editor.update(cx, |ed, _| ed.deleting = true);
        }
    }

    pub(super) fn duplicate(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        self.selected_rule = Some(i);
        self.edit(true, w, cx);
        if let Some(editor) = &mut self.editor {
            editor.update(cx, |editor, cx| {
                editor.index = None;
                editor.draft.is_system = false;
                editor.draft.blocklist = None;
                let name = if i18n::is_en() {
                    format!("{} · copy", editor.draft.name)
                } else {
                    format!("{} · копия", editor.draft.name)
                };
                editor
                    .name
                    .update(cx, |field, cx| field.set_value(name, w, cx));
            });
        }
    }
}
pub(super) fn same_endpoint(
    a: &rivet_events::AggregatedEvent,
    b: &rivet_events::AggregatedEvent,
) -> bool {
    a.protocol == b.protocol
        && a.remote == b.remote
        && a.direction == b.direction
        && a.app
            .as_deref()
            .zip(b.app.as_deref())
            .is_some_and(|(a, b)| rivet_policy::same_app(a, b))
}
impl Editor {
    fn new(
        desktop: gpui::WeakEntity<Desktop>,
        alert: Option<rivet_events::AggregatedEvent>,
        index: Option<usize>,
        draft: Rule,
        fallback: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (addr, ports_str) =
            rivet_core::split_remote_for_editor(&draft.remote, !draft.domains.is_empty());
        let local_addr = draft
            .local
            .iter()
            .map(|e| e.input())
            .collect::<Vec<_>>()
            .join("; ");
        let domains_str = draft.domains.join("; ");
        let scope_app = draft.apps.first().cloned().or(fallback);
        let timer_mins = draft
            .expires_at
            .and_then(|exp| exp.checked_sub(now_unix()))
            .map(|secs| (secs / 60).max(1));
        let apps_str = draft.apps.join("|");
        cx.observe_window_activation(window, |form, window, cx| {
            if !window.is_window_active() && form.app_picker_open {
                form.app_picker_open = false;
                cx.notify();
            }
        })
        .detach();
        Editor {desktop,alert,window:window.window_handle(),
            index,
            scope_app,
            apps_input: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(i18n::t(
                        "Путь к .exe, маска C:\\...\\*.exe, System или несколько через | (пусто — все)",
                        "Path to .exe, wildcard C:\\...\\*.exe, System, or multiple via | (empty — all)",
                    ))
                    .default_value(apps_str)
            }),
            name: cx.new(|cx| InputState::new(window, cx).default_value(draft.name.clone())),
            remote: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .auto_grow(1, 4)
                    .placeholder(i18n::t(
                        "10.0.0.1, 10.0.0.2 или с новой строки (или *)",
                        "10.0.0.1, 10.0.0.2 or one per line (or *)",
                    ))
                    .default_value(addr)
            }),
            remote_ports: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .auto_grow(1, 4)
                    .placeholder(i18n::t(
                        "80, 443, 8000-8080 или с новой строки",
                        "80, 443, 8000-8080 or one per line",
                    ))
                    .default_value(ports_str)
            }),
            local: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .auto_grow(1, 3)
                    .placeholder(i18n::t(
                        "Необязательно: 10808, 10809 или с новой строки",
                        "Optional: 10808, 10809 or one per line",
                    ))
                    .default_value(local_addr)
            }),
            domains: cx.new(|cx| {
                TextareaState::new(window, cx)
                    .auto_grow(1, 4)
                    .placeholder(i18n::t(
                        "api.github.com, *.example.org или с новой строки",
                        "api.github.com, *.example.org or one per line",
                    ))
                    .default_value(domains_str)
            }),
            comment: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(i18n::t("Необязательная заметка", "Optional note"))
                    .default_value(draft.comment.clone())
            }),
            timer_mins,
            timer_changed:false,
            app_picker_open: false,
            draft,
            deleting: false,
            error: String::new(),
        }
    }

    fn dismiss_layer(&mut self, cx: &mut Context<Self>) -> bool {
        if self.app_picker_open {
            self.app_picker_open = false;
        } else if self.deleting {
            self.deleting = false;
        } else {
            return false;
        }
        cx.notify();
        true
    }
    fn close(&self, w: &mut Window, cx: &mut Context<Self>) {
        if self.alert.is_some() {
            w.remove_window();
        } else {
            let _ = self.desktop.update(cx, |d, cx| {
                d.editor = None;
                cx.notify()
            });
        }
    }
    fn browse_editor_app(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let response = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                i18n::t(
                    "Выберите исполняемый файл (.exe)",
                    "Select executable file (.exe)",
                )
                .into(),
            ),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = response.await
                && !paths.is_empty()
            {
                let path = paths.remove(0).to_string_lossy().into_owned();
                let _ = this.update_in(cx, |ed, w, cx| {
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
                });
            }
        })
        .detach();
    }
}
impl Render for Editor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(owner) = self.desktop.upgrade() else {
            return div();
        };
        let desktop = owner.read(cx);
        let p = desktop.palette();
        let f = &*self;
        let r = &f.draft;
        let title = if f.deleting {
            i18n::t("Удаление правила", "Delete Rule")
        } else if f.index.is_some() {
            i18n::t("Изменить правило", "Edit Rule")
        } else {
            i18n::t("Новое правило", "New Rule")
        };

        let header = div()
            .when(self.alert.is_some(), |v| {
                v.window_control_area(gpui::WindowControlArea::Drag)
            })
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
                    .on_click(cx.listener(|this, _, w, cx| {
                        this.close(w, cx);
                        cx.notify()
                    })),
            );

        let mut body = div()
            .id("edit-form")
            .max_h((window.viewport_size().height - px(120.)).min(px(560.)))
            .when(self.alert.is_some(), |body| {
                body.flex_1().min_h_0().max_h_full()
            })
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
                    .child(if i18n::is_en() {
                        format!(
                            "Delete rule “{}” from profile? After confirmation, the profile will be saved automatically.",
                            r.name
                        )
                    } else {
                        format!(
                            "Удалить правило «{}» из профиля? После подтверждения профиль сохранится автоматически.",
                            r.name
                        )
                    }),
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
                [] => i18n::t("Все приложения (глобальное)", "All apps (global)").to_owned(),
                [one] => basename(one).to_owned(),
                many => {
                    if i18n::is_en() {
                        format!("Selected apps: {}", many.len())
                    } else {
                        format!("Выбрано приложений: {}", many.len())
                    }
                }
            };
            let trigger_icon = if let Some(ref path) = single_app {
                desktop.system.app_icon_sized(
                    path,
                    desktop.missing.contains(path),
                    desktop.settings.show_app_icons,
                    p.accent,
                    p.red,
                    16.,
                )
            } else {
                icon(I::Globe, p.accent).into_any_element()
            };

            // Capture the state before outside mouse-down dismisses the list.
            // Otherwise a second press on the trigger would immediately reopen it.
            let picker_open = f.app_picker_open;
            let picker_panel = picker_open.then(|| {
                let mut apps: Vec<String> = desktop.model.doc.apps.clone();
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
                                    .child(i18n::t(
                                        "Все приложения (глобальное правило)",
                                        "All apps (global rule)",
                                    )),
                            )
                            .when(is_global, |d| d.child(icon(I::Check, p.accent)))
                            .on_click(cx.listener(|ed, _, w, cx| {
                                ed.draft.apps.clear();
                                ed.app_picker_open = false;
                                ed.apps_input.update(cx, |inp, cx| inp.set_value("", w, cx));
                                cx.notify();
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
                            .child(desktop.system.app_icon_sized(
                                &path,
                                desktop.missing.contains(&path),
                                desktop.settings.show_app_icons,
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
                            .on_click(cx.listener(move |ed, _, w, cx| {
                                ed.scope_app = Some(chosen.clone());
                                ed.draft.apps = vec![chosen.clone()];
                                ed.app_picker_open = false;
                                ed.apps_input
                                    .update(cx, |inp, cx| inp.set_value(chosen.clone(), w, cx));
                                if ed.index.is_none() {
                                    let cur_name = ed.name.read(cx).value();
                                    if cur_name.trim().is_empty() || cur_name.ends_with(" · HTTPS")
                                    {
                                        let next_name = format!("{} · HTTPS", basename(&chosen));
                                        ed.name
                                            .update(cx, |inp, cx| inp.set_value(next_name, w, cx));
                                    }
                                }
                                cx.notify();
                            })),
                    );
                }

                div()
                    .absolute()
                    .left_0()
                    .right_0()
                    .top(px(53.))
                    .occlude()
                    .on_mouse_down_out(cx.listener(|ed, _, _, cx| {
                        ed.app_picker_open = false;
                        cx.notify();
                    }))
                    .on_scroll(|_, _, cx| cx.stop_propagation())
                    .rounded_lg()
                    .border_1()
                    .border_color(rgb(p.border_strong))
                    .bg(rgb(p.surface))
                    .shadow_md()
                    .overflow_hidden()
                    .child(list)
            });

            let mut action_seg = seg_box(p);
            for (id, label, value, fg, soft, border) in [
                (
                    "act-deny",
                    i18n::t("Блокировать", "Block"),
                    Action::Block,
                    p.red,
                    p.red_soft,
                    p.red_border,
                ),
                (
                    "act-allow",
                    i18n::t("Разрешить", "Allow"),
                    Action::Allow,
                    p.green,
                    p.green_soft,
                    p.green_border,
                ),
            ] {
                let selected = r.action == value;
                action_seg = action_seg.child(
                    seg_item(
                        id,
                        label,
                        selected,
                        Palette {
                            text: fg,
                            text_secondary: fg,
                            surface: soft,
                            border,
                            ..p
                        },
                    )
                    .on_click(cx.listener(move |form, _, _, cx| {
                        form.draft.action = value;
                        cx.notify()
                    })),
                );
            }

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
                    labeled(i18n::t("Приложение", "Application"), p)
                        .relative()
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
                                        .on_mouse_down(
                                            gpui::MouseButton::Left,
                                            cx.listener(move |ed, _, _, cx| {
                                                ed.app_picker_open = !picker_open;
                                                cx.notify();
                                            }),
                                        ),
                                )
                                .child(
                                    btn_soft(
                                        "editor-browse-app",
                                        i18n::t("Обзор .exe…", "Browse .exe…"),
                                        Some(I::FolderOpen),
                                        p,
                                    )
                                    .h(px(30.))
                                    .on_click(cx.listener(
                                        |this, _, w, cx| {
                                            this.app_picker_open = false;
                                            this.browse_editor_app(w, cx);
                                        },
                                    )),
                                )
                                .child(
                                    btn_ghost("scope-all", i18n::t("Все", "All"), None, p)
                                        .h(px(30.))
                                        .on_click(cx.listener(|ed, _, window, cx| {
                                            ed.draft.apps.clear();
                                            ed.app_picker_open = false;
                                            ed.apps_input.update(cx, |inp, cx| {
                                                inp.set_value("", window, cx)
                                            });
                                            cx.notify()
                                        })),
                                ),
                        )
                        .when_some(picker_panel, |col, panel| {
                            col.child(gpui::deferred(panel).with_priority(2))
                        })
                        .child(Input::new(&f.apps_input).small().cleanable(true)),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .gap_3()
                        .child(
                            labeled(i18n::t("Название правила", "Rule name"), p)
                                .flex_1()
                                .min_w_0()
                                .child(Input::new(&f.name).small()),
                        )
                        .child(
                            labeled(i18n::t("Действие", "Action"), p)
                                .flex_shrink_0()
                                .child(action_seg),
                        ),
                );

            let mut proto_seg = seg_box(p);
            for (id, label, value) in [
                ("p-any", i18n::t("Любой", "Any"), None),
                ("p-tcp", "TCP", Some(6)),
                ("p-udp", "UDP", Some(17)),
                ("p-igmp", "IGMP", Some(2)),
                ("p-icmp", "ICMP", Some(1)),
                ("p-icmp6", "ICMPv6", Some(58)),
            ] {
                proto_seg = proto_seg.child(seg_item(id, label, r.protocol == value, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.draft.protocol = value;
                        cx.notify()
                    }),
                ));
            }

            let mut fam_seg = seg_box(p);
            for (id, label, value) in [
                ("f-any", i18n::t("Любое", "Any"), Family::Any),
                ("f-v4", "IPv4", Family::V4),
                ("f-v6", "IPv6", Family::V6),
            ] {
                fam_seg = fam_seg.child(seg_item(id, label, r.family == value, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.draft.family = value;
                        cx.notify()
                    }),
                ));
            }

            let mut dir_seg = seg_box(p);
            for (id, label, value) in [
                ("d-out", i18n::t("Исход.", "Out"), Direction::Out),
                ("d-in", i18n::t("Вход.", "In"), Direction::In),
                ("d-both", i18n::t("Любое", "Both"), Direction::Both),
            ] {
                dir_seg = dir_seg.child(seg_item(id, label, r.direction == value, p).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.draft.direction = value;
                        cx.notify()
                    }),
                ));
            }

            let mut zone_seg = seg_box(p);
            for (id, label, value) in [
                ("z-any", i18n::t("Любая", "Any"), None),
                ("z-wan", "WAN", Some(NetworkZone::Wan)),
                ("z-lan", "LAN", Some(NetworkZone::Lan)),
                ("z-lo", "localhost", Some(NetworkZone::Loopback)),
                ("z-link", "Link-Local", Some(NetworkZone::LinkLocal)),
                ("z-vpn", "VPN", Some(NetworkZone::Cgnat)),
            ] {
                zone_seg =
                    zone_seg.child(seg_item(id, label, r.zone == value, p).px_1p5().on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.draft.zone = value;
                            cx.notify()
                        }),
                    ));
            }

            let mut timer_seg = seg_box(p);
            for (id, label, mins) in [
                ("t-perm", i18n::t("Постоянно", "Permanent"), None),
                ("t-15", i18n::t("15м", "15m"), Some(15)),
                ("t-60", i18n::t("1ч", "1h"), Some(60)),
                ("t-1440", i18n::t("24ч", "24h"), Some(1440)),
            ] {
                timer_seg = timer_seg.child(seg_item(id, label, f.timer_mins == mins, p).on_click(
                    cx.listener(move |editor, _, _, cx| {
                        editor.timer_mins = mins;
                        editor.timer_changed = true;
                        cx.notify()
                    }),
                ));
            }

            let iface_label = match r.interface_luid {
                None => i18n::t("Любой интерфейс ▾", "Any interface ▾").to_owned(),
                Some(luid) => format!("{} ▾", desktop.interface_label(luid)),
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
                                gpui_component::menu::PopupMenuItem::new(i18n::t(
                                    "Любой интерфейс",
                                    "Any interface",
                                ))
                                .on_click(move |_, _, cx| {
                                    let _ = weak.update(cx, |ed, cx| {
                                        ed.draft.interface_luid = None;
                                        cx.notify();
                                    });
                                }),
                            );
                            if let Some(view) = iface_owner.upgrade() {
                                let Some(parent) = view.read(cx).desktop.upgrade() else {
                                    return menu;
                                };
                                let d = parent.read(cx);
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
                                                    let _ = weak.update(cx, |ed, cx| {
                                                        ed.draft.interface_luid = Some(luid);
                                                        cx.notify();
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
                            |ed, _, _, cx| {
                                ed.draft.interface_luid = None;
                                cx.notify();
                            },
                        )),
                    )
                });

            let count_tokens = |raw: &str| -> usize {
                raw.lines()
                    .flat_map(|line| {
                        line.split('#')
                            .next()
                            .unwrap_or("")
                            .split(|c: char| c == ';' || c == ',' || c.is_whitespace())
                    })
                    .filter(|s| !s.is_empty() && *s != "*")
                    .count()
            };
            let ip_count = count_tokens(&f.remote.read(cx).value());
            let port_count = count_tokens(&f.remote_ports.read(cx).value());
            let domain_count = count_tokens(&f.domains.read(cx).value());
            let multi_hint = if i18n::is_en() {
                format!(
                    "Accepts any list format (new lines, commas, semicolons, spaces)  ·  IPs: {ip_count} · Ports: {port_count} · Domains: {domain_count}"
                )
            } else {
                format!(
                    "Поддерживается любой формат списка (переносы строк, запятые, ;, пробелы)  ·  IP: {ip_count} · Порты: {port_count} · Домены: {domain_count}"
                )
            };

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
                            labeled(i18n::t("Удалённые IP / CIDR", "Remote IPs / CIDR"), p)
                                .flex_1()
                                .min_w_0()
                                .child(Textarea::new(&f.remote).small()),
                        )
                        .child(
                            labeled(i18n::t("Удалённые порты", "Remote ports"), p)
                                .w(px(210.))
                                .flex_shrink_0()
                                .child(Textarea::new(&f.remote_ports).small()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(
                            labeled(i18n::t("Домены (DNS)", "Domains (DNS)"), p)
                                .flex_1()
                                .min_w_0()
                                .child(Textarea::new(&f.domains).small()),
                        )
                        .child(
                            labeled(i18n::t("Локальный адрес / порт", "Local address / port"), p)
                                .w(px(210.))
                                .flex_shrink_0()
                                .child(Textarea::new(&f.local).small()),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .text_color(rgb(p.text_muted))
                        .child(multi_hint),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_3()
                        .child(labeled(i18n::t("Протокол", "Protocol"), p).child(proto_seg))
                        .child(labeled(i18n::t("Направление", "Direction"), p).child(dir_seg)),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_3()
                        .child(labeled(i18n::t("Сетевая зона", "Network zone"), p).child(zone_seg))
                        .child(labeled(i18n::t("Семейство IP", "IP family"), p).child(fam_seg)),
                )
                .child(
                    div()
                        .flex()
                        .items_end()
                        .justify_between()
                        .gap_3()
                        .child(
                            labeled(i18n::t("Сетевой интерфейс", "Network interface"), p)
                                .child(iface_ctrl),
                        )
                        .child(
                            labeled(
                                if !f.timer_changed && r.expires_at.is_some() {
                                    i18n::t("Срок действия · без изменений", "Duration · unchanged")
                                } else {
                                    i18n::t("Срок действия", "Duration")
                                },
                                p,
                            )
                            .child(timer_seg),
                        ),
                );

            body = body.child(target_card).child(network_grid).child(
                labeled(i18n::t("Комментарий", "Comment"), p)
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
            let raw_loc = f.local.read(cx).value();
            if raw_loc.trim().is_empty() {
                preview.local.clear();
            } else if let Ok(loc) = rivet_core::parse_remote(&raw_loc) {
                preview.local = loc;
            }
            let raw_domains = f.domains.read(cx).value();
            if raw_domains.trim().is_empty() {
                preview.domains.clear();
            } else if let Ok(doms) = rivet_policy::parse_domains(&raw_domains) {
                preview.domains = doms;
            }
            let raw_rem = f.remote.read(cx).value();
            if raw_rem.trim().is_empty()
                && (!preview.local.is_empty() || !preview.domains.is_empty())
            {
                preview.remote = vec![rivet_policy::Endpoint::default()];
            } else if let Ok(rem) = rivet_core::parse_remote(&raw_rem) {
                preview.remote = rem;
            }
            let diags =
                rivet_core::analyze_draft(&desktop.model.doc, f.index, &preview, Some(now_unix()));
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

        let footer = div()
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
                        i18n::t("Подтвердить удаление", "Confirm deletion")
                    } else {
                        i18n::t("Применить", "Apply")
                    },
                    None,
                    p,
                )
                .on_click(cx.listener(|this, _, window, cx| {
                    let result = this.desktop.update(cx, |d, cx| {
                        let result = d.apply_edit(this, window, cx);
                        cx.notify();
                        result
                    });
                    match result {
                        Ok(Ok(())) if this.alert.is_some() => window.remove_window(),
                        Ok(Err(e)) => this.error = e,
                        _ => {}
                    }
                    cx.notify()
                })),
            )
            .child(
                btn_ghost("cancel", i18n::t("Отмена", "Cancel"), None, p).on_click(cx.listener(
                    |this, _, w, cx| {
                        if !this.deleting {
                            this.close(w, cx)
                        } else {
                            this.deleting = false;
                        }
                        cx.notify()
                    },
                )),
            )
            .child(div().flex_1())
            .when(
                f.index.is_some()
                    && !f.deleting
                    && !(f.draft.is_system && f.draft.blocklist.is_none()),
                |v| {
                    v.child(
                        btn_danger("remove", i18n::t("Удалить", "Delete"), Some(I::Trash), p)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.deleting = true;
                                cx.notify()
                            })),
                    )
                },
            );

        div()
            .flex()
            .flex_col()
            .when(self.alert.is_some(), |v| {
                v.size_full().bg(rgb(p.surface)).on_action(cx.listener(
                    |this, _: &ClosePanel, w, cx| {
                        if !this.dismiss_layer(cx) {
                            this.close(w, cx);
                        }
                    },
                ))
            })
            .child(header)
            .child(body)
            .child(footer)
    }
}
