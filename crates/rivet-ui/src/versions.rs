use super::*;
impl Desktop {
    pub(super) fn refresh_version_summaries(&mut self) {
        let Ok(store) = self.store.as_ref() else {
            return;
        };
        let ids: Vec<i64> = self.versions.iter().map(|v| v.id).collect();
        if ids.iter().all(|id| self.version_summaries.contains_key(id)) {
            return;
        }
        // Revisions are listed newest-first, so ids[idx + 1] is the previous revision.
        let mut docs: Vec<Option<rivet_core::Document>> = Vec::with_capacity(ids.len());
        for &id in &ids {
            docs.push(self.model.revision(Some(store), Some(id)).ok());
        }
        for (idx, &id) in ids.iter().enumerate() {
            if self.version_summaries.contains_key(&id) {
                continue;
            }
            let summary = match docs.get(idx).and_then(|d| d.as_ref()) {
                Some(cur) => {
                    let prev = docs.get(idx + 1).and_then(|d| d.as_ref());
                    short_summary(prev, cur)
                }
                None => String::new(),
            };
            self.version_summaries.insert(id, summary);
        }
    }

    pub(super) fn history(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let hint = i18n::t(
            "Сравните версию с открытым профилем. Восстановленная версия применяется сразу.",
            "Compare a version with the current profile. A restored version is applied immediately.",
        );
        let mut page = div()
            .id("versions")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .bg(rgb(p.surface))
            .flex()
            .flex_col()
            .child(
                div()
                    .px_4()
                    .pt_3()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(px(15.))
                    .child(self.title.clone()),
            )
            .child(
                div()
                    .px_4()
                    .pt_1()
                    .pb_3()
                    .border_b_1()
                    .border_color(rgb(p.border))
                    .text_color(rgb(p.text_secondary))
                    .child(hint),
            );
        if self.versions.is_empty() {
            return page.child(div().p_5().child(i18n::t(
                "Здесь появятся версии после первого сохранения профиля (Ctrl+S).",
                "Versions will appear here after the first profile save (Ctrl+S).",
            )));
        }
        if let Some((id, doc)) = &self.preview {
            let id = *id;
            let lines = changes(&self.model.doc, doc);
            let differs = &self.model.doc != doc;
            let mut details = div()
                .p_3()
                .flex_shrink_0()
                .bg(rgb(p.surface))
                .border_b_1()
                .border_color(rgb(p.accent_border))
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(if i18n::is_en() {
                            format!("Changes when restoring #{id}")
                        } else {
                            format!("Что изменится при восстановлении №{id}")
                        })
                        .when(differs && !self.model.dirty(), |v| {
                            v.child(
                                btn_soft(
                                    "use-version",
                                    i18n::t("Восстановить", "Restore"),
                                    Some(I::RotateCcw),
                                    p,
                                )
                                .on_click(cx.listener(
                                    move |d, _, w, cx| {
                                        if let Err(e) = d.restore(Some(id)) {
                                            d.notice = e
                                        } else {
                                            d.clear_search(w, cx);
                                            d.refresh(cx)
                                        }
                                        cx.notify()
                                    },
                                )),
                            )
                        }),
                );
            if !differs {
                details = details.child(i18n::t("Профили совпадают", "Profiles are identical"))
            } else if self.model.dirty() {
                details = details.child(i18n::t(
                    "Повторите сохранение или отмените текущие правки, чтобы восстановить версию.",
                    "Retry saving or undo current edits before restoring a version.",
                ))
            }
            for line in lines {
                details = details.child(div().text_color(rgb(p.text_secondary)).child(line))
            }
            page = page.child(details);
        }
        let mut count = 0;
        for v in &self.versions {
            let id = v.id;
            let summary = self
                .version_summaries
                .get(&id)
                .map(String::as_str)
                .unwrap_or("");
            if !format!("№{id} #{id} {} {summary}", v.time)
                .to_lowercase()
                .contains(q)
            {
                continue;
            }
            count += 1;
            let selected = self.preview.as_ref().is_some_and(|(key, _)| *key == id);
            page = page.child(
                div()
                    .flex()
                    .gap_3()
                    .items_center()
                    .flex_shrink_0()
                    .min_h(px(48.))
                    .py_1p5()
                    .px_3()
                    .border_b_1()
                    .border_color(rgb(p.border_subtle))
                    .bg(rgb(if selected { p.selected } else { p.surface }))
                    .child(icon(I::FileClock, p.text_muted))
                    .child(
                        cell(
                            64.,
                            if i18n::is_en() {
                                format!("#{id}")
                            } else {
                                format!("№{id}")
                            },
                        )
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(p.text)),
                    )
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
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .text_color(rgb(p.text))
                                            .child(v.time.clone()),
                                    )
                                    .when(self.model.head == Some(id), |d| {
                                        d.child(count_pill(
                                            i18n::t("Текущая", "Current"),
                                            p.accent,
                                            p.accent_soft,
                                        ))
                                    }),
                            )
                            .when(!summary.is_empty(), |col| {
                                col.child(
                                    div()
                                        .truncate()
                                        .font_family("Consolas")
                                        .text_size(px(11.5))
                                        .text_color(rgb(p.text_secondary))
                                        .child(summary.to_owned()),
                                )
                            }),
                    )
                    .child(
                        btn_soft(
                            ("compare", id as usize),
                            if selected {
                                i18n::t("Скрыть", "Hide")
                            } else {
                                i18n::t("Сравнить", "Compare")
                            },
                            None,
                            p,
                        )
                        .on_click(cx.listener(move |d, _, _, cx| {
                            if selected {
                                d.preview = None
                            } else {
                                match d.model.revision(d.store.as_ref().ok(), Some(id)) {
                                    Ok(doc) => d.preview = Some((id, doc)),
                                    Err(e) => d.notice = e,
                                }
                            }
                            cx.notify()
                        })),
                    ),
            );
        }
        page.when(count == 0, |v| {
            v.child(i18n::t(
                "Нет версий по этому запросу",
                "No versions matching this query",
            ))
        })
    }
}

fn short_summary(prev: Option<&rivet_core::Document>, cur: &rivet_core::Document) -> String {
    use std::collections::{BTreeMap, BTreeSet};
    let Some(prev) = prev else {
        return if i18n::is_en() {
            format!(
                "Initial snapshot · {} apps, {} rules",
                cur.apps.len(),
                cur.rules.len()
            )
        } else {
            format!(
                "Начальный снимок · {} прил., {} правил",
                cur.apps.len(),
                cur.rules.len()
            )
        };
    };
    let mut items = Vec::new();
    let app_map = |doc: &rivet_core::Document| {
        doc.apps
            .iter()
            .cloned()
            .zip(doc.flags.iter().copied())
            .collect::<BTreeMap<_, _>>()
    };
    let before = app_map(prev);
    let after = app_map(cur);
    for (path, &on) in &after {
        let name = basename(path);
        match before.get(path) {
            None => items.push(format!("+ {name}")),
            Some(&was) if was != on => {
                items.push(format!("{} {name}", if on { "✓" } else { "✕" }));
            }
            _ => {}
        }
    }
    for path in before.keys().filter(|p| !after.contains_key(*p)) {
        items.push(format!("- {}", basename(path)));
    }
    let from_rules = indexed_rules(prev);
    let to_rules = indexed_rules(cur);
    let rule_word = i18n::t("правило", "rule");
    for (key, &(rule, enabled)) in &to_rules {
        match from_rules.get(key) {
            None => items.push(format!("+ {rule_word} {}", key.0)),
            Some(&(old_rule, old_en)) if old_rule != rule || old_en != enabled => {
                items.push(format!("~ {rule_word} {}", key.0));
            }
            _ => {}
        }
    }
    for key in from_rules.keys().filter(|k| !to_rules.contains_key(*k)) {
        items.push(format!("- {rule_word} {}", key.0));
    }
    for (kind, b, a) in [
        (
            i18n::t("служба", "service"),
            &prev.allowed_services,
            &cur.allowed_services,
        ),
        ("UWP", &prev.allowed_packages, &cur.allowed_packages),
    ] {
        let bs: BTreeSet<_> = b.iter().collect();
        let as_: BTreeSet<_> = a.iter().collect();
        for x in as_.difference(&bs) {
            items.push(format!("+ {kind} {x}"));
        }
        for x in bs.difference(&as_) {
            items.push(format!("- {kind} {x}"));
        }
    }
    for path in &cur.apps {
        let key = path.to_lowercase();
        if prev.app_zones.get(&key) != cur.app_zones.get(&key) {
            items.push(format!("{} {}", i18n::t("зоны", "zones"), basename(path)));
        }
    }
    if prev.network_profile != cur.network_profile {
        items.push(format!(
            "{} {:?}",
            i18n::t("режим", "mode"),
            cur.network_profile
        ));
    }
    if prev.block_outbound != cur.block_outbound
        || prev.block_inbound != cur.block_inbound
        || prev.allow_loopback != cur.allow_loopback
    {
        items.push(i18n::t("базовая политика", "base policy").into());
    }
    if items.is_empty() {
        return if prev == cur {
            i18n::t("Без изменений", "No changes").into()
        } else {
            i18n::t("Порядок или метаданные", "Order or metadata").into()
        };
    }
    if items.len() > 4 {
        let extra = items.len() - 4;
        if i18n::is_en() {
            format!("{} (+ {extra} more)", items[..4].join(", "))
        } else {
            format!("{} (+ ещё {extra})", items[..4].join(", "))
        }
    } else {
        items.join(", ")
    }
}
fn indexed_rules(
    doc: &rivet_core::Document,
) -> std::collections::BTreeMap<(&str, usize), (&rivet_policy::Rule, bool)> {
    let mut counts = std::collections::HashMap::new();
    doc.rules
        .iter()
        .enumerate()
        .map(|(i, rule)| {
            let n = counts.entry(rule.name.as_str()).or_insert(0);
            *n += 1;
            (
                (rule.name.as_str(), *n),
                (rule, doc.flags[doc.apps.len() + i]),
            )
        })
        .collect()
}
fn changes(now: &rivet_core::Document, target: &rivet_core::Document) -> Vec<String> {
    use std::collections::BTreeMap;
    let mut lines = Vec::new();
    let entries = |doc: &rivet_core::Document| {
        doc.apps
            .iter()
            .cloned()
            .zip(doc.flags.iter().copied())
            .collect::<BTreeMap<_, _>>()
    };
    let before = entries(now);
    let after = entries(target);
    for (path, on) in &after {
        let key = path.to_lowercase();
        if now.app_zones.get(&key) != target.app_zones.get(&key) {
            lines.push(format!(
                "{} · {path}",
                i18n::t("Изменить зоны", "Change zones")
            ));
        }
        if before.get(path) != Some(on) {
            lines.push(format!(
                "{} · {path}",
                match (before.contains_key(path), on) {
                    (false, true) => i18n::t("Добавить с доступом", "Add with access"),
                    (false, false) => i18n::t("Добавить без доступа", "Add without access"),
                    (_, true) => i18n::t("Разрешить", "Allow"),
                    (_, false) => i18n::t("Снять разрешение", "Revoke access"),
                }
            ))
        }
    }
    for path in before.keys().filter(|p| !after.contains_key(*p)) {
        lines.push(format!("{} · {path}", i18n::t("Удалить", "Remove")))
    }
    if now.rules != target.rules || now.flags[now.apps.len()..] != target.flags[target.apps.len()..]
    {
        lines.push(format!(
            "{} · {} → {}",
            i18n::t("Правила", "Rules"),
            now.rules.len(),
            target.rules.len()
        ));
        let from = indexed_rules(now);
        let to = indexed_rules(target);
        for (key, &(rule, enabled)) in &to {
            let action = match from.get(key) {
                Some(&(previous, state)) if previous == rule && enabled == state => continue,
                None if enabled => i18n::t("Добавить активное правило", "Add active rule"),
                None => i18n::t("Добавить отключённое правило", "Add disabled rule"),
                Some(&(previous, _)) if previous != rule && enabled => {
                    i18n::t("Изменить активное правило", "Modify active rule")
                }
                Some(&(previous, _)) if previous != rule => {
                    i18n::t("Изменить отключённое правило", "Modify disabled rule")
                }
                _ if enabled => i18n::t("Включить правило", "Enable rule"),
                _ => i18n::t("Отключить правило", "Disable rule"),
            };
            lines.push(format!("{action} · {}", key.0));
        }
        for key in from.keys().filter(|key| !to.contains_key(*key)) {
            lines.push(format!(
                "{} · {}",
                i18n::t("Удалить правило", "Delete rule"),
                key.0
            ));
        }
    }
    for (kind, before, after) in [
        (
            i18n::t("Служба", "Service"),
            &now.allowed_services,
            &target.allowed_services,
        ),
        (
            i18n::t("Пакет", "Package"),
            &now.allowed_packages,
            &target.allowed_packages,
        ),
    ] {
        let before: std::collections::BTreeSet<_> = before.iter().collect();
        let after: std::collections::BTreeSet<_> = after.iter().collect();
        for entry in before.difference(&after) {
            lines.push(format!(
                "{kind} · {} · {entry}",
                i18n::t("снять разрешение", "revoke")
            ))
        }
        for entry in after.difference(&before) {
            lines.push(format!(
                "{kind} · {} · {entry}",
                i18n::t("разрешить", "allow")
            ))
        }
    }
    if lines.is_empty() && now != target {
        lines.push(
            i18n::t(
                "Изменятся порядок или даты добавления",
                "Order or added timestamps will change",
            )
            .into(),
        )
    }
    if lines.len() > 12 {
        let extra = lines.len() - 12;
        lines.truncate(12);
        lines.push(if i18n::is_en() {
            format!("More changes · {extra}")
        } else {
            format!("Ещё изменений · {extra}")
        })
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_handles_duplicate_names_and_replaced_services() {
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        m.doc.rules.push(m.doc.rules[0].clone());
        m.doc.flags.push(true);
        m.doc.allowed_services = vec!["before".into()];
        let mut target = m.doc.clone();
        target.rules[0].comment = "changed".into();
        target.allowed_services = vec!["after".into()];
        let lines = changes(&m.doc, &target);
        for value in ["Изменить", "before", "after"] {
            assert!(lines.iter().any(|line| line.contains(value)))
        }
    }
    #[test]
    fn differences_describe_restore_direction() {
        let m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let mut target = m.doc.clone();
        target.flags[0] = !target.flags[0];
        target.rules.clear();
        target.flags.truncate(target.apps.len());
        assert!(changes(&m.doc, &m.doc).is_empty());
        let lines = changes(&m.doc, &target);
        assert!(lines.iter().any(|s| s.contains(&target.apps[0])));
        assert!(lines.iter().any(|s| s.starts_with("Удалить правило")));
    }
}
