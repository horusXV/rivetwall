//! Redesigned Apps & Rules workspace with segmented filters, pill switches, and right-side inspector.
use super::*;
use gpui_component::menu::ContextMenuExt;
use gpui_component::{button::Button, menu::DropdownMenu};
use theme::{
    Palette, btn_danger, btn_ghost, btn_primary, btn_soft, count_pill, dot, icon, seg_item,
    status_badge, toggle_switch,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AppFilter {
    All,
    Allowed,
    BlockedZones,
    ByRules,
    Missing,
    Default,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RuleFilter {
    All,
    Enabled,
    Allow,
    Block,
    Disabled,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum RuleSection {
    User,
    System,
    Blocklists,
}
impl RuleSection {
    pub(super) fn of(rule: &rivet_policy::Rule) -> Self {
        if rule.blocklist_category().is_some() {
            Self::Blocklists
        } else if rule.is_system && !rule.is_user_preset() {
            Self::System
        } else {
            Self::User
        }
    }
    fn includes(self, rule: &rivet_policy::Rule, on: bool, filter: RuleFilter) -> bool {
        self != Self::Blocklists
            && self == Self::of(rule)
            && match filter {
                RuleFilter::All => true,
                RuleFilter::Enabled => on,
                RuleFilter::Disabled => !on,
                RuleFilter::Allow => rule.action == Action::Allow,
                RuleFilter::Block => rule.action == Action::Block,
            }
    }
}

fn access_label(on: bool, active: usize) -> &'static str {
    if on {
        i18n::t("Разрешено", "Allowed")
    } else if active > 0 {
        i18n::t("По правилам", "By rules")
    } else {
        i18n::t("По умолчанию", "Default")
    }
}

fn zone_label(zones: &rivet_policy::ZoneAccess, action: Action, on: bool) -> String {
    use rivet_policy::NetworkZone::*;
    let parts: Vec<_> = zones
        .iter()
        .filter(|(_, a)| **a == action)
        .map(|(z, _)| match z {
            Loopback => "localhost",
            Lan => "LAN",
            LinkLocal => "Link-Local",
            Cgnat => "VPN",
            Wan => "WAN",
        })
        .collect();
    let joined = parts.join(", ");
    match action {
        Action::Block => {
            if i18n::is_en() {
                format!("Block: {joined}")
            } else {
                format!("Запрет: {joined}")
            }
        }
        Action::Allow if !on && parts.len() == 1 => {
            if i18n::is_en() {
                format!("{joined} only")
            } else {
                format!("Только {joined}")
            }
        }
        _ => joined,
    }
}

fn all_zones_match(zones: &rivet_policy::ZoneAccess, action: Action) -> bool {
    use rivet_policy::NetworkZone::*;
    [Loopback, Lan, LinkLocal, Cgnat, Wan]
        .iter()
        .all(|z| zones.get(z) == Some(&action))
}

fn access_cell(
    on: bool,
    active: usize,
    zones: Option<&rivet_policy::ZoneAccess>,
    compact: bool,
    p: Palette,
) -> gpui::Div {
    const WIDTH: f32 = 236.;
    if let Some(zones) = zones {
        if all_zones_match(zones, Action::Block) {
            return div()
                .w(px(WIDTH))
                .flex()
                .justify_center()
                .items_center()
                .flex_shrink_0()
                .child(
                    status_badge(
                        i18n::t("Заблокировано", "Blocked"),
                        p.red,
                        p.red_soft,
                        p.red_border,
                    )
                    .w_full()
                    .justify_center()
                    .h(px(22.)),
                );
        }
        if all_zones_match(zones, Action::Allow) {
            return div()
                .w(px(WIDTH))
                .flex()
                .justify_center()
                .items_center()
                .flex_shrink_0()
                .child(
                    status_badge(
                        i18n::t("Все сети", "All networks"),
                        p.green,
                        p.green_soft,
                        p.green_border,
                    )
                    .w_full()
                    .justify_center()
                    .h(px(22.)),
                );
        }
        let mixed = (on || zones.values().any(|a| *a == Action::Allow))
            && zones.values().any(|a| *a == Action::Block);
        if mixed && compact {
            let names = |action| {
                zones
                    .iter()
                    .filter(|(_, a)| **a == action)
                    .map(|(z, _)| match z {
                        rivet_policy::NetworkZone::Loopback => "Local",
                        rivet_policy::NetworkZone::Lan => "LAN",
                        rivet_policy::NetworkZone::LinkLocal => "Link",
                        rivet_policy::NetworkZone::Cgnat => "VPN",
                        rivet_policy::NetworkZone::Wan => "WAN",
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let allowed = if on {
                i18n::t("Все", "All").to_string()
            } else {
                names(Action::Allow)
            };
            return div()
                .w(px(WIDTH))
                .flex_shrink_0()
                .flex()
                .gap_1()
                .justify_center()
                .child(status_badge(allowed, p.green, p.green_soft, p.green_border))
                .child(status_badge(
                    if i18n::is_en() {
                        format!("No: {}", names(Action::Block))
                    } else {
                        format!("Нет: {}", names(Action::Block))
                    },
                    p.red,
                    p.red_soft,
                    p.red_border,
                ));
        }
        let badge = |label: String, fg, bg, border| {
            status_badge(label, fg, bg, border)
                .w_full()
                .justify_center()
                .h(px(if mixed { 18. } else { 22. }))
        };
        let mut row = div()
            .w(px(WIDTH))
            .flex()
            .flex_col()
            .gap(px(1.))
            .items_center()
            .flex_shrink_0()
            .text_size(px(11.));
        if on {
            row = row.child(badge(
                i18n::t("Все сети", "All networks").into(),
                p.green,
                p.green_soft,
                p.green_border,
            ))
        } else if zones.values().any(|a| *a == Action::Allow) {
            row = row.child(badge(
                zone_label(zones, Action::Allow, on),
                p.green,
                p.green_soft,
                p.green_border,
            ));
        }
        if zones.values().any(|a| *a == Action::Block) {
            row = row.child(badge(
                zone_label(zones, Action::Block, on),
                p.red,
                p.red_soft,
                p.red_border,
            ));
        }
        return row;
    }
    let label = access_label(on, active);
    let box_el = div()
        .w(px(WIDTH))
        .flex()
        .justify_center()
        .items_center()
        .flex_shrink_0();
    if on {
        box_el.child(
            status_badge(label, p.green, p.green_soft, p.green_border)
                .w_full()
                .justify_center(),
        )
    } else if active > 0 {
        box_el.child(
            status_badge(label, p.accent, p.accent_soft, p.accent_border)
                .w_full()
                .justify_center(),
        )
    } else {
        box_el.child(
            div()
                .flex()
                .items_center()
                .gap_1p5()
                .px_1p5()
                .text_size(px(12.))
                .text_color(rgb(p.text_muted))
                .child(dot(p.text_muted))
                .child(label),
        )
    }
}

impl Desktop {
    pub(super) fn interface_label(&self, luid: u64) -> String {
        if let Some(Ok(ifaces)) = self.system.snapshot.as_ref().map(|s| &s.interfaces)
            && let Some(found) = ifaces.iter().find(|i| i.luid == luid)
        {
            return format!("{} ({})", found.alias, found.kind);
        }
        format!("LUID 0x{luid:x}")
    }

    pub(super) fn inspect_app_identity(&mut self, path: &str, cx: &mut Context<Self>) {
        let key = path.to_lowercase();
        if self.app_identities.contains_key(&key) || !self.app_identity_pending.insert(key.clone())
        {
            return;
        }
        let path_owned = path.to_owned();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let p = std::path::Path::new(&path_owned);
                    let id = rivet_windows::identity::inspect_file(p);
                    let signer = if id.signed {
                        rivet_windows::identity::signer_name(p)
                    } else {
                        None
                    };
                    let parent = rivet_windows::parent_process_for_exe(&path_owned);
                    (id, signer, parent)
                })
                .await;
            let _ = this.update(cx, |d, cx| {
                d.app_identity_pending.remove(&key);
                d.app_identities.insert(key, result);
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn is_app_tampered(&self, path: &str) -> bool {
        if !self.settings.watch_binary_hashes {
            return false;
        }
        let key = path.to_lowercase();
        let Some(trusted) = self.model.doc.app_hashes.get(&key) else {
            return false;
        };
        let Some((fid, _, _)) = self.app_identities.get(&key) else {
            return false;
        };
        fid.sha256
            .as_deref()
            .is_some_and(|actual| !actual.eq_ignore_ascii_case(trusted))
    }

    fn reapply_custom_blocklists_wfp(&mut self) -> Result<(), String> {
        self.model.rebuild();
        if self.filtering {
            let plan = runtime::compile_live(&self.model.policy, self.settings.ipcheck_enabled);
            let mut backend = rivet_windows::wfp_live::LiveWfpBackend::open()?;
            rivet_wfp::apply_plan(&mut backend, &plan).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(super) fn rule_counts(&self, i: usize) -> (usize, usize) {
        let doc = &self.model.doc;
        let path = &doc.apps[i];
        doc.rules
            .iter()
            .zip(&doc.flags[doc.apps.len()..])
            .filter(|(r, _)| r.apps.iter().any(|a| rivet_policy::same_app(a, path)))
            .fold((0, 0), |(n, k), (_, enabled)| {
                (n + 1, k + usize::from(*enabled))
            })
    }

    pub(super) fn toggle(&mut self, i: usize, value: bool) {
        if let Some(flag) = self.model.doc.flags.get_mut(i) {
            *flag = value;
            if i < self.model.doc.apps.len() {
                self.model.set_app_access(i, value);
                self.current = i
            } else {
                self.selected_rule = Some(i)
            }
            self.folded[usize::from(value)] = false;
            self.model.rebuild();
            self.notice.clear()
        }
    }

    pub(super) fn visible_app_indices(&self, cx: &App) -> Vec<usize> {
        let q = self.query.read(cx).value().trim().to_lowercase();
        self.visible_rows(&q)
            .into_iter()
            .filter_map(|r| match r {
                Row::Entry(idx) => Some(idx),
                Row::Group(_, _) => None,
            })
            .collect()
    }

    fn select_app_range(&mut self, from: usize, to: usize, visible: &[usize]) {
        self.selected_apps.clear();
        if let (Some(a), Some(b)) = (
            visible.iter().position(|&x| x == from),
            visible.iter().position(|&x| x == to),
        ) {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            for &idx in &visible[lo..=hi] {
                self.selected_apps.insert(idx);
            }
        } else {
            self.selected_apps.insert(to);
        }
    }

    pub(super) fn select_all_visible_apps(&mut self, cx: &App) {
        let visible = self.visible_app_indices(cx);
        self.selected_apps = visible.iter().copied().collect();
        if let Some(&first) = visible.first() {
            self.selection_anchor = Some(first);
            self.current = first;
        }
        self.drag_selecting = false;
    }

    fn set_selected_apps_allowed(&mut self, allowed: bool) {
        let len = self.model.doc.apps.len();
        let indices: Vec<usize> = self
            .selected_apps
            .iter()
            .copied()
            .filter(|&i| i < len)
            .collect();
        if indices.is_empty() {
            return;
        }
        let mut changed = 0usize;
        for i in &indices {
            if self.model.set_app_access(*i, allowed) {
                changed += 1;
            }
        }
        self.folded[usize::from(allowed)] = false;
        self.model.rebuild();
        self.notice = if allowed {
            if i18n::is_en() {
                format!("Allowed apps: {} (changed {changed})", indices.len())
            } else {
                format!(
                    "Разрешено приложений: {} (изменено {changed})",
                    indices.len()
                )
            }
        } else if i18n::is_en() {
            format!(
                "Revoked access for apps: {} (changed {changed})",
                indices.len()
            )
        } else {
            format!(
                "Снято разрешение у приложений: {} (изменено {changed})",
                indices.len()
            )
        };
    }

    fn confirm_delete_selected_apps(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let len = self.model.doc.apps.len();
        let indices: Vec<usize> = self
            .selected_apps
            .iter()
            .copied()
            .filter(|&i| i < len)
            .collect();
        if indices.is_empty() {
            return;
        }
        let count = indices.len();
        let answer = w.prompt(
            gpui::PromptLevel::Warning,
            &if i18n::is_en() {
                format!("Delete selected apps ({count})?")
            } else {
                format!("Удалить выбранные приложения ({count})?")
            },
            Some(i18n::t(
                "Выбранные приложения будут удалены из профиля. Связанные правила при необходимости можно поправить отдельно.",
                "Selected apps will be removed from the profile. Related rules can be edited separately if needed.",
            )),
            &[i18n::t("Удалить", "Delete"), i18n::t("Отмена", "Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if !matches!(answer.await, Ok(0)) {
                return;
            }
            let _ = this.update(cx, |d, cx| {
                let mut removed = 0usize;
                for idx in indices.into_iter().rev() {
                    if d.model.remove_app(idx).is_ok() {
                        removed += 1;
                    }
                }
                d.selected_apps.clear();
                d.selection_anchor = None;
                d.drag_selecting = false;
                if d.current >= d.model.doc.apps.len() {
                    d.current = d.model.doc.apps.len().saturating_sub(1);
                }
                d.notice = if i18n::is_en() {
                    format!("Deleted apps: {removed}")
                } else {
                    format!("Удалено приложений: {removed}")
                };
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn visible_rule_indices(&self, cx: &App) -> Vec<usize> {
        let q = self.query.read(cx).value().trim().to_lowercase();
        self.visible_rows(&q)
            .into_iter()
            .filter_map(|r| match r {
                Row::Entry(idx) => Some(idx),
                Row::Group(_, _) => None,
            })
            .collect()
    }

    fn select_rule_range(&mut self, from: usize, to: usize, visible: &[usize]) {
        self.selected_rules.clear();
        if let (Some(a), Some(b)) = (
            visible.iter().position(|&x| x == from),
            visible.iter().position(|&x| x == to),
        ) {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            for &idx in &visible[lo..=hi] {
                self.selected_rules.insert(idx);
            }
        } else {
            self.selected_rules.insert(to);
        }
    }

    pub(super) fn select_all_visible_rules(&mut self, cx: &App) {
        let visible = self.visible_rule_indices(cx);
        self.selected_rules = visible.iter().copied().collect();
        if let Some(&first) = visible.first() {
            self.selection_anchor = Some(first);
            self.selected_rule = Some(first);
        }
        self.drag_selecting = false;
    }

    fn set_selected_rules_enabled(&mut self, enabled: bool) {
        let offset = self.model.doc.apps.len();
        let max_len = self.model.doc.flags.len();
        let indices: Vec<usize> = self
            .selected_rules
            .iter()
            .copied()
            .filter(|&i| i >= offset && i < max_len)
            .collect();
        if indices.is_empty() {
            return;
        }
        let mut changed = 0usize;
        for &i in &indices {
            if self.model.doc.flags[i] != enabled {
                self.model.doc.flags[i] = enabled;
                changed += 1;
            }
        }
        self.folded[usize::from(enabled)] = false;
        self.model.rebuild();
        self.notice = if enabled {
            if i18n::is_en() {
                format!("Enabled rules: {} (changed {changed})", indices.len())
            } else {
                format!("Включено правил: {} (изменено {changed})", indices.len())
            }
        } else if i18n::is_en() {
            format!("Disabled rules: {} (changed {changed})", indices.len())
        } else {
            format!("Отключено правил: {} (изменено {changed})", indices.len())
        };
    }

    fn confirm_delete_selected_rules(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let offset = self.model.doc.apps.len();
        let max_len = self.model.doc.flags.len();
        let rule_indices: Vec<usize> = self
            .selected_rules
            .iter()
            .copied()
            .filter(|&i| i >= offset && i < max_len)
            .map(|i| i - offset)
            .filter(|&id| {
                self.model
                    .doc
                    .rules
                    .get(id)
                    .is_some_and(|r| !(r.is_system && r.blocklist.is_none()))
            })
            .collect();
        if rule_indices.is_empty() {
            self.notice = i18n::t(
                "Системные правила нельзя удалять",
                "System rules cannot be deleted",
            )
            .into();
            cx.notify();
            return;
        }
        let count = rule_indices.len();
        let answer = w.prompt(
            gpui::PromptLevel::Warning,
            &if i18n::is_en() {
                format!("Delete selected rules ({count})?")
            } else {
                format!("Удалить выбранные правила ({count})?")
            },
            Some(i18n::t(
                "Выбранные правила будут удалены из профиля. Изменение можно отменить до сохранения.",
                "Selected rules will be removed from the profile. You can undo this change before saving.",
            )),
            &[i18n::t("Удалить", "Delete"), i18n::t("Отмена", "Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if !matches!(answer.await, Ok(0)) {
                return;
            }
            let _ = this.update(cx, |d, cx| {
                let mut removed = 0usize;
                for idx in rule_indices.into_iter().rev() {
                    if d.model.remove_rule(idx).is_ok() {
                        removed += 1;
                    }
                }
                d.selected_rules.clear();
                d.selected_rule = None;
                d.selection_anchor = None;
                d.drag_selecting = false;
                d.notice = if i18n::is_en() {
                    format!("Deleted rules: {removed}")
                } else {
                    format!("Удалено правил: {removed}")
                };
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn toggle_rule_action(&mut self, i: usize) {
        let offset = self.model.doc.apps.len();
        if let Some(id) = i.checked_sub(offset)
            && let Some(r) = self.model.doc.rules.get_mut(id)
        {
            r.action = if r.action == Action::Allow {
                Action::Block
            } else {
                Action::Allow
            };
            self.selected_rule = Some(i);
            self.model.rebuild();
            self.notice = i18n::t("Действие правила изменено", "Rule action changed").into();
        }
    }

    pub(super) fn visible_rows(&self, q: &str) -> Vec<Row> {
        let apps = self.tab == Tab::Apps;
        let offset = self.model.doc.apps.len();
        let indices = if apps {
            0..offset
        } else {
            offset..self.model.doc.flags.len()
        };
        let exact_app =
            !apps && !q.is_empty() && self.model.doc.apps.iter().any(|a| a.to_lowercase() == q);
        let mut groups = [Vec::new(), Vec::new()];
        for i in indices {
            let mut on = self.model.doc.flags[i];
            if apps {
                let zones = self
                    .model
                    .doc
                    .app_zones
                    .get(&self.model.doc.apps[i].to_lowercase());
                on |= zones.is_some_and(|zs| zs.values().any(|a| *a == Action::Allow));
                let active = self.rule_counts(i).1;
                let keep = match self.app_filter {
                    AppFilter::All => true,
                    AppFilter::Missing => self.missing.contains(&self.model.doc.apps[i]),
                    AppFilter::Allowed => on,
                    AppFilter::BlockedZones => {
                        zones.is_some_and(|zs| zs.values().any(|a| *a == Action::Block))
                    }
                    AppFilter::ByRules => !on && active > 0,
                    AppFilter::Default => !on && active == 0 && zones.is_none(),
                };
                if !keep {
                    continue;
                }
            } else {
                let r = &self.model.doc.rules[i - offset];
                let keep = self.rule_section.includes(r, on, self.rule_filter);
                if !keep {
                    continue;
                }
            }

            let (name, fields) = if apps {
                let path = &self.model.doc.apps[i];
                (basename(path), path.as_str())
            } else {
                let r = &self.model.doc.rules[i - offset];
                (r.name.as_str(), r.name.as_str())
            };
            if exact_app
                && !self.model.doc.rules[i - offset]
                    .apps
                    .iter()
                    .any(|a| a.to_lowercase() == q)
            {
                continue;
            }
            if !q.is_empty()
                && !fields.to_lowercase().contains(q)
                && (apps
                    || (!self.model.doc.rules[i - offset]
                        .remote
                        .iter()
                        .any(|e| e.input().to_lowercase().contains(q))
                        && !self.model.doc.rules[i - offset]
                            .apps
                            .iter()
                            .any(|a| a.to_lowercase().contains(q))
                        && !self.model.doc.rules[i - offset]
                            .domains
                            .iter()
                            .any(|d| d.to_lowercase().contains(q))))
            {
                continue;
            }
            groups[usize::from(on)].push((name.to_lowercase(), i))
        }
        let mut rows = vec![];
        for (idx, group) in groups.iter_mut().enumerate().rev() {
            if group.is_empty() {
                continue;
            }
            rows.push(Row::Group(idx == 1, group.len()));
            if self.folded[idx] {
                continue;
            }
            if apps && self.newest {
                newest_first(group, &self.model.doc)
            } else {
                group.sort_unstable();
            }
            if self.reverse && !(apps && self.newest) {
                group.reverse()
            }
            rows.extend(group.iter().map(|(_, i)| Row::Entry(*i)))
        }
        rows
    }

    pub(super) fn move_selection(&mut self, delta: isize, q: &str) {
        if !matches!(self.tab, Tab::Apps | Tab::Rules) {
            return;
        }
        let entries: Vec<usize> = self
            .visible_rows(q)
            .into_iter()
            .filter_map(|r| match r {
                Row::Entry(i) => Some(i),
                Row::Group(_, _) => None,
            })
            .collect();
        if entries.is_empty() {
            return;
        }
        let current = if !self.inspector_open {
            None
        } else if self.tab == Tab::Apps {
            Some(self.current)
        } else {
            self.selected_rule
        };
        let next = match current.and_then(|cur| entries.iter().position(|&e| e == cur)) {
            Some(pos) => {
                let idx = (pos as isize + delta).clamp(0, (entries.len() - 1) as isize) as usize;
                entries[idx]
            }
            None => {
                if delta >= 0 {
                    entries[0]
                } else {
                    *entries.last().unwrap()
                }
            }
        };
        if self.tab == Tab::Apps {
            self.current = next;
            self.inspector_open = true;
        } else {
            self.selected_rule = Some(next);
            self.inspector_open = true;
        }
    }

    fn row(&self, row: Row, cx: &mut Context<Self>) -> gpui::AnyElement {
        let p = self.palette();
        let apps = self.tab == Tab::Apps;
        let compact_apps = apps && self.settings.show_filenames_only;
        let line = div()
            .flex()
            .items_center()
            .w_full()
            .h(px(if compact_apps { 30. } else { 44. }))
            .gap(px(if compact_apps { 8. } else { 10. }))
            .px(px(if compact_apps { 12. } else { 16. }))
            .border_b_1()
            .border_color(rgb(p.border_subtle))
            .text_size(px(if compact_apps { 12.5 } else { 13. }));
        let i = match row {
            Row::Group(on, count) => {
                let idx = usize::from(on);
                let label = match (apps, on) {
                    (true, true) => i18n::t("Разрешены", "Allowed"),
                    (true, false) => i18n::t("Без общего разрешения", "No global allow"),
                    (false, true) => i18n::t("Активные правила", "Active rules"),
                    (false, false) => i18n::t("Отключённые правила", "Disabled rules"),
                };
                return line
                    .id(("group", idx))
                    .cursor_pointer()
                    .bg(rgb(p.surface_alt))
                    .text_color(rgb(p.text_secondary))
                    .text_size(px(12.))
                    .hover(move |v| v.bg(rgb(p.hover)).text_color(rgb(p.text)))
                    .child(icon(
                        if self.folded[idx] {
                            I::ChevronRight
                        } else {
                            I::ChevronDown
                        },
                        p.text_muted,
                    ))
                    .child(div().font_weight(FontWeight::SEMIBOLD).child(label))
                    .child(count_pill(count.to_string(), p.text_muted, p.surface))
                    .child(div().flex_1())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.folded[idx] = !this.folded[idx];
                        cx.notify()
                    }))
                    .into_any_element();
            }
            Row::Entry(i) => i,
        };
        let doc = &self.model.doc;
        let on = doc.flags[i];
        let selected = if apps {
            self.selected_apps.contains(&i)
                || (self.inspector_open && self.selected_apps.is_empty() && self.current == i)
        } else {
            self.selected_rules.contains(&i)
                || (self.inspector_open
                    && self.selected_rules.is_empty()
                    && self.selected_rule == Some(i))
        };
        let zones = if apps {
            doc.app_zones.get(&doc.apps[i].to_lowercase())
        } else {
            None
        };
        let partial = !on && zones.is_some_and(|zs| zs.values().any(|a| *a == Action::Allow));
        let rail_color = if apps {
            let path = &doc.apps[i];
            let (_, active) = self.rule_counts(i);
            if self.missing.contains(path) {
                Some(p.red)
            } else if self.is_app_tampered(path) || self.timer_for(path).is_some() {
                Some(p.amber)
            } else if on {
                Some(p.green)
            } else if partial || active > 0 {
                Some(p.accent)
            } else {
                None
            }
        } else if on {
            let allow = doc.rules[i - doc.apps.len()].action == Action::Allow;
            Some(if allow { p.green } else { p.red })
        } else {
            None
        };
        let mut line = line
            .id(("item", i))
            .relative()
            .bg(rgb(if selected { p.selected } else { p.surface }))
            .hover(move |s| s.bg(rgb(if selected { p.selected_hover } else { p.hover })))
            .cursor_pointer()
            .when_some(
                self.settings
                    .show_status_stripes
                    .then_some(rail_color)
                    .flatten(),
                |d, c| {
                    d.child(
                        div()
                            .absolute()
                            .left_0()
                            .top_0()
                            .bottom_0()
                            .w(px(3.))
                            .bg(rgb(c)),
                    )
                },
            )
            .child(
                toggle_switch(("sw", i), on, p)
                    .when(partial, |el| el.justify_center().bg(rgb(p.accent)))
                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.toggle(i, !on);
                        cx.notify()
                    })),
            );
        if apps {
            let path = &doc.apps[i];
            let (total, active) = self.rule_counts(i);
            let count = div().w(px(46.)).flex_shrink_0().flex().justify_center();
            let count = if total == 0 {
                count
                    .font_family("Consolas")
                    .text_color(rgb(p.text_muted))
                    .child("—")
                    .into_any_element()
            } else {
                count
                    .id(("rules-count", i))
                    .cursor_pointer()
                    .child(count_pill(
                        format!("{active}/{total}"),
                        if active > 0 { p.accent } else { p.text_muted },
                        if active > 0 {
                            p.accent_soft
                        } else {
                            p.surface_alt
                        },
                    ))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.show_rules(i, window, cx)
                    }))
                    .into_any_element()
            };
            line = line
                .child(self.system.app_icon_sized(
                    path,
                    self.missing.contains(path),
                    self.settings.show_app_icons,
                    p.text_muted,
                    p.red,
                    if compact_apps { 15. } else { 18. },
                ))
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
                                .text_color(rgb(if self.missing.contains(path) {
                                    p.red
                                } else {
                                    p.text
                                }))
                                .child(basename(path).to_owned()),
                        )
                        .when(!self.settings.show_filenames_only, |d| {
                            d.child(
                                div()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(path.clone()),
                            )
                        }),
                )
                .when_some(self.timer_for(path), |row, timer| {
                    row.child(
                        div()
                            .flex()
                            .gap_1()
                            .items_center()
                            .text_color(rgb(p.accent))
                            .text_size(px(12.))
                            .child(icon(I::FileClock, p.accent))
                            .child(timer.label()),
                    )
                })
                .when(self.is_app_tampered(path), |row| {
                    row.child(status_badge(
                        i18n::t("Изменён", "Modified"),
                        p.amber,
                        p.amber_soft,
                        p.amber_border,
                    ))
                })
                .when(self.settings.columns.apps_rules, |row| row.child(count))
                .when(self.settings.columns.apps_access, |row| {
                    row.child(access_cell(on, active, zones, compact_apps, p))
                });
        } else {
            let r = &doc.rules[i - doc.apps.len()];
            let allow = r.action == Action::Allow;
            let endpoints = r
                .remote
                .iter()
                .map(|e| e.input())
                .collect::<Vec<_>>()
                .join("; ");
            let direction = match r.direction {
                Direction::Out => i18n::t("Исх.", "Out"),
                Direction::In => i18n::t("Вход.", "In"),
                Direction::Both => i18n::t("Оба", "Both"),
            };
            let endpoints = if r.local.is_empty() {
                endpoints
            } else {
                let local = r
                    .local
                    .iter()
                    .map(|e| e.input())
                    .collect::<Vec<_>>()
                    .join("; ");
                if i18n::is_en() {
                    format!("{endpoints} · local {local}")
                } else {
                    format!("{endpoints} · лок. {local}")
                }
            };
            let proto = match r.protocol {
                Some(1) => "ICMP",
                Some(2) => "IGMP",
                Some(6) => "TCP",
                Some(17) => "UDP",
                Some(58) => "ICMPv6",
                _ => i18n::t("Любой", "Any"),
            };
            let action_el = if !on {
                count_pill(
                    if allow {
                        i18n::t("Разрешить", "Allow")
                    } else {
                        i18n::t("Блокировать", "Block")
                    },
                    p.text_muted,
                    p.surface_alt,
                )
            } else if allow {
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
            };
            let domains_suffix = if r.domains.is_empty() {
                String::new()
            } else {
                let joined = r.domains.join(", ");
                if i18n::is_en() {
                    format!(" · domains: {joined}")
                } else {
                    format!(" · домены: {joined}")
                }
            };
            let iface_suffix = r
                .interface_luid
                .map(|luid| format!(" · {}", self.interface_label(luid)))
                .unwrap_or_default();
            line = line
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
                                .text_color(rgb(if on { p.text } else { p.text_muted }))
                                .child(r.name.clone()),
                        )
                        .when(self.settings.columns.rules_details, |col| {
                            col.child(
                                div()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(format!(
                                        "{} · {proto} · {direction} · {endpoints}{domains_suffix}{iface_suffix}",
                                        match r.apps.as_slice() {
                                            [] => i18n::t("Все приложения", "All apps").into(),
                                            [app] => basename(app).to_owned(),
                                            many => {
                                                if i18n::is_en() {
                                                    format!("{} apps", many.len())
                                                } else {
                                                    format!("{} прил.", many.len())
                                                }
                                            }
                                        }
                                    )),
                            )
                        }),
                )
                .when(self.settings.columns.rules_action, |row| {
                    row.child(
                        div()
                            .w(px(112.))
                            .flex()
                            .items_center()
                            .justify_end()
                            .flex_shrink_0()
                            .child(action_el),
                    )
                });
        }
        let owner = cx.weak_entity();
        line.on_mouse_down(
            gpui::MouseButton::Left,
            cx.listener(move |this, event: &gpui::MouseDownEvent, _, cx| {
                if apps {
                    if event.modifiers.shift {
                        let visible = this.visible_app_indices(cx);
                        let anchor = this.selection_anchor.unwrap_or(this.current);
                        this.select_app_range(anchor, i, &visible);
                        this.current = i;
                        this.drag_selecting = false;
                    } else if event.modifiers.control {
                        if this.selected_apps.is_empty() && this.inspector_open {
                            this.selected_apps.insert(this.current);
                        }
                        if !this.selected_apps.remove(&i) {
                            this.selected_apps.insert(i);
                        }
                        this.selection_anchor = Some(i);
                        this.current = i;
                        this.drag_selecting = false;
                    } else {
                        this.selected_apps.clear();
                        this.selected_apps.insert(i);
                        this.selection_anchor = Some(i);
                        this.current = i;
                        this.drag_selecting = true;
                    }
                } else if event.modifiers.shift {
                    let visible = this.visible_rule_indices(cx);
                    let anchor = this.selection_anchor.or(this.selected_rule).unwrap_or(i);
                    this.select_rule_range(anchor, i, &visible);
                    this.selected_rule = Some(i);
                    this.drag_selecting = false;
                } else if event.modifiers.control {
                    if this.selected_rules.is_empty()
                        && this.inspector_open
                        && let Some(cur) = this.selected_rule
                    {
                        this.selected_rules.insert(cur);
                    }
                    if !this.selected_rules.remove(&i) {
                        this.selected_rules.insert(i);
                    }
                    this.selection_anchor = Some(i);
                    this.selected_rule = Some(i);
                    this.drag_selecting = false;
                } else {
                    this.selected_rules.clear();
                    this.selected_rules.insert(i);
                    this.selection_anchor = Some(i);
                    this.selected_rule = Some(i);
                    this.drag_selecting = true;
                }
                cx.notify();
            }),
        )
        .on_mouse_move(
            cx.listener(move |this, event: &gpui::MouseMoveEvent, _, cx| {
                if !this.drag_selecting {
                    return;
                }
                if event.pressed_button == Some(gpui::MouseButton::Left) {
                    if apps {
                        if this.current != i {
                            let visible = this.visible_app_indices(cx);
                            let anchor = this.selection_anchor.unwrap_or(i);
                            this.select_app_range(anchor, i, &visible);
                            this.current = i;
                            cx.notify();
                        }
                    } else if this.selected_rule != Some(i) {
                        let visible = this.visible_rule_indices(cx);
                        let anchor = this.selection_anchor.unwrap_or(i);
                        this.select_rule_range(anchor, i, &visible);
                        this.selected_rule = Some(i);
                        cx.notify();
                    }
                } else {
                    this.drag_selecting = false;
                }
            }),
        )
        .on_mouse_down(
            gpui::MouseButton::Right,
            cx.listener(move |this, _, _, cx| {
                this.drag_selecting = false;
                if apps {
                    if !this.selected_apps.contains(&i) {
                        this.selected_apps.clear();
                        this.selected_apps.insert(i);
                        this.selection_anchor = Some(i);
                    }
                    this.inspector_open = true;
                    this.current = i
                } else {
                    if !this.selected_rules.contains(&i) {
                        this.selected_rules.clear();
                        this.selected_rules.insert(i);
                        this.selection_anchor = Some(i);
                    }
                    this.selected_rule = Some(i)
                }
                cx.notify()
            }),
        )
        .on_click(cx.listener(move |this, event: &gpui::ClickEvent, w, cx| {
            this.drag_selecting = false;
            if apps {
                if this.selected_apps.len() <= 1 {
                    this.inspector_open = true;
                    if let Some(p) = this.model.doc.apps.get(i).cloned() {
                        this.inspect_app_identity(&p, cx);
                    }
                }
                this.current = i;
                if event.click_count() == 2 {
                    this.check_app(i, w, cx)
                }
            } else {
                if this.selected_rules.len() <= 1 {
                    this.inspector_open = true;
                }
                this.selected_rule = Some(i);
                if event.click_count() == 2 {
                    this.edit(true, w, cx)
                }
            }
            cx.notify()
        }))
        .context_menu(move |menu, _, cx| menus::profile_menu(menu, &owner, i, apps, cx))
        .into_any_element()
    }

    pub(super) fn show_rules(&mut self, i: usize, w: &mut Window, cx: &mut Context<Self>) {
        let path = self.model.doc.apps[i].clone();
        self.current = i;
        self.selected_rule = None;
        self.rule_filter = RuleFilter::All;
        self.rule_section = if self.model.doc.rules.iter().any(|r| {
            RuleSection::of(r) == RuleSection::User
                && r.apps.iter().any(|a| rivet_policy::same_app(a, &path))
        }) {
            RuleSection::User
        } else {
            RuleSection::System
        };
        self.switch(Tab::Rules);
        self.query.update(cx, |s, cx| s.set_value(path, w, cx));
        cx.notify()
    }

    fn inspector_panel(&self, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        let p = self.palette();
        let panel = div()
            .id("inspector-scroll")
            .when(self.tab == Tab::Rules, |v| {
                v.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .flex_shrink_0()
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(rgb(p.text_muted))
                                .child(i18n::t("Правило", "Rule")),
                        )
                        .child(
                            btn_ghost("close-inspector", "×", None, p)
                                .text_size(px(19.))
                                .size(px(25.))
                                .px_0()
                                .on_click(cx.listener(|d, _, _, cx| {
                                    d.inspector_open = false;
                                    cx.notify()
                                })),
                        ),
                )
            })
            .overflow_y_scroll()
            .w(px(276.))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .bg(rgb(p.surface))
            .border_l_1()
            .border_color(rgb(p.border));

        if self.tab == Tab::Apps {
            let i = self.current;
            let path = self.model.doc.apps.get(i)?;
            let on = *self.model.doc.flags.get(i)?;
            let (total, active) = self.rule_counts(i);
            let copy_path = path.clone();
            let reveal = path.clone();
            let timed = path.clone();
            let owner = cx.weak_entity();
            let hash_path = path.clone();
            let exists = std::path::Path::new(path).is_file();
            let missing = self.missing.contains(path);
            let id_key = path.to_lowercase();
            let id_cached = self.app_identities.get(&id_key).cloned();
            let id_loading = self.app_identity_pending.contains(&id_key);
            let tampered = self.is_app_tampered(path);
            let actual_sha = id_cached
                .as_ref()
                .and_then(|(fid, _, _)| fid.sha256.clone());
            let has_trusted_hash = self.model.doc.app_hashes.contains_key(&id_key);
            let app_allowed = on
                || self
                    .model
                    .doc
                    .app_zones
                    .get(&id_key)
                    .is_some_and(|zs| zs.values().any(|a| *a == Action::Allow));
            let live_conns = self
                .system
                .snapshot
                .as_ref()
                .and_then(|s| s.connections.as_ref().ok())
                .map(|rows| {
                    rows.iter()
                        .filter(|c| {
                            c.path
                                .as_deref()
                                .is_some_and(|p| rivet_policy::same_app(p, path))
                        })
                        .count()
                })
                .unwrap_or(0);
            let session_blocks: u64 = self
                .log_entries
                .iter()
                .filter(|e| {
                    e.app
                        .as_deref()
                        .is_some_and(|p| rivet_policy::same_app(p, path))
                })
                .map(|e| e.count)
                .sum();
            let app_base_for_conns = basename(path).to_owned();
            let app_base_for_logs = basename(path).to_owned();

            let mut meta_card = div()
                .flex_shrink_0()
                .p_2p5()
                .min_w_0()
                .overflow_hidden()
                .rounded_lg()
                .bg(rgb(p.surface_alt))
                .border_1()
                .border_color(rgb(p.border_subtle))
                .flex()
                .flex_col()
                .gap_1p5();
            if let Some((ref fid, ref signer, ref parent)) = id_cached {
                let sig_row = if let Some(name) = signer {
                    status_badge(name.clone(), p.green, p.green_soft, p.green_border)
                } else if fid.signed {
                    status_badge(
                        i18n::t("Подписано", "Signed"),
                        p.green,
                        p.green_soft,
                        p.green_border,
                    )
                } else {
                    count_pill(i18n::t("Без подписи", "Unsigned"), p.text_muted, p.surface)
                };
                let size_str = if fid.size_bytes >= 1024 * 1024 {
                    if i18n::is_en() {
                        format!("{:.1} MB", fid.size_bytes as f64 / (1024.0 * 1024.0))
                    } else {
                        format!("{:.1} МБ", fid.size_bytes as f64 / (1024.0 * 1024.0))
                    }
                } else if fid.size_bytes >= 1024 {
                    if i18n::is_en() {
                        format!("{} KB", fid.size_bytes / 1024)
                    } else {
                        format!("{} КБ", fid.size_bytes / 1024)
                    }
                } else if fid.exists {
                    if i18n::is_en() {
                        format!("{} B", fid.size_bytes)
                    } else {
                        format!("{} Б", fid.size_bytes)
                    }
                } else {
                    "—".into()
                };
                meta_card = meta_card
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_1p5()
                            .min_w_0()
                            .child(div().min_w_0().overflow_hidden().child(sig_row))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family("Consolas")
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(size_str),
                            ),
                    )
                    .when_some(fid.sha256.clone(), |c, hex| {
                        let short = format!("SHA-256: {}…", &hex[..hex.len().min(10)]);
                        let trust_hex = hex.clone();
                        let trust_key = id_key.clone();
                        let show_trust_btn = self.settings.watch_binary_hashes
                            && !tampered
                            && !has_trusted_hash
                            && app_allowed;
                        c.child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_1p5()
                                .w_full()
                                .min_w_0()
                                .overflow_hidden()
                                .child(
                                    div()
                                        .id("insp-sha-copy")
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .cursor_pointer()
                                        .font_family("Consolas")
                                        .text_size(px(11.))
                                        .text_color(rgb(p.text_secondary))
                                        .hover(move |s| s.text_color(rgb(p.accent)))
                                        .child(short)
                                        .on_click(cx.listener(move |d, _, _, cx| {
                                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                                hex.clone(),
                                            ));
                                            d.notice =
                                                i18n::t("SHA-256 скопирован", "SHA-256 copied")
                                                    .into();
                                            cx.notify();
                                        })),
                                )
                                .when(show_trust_btn, |row| {
                                    row.child(
                                        btn_ghost(
                                            "insp-trust-sha",
                                            i18n::t("Запомнить", "Trust"),
                                            Some(I::Shield),
                                            p,
                                        )
                                        .flex_shrink_0()
                                        .h(px(22.))
                                        .px_1p5()
                                        .text_size(px(11.))
                                        .on_click(
                                            cx.listener(move |d, _, _, cx| {
                                                d.model
                                                    .doc
                                                    .app_hashes
                                                    .insert(trust_key.clone(), trust_hex.clone());
                                                d.notice = i18n::t(
                                                    "Хэш SHA-256 сохранён как доверенный",
                                                    "SHA-256 saved as trusted",
                                                )
                                                .into();
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                }),
                        )
                    })
                    .when_some(parent.clone(), |c, par| {
                        let copy_parent = par
                            .parent_path
                            .clone()
                            .unwrap_or_else(|| par.parent_name.clone());
                        let label = if par.parent_path.is_some() {
                            if i18n::is_en() {
                                format!("Parent: {} (PID {})", par.parent_name, par.parent_pid)
                            } else {
                                format!("Родитель: {} (PID {})", par.parent_name, par.parent_pid)
                            }
                        } else if i18n::is_en() {
                            format!("Parent: {}", par.parent_name)
                        } else {
                            format!("Родитель: {}", par.parent_name)
                        };
                        c.child(
                            div()
                                .id("insp-parent-copy")
                                .cursor_pointer()
                                .truncate()
                                .text_size(px(11.))
                                .text_color(rgb(p.text_secondary))
                                .hover(move |s| s.text_color(rgb(p.accent)))
                                .child(label)
                                .on_click(cx.listener(move |d, _, _, cx| {
                                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(
                                        copy_parent.clone(),
                                    ));
                                    d.notice = i18n::t(
                                        "Данные родительского процесса скопированы",
                                        "Parent process info copied",
                                    )
                                    .into();
                                    cx.notify();
                                })),
                        )
                    });
            } else if id_loading {
                meta_card = meta_card.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(rgb(p.text_muted))
                        .child(i18n::t(
                            "Проверка подписи и SHA-256…",
                            "Checking signature & SHA-256…",
                        )),
                );
            }
            meta_card = meta_card.child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .pt_1()
                    .border_t_1()
                    .border_color(rgb(p.border_subtle))
                    .child(
                        div()
                            .id("insp-jump-conns")
                            .cursor_pointer()
                            .child(count_pill(
                                if i18n::is_en() {
                                    format!("Conn: {live_conns}")
                                } else {
                                    format!("Соед.: {live_conns}")
                                },
                                if live_conns > 0 {
                                    p.accent
                                } else {
                                    p.text_muted
                                },
                                if live_conns > 0 {
                                    p.accent_soft
                                } else {
                                    p.surface
                                },
                            ))
                            .on_click(cx.listener(move |d, _, w, cx| {
                                d.switch(Tab::Connections);
                                d.refresh_connections(cx);
                                d.query.update(cx, |s, cx| {
                                    s.set_value(app_base_for_conns.clone(), w, cx)
                                });
                                cx.notify();
                            })),
                    )
                    .child(
                        div()
                            .id("insp-jump-logs")
                            .cursor_pointer()
                            .child(count_pill(
                                if i18n::is_en() {
                                    format!("Blocked: {session_blocks}")
                                } else {
                                    format!("Блок.: {session_blocks}")
                                },
                                if session_blocks > 0 {
                                    p.red
                                } else {
                                    p.text_muted
                                },
                                if session_blocks > 0 {
                                    p.red_soft
                                } else {
                                    p.surface
                                },
                            ))
                            .on_click(cx.listener(move |d, _, w, cx| {
                                d.switch(Tab::Log);
                                d.query.update(cx, |s, cx| {
                                    s.set_value(format!("app:{app_base_for_logs}"), w, cx)
                                });
                                cx.notify();
                            })),
                    ),
            );

            return Some(
                panel
                    .gap_2()
                    .p_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(
                                div()
                                    .size(px(36.))
                                    .rounded_lg()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .bg(rgb(p.surface_alt))
                                    .border_1()
                                    .border_color(rgb(p.border))
                                    .child(self.system.app_icon(
                                        path,
                                        missing,
                                        self.settings.show_app_icons,
                                        p.accent,
                                        p.red,
                                    )),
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
                                            .text_size(px(14.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(p.text))
                                            .child(basename(path).to_owned()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(rgb(if exists {
                                                p.text_muted
                                            } else {
                                                p.amber
                                            }))
                                            .child(if exists {
                                                i18n::t("Файл на диске", "File on disk")
                                            } else if missing {
                                                i18n::t("Файл не найден", "File not found")
                                            } else {
                                                i18n::t("Файл недоступен", "File unavailable")
                                            }),
                                    ),
                            )
                            .child(
                                btn_ghost("close-app-inspector", "×", None, p)
                                    .text_size(px(19.))
                                    .size(px(26.))
                                    .px_0()
                                    .on_click(cx.listener(|d, _, _, cx| {
                                        d.inspector_open = false;
                                        cx.notify()
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .id("insp-path")
                            .p_2p5()
                            .rounded_lg()
                            .bg(rgb(p.surface_alt))
                            .border_1()
                            .border_color(rgb(p.border_subtle))
                            .font_family("Consolas")
                            .text_size(px(11.))
                            .text_color(rgb(p.text_secondary))
                            .child(path.clone())
                            .child(
                                div()
                                    .flex()
                                    .justify_end()
                                    .gap_1()
                                    .child(
                                        btn_ghost(
                                            "copy-path",
                                            i18n::t("Копировать", "Copy"),
                                            Some(I::Copy),
                                            p,
                                        )
                                        .h(px(24.))
                                        .px_1()
                                        .on_click(
                                            cx.listener(move |d, _, _, cx| {
                                                cx.write_to_clipboard(
                                                    gpui::ClipboardItem::new_string(
                                                        copy_path.clone(),
                                                    ),
                                                );
                                                d.notice =
                                                    i18n::t("Путь скопирован", "Path copied")
                                                        .into();
                                                cx.notify()
                                            }),
                                        ),
                                    )
                                    .when(exists, |v| {
                                        v.child(
                                            btn_ghost(
                                                "open-dir",
                                                i18n::t("В папке", "Open folder"),
                                                Some(I::FolderOpen),
                                                p,
                                            )
                                            .h(px(24.))
                                            .px_1()
                                            .on_click(
                                                move |_, _, cx| {
                                                    cx.reveal_path(std::path::Path::new(&reveal))
                                                },
                                            ),
                                        )
                                    }),
                            ),
                    )
                    .child(meta_card)
                    .when_some(
                        tampered.then_some(actual_sha.clone()).flatten(),
                        |panel, new_sha| {
                            let trust_key = id_key.clone();
                            panel.child(
                                div()
                                    .flex_shrink_0()
                                    .p_2p5()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .rounded_lg()
                                    .bg(rgb(p.amber_soft))
                                    .border_1()
                                    .border_color(rgb(p.amber_border))
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(p.amber))
                                            .child(i18n::t(
                                                "Файл изменён! Хэш SHA-256 не совпадает с доверенным.",
                                                "File modified! SHA-256 does not match the trusted hash.",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap_1p5()
                                            .child(
                                                btn_soft(
                                                    "insp-trust-new-hash",
                                                    i18n::t("Принять новый хэш", "Trust new hash"),
                                                    Some(I::Check),
                                                    p,
                                                )
                                                .flex_1()
                                                .h(px(26.))
                                                .px_2()
                                                .text_size(px(11.5))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.model.doc.app_hashes.insert(
                                                        trust_key.clone(),
                                                        new_sha.clone(),
                                                    );
                                                    this.notice = i18n::t(
                                                        "Новый хэш SHA-256 сохранён как доверенный",
                                                        "New SHA-256 saved as trusted",
                                                    )
                                                    .into();
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                btn_danger(
                                                    "insp-tamper-block",
                                                    i18n::t("Заблокировать", "Block"),
                                                    Some(I::Ban),
                                                    p,
                                                )
                                                .h(px(26.))
                                                .px_2()
                                                .text_size(px(11.5))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.model.block_app_all(i);
                                                    this.current = i;
                                                    this.notice = i18n::t(
                                                        "Приложение заблокировано из-за изменения файла",
                                                        "App blocked due to file modification",
                                                    )
                                                    .into();
                                                    cx.notify();
                                                })),
                                            ),
                                    ),
                            )
                        },
                    )
                    .child({
                        let app_zones = self.model.doc.app_zones.get(&id_key);
                        let is_all_blocked =
                            app_zones.is_some_and(|zs| all_zones_match(zs, Action::Block));
                        let is_all_allowed = (on
                            && !is_all_blocked
                            && app_zones
                                .is_none_or(|zs| !zs.values().any(|a| *a == Action::Block)))
                            || app_zones.is_some_and(|zs| all_zones_match(zs, Action::Allow));
                        let is_default = !on && app_zones.is_none();
                        let mut mode_seg = div()
                            .flex()
                            .items_center()
                            .w_full()
                            .gap_1()
                            .p(px(2.))
                            .rounded_lg()
                            .bg(rgb(p.segment_bg));
                        for (idx, (label, active, fg, bg, brd)) in [
                            (
                                i18n::t("Разрешить", "Allow"),
                                is_all_allowed,
                                p.green,
                                p.green_soft,
                                p.green_border,
                            ),
                            (
                                i18n::t("Авто", "Auto"),
                                is_default,
                                p.text,
                                p.surface,
                                p.border_strong,
                            ),
                            (
                                i18n::t("Запретить", "Block"),
                                is_all_blocked,
                                p.red,
                                p.red_soft,
                                p.red_border,
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            mode_seg = mode_seg.child(
                                div()
                                    .id(("insp-mode", idx))
                                    .flex_1()
                                    .min_w_0()
                                    .h(px(26.))
                                    .px_1()
                                    .rounded_md()
                                    .border_1()
                                    .border_color(rgb(if active { brd } else { p.segment_bg }))
                                    .bg(rgb(if active { bg } else { p.segment_bg }))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(11.5))
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(rgb(if active { fg } else { p.text_muted }))
                                    .cursor_pointer()
                                    .hover(move |el| {
                                        if active {
                                            el
                                        } else {
                                            el.bg(rgb(p.surface))
                                                .border_color(rgb(brd))
                                                .text_color(rgb(fg))
                                        }
                                    })
                                    .child(label)
                                    .on_click({
                                        let allow_key = id_key.clone();
                                        cx.listener(move |this, _, _, cx| {
                                            match idx {
                                                0 => {
                                                    this.toggle(i, true);
                                                    if this.settings.watch_binary_hashes
                                                        && let Some((fid, _, _)) =
                                                            this.app_identities.get(&allow_key)
                                                        && let Some(sha) = fid.sha256.clone()
                                                    {
                                                        this.model
                                                            .doc
                                                            .app_hashes
                                                            .entry(allow_key.clone())
                                                            .or_insert(sha);
                                                    }
                                                }
                                                1 => this.toggle(i, false),
                                                _ => {
                                                    this.model.block_app_all(i);
                                                    this.current = i;
                                                    this.notice = i18n::t(
                                                        "Доступ приложения заблокирован",
                                                        "App access blocked",
                                                    )
                                                    .into();
                                                }
                                            }
                                            cx.notify()
                                        })
                                    }),
                            );
                        }
                        div()
                            .p_2()
                            .rounded_lg()
                            .bg(rgb(p.surface_alt))
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(i18n::t("Общий доступ", "General access")),
                            )
                            .child(mode_seg)
                    })
                    .child({
                        use rivet_policy::zone::NetworkZone;
                        let mut zone_btns = div().flex().flex_col().gap_1();
                        for (zi, (label, zone)) in [
                            (i18n::t("Интернет", "Internet"), NetworkZone::Wan),
                            ("LAN", NetworkZone::Lan),
                            ("Link-Local", NetworkZone::LinkLocal),
                            ("Localhost", NetworkZone::Loopback),
                            ("VPN", NetworkZone::Cgnat),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            let state = self
                                .model
                                .doc
                                .app_zones
                                .get(&id_key)
                                .and_then(|zs| zs.get(&zone))
                                .copied();
                            let mut row = div().flex().items_center().gap_1().child(
                                div()
                                    .flex_1()
                                    .text_size(px(12.))
                                    .text_color(rgb(p.text))
                                    .child(label),
                            );
                            for (choice, (value, caption, fg, bg, border)) in [
                                (
                                    None,
                                    i18n::t("Авто", "Auto"),
                                    p.text_secondary,
                                    p.surface,
                                    p.border_strong,
                                ),
                                (
                                    Some(Action::Allow),
                                    i18n::t("Да", "Yes"),
                                    p.green,
                                    p.green_soft,
                                    p.green_border,
                                ),
                                (
                                    Some(Action::Block),
                                    i18n::t("Нет", "No"),
                                    p.red,
                                    p.red_soft,
                                    p.red_border,
                                ),
                            ]
                            .into_iter()
                            .enumerate()
                            {
                                let app = path.clone();
                                let active = value == state;
                                row = row.child(
                                    div()
                                        .id(("zone-state", zi * 3 + choice))
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .w(px(if choice == 0 { 46. } else { 36. }))
                                        .h(px(23.))
                                        .rounded_md()
                                        .border_1()
                                        .border_color(rgb(if active {
                                            border
                                        } else {
                                            p.surface_alt
                                        }))
                                        .bg(rgb(if active { bg } else { p.surface_alt }))
                                        .text_size(px(11.5))
                                        .font_weight(if active {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(rgb(if active { fg } else { p.text_muted }))
                                        .cursor_pointer()
                                        .hover(move |el| {
                                            el.border_color(rgb(border)).text_color(rgb(fg))
                                        })
                                        .child(caption)
                                        .on_click(cx.listener(move |d, _, _, cx| {
                                            if active {
                                                return;
                                            }
                                            if let Some(action) = value {
                                                if let Err(e) =
                                                    d.model.set_app_zone(&app, zone, action)
                                                {
                                                    d.notice = e;
                                                    cx.notify();
                                                    return;
                                                }
                                            } else {
                                                d.model.clear_app_zone(&app, zone);
                                            }
                                            d.notice = label.to_string();
                                            cx.notify()
                                        })),
                                );
                            }
                            zone_btns = zone_btns.child(row);
                        }
                        div()
                            .p_2()
                            .rounded_lg()
                            .bg(rgb(p.surface_alt))
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(i18n::t("Доступ по зонам", "Per-zone access")),
                            )
                            .child(zone_btns)
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(i18n::t(
                                        "Авто — использовать общие настройки",
                                        "Auto — use general settings",
                                    )),
                            )
                    })
                    .child(
                        Button::new("temporary")
                            .small()
                            .label(
                                self.timer_for(path)
                                    .map(|g| {
                                        if i18n::is_en() {
                                            format!("Access · {} ▾", g.label())
                                        } else {
                                            format!("Доступ · {} ▾", g.label())
                                        }
                                    })
                                    .unwrap_or_else(|| {
                                        i18n::t("Временный доступ ▾", "Temporary access ▾").into()
                                    }),
                            )
                            .dropdown_menu(move |mut menu, _, cx| {
                                if owner
                                    .upgrade()
                                    .is_some_and(|v| v.read(cx).timer_for(&timed).is_some())
                                {
                                    let file = timed.clone();
                                    return menu.item(menus::command(
                                        &owner,
                                        i18n::t("Отменить таймер", "Cancel timer"),
                                        I::Ban,
                                        move |d, _, cx| d.change_timer(&file, None, cx),
                                    ));
                                }
                                for (label, min) in [
                                    (i18n::t("На 5 минут", "For 5 minutes"), 5),
                                    (i18n::t("На 15 минут", "For 15 minutes"), 15),
                                    (i18n::t("На 30 минут", "For 30 minutes"), 30),
                                    (i18n::t("До выхода процессов", "Until process exits"), 0),
                                ] {
                                    let file = timed.clone();
                                    menu = menu.item(menus::command(
                                        &owner,
                                        label,
                                        I::FileClock,
                                        move |d, _, cx| d.change_timer(&file, Some(min), cx),
                                    ))
                                }
                                menu
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                btn_primary(
                                    "insp-new-rule",
                                    i18n::t("Создать правило", "Create rule"),
                                    Some(I::Plus),
                                    p,
                                )
                                .w_full()
                                .on_click(cx.listener(
                                    move |this, _, w, cx| {
                                        this.current = i;
                                        this.edit(false, w, cx)
                                    },
                                )),
                            )
                            .when(total > 0, |v| {
                                v.child(
                                    btn_soft(
                                        "insp-rules",
                                        if i18n::is_en() {
                                            format!("Rules ({active}/{total})")
                                        } else {
                                            format!("Правила ({active}/{total})")
                                        },
                                        Some(I::ListChecks),
                                        p,
                                    )
                                    .w_full()
                                    .on_click(
                                        cx.listener(move |this, _, w, cx| {
                                            this.show_rules(i, w, cx)
                                        }),
                                    ),
                                )
                            })
                            .child(
                                btn_soft(
                                    "insp-check",
                                    i18n::t("Проверить соединение", "Test connection"),
                                    Some(I::Network),
                                    p,
                                )
                                .w_full()
                                .on_click(
                                    cx.listener(move |this, _, w, cx| this.check_app(i, w, cx)),
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .pt_2()
                            .border_t_1()
                            .border_color(rgb(p.border_subtle))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(p.text_muted))
                                    .child(i18n::t("Быстрые пресеты", "Quick presets")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_1p5()
                                    .child(
                                        btn_soft("pre-https", "HTTPS", None, p).flex_1().on_click(
                                            cx.listener(move |this, _, _, cx| {
                                                this.apply_app_preset(
                                                    i,
                                                    rivet_policy::AppPreset::HttpsOnly,
                                                );
                                                cx.notify()
                                            }),
                                        ),
                                    )
                                    .child(btn_soft("pre-lan", "LAN", None, p).flex_1().on_click(
                                        cx.listener(move |this, _, _, cx| {
                                            this.apply_app_preset(
                                                i,
                                                rivet_policy::AppPreset::LanOnly,
                                            );
                                            cx.notify()
                                        }),
                                    ))
                                    .child(
                                        btn_soft("pre-block", i18n::t("Блок", "Block"), None, p)
                                            .flex_1()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.apply_app_preset(
                                                    i,
                                                    rivet_policy::AppPreset::BlockAll,
                                                );
                                                cx.notify()
                                            })),
                                    ),
                            ),
                    )
                    .child(div().flex_1())
                    .child(
                        div()
                            .flex()
                            .gap_1p5()
                            .when(exists, |v| {
                                v.child(
                                    btn_ghost(
                                        "insp-sig",
                                        i18n::t("Подпись", "Signature"),
                                        Some(I::Shield),
                                        p,
                                    )
                                    .flex_1()
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            let info = rivet_windows::identity::inspect_file(
                                                std::path::Path::new(&hash_path),
                                            );
                                            let sig = if info.signed {
                                                i18n::t("Подпись валидна", "Valid signature")
                                            } else {
                                                i18n::t("Без подписи", "Unsigned")
                                            };
                                            if let Some(hex) = info.sha256 {
                                                cx.write_to_clipboard(
                                                    gpui::ClipboardItem::new_string(hex),
                                                );
                                                this.notice = if i18n::is_en() {
                                                    format!("{sig} · SHA-256 copied")
                                                } else {
                                                    format!("{sig} · SHA-256 скопирован")
                                                };
                                            } else {
                                                this.notice = sig.into();
                                            }
                                            cx.notify()
                                        },
                                    )),
                                )
                            })
                            .child(
                                btn_danger(
                                    "insp-remove",
                                    i18n::t("Удалить", "Delete"),
                                    Some(I::Trash),
                                    p,
                                )
                                .flex_1()
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        match this.model.remove_app(i) {
                                            Ok(r) => {
                                                this.current = this.current.min(
                                                    this.model.doc.apps.len().saturating_sub(1),
                                                );
                                                this.notice = if i18n::is_en() {
                                                    format!("Deleted: {}", basename(&r))
                                                } else {
                                                    format!("Удалено: {}", basename(&r))
                                                };
                                            }
                                            Err(e) => this.notice = e,
                                        }
                                        cx.notify()
                                    },
                                )),
                            ),
                    )
                    .into_any_element(),
            );
        }

        let i = self.selected_rule?;
        let id = i.checked_sub(self.model.doc.apps.len())?;
        let r = self.model.doc.rules.get(id)?;
        let on = *self.model.doc.flags.get(i)?;
        let allow = r.action == Action::Allow;
        let target = r
            .remote
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        let scope = if r.apps.is_empty() {
            i18n::t("Все приложения", "All apps").into()
        } else {
            r.apps
                .iter()
                .map(|a| basename(a))
                .collect::<Vec<_>>()
                .join(", ")
        };

        Some(
            panel
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(p.text))
                                .child(r.name.clone()),
                        )
                        .child(if allow {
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
                        }),
                )
                .child(
                    div()
                        .p_2p5()
                        .rounded_lg()
                        .bg(rgb(p.surface_alt))
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(rgb(p.text_muted))
                                .child(if i18n::is_en() {
                                    format!("Scope: {scope}")
                                } else {
                                    format!("Область: {scope}")
                                }),
                        )
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_size(px(12.))
                                .text_color(rgb(p.text))
                                .child(target),
                        )
                        .when(!r.domains.is_empty(), |v| {
                            let joined = r.domains.join(", ");
                            v.child(
                                div()
                                    .font_family("Consolas")
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.accent))
                                    .child(if i18n::is_en() {
                                        format!("domains: {joined}")
                                    } else {
                                        format!("домены: {joined}")
                                    }),
                            )
                        })
                        .when_some(r.interface_luid, |v, luid| {
                            v.child(div().text_size(px(11.5)).text_color(rgb(p.accent)).child(
                                if i18n::is_en() {
                                    format!("Interface: {}", self.interface_label(luid))
                                } else {
                                    format!("Интерфейс: {}", self.interface_label(luid))
                                },
                            ))
                        })
                        .when(!r.comment.is_empty(), |v| {
                            v.child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(p.text_secondary))
                                    .child(r.comment.clone()),
                            )
                        }),
                )
                .when_some(
                    {
                        let now_secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .ok();
                        let rule_idx = i.saturating_sub(self.model.doc.apps.len());
                        let diags: Vec<_> = rivet_core::analyze_document(&self.model.doc, now_secs)
                            .into_iter()
                            .filter(|d| d.rule_index == Some(rule_idx))
                            .collect();
                        (!diags.is_empty()).then_some(diags)
                    },
                    |v, diags| {
                        let mut box_el = div()
                            .p_2p5()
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
                            box_el = box_el.child(format!("• {}", d.message));
                        }
                        v.child(box_el)
                    },
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .p_2p5()
                        .rounded_lg()
                        .bg(rgb(p.surface_alt))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(p.text))
                                .child(i18n::t("Правило активно", "Rule enabled")),
                        )
                        .child(toggle_switch("insp-rule-sw", on, p).on_click(cx.listener(
                            move |this, _, _, cx| {
                                this.toggle(i, !on);
                                cx.notify()
                            },
                        ))),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            btn_primary(
                                "insp-edit-rule",
                                i18n::t("Изменить правило", "Edit rule"),
                                Some(I::SlidersHorizontal),
                                p,
                            )
                            .w_full()
                            .on_click(cx.listener(
                                move |this, _, w, cx| {
                                    this.selected_rule = Some(i);
                                    this.edit(true, w, cx)
                                },
                            )),
                        )
                        .child(
                            btn_soft(
                                "insp-dup-rule",
                                i18n::t("Дублировать", "Duplicate"),
                                Some(I::Copy),
                                p,
                            )
                            .w_full()
                            .on_click(cx.listener(move |this, _, w, cx| this.duplicate(i, w, cx))),
                        ),
                )
                .child(div().flex_1())
                .when(!(r.is_system && r.blocklist.is_none()), |v| {
                    v.child(
                        btn_danger(
                            "insp-del-rule",
                            i18n::t("Удалить правило", "Delete rule"),
                            Some(I::Trash),
                            p,
                        )
                        .w_full()
                        .on_click(cx.listener(move |this, _, w, cx| this.confirm_delete(i, w, cx))),
                    )
                })
                .into_any_element(),
        )
    }

    fn reset_rule_selection(&mut self) {
        self.selected_rule = None;
        self.selected_rules.clear();
        self.selection_anchor = None;
        self.drag_selecting = false;
        self.inspector_open = false;
        self.folded = [false; 2];
        self.scroll.rules = Default::default();
    }

    fn rule_tabs(&self, cx: &mut Context<Self>) -> gpui::Div {
        let p = self.palette();
        let mut tabs = div()
            .flex()
            .items_center()
            .gap_4()
            .px_5()
            .h(px(42.))
            .flex_shrink_0()
            .bg(rgb(p.surface))
            .border_b_1()
            .border_color(rgb(p.border));
        for (idx, (section, label)) in [
            (RuleSection::User, i18n::t("Пользовательские", "User")),
            (RuleSection::System, i18n::t("Системные", "System")),
            (RuleSection::Blocklists, i18n::t("Блоклисты", "Blocklists")),
        ]
        .into_iter()
        .enumerate()
        {
            let active = self.rule_section == section;
            let count = if section == RuleSection::Blocklists {
                rivet_policy::BlocklistCategory::ALL.len() + self.settings.custom_blocklists.len()
            } else {
                self.model
                    .doc
                    .rules
                    .iter()
                    .filter(|r| RuleSection::of(r) == section)
                    .count()
            };
            let fg = if active { p.accent } else { p.text_secondary };
            tabs = tabs.child(
                div()
                    .id(("rule-section", idx))
                    .h_full()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .px_1()
                    .cursor_pointer()
                    .border_b_2()
                    .border_color(rgb(if active { p.accent } else { p.surface }))
                    .text_size(px(13.))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    })
                    .text_color(rgb(fg))
                    .hover(move |v| v.text_color(rgb(p.accent)))
                    .child(label)
                    .child(count_pill(
                        count.to_string(),
                        fg,
                        if active { p.accent_soft } else { p.surface_alt },
                    ))
                    .on_click(cx.listener(move |d, _, w, cx| {
                        if d.rule_section != section {
                            d.rule_section = section;
                            d.rule_filter = RuleFilter::All;
                            d.reset_rule_selection();
                            d.clear_search(w, cx);
                            cx.notify();
                        }
                    })),
            );
        }
        tabs
    }

    fn blocklists(&self, q: &str, cx: &mut Context<Self>) -> impl IntoElement {
        use rivet_policy::{BlocklistCategory as Category, BlocklistMode as Mode};
        let p = self.palette();
        let mut pane = div()
            .id("blocklists")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .bg(rgb(p.surface))
            .px_5()
            .py_3()
            .text_size(px(13.))
            .text_color(rgb(p.text));
        pane=pane.child(div().text_size(px(12.)).text_color(rgb(p.text_secondary)).pb_2()
            .child(i18n::t(
                "Списки блокируют исходящий TCP для всех приложений. Диапазоны пересекаются, поэтому другой включённый список может по-прежнему блокировать адрес.",
                "Blocklists block outbound TCP for all apps. Ranges overlap, so another enabled list may still block an address.",
            )));
        let mut any = false;
        for (idx, cat) in Category::ALL.into_iter().enumerate() {
            let title = match cat {
                Category::Spyware => i18n::t(
                    "Телеметрия и отчёты об ошибках",
                    "Telemetry & error reporting",
                ),
                Category::WindowsUpdate => i18n::t("Обновления Windows", "Windows Update"),
                Category::Extra => i18n::t("Реклама и отслеживание", "Ads & tracking"),
            };
            let cidrs = rivet_policy::blocklist_rules(cat, Action::Block)
                .into_iter()
                .flat_map(|r| r.remote)
                .map(|e| e.input())
                .collect::<Vec<_>>()
                .join("   ");
            if !q.is_empty() && !title.to_lowercase().contains(q) && !cidrs.contains(q) {
                continue;
            }
            any = true;
            let mode = self.model.blocklist_mode(cat);
            let mut choices = div()
                .flex()
                .items_center()
                .flex_shrink_0()
                .rounded_lg()
                .gap_0p5()
                .p(px(3.))
                .bg(rgb(p.segment_bg));
            for (id, next, label) in [
                ("list-off", Mode::Disabled, i18n::t("Выкл.", "Off")),
                ("list-block", Mode::Block, i18n::t("Блокировать", "Block")),
            ] {
                let selected = mode == next;
                let colors = if next == Mode::Block {
                    Palette {
                        text: p.red,
                        surface: p.red_soft,
                        border: p.red_border,
                        ..p
                    }
                } else {
                    p
                };
                choices = choices.child(seg_item((id, idx), label, selected, colors).on_click(
                    cx.listener(move |d, _, _, cx| {
                        if !selected {
                            d.model.apply_blocklist(cat, next);
                            d.reset_rule_selection();
                            cx.notify();
                        }
                    }),
                ));
            }
            pane=pane.child(div().border_t_1().border_color(rgb(p.border_subtle)).py_4().flex().flex_col().gap_2()
                .child(div().flex().items_center().justify_between().gap_3().child(div().flex().items_center().gap_2()
                    .font_weight(FontWeight::SEMIBOLD).child(dot(match mode{Mode::Block=>p.red,Mode::Disabled=>p.text_muted,_=>p.amber})).child(title)).child(choices))
                .when(matches!(mode,Mode::Allow|Mode::Mixed),|row|row.child(div().text_color(rgb(p.amber)).text_size(px(12.))
                    .child(if mode==Mode::Allow{
                        i18n::t(
                            "В старом профиле эти адреса разрешены. Выберите «Выкл.», чтобы убрать разрешение.",
                            "These addresses are allowed in an older profile. Select \"Off\" to remove the allow rule.",
                        )
                    }else{
                        i18n::t(
                            "Применена часть списка или разные действия. Выберите режим для всего списка.",
                            "Only part of the list is applied or actions differ. Choose a mode for the entire list.",
                        )
                    })))
                .child(div().font_family("Consolas").text_size(px(12.)).text_color(rgb(p.text_secondary)).child(cidrs)));
        }
        let mut custom_section = div()
            .mt_3()
            .pt_4()
            .border_t_1()
            .border_color(rgb(p.border))
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(p.text))
                            .child(i18n::t(
                                "Пользовательские подписки (URL)",
                                "Custom blocklist subscriptions",
                            )),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(p.text_secondary))
                            .child(i18n::t(
                                "Текстовые списки IP/CIDR по HTTP/HTTPS (по одному адресу или подсети в строке).",
                                "Plain-text IP/CIDR lists over HTTP/HTTPS (one address or subnet per line).",
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .w(px(180.))
                            .flex_shrink_0()
                            .child(Input::new(&self.bl_name).small().cleanable(true)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(200.))
                            .child(Input::new(&self.bl_url).small().cleanable(true)),
                    )
                    .child(
                        btn_primary(
                            "custom-bl-add",
                            if self.bl_busy {
                                i18n::t("Загрузка…", "Fetching…")
                            } else {
                                i18n::t("Добавить и загрузить", "Add & fetch")
                            },
                            Some(I::Plus),
                            p,
                        )
                        .h(px(30.))
                        .flex_shrink_0()
                        .when(self.bl_busy, |b| b.opacity(0.6).cursor_default())
                        .on_click(cx.listener(|d, _, w, cx| {
                            if d.bl_busy {
                                return;
                            }
                            let name = d.bl_name.read(cx).value().trim().to_owned();
                            let url = d.bl_url.read(cx).value().trim().to_owned();
                            if name.is_empty() || url.is_empty() {
                                d.notice = i18n::t(
                                    "Укажите название и URL блоклиста",
                                    "Enter blocklist name and URL",
                                )
                                .into();
                                cx.notify();
                                return;
                            }
                            d.bl_busy = true;
                            d.notice =
                                i18n::t("Загрузка блоклиста…", "Fetching blocklist…").into();
                            cx.notify();
                            let name_bg = name.clone();
                            let url_bg = url.clone();
                            cx.spawn_in(w, async move |this, cx| {
                                let res = cx
                                    .background_executor()
                                    .spawn(async move {
                                        let (text, eps) =
                                            rivet_windows::blocklists::fetch_url_blocklist(&url_bg)?;
                                        rivet_windows::blocklists::save_cached(&name_bg, &text)?;
                                        Ok::<usize, String>(eps.len())
                                    })
                                    .await;
                                let _ = this.update_in(cx, |d, w, cx| {
                                    d.bl_busy = false;
                                    match res {
                                        Ok(count) => {
                                            let now_unix = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|t| t.as_secs())
                                                .unwrap_or(0);
                                            if let Some(existing) = d
                                                .settings
                                                .custom_blocklists
                                                .iter_mut()
                                                .find(|b| b.name.eq_ignore_ascii_case(&name))
                                            {
                                                existing.url = url.clone();
                                                existing.enabled = true;
                                                existing.last_updated = now_unix;
                                                existing.entry_count = count;
                                            } else {
                                                d.settings.custom_blocklists.push(
                                                    rivet_core::CustomBlocklist {
                                                        name: name.clone(),
                                                        url: url.clone(),
                                                        enabled: true,
                                                        last_updated: now_unix,
                                                        entry_count: count,
                                                    },
                                                );
                                            }
                                            d.persist_settings();
                                            d.bl_name
                                                .update(cx, |inp, cx| inp.set_value("", w, cx));
                                            d.bl_url
                                                .update(cx, |inp, cx| inp.set_value("", w, cx));
                                            match d.reapply_custom_blocklists_wfp() {
                                                Ok(()) => {
                                                    d.notice = if i18n::is_en() {
                                                        format!(
                                                            "Blocklist \"{name}\" loaded ({count} IP/CIDR)"
                                                        )
                                                    } else {
                                                        format!(
                                                            "Блоклист «{name}» загружен ({count} IP/CIDR)"
                                                        )
                                                    };
                                                }
                                                Err(e) => {
                                                    d.notice = if i18n::is_en() {
                                                        format!(
                                                            "Blocklist loaded, WFP error: {e}"
                                                        )
                                                    } else {
                                                        format!(
                                                            "Блоклист загружен, ошибка WFP: {e}"
                                                        )
                                                    };
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            d.notice = if i18n::is_en() {
                                                format!("Blocklist fetch error: {e}")
                                            } else {
                                                format!("Ошибка загрузки блоклиста: {e}")
                                            };
                                        }
                                    }
                                    cx.notify();
                                });
                            })
                            .detach();
                        })),
                    ),
            );

        let mut any_custom = false;
        for (idx, bl) in self.settings.custom_blocklists.iter().enumerate() {
            if !q.is_empty()
                && !bl.name.to_lowercase().contains(q)
                && !bl.url.to_lowercase().contains(q)
            {
                continue;
            }
            any_custom = true;
            let enabled = bl.enabled;
            let bl_name_toggle = bl.name.clone();
            let bl_name_refresh = bl.name.clone();
            let bl_url_refresh = bl.url.clone();
            let bl_name_delete = bl.name.clone();
            custom_section = custom_section.child(
                div()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .p_2p5()
                    .rounded_lg()
                    .bg(rgb(p.surface_alt))
                    .border_1()
                    .border_color(rgb(p.border_subtle))
                    .child(toggle_switch(("custom-bl-sw", idx), enabled, p).on_click(
                        cx.listener(move |d, _, _, cx| {
                            if let Some(entry) = d
                                .settings
                                .custom_blocklists
                                .iter_mut()
                                .find(|b| b.name.eq_ignore_ascii_case(&bl_name_toggle))
                            {
                                entry.enabled = !entry.enabled;
                            }
                            d.persist_settings();
                            if let Err(e) = d.reapply_custom_blocklists_wfp() {
                                d.notice = e;
                            }
                            cx.notify();
                        }),
                    ))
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
                                            .truncate()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(if enabled {
                                                p.text
                                            } else {
                                                p.text_muted
                                            }))
                                            .child(bl.name.clone()),
                                    )
                                    .child(count_pill(
                                        format!("{} IP/CIDR", bl.entry_count),
                                        if enabled { p.accent } else { p.text_muted },
                                        if enabled { p.accent_soft } else { p.surface },
                                    )),
                            )
                            .child(
                                div()
                                    .truncate()
                                    .font_family("Consolas")
                                    .text_size(px(11.))
                                    .text_color(rgb(p.text_muted))
                                    .child(bl.url.clone()),
                            ),
                    )
                    .child(
                        btn_soft(
                            ("custom-bl-refresh", idx),
                            i18n::t("Обновить", "Refresh"),
                            Some(I::RefreshCw),
                            p,
                        )
                        .h(px(26.))
                        .px_2()
                        .text_size(px(11.5))
                        .when(self.bl_busy, |b| b.opacity(0.6).cursor_default())
                        .on_click(cx.listener(move |d, _, _, cx| {
                            if d.bl_busy {
                                return;
                            }
                            d.bl_busy = true;
                            d.notice = i18n::t(
                                "Обновление блоклиста…",
                                "Refreshing blocklist…",
                            )
                            .into();
                            cx.notify();
                            let name_bg = bl_name_refresh.clone();
                            let name_ui = bl_name_refresh.clone();
                            let url_bg = bl_url_refresh.clone();
                            cx.spawn(async move |this, cx| {
                                let res = cx
                                    .background_executor()
                                    .spawn(async move {
                                        let (text, eps) =
                                            rivet_windows::blocklists::fetch_url_blocklist(&url_bg)?;
                                        rivet_windows::blocklists::save_cached(&name_bg, &text)?;
                                        Ok::<usize, String>(eps.len())
                                    })
                                    .await;
                                let _ = this.update(cx, |d, cx| {
                                    d.bl_busy = false;
                                    match res {
                                        Ok(count) => {
                                            let now_unix = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                                .map(|t| t.as_secs())
                                                .unwrap_or(0);
                                            if let Some(entry) = d
                                                .settings
                                                .custom_blocklists
                                                .iter_mut()
                                                .find(|b| {
                                                    b.name.eq_ignore_ascii_case(&name_ui)
                                                })
                                            {
                                                entry.last_updated = now_unix;
                                                entry.entry_count = count;
                                            }
                                            d.persist_settings();
                                            match d.reapply_custom_blocklists_wfp() {
                                                Ok(()) => {
                                                    d.notice = if i18n::is_en() {
                                                        format!(
                                                            "Blocklist \"{}\" updated ({count} IP/CIDR)",
                                                            name_ui
                                                        )
                                                    } else {
                                                        format!(
                                                            "Блоклист «{}» обновлён ({count} IP/CIDR)",
                                                            name_ui
                                                        )
                                                    };
                                                }
                                                Err(e) => d.notice = e,
                                            }
                                        }
                                        Err(e) => {
                                            d.notice = if i18n::is_en() {
                                                format!("Blocklist refresh error: {e}")
                                            } else {
                                                format!("Ошибка обновления блоклиста: {e}")
                                            };
                                        }
                                    }
                                    cx.notify();
                                });
                            })
                            .detach();
                        })),
                    )
                    .child(
                        btn_danger(("custom-bl-del", idx), "", Some(I::Trash), p)
                            .size(px(26.))
                            .px_0()
                            .gap_0()
                            .on_click(cx.listener(move |d, _, _, cx| {
                                d.settings
                                    .custom_blocklists
                                    .retain(|b| !b.name.eq_ignore_ascii_case(&bl_name_delete));
                                rivet_windows::blocklists::delete_cached(&bl_name_delete);
                                d.persist_settings();
                                if let Err(e) = d.reapply_custom_blocklists_wfp() {
                                    d.notice = e;
                                } else {
                                    d.notice = if i18n::is_en() {
                                        format!("Blocklist \"{}\" removed", bl_name_delete)
                                    } else {
                                        format!("Блоклист «{}» удалён", bl_name_delete)
                                    };
                                }
                                cx.notify();
                            })),
                    ),
            );
        }

        if self.settings.custom_blocklists.is_empty() {
            custom_section = custom_section.child(
                div()
                    .text_size(px(12.))
                    .text_color(rgb(p.text_muted))
                    .child(i18n::t(
                        "Нет пользовательских подписок. Добавьте URL выше, чтобы подключить внешний список IP/CIDR.",
                        "No custom subscriptions yet. Add a URL above to subscribe to an external IP/CIDR list.",
                    )),
            );
        }

        pane.when(!any && !any_custom, |v| {
            v.child(div().py_2().text_color(rgb(p.text_muted)).child(i18n::t(
                "Нет списков по текущему запросу",
                "No blocklists match the current query",
            )))
        })
        .child(custom_section)
    }

    pub(super) fn table(
        &self,
        q: &str,
        width: gpui::Pixels,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let p = self.palette();
        let sections = (self.tab == Tab::Rules).then(|| self.rule_tabs(cx));
        if self.tab == Tab::Rules && self.rule_section == RuleSection::Blocklists {
            return div()
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .children(sections)
                .child(self.blocklists(q, cx));
        }
        let rows = self.visible_rows(q);
        let apps = self.tab == Tab::Apps;
        let compact = width < px(if apps { 1440. } else { 1320. });
        let narrow = width < px(if apps { 1280. } else { 1050. });
        let all_folded = self.folded.iter().all(|&f| f);

        let mut seg = div()
            .flex()
            .items_center()
            .gap_0p5()
            .p(px(3.))
            .rounded_lg()
            .bg(rgb(p.segment_bg));
        if apps {
            for (idx, (f, label)) in [
                (AppFilter::All, i18n::t("Все", "All")),
                (AppFilter::Allowed, i18n::t("Разрешены", "Allowed")),
                (
                    AppFilter::BlockedZones,
                    i18n::t("Запреты зон", "Blocked zones"),
                ),
                (AppFilter::ByRules, i18n::t("По правилам", "By rules")),
                (AppFilter::Default, i18n::t("По умолчанию", "Default")),
                (AppFilter::Missing, i18n::t("Нет файла", "Missing file")),
            ]
            .into_iter()
            .enumerate()
            {
                seg = seg.child(
                    seg_item(("af", idx), label, self.app_filter == f, p).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.app_filter = f;
                            cx.notify()
                        },
                    )),
                );
            }
        } else {
            for (idx, (f, label)) in [
                (RuleFilter::All, i18n::t("Все", "All")),
                (RuleFilter::Enabled, i18n::t("Активные", "Active")),
                (RuleFilter::Disabled, i18n::t("Отключённые", "Disabled")),
                (RuleFilter::Allow, i18n::t("Разрешения", "Allow")),
                (RuleFilter::Block, i18n::t("Запреты", "Block")),
            ]
            .into_iter()
            .enumerate()
            {
                if self.rule_section == RuleSection::System
                    && matches!(f, RuleFilter::Allow | RuleFilter::Block)
                {
                    continue;
                }
                seg = seg.child(
                    seg_item(("rf", idx), label, self.rule_filter == f, p).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.rule_filter = f;
                            this.reset_rule_selection();
                            cx.notify()
                        },
                    )),
                );
            }
        }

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
            .child(div().flex_1().min_w(px(4.)))
            .when(apps && !narrow && !self.missing.is_empty(), |bar| {
                let missing_n = self.missing.len();
                bar.child(
                    btn_soft(
                        "purge-unused-apps",
                        if i18n::is_en() {
                            format!("Clean up ({missing_n})")
                        } else {
                            format!("Очистить ({missing_n})")
                        },
                        Some(I::Trash),
                        p,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let n = this.model.purge_unused();
                        this.missing.clear();
                        this.selected_apps.clear();
                        this.current = this
                            .current
                            .min(this.model.doc.apps.len().saturating_sub(1));
                        this.notice = if i18n::is_en() {
                            format!("Removed unused apps: {n}")
                        } else {
                            format!("Удалено неиспользуемых приложений: {n}")
                        };
                        cx.notify();
                    })),
                )
            })
            .when(!narrow, |bar| {
                bar.child(
                    btn_ghost(
                        "sort-btn",
                        if apps && self.newest {
                            i18n::t("Сначала новые", "Newest first")
                        } else if self.reverse {
                            i18n::t("Я → А", "Z → A")
                        } else {
                            i18n::t("А → Я", "A → Z")
                        },
                        Some(I::ArrowDownUp),
                        p,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if apps && this.reverse {
                            this.reverse = false;
                            this.newest = true
                        } else if apps && this.newest {
                            this.newest = false
                        } else {
                            this.reverse = !this.reverse;
                        }
                        cx.notify()
                    })),
                )
                .child(
                    btn_ghost(
                        "fold-btn",
                        if all_folded {
                            i18n::t("Развернуть", "Expand")
                        } else {
                            i18n::t("Свернуть", "Collapse")
                        },
                        Some(if all_folded {
                            I::ChevronsUpDown
                        } else {
                            I::ChevronsDownUp
                        }),
                        p,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let next = !all_folded;
                        this.folded = [next, next];
                        cx.notify()
                    })),
                )
            })
            .child({
                let cols_owner = cx.weak_entity();
                let cols = self.settings.columns.clone();
                let compact_paths = self.settings.show_filenames_only;
                let missing_n = self.missing.len();
                Button::new(if apps { "apps-cols" } else { "rules-cols" })
                    .small()
                    .label(if narrow {
                        i18n::t("Вид ▾", "View ▾")
                    } else {
                        i18n::t("Столбцы ▾", "Columns ▾")
                    })
                    .dropdown_menu(move |menu, _, _| {
                        let check = |on: bool, name: &str| {
                            if on {
                                format!("✓  {name}")
                            } else {
                                format!("     {name}")
                            }
                        };
                        let menu = if narrow {
                            let menu = menu
                                .item(menus::command(
                                    &cols_owner,
                                    i18n::t("По имени · А → Я", "By name · A → Z"),
                                    I::ArrowDownUp,
                                    |d, _, _| {
                                        d.reverse = false;
                                        d.newest = false;
                                    },
                                ))
                                .item(menus::command(
                                    &cols_owner,
                                    i18n::t("По имени · Я → А", "By name · Z → A"),
                                    I::ArrowDownUp,
                                    |d, _, _| {
                                        d.reverse = true;
                                        d.newest = false;
                                    },
                                ));
                            let menu = if apps {
                                let purge_label = if missing_n > 0 {
                                    if i18n::is_en() {
                                        format!("Remove missing ({missing_n})")
                                    } else {
                                        format!("Удалить отсутствующие ({missing_n})")
                                    }
                                } else {
                                    i18n::t("Удалить отсутствующие", "Remove missing").into()
                                };
                                menu.item(menus::command(
                                    &cols_owner,
                                    i18n::t("Сначала новые", "Newest first"),
                                    I::FileClock,
                                    |d, _, _| {
                                        d.reverse = false;
                                        d.newest = true;
                                    },
                                ))
                                .item(menus::command(
                                    &cols_owner,
                                    purge_label,
                                    I::Trash,
                                    |d, _, _| {
                                        let n = d.model.purge_unused();
                                        d.missing.clear();
                                        d.selected_apps.clear();
                                        d.current =
                                            d.current.min(d.model.doc.apps.len().saturating_sub(1));
                                        d.notice = if n > 0 {
                                            if i18n::is_en() {
                                                format!("Removed unused apps: {n}")
                                            } else {
                                                format!("Удалено неиспользуемых приложений: {n}")
                                            }
                                        } else {
                                            i18n::t(
                                                "Неиспользуемых приложений не найдено",
                                                "No unused apps found",
                                            )
                                            .into()
                                        };
                                    },
                                ))
                            } else {
                                menu
                            };
                            menu.item(menus::command(
                                &cols_owner,
                                if all_folded {
                                    i18n::t("Развернуть группы", "Expand groups")
                                } else {
                                    i18n::t("Свернуть группы", "Collapse groups")
                                },
                                I::ChevronsDownUp,
                                move |d, _, _| d.folded = [!all_folded; 2],
                            ))
                            .separator()
                        } else {
                            menu
                        };
                        if apps {
                            menu.item(menus::command(
                                &cols_owner,
                                check(!compact_paths, i18n::t("Путь к файлу", "File path")),
                                I::FolderOpen,
                                |d, _, cx| {
                                    d.settings.show_filenames_only =
                                        !d.settings.show_filenames_only;
                                    d.persist_settings();
                                    cx.notify()
                                },
                            ))
                            .item(menus::command(
                                &cols_owner,
                                check(cols.apps_rules, i18n::t("Количество правил", "Rules count")),
                                I::ListChecks,
                                |d, _, cx| {
                                    d.settings.columns.apps_rules = !d.settings.columns.apps_rules;
                                    d.persist_settings();
                                    cx.notify()
                                },
                            ))
                            .item(menus::command(
                                &cols_owner,
                                check(cols.apps_access, i18n::t("Статус доступа", "Access status")),
                                I::Shield,
                                |d, _, cx| {
                                    d.settings.columns.apps_access =
                                        !d.settings.columns.apps_access;
                                    d.persist_settings();
                                    cx.notify()
                                },
                            ))
                        } else {
                            menu.item(menus::command(
                                &cols_owner,
                                check(
                                    cols.rules_details,
                                    i18n::t("Подробности условий", "Condition details"),
                                ),
                                I::FileText,
                                |d, _, cx| {
                                    d.settings.columns.rules_details =
                                        !d.settings.columns.rules_details;
                                    d.persist_settings();
                                    cx.notify()
                                },
                            ))
                            .item(menus::command(
                                &cols_owner,
                                check(
                                    cols.rules_action,
                                    i18n::t(
                                        "Действие (Разрешить/Блокировать)",
                                        "Action (Allow/Block)",
                                    ),
                                ),
                                I::Shield,
                                |d, _, cx| {
                                    d.settings.columns.rules_action =
                                        !d.settings.columns.rules_action;
                                    d.persist_settings();
                                    cx.notify()
                                },
                            ))
                        }
                    })
            });

        let empty = rows.is_empty();
        let filtered = !q.is_empty()
            || (apps && self.app_filter != AppFilter::All)
            || (!apps && self.rule_filter != RuleFilter::All);

        let list = uniform_list(
            if apps {
                if self.settings.show_filenames_only {
                    "apps-compact"
                } else {
                    "apps"
                }
            } else {
                "rules"
            },
            rows.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _, cx| {
                range
                    .map(|index| this.row(rows[index], cx))
                    .collect::<Vec<_>>()
            }),
        )
        .flex_1();

        let mut list_pane = list_area(p)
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

        let selected_count = if apps {
            self.selected_apps
                .iter()
                .filter(|&&idx| idx < self.model.doc.apps.len())
                .count()
        } else {
            let offset = self.model.doc.apps.len();
            let max_len = self.model.doc.flags.len();
            self.selected_rules
                .iter()
                .filter(|&&idx| idx >= offset && idx < max_len)
                .count()
        };
        if apps && selected_count > 1 {
            list_pane = list_pane.child(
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
                                        format!("Selected: {selected_count}")
                                    } else {
                                        format!("Выбрано: {selected_count}")
                                    }),
                            )
                            .child(
                                btn_ghost(
                                    "bulk-select-all",
                                    i18n::t("Выбрать все", "Select all"),
                                    None,
                                    p,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.select_all_visible_apps(cx);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                btn_ghost("bulk-clear", i18n::t("Снять", "Clear"), None, p)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.selected_apps.clear();
                                        this.selection_anchor = None;
                                        this.drag_selecting = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                btn_primary(
                                    "bulk-allow",
                                    if i18n::is_en() {
                                        format!("Allow ({selected_count})")
                                    } else {
                                        format!("Разрешить ({selected_count})")
                                    },
                                    Some(I::Check),
                                    p,
                                )
                                .h(px(28.))
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.set_selected_apps_allowed(true);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                btn_soft(
                                    "bulk-block",
                                    if i18n::is_en() {
                                        format!("Block ({selected_count})")
                                    } else {
                                        format!("Запретить ({selected_count})")
                                    },
                                    Some(I::Ban),
                                    p,
                                )
                                .h(px(28.))
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.set_selected_apps_allowed(false);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                btn_danger(
                                    "bulk-delete",
                                    if i18n::is_en() {
                                        format!("Delete ({selected_count})")
                                    } else {
                                        format!("Удалить ({selected_count})")
                                    },
                                    Some(I::Trash),
                                    p,
                                )
                                .h(px(28.))
                                .on_click(cx.listener(
                                    |this, _, w, cx| {
                                        this.confirm_delete_selected_apps(w, cx);
                                    },
                                )),
                            ),
                    ),
            );
        } else if !apps && selected_count > 1 {
            list_pane = list_pane.child(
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
                                        format!("Selected rules: {selected_count}")
                                    } else {
                                        format!("Выбрано правил: {selected_count}")
                                    }),
                            )
                            .child(
                                btn_ghost(
                                    "bulk-rules-select-all",
                                    i18n::t("Выбрать все", "Select all"),
                                    None,
                                    p,
                                )
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.select_all_visible_rules(cx);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                btn_ghost("bulk-rules-clear", i18n::t("Снять", "Clear"), None, p)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.selected_rules.clear();
                                        this.selection_anchor = None;
                                        this.drag_selecting = false;
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                btn_primary(
                                    "bulk-rules-enable",
                                    if i18n::is_en() {
                                        format!("Enable ({selected_count})")
                                    } else {
                                        format!("Включить ({selected_count})")
                                    },
                                    Some(I::Check),
                                    p,
                                )
                                .h(px(28.))
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.set_selected_rules_enabled(true);
                                        cx.notify();
                                    },
                                )),
                            )
                            .child(
                                btn_soft(
                                    "bulk-rules-disable",
                                    if i18n::is_en() {
                                        format!("Disable ({selected_count})")
                                    } else {
                                        format!("Отключить ({selected_count})")
                                    },
                                    Some(I::Ban),
                                    p,
                                )
                                .h(px(28.))
                                .on_click(cx.listener(
                                    |this, _, _, cx| {
                                        this.set_selected_rules_enabled(false);
                                        cx.notify();
                                    },
                                )),
                            )
                            .when(self.rule_section != RuleSection::System, |bar| {
                                bar.child(
                                    btn_danger(
                                        "bulk-rules-delete",
                                        if i18n::is_en() {
                                            format!("Delete ({selected_count})")
                                        } else {
                                            format!("Удалить ({selected_count})")
                                        },
                                        Some(I::Trash),
                                        p,
                                    )
                                    .h(px(28.))
                                    .on_click(cx.listener(
                                        |this, _, w, cx| {
                                            this.confirm_delete_selected_rules(w, cx);
                                        },
                                    )),
                                )
                            }),
                    ),
            );
        }

        if !apps {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs());
            let mut diags = self.model.diagnostics(now);
            diags.retain(|d| {
                d.rule_index.is_none_or(|i| {
                    self.model
                        .doc
                        .rules
                        .get(i)
                        .is_some_and(|r| RuleSection::of(r) == self.rule_section)
                })
            });
            if !diags.is_empty() {
                list_pane = list_pane.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .px_4()
                        .h(px(34.))
                        .flex_shrink_0()
                        .bg(rgb(p.amber_soft))
                        .border_b_1()
                        .border_color(rgb(p.amber_border))
                        .text_size(px(12.))
                        .text_color(rgb(p.amber))
                        .child(dot(p.amber))
                        .child(if i18n::is_en() {
                            format!("Diagnostics ({}): {}", diags.len(), diags[0].message)
                        } else {
                            format!("Диагностика ({}): {}", diags.len(), diags[0].message)
                        }),
                );
            }
        }

        list_pane = list_pane
            .when(empty, |v| {
                v.child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap_2()
                        .py_8()
                        .text_color(rgb(p.text_muted))
                        .child(icon(I::Search, p.text_muted))
                        .child(if filtered {
                            i18n::t(
                                "Нет записей по текущему фильтру",
                                "No items match the current filter",
                            )
                        } else if apps {
                            i18n::t(
                                "В профиле пока нет приложений",
                                "No apps in this profile yet",
                            )
                        } else {
                            i18n::t("В профиле пока нет правил", "No rules in this profile yet")
                        })
                        .when(filtered, |e| {
                            e.child(
                                btn_soft(
                                    "clear-filters",
                                    i18n::t("Сбросить фильтры", "Reset filters"),
                                    None,
                                    p,
                                )
                                .on_click(cx.listener(
                                    |this, _, w, cx| {
                                        this.app_filter = AppFilter::All;
                                        this.rule_filter = RuleFilter::All;
                                        this.clear_search(w, cx);
                                        cx.notify()
                                    },
                                )),
                            )
                        }),
                )
            })
            .child(scroll_list(
                list,
                if apps {
                    &self.scroll.apps
                } else {
                    &self.scroll.rules
                },
            ));

        let mut controls = Some(controls);
        let left_pane = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .when(!compact, |d| d.child(controls.take().unwrap()))
            .child(list_pane);

        let mut split = div().flex().flex_1().min_h_0().child(left_pane);
        if self.inspector_open
            && let Some(insp) = self.inspector_panel(cx)
        {
            split = split.child(insp);
        }
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .children(sections)
            .children(controls)
            .child(split)
    }
}

fn newest_first(group: &mut [(String, usize)], doc: &rivet_core::Document) {
    group.sort_by_key(|(_, i)| {
        std::cmp::Reverse((
            doc.added.get(&doc.apps[*i]).copied().unwrap_or_default(),
            *i,
        ))
    })
}
#[cfg(test)]
mod tests {
    #[test]
    fn rules_are_partitioned_before_action_filters() {
        use super::{RuleFilter as F, RuleSection as S};
        use rivet_policy::{Action, BlocklistCategory as C, Rule, blocklist_rules};
        let blocked = Rule::default_empty();
        assert!(S::User.includes(&blocked, true, F::Block));
        let list = blocklist_rules(C::Spyware, Action::Block).remove(0);
        assert_eq!(S::of(&list), S::Blocklists);
        for section in [S::User, S::System, S::Blocklists] {
            assert!(!section.includes(&list, true, F::Block));
        }
        let mut legacy = rivet_policy::system_rule_by_name("HTTP").unwrap();
        legacy.is_system = true;
        assert_eq!(S::of(&legacy), S::User);
        let dns = rivet_policy::system_rule_by_name("DNS").unwrap();
        assert!(S::System.includes(&dns, false, F::Disabled));
        assert!(!S::User.includes(&dns, true, F::Allow));
    }
    #[test]
    fn dates_beat_import_order_and_ties_use_latest_position() {
        let mut model = super::Model::new(
            rivet_import::parse(include_bytes!("../../../fixtures/desktop.xml")).unwrap(),
        );
        let doc = &mut model.doc;
        doc.added.insert(doc.apps[0].clone(), 10);
        doc.added.insert(doc.apps[2].clone(), 10);
        doc.added.insert(doc.apps[1].clone(), 9);
        let mut rows: Vec<_> = (0..4).map(|i| (String::new(), i)).collect();
        super::newest_first(&mut rows, doc);
        assert_eq!(rows.iter().map(|r| r.1).collect::<Vec<_>>(), [2, 0, 1, 3]);
    }
    #[test]
    fn access_follows_active_exceptions() {
        assert_eq!(super::access_label(false, 0), "По умолчанию");
        assert_eq!(super::access_label(false, 1), "По правилам");
        assert_eq!(super::access_label(true, 1), "Разрешено");
    }
}

#[test]
fn zone_labels_accumulate_without_claiming_full_access() {
    use rivet_policy::NetworkZone::*;
    let mut zones = rivet_policy::ZoneAccess::from([(Loopback, Action::Allow)]);
    assert_eq!(zone_label(&zones, Action::Allow, false), "Только localhost");
    zones.insert(Wan, Action::Allow);
    zones.insert(Lan, Action::Block);
    assert_eq!(zone_label(&zones, Action::Allow, false), "localhost, WAN");
    assert_eq!(zone_label(&zones, Action::Block, false), "Запрет: LAN");
}
