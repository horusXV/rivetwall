//! Policy linter & revision diff engine (duplicates, shadowed rules, expired timers, broad allows).
use crate::Document;
use rivet_policy::{Action, Rule};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub rule_index: Option<usize>,
    pub message: String,
}

pub fn analyze_document(doc: &Document, now_unix: Option<u64>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let offset = doc.apps.len();
    let mut seen_signatures: HashMap<String, usize> = HashMap::new();

    for (idx, rule) in doc.rules.iter().enumerate() {
        let enabled = doc.flags.get(offset + idx).copied().unwrap_or(false);
        if !enabled {
            continue;
        }
        if rule.is_expired(now_unix) {
            out.push(Diagnostic {
                severity: Severity::Warning,
                rule_index: Some(idx),
                message: format!("Истёк таймер правила «{}»", rule.name),
            });
        }
        if !rule.is_system
            && rule.action == Action::Allow
            && rule.apps.is_empty()
            && rule.zone.is_none()
            && rule.local.is_empty()
            && rule.remote.iter().any(|e| e.input() == "*")
        {
            out.push(Diagnostic {
                severity: Severity::Warning,
                rule_index: Some(idx),
                message: format!(
                    "Слишком широкое правило «{}»: разрешает весь трафик для всех приложений",
                    rule.name
                ),
            });
        }

        let mut apps_norm: Vec<String> = rule.apps.iter().map(|a| a.to_lowercase()).collect();
        apps_norm.sort();
        let mut remote_norm: Vec<String> = rule.remote.iter().map(|e| e.input()).collect();
        remote_norm.sort();
        let mut local_norm: Vec<String> = rule.local.iter().map(|e| e.input()).collect();
        local_norm.sort();
        let sig = format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}|{}",
            rule.action,
            rule.direction,
            rule.protocol,
            rule.family,
            rule.zone,
            rule.interface_luid,
            apps_norm.join("|"),
            remote_norm.join(";"),
            local_norm.join(";")
        );
        if let Some(&first_idx) = seen_signatures.get(&sig) {
            out.push(Diagnostic {
                severity: Severity::Info,
                rule_index: Some(idx),
                message: format!(
                    "Дубликат активного правила «{}» (совпадает с «{}»)",
                    rule.name, doc.rules[first_idx].name
                ),
            });
        } else {
            seen_signatures.insert(sig, idx);
        }

        // Check if an explicit Allow rule is shadowed by an active Block rule with the same apps & wildcard/same remote.
        if rule.action == Action::Allow {
            for (b_idx, other) in doc.rules.iter().enumerate() {
                if b_idx == idx || other.action != Action::Block {
                    continue;
                }
                let other_on = doc.flags.get(offset + b_idx).copied().unwrap_or(false);
                if !other_on || other.is_expired(now_unix) {
                    continue;
                }
                if blocks_same_scope(other, rule) {
                    out.push(Diagnostic {
                        severity: Severity::Warning,
                        rule_index: Some(idx),
                        message: format!(
                            "Правило «{}» перекрывается запретом «{}»",
                            rule.name, other.name
                        ),
                    });
                    break;
                }
            }
        }
    }
    out
}

fn blocks_same_scope(block: &Rule, allow: &Rule) -> bool {
    let same_dir =
        block.direction == allow.direction || block.direction == rivet_policy::Direction::Both;
    let same_proto = block.protocol.is_none() || block.protocol == allow.protocol;
    let same_fam = block.family == rivet_policy::Family::Any || block.family == allow.family;
    let same_zone = block.zone.is_none() || block.zone == allow.zone;
    let same_iface = block.interface_luid.is_none() || block.interface_luid == allow.interface_luid;
    let same_app = block.apps.is_empty()
        || (!allow.apps.is_empty()
            && allow
                .apps
                .iter()
                .all(|a| block.apps.iter().any(|b| b.eq_ignore_ascii_case(a))));
    let same_remote = block.remote.iter().any(|e| e.input() == "*")
        || allow
            .remote
            .iter()
            .all(|a| block.remote.iter().any(|b| b.input() == a.input()));
    same_dir && same_proto && same_fam && same_zone && same_iface && same_app && same_remote
}

/// Evaluates a draft rule in the editor against the rest of the document and returns live diagnostics.
pub fn analyze_draft(
    doc: &Document,
    edit_index: Option<usize>,
    draft: &Rule,
    now_unix: Option<u64>,
) -> Vec<Diagnostic> {
    let mut probe = doc.clone();
    let target_idx = match edit_index {
        Some(idx) if idx < probe.rules.len() => {
            probe.rules[idx] = draft.clone();
            let flag_idx = probe.apps.len() + idx;
            if let Some(f) = probe.flags.get_mut(flag_idx) {
                *f = true;
            }
            idx
        }
        _ => {
            let idx = probe.rules.len();
            probe.rules.push(draft.clone());
            probe.flags.push(true);
            idx
        }
    };
    let mut diags: Vec<Diagnostic> = analyze_document(&probe, now_unix)
        .into_iter()
        .filter(|d| d.rule_index == Some(target_idx))
        .collect();
    for app in &draft.apps {
        if crate::Model::missing_exe(app) {
            diags.push(Diagnostic {
                severity: Severity::Info,
                rule_index: Some(target_idx),
                message: format!("Файл приложения не найден на диске: {app}"),
            });
            break;
        }
    }
    diags
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocumentDiff {
    pub apps_added: usize,
    pub apps_removed: usize,
    pub apps_toggled: usize,
    pub rules_added: usize,
    pub rules_removed: usize,
    pub rules_changed: usize,
}

impl DocumentDiff {
    pub fn is_empty(&self) -> bool {
        self.apps_added == 0
            && self.apps_removed == 0
            && self.apps_toggled == 0
            && self.rules_added == 0
            && self.rules_removed == 0
            && self.rules_changed == 0
    }

    pub fn summary(&self) -> String {
        if self.is_empty() {
            return "Без отличий".into();
        }
        let mut parts = Vec::new();
        if self.apps_added > 0 {
            parts.push(format!("+{} прил.", self.apps_added));
        }
        if self.apps_removed > 0 {
            parts.push(format!("-{} прил.", self.apps_removed));
        }
        if self.apps_toggled > 0 {
            parts.push(format!("~{} разреш.", self.apps_toggled));
        }
        if self.rules_added > 0 {
            parts.push(format!("+{} прав.", self.rules_added));
        }
        if self.rules_removed > 0 {
            parts.push(format!("-{} прав.", self.rules_removed));
        }
        if self.rules_changed > 0 {
            parts.push(format!("~{} прав.", self.rules_changed));
        }
        parts.join(" · ")
    }
}

pub fn diff_documents(base: &Document, current: &Document) -> DocumentDiff {
    let base_apps: HashMap<String, bool> = base
        .apps
        .iter()
        .enumerate()
        .map(|(i, a)| (a.to_lowercase(), base.flags[i]))
        .collect();
    let cur_apps: HashMap<String, bool> = current
        .apps
        .iter()
        .enumerate()
        .map(|(i, a)| (a.to_lowercase(), current.flags[i]))
        .collect();

    let mut diff = DocumentDiff::default();
    for (app, &cur_on) in &cur_apps {
        match base_apps.get(app) {
            None => diff.apps_added += 1,
            Some(&base_on)
                if base_on != cur_on || base.app_zones.get(app) != current.app_zones.get(app) =>
            {
                diff.apps_toggled += 1
            }
            _ => {}
        }
    }
    for app in base_apps.keys() {
        if !cur_apps.contains_key(app) {
            diff.apps_removed += 1;
        }
    }

    let base_rules: HashMap<&str, (&Rule, bool)> = base
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| (r.name.as_str(), (r, base.flags[base.apps.len() + i])))
        .collect();
    let cur_names: HashSet<&str> = current.rules.iter().map(|r| r.name.as_str()).collect();

    for (i, r) in current.rules.iter().enumerate() {
        let cur_on = current.flags[current.apps.len() + i];
        match base_rules.get(r.name.as_str()) {
            None => diff.rules_added += 1,
            Some(&(br, base_on)) if br != r || base_on != cur_on => diff.rules_changed += 1,
            _ => {}
        }
    }
    for name in base_rules.keys() {
        if !cur_names.contains(name) {
            diff.rules_removed += 1;
        }
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use rivet_policy::{Direction, Family};

    fn empty_doc() -> Document {
        Document {
            app_zones: Default::default(),
            app_hashes: Default::default(),
            apps: vec![],
            added: Default::default(),
            rules: vec![],
            flags: vec![],
            allowed_services: vec![],
            allowed_packages: vec![],
            network_profile: Default::default(),
            block_outbound: true,
            block_inbound: true,
            allow_loopback: true,
        }
    }

    #[test]
    fn analyze_draft_detects_broad_duplicate_and_shadowed_rules() {
        let mut doc = empty_doc();
        let existing_block = Rule {
            name: "Block 443".into(),
            apps: vec![r"C:\App\test.exe".into()],
            remote: vec!["443".parse().unwrap()],
            action: Action::Block,
            protocol: Some(6),
            direction: Direction::Out,
            family: Family::Any,
            ..Rule::default_empty()
        };
        doc.rules.push(existing_block.clone());
        doc.flags.push(true);

        // Duplicate block rule
        let dup_diags = analyze_draft(&doc, None, &existing_block, Some(1_700_000_000));
        assert!(dup_diags.iter().any(|d| d.message.contains("Дубликат")));

        // Shadowed allow rule on same scope
        let mut shadowed = existing_block.clone();
        shadowed.name = "Allow 443".into();
        shadowed.action = Action::Allow;
        let shad_diags = analyze_draft(&doc, None, &shadowed, Some(1_700_000_000));
        assert!(
            shad_diags
                .iter()
                .any(|d| d.message.contains("перекрывается"))
        );

        // Interface-scoped rule is NOT a duplicate
        let mut iface_rule = existing_block;
        iface_rule.interface_luid = Some(0x1234);
        let iface_diags = analyze_draft(&doc, None, &iface_rule, Some(1_700_000_000));
        assert!(!iface_diags.iter().any(|d| d.message.contains("Дубликат")));

        // Broad allow all
        let broad = Rule {
            name: "Allow All".into(),
            remote: vec![rivet_policy::Endpoint::default()],
            action: Action::Allow,
            ..Rule::default_empty()
        };
        let broad_diags = analyze_draft(&doc, None, &broad, Some(1_700_000_000));
        assert!(
            broad_diags
                .iter()
                .any(|d| d.message.contains("Слишком широкое"))
        );
    }
}
