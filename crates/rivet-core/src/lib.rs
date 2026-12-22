#![forbid(unsafe_code)]
pub mod diagnostics;
pub mod settings;
pub use diagnostics::{
    Diagnostic, DocumentDiff, Severity, analyze_document, analyze_draft, diff_documents,
};
pub use settings::{AppSettings, CustomBlocklist, TableColumns};

use rivet_import::Profile;
use rivet_policy::Endpoint;
use rivet_policy::{Policy, Rule};
use rivet_storage::Snapshot;
use rivet_storage::Store;
use std::collections::HashSet;

fn default_true() -> bool {
    true
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Document {
    #[serde(default, skip_serializing_if = "rivet_policy::AppZones::is_empty")]
    pub app_zones: rivet_policy::AppZones,
    /// Trusted SHA-256 hex digests keyed by lowercased executable path (for tamper detection).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub app_hashes: std::collections::BTreeMap<String, String>,
    pub apps: Vec<String>,
    #[serde(default)]
    pub added: std::collections::BTreeMap<String, u64>,
    pub rules: Vec<Rule>,
    pub flags: Vec<bool>,
    #[serde(default)]
    pub allowed_services: Vec<String>,
    #[serde(default)]
    pub allowed_packages: Vec<String>,
    #[serde(default)]
    pub network_profile: rivet_policy::NetworkProfile,
    #[serde(default = "default_true")]
    pub block_outbound: bool,
    #[serde(default = "default_true")]
    pub block_inbound: bool,
    #[serde(default)]
    pub allow_loopback: bool,
}
pub struct Model {
    pub doc: Document,
    original: Document,
    saved: Document,
    pub policy: Policy,
    pub head: Option<i64>,
}
fn valid_path(s: &str) -> bool {
    if s.eq_ignore_ascii_case("System") {
        return true;
    }
    if s.starts_with("S-1-15-2-")
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
    {
        return true;
    }
    // Bare Windows service name (e.g. Netbird, Dnscache).
    if !s.is_empty()
        && s.trim() == s
        && !s.contains(['\\', '/', ':', '%', '*', '?', '|', '\0'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
    {
        return true;
    }
    let b = s.as_bytes();
    b.len() >= 4
        && b[0].is_ascii_alphabetic()
        && b.get(1..3) == Some(b":\\")
        && !s.contains(['*', '?', '|', '/', '\0'])
        && s.trim() == s
}
pub fn parse_remote(input: &str) -> Result<Vec<Endpoint>, String> {
    let s = input.trim();
    if s == "*" {
        return Ok(vec![Endpoint::default()]);
    }
    if s.is_empty() {
        return Err("Укажите адрес, порт или * для любого адреса".into());
    }
    if s.starts_with([';', ',']) || s.ends_with([';', ',']) {
        return Err("Пустой элемент в списке адресов".into());
    }
    let mut out = Vec::new();
    for seg in s.split([';', ',']) {
        let seg = seg.trim();
        if seg.is_empty() {
            return Err("Пустой элемент в списке адресов".into());
        }
        for tok in seg.split_whitespace() {
            out.push(tok.parse()?);
        }
    }
    if out.is_empty() {
        return Err("Укажите адрес, порт или * для любого адреса".into());
    }
    Ok(out)
}

/// Forgiving multi-format list parser for UI inputs:
/// accepts newlines, blank lines, trailing/mixed commas, semicolons, tabs, spaces, and `#` comments.
pub fn parse_remote_list(input: &str) -> Result<Vec<Endpoint>, String> {
    let mut out = Vec::new();
    let mut saw_wildcard = false;
    for line in input.lines() {
        let line = line.split('#').next().unwrap_or("");
        for raw in line.split(|c: char| c == ';' || c == ',' || c.is_whitespace()) {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            if token == "*" {
                saw_wildcard = true;
                continue;
            }
            let ep: Endpoint = token.parse()?;
            if !out.contains(&ep) {
                out.push(ep);
            }
        }
    }
    if out.is_empty() {
        if saw_wildcard {
            return Ok(vec![Endpoint::default()]);
        }
        return Err("Укажите адрес, порт или * для любого адреса".into());
    }
    if saw_wildcard {
        return Err("Нельзя смешивать «*» с конкретными адресами".into());
    }
    Ok(out)
}

/// Parses one or more port specifications (`80`, `443`, `8000-8080`) separated by newlines, `;`, `,`, or whitespace.
/// Ignores blank lines, trailing separators, and `#` comments.
pub fn parse_ports(input: &str) -> Result<Vec<(u16, Option<u16>)>, String> {
    let mut out = Vec::new();
    for line in input.lines() {
        let line = line.split('#').next().unwrap_or("");
        for raw in line.split(|c: char| c == ';' || c == ',' || c.is_whitespace()) {
            let token = raw.trim();
            if token.is_empty() || token == "*" {
                continue;
            }
            let ep: Endpoint = token.parse()?;
            if ep.network().is_some() || ep.port().is_none() {
                return Err(format!("некорректный порт или диапазон «{token}»"));
            }
            let pair = (ep.port().unwrap(), ep.port_end());
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
    }
    Ok(out)
}

/// Combines separate multi-IP/CIDR and multi-port inputs into rule `Endpoint`s.
/// Supports multi-line lists, trailing commas/semicolons, multiple IPs, multiple ports/ranges,
/// and their Cartesian combination.
pub fn combine_remote_inputs(
    ips_raw: &str,
    ports_raw: &str,
    has_domains_or_local: bool,
) -> Result<Vec<Endpoint>, String> {
    let ports = parse_ports(ports_raw)?;
    let has_ip_tokens = ips_raw.lines().any(|line| {
        line.split('#')
            .next()
            .unwrap_or("")
            .split(|c: char| c == ';' || c == ',' || c.is_whitespace())
            .any(|t| !t.trim().is_empty())
    });
    let ips_trimmed = ips_raw.trim();
    let ips = if !has_ip_tokens || ips_trimmed == "*" {
        Vec::new()
    } else {
        parse_remote_list(ips_raw)?
    };

    if ips.is_empty() && ports.is_empty() {
        if ips_trimmed == "*" || has_domains_or_local {
            return Ok(vec![Endpoint::default()]);
        }
        return Err("Укажите IP, порт, домен или * для любого адреса".into());
    }
    if ips.is_empty() {
        return Ok(ports
            .into_iter()
            .map(|(start, end)| Endpoint::from_parts(None, Some(start), end))
            .collect());
    }
    if ports.is_empty() {
        return Ok(ips);
    }

    let mut combined = Vec::new();
    for ep in ips {
        if ep.port().is_some() {
            if !combined.contains(&ep) {
                combined.push(ep);
            }
        } else {
            for &(start, end) in &ports {
                let merged = Endpoint::from_parts(ep.network(), Some(start), end);
                if !combined.contains(&merged) {
                    combined.push(merged);
                }
            }
        }
    }
    Ok(combined)
}

/// Splits existing rule remote endpoints into separate (IP/CIDR list, Ports list) strings for the UI editor.
pub fn split_remote_for_editor(remote: &[Endpoint], has_domains: bool) -> (String, String) {
    if remote.is_empty() {
        return (String::new(), String::new());
    }
    if remote.len() == 1 && remote[0] == Endpoint::default() {
        return (
            if has_domains {
                String::new()
            } else {
                "*".into()
            },
            String::new(),
        );
    }
    if remote
        .iter()
        .all(|e| e.network().is_none() && e.port().is_some())
    {
        let ports = remote
            .iter()
            .map(Endpoint::input)
            .collect::<Vec<_>>()
            .join("; ");
        return (String::new(), ports);
    }
    if remote
        .iter()
        .all(|e| e.network().is_some() && e.port().is_none())
    {
        let ips = remote
            .iter()
            .map(Endpoint::input)
            .collect::<Vec<_>>()
            .join("; ");
        return (ips, String::new());
    }

    // Check if `remote` is an exact Cartesian product of distinct networks x distinct port ranges.
    if remote
        .iter()
        .all(|e| e.network().is_some() && e.port().is_some())
    {
        let mut nets = Vec::new();
        let mut ports = Vec::new();
        for e in remote {
            let n = e.network().unwrap();
            let p = (e.port().unwrap(), e.port_end());
            if !nets.contains(&n) {
                nets.push(n);
            }
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
        if nets.len() * ports.len() == remote.len() {
            let mut is_product = true;
            for n in &nets {
                for &(s, e) in &ports {
                    if !remote.contains(&Endpoint::from_parts(Some(*n), Some(s), e)) {
                        is_product = false;
                        break;
                    }
                }
            }
            if is_product {
                let ips_str = nets
                    .into_iter()
                    .map(|n| Endpoint::from_parts(Some(n), None, None).input())
                    .collect::<Vec<_>>()
                    .join("; ");
                let ports_str = ports
                    .into_iter()
                    .map(|(s, e)| Endpoint::from_parts(None, Some(s), e).input())
                    .collect::<Vec<_>>()
                    .join("; ");
                return (ips_str, ports_str);
            }
        }
    }

    let raw = remote
        .iter()
        .map(Endpoint::input)
        .collect::<Vec<_>>()
        .join("; ");
    (raw, String::new())
}
fn validate_rule(r: &Rule, paths: &HashSet<String>) -> Result<(), String> {
    if r.name.trim().is_empty() || r.name.chars().any(char::is_control) {
        return Err("Укажите название правила".into());
    }
    if !matches!(r.protocol, None | Some(1 | 2 | 6 | 17 | 58)) {
        return Err("Допустимы TCP, UDP, IGMP, ICMP и ICMPv6".into());
    }
    if (r.remote.is_empty() && r.domains.is_empty())
        || r.remote.iter().any(|e| !e.valid_for(r.family))
        || r.local.iter().any(|e| !e.valid_for(r.family))
    {
        return Err("Адрес несовместим с семейством IP".into());
    }
    if r.apps.iter().any(|a| {
        !a.contains(['*', '?'])
            && !paths.contains(&a.to_lowercase())
            && !(r.is_system && valid_path(a))
    }) {
        return Err("Неизвестное приложение".into());
    }
    Ok(())
}
impl Document {
    // Profiles created with ASCII-only folding may carry mixed-case zone keys.
    fn normalize_zone_keys(&mut self) -> Result<(), String> {
        for (path, zones) in std::mem::take(&mut self.app_zones) {
            let merged = self.app_zones.entry(path.to_lowercase()).or_default();
            for (zone, action) in zones {
                if merged.insert(zone, action).is_some_and(|old| old != action) {
                    return Err("Конфликт настроек зоны для одного приложения".into());
                }
            }
        }
        Ok(())
    }
    fn validate(&self) -> Result<(), String> {
        if self.flags.len() != self.apps.len() + self.rules.len() {
            return Err("Неверное количество флагов".into());
        }
        let mut paths = HashSet::new();
        for app in &self.apps {
            if !valid_path(app) || !paths.insert(app.to_lowercase()) {
                return Err("Некорректный путь или повтор приложения".into());
            }
        }
        if self
            .app_zones
            .iter()
            .any(|(path, zones)| !paths.contains(path) || zones.is_empty())
        {
            return Err("Неизвестное приложение или пустой набор зон".into());
        }
        for r in &self.rules {
            validate_rule(r, &paths)?
        }
        Ok(())
    }
}
impl Model {
    pub fn new(mut p: Profile) -> Self {
        let mut seen: HashSet<_> = p.apps.iter().map(|a| a.to_lowercase()).collect();
        for r in p.policy.rules.iter().chain(&p.disabled) {
            // A service in the system catalog does not create a user application.
            if r.is_system {
                continue;
            }
            for path in &r.apps {
                if seen.insert(path.to_lowercase()) {
                    p.apps.push(path.clone())
                }
            }
        }
        let allowed: HashSet<_> = p
            .policy
            .allowed_apps
            .iter()
            .map(|a| a.to_lowercase())
            .collect();
        let mut flags: Vec<_> = p
            .apps
            .iter()
            .map(|a| allowed.contains(&a.to_lowercase()))
            .collect();
        flags.resize(p.apps.len() + p.policy.rules.len(), true);
        flags.resize(flags.len() + p.disabled.len(), false);
        let mut rules = p.policy.rules.clone();
        rules.extend(p.disabled);

        let doc = Document {
            app_zones: p.policy.app_zones.clone(),
            app_hashes: std::collections::BTreeMap::new(),
            apps: p.apps,
            added: p.added,
            rules,
            flags,
            allowed_services: p.policy.allowed_services.clone(),
            allowed_packages: p.policy.allowed_packages.clone(),
            network_profile: p.policy.network_profile,
            block_outbound: p.policy.block_outbound,
            block_inbound: p.policy.block_inbound,
            allow_loopback: p.policy.allow_loopback,
        };
        Self {
            original: doc.clone(),
            saved: doc.clone(),
            doc,
            policy: p.policy,
            head: None,
        }
    }
    pub fn dirty(&self) -> bool {
        self.doc != self.saved
    }
    /// Keep a rollback point for service instances without a persistent store.
    pub fn checkpoint_in_memory(&mut self, revision: i64) {
        self.head = Some(revision);
        self.saved = self.doc.clone();
    }

    pub fn undo(&mut self) {
        self.doc = self.saved.clone();
        self.rebuild()
    }
    pub fn from_backup(bytes: &[u8]) -> Result<Self, String> {
        let mut doc: Document = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        doc.normalize_zone_keys()?;
        doc.validate()?;
        let mut m = Self {
            original: doc.clone(),
            saved: doc.clone(),
            doc,
            policy: Policy::default(),
            head: None,
        };
        m.rebuild();
        Ok(m)
    }
    pub fn backup(&self) -> Result<Vec<u8>, String> {
        self.doc.validate()?;
        serde_json::to_vec_pretty(&self.doc).map_err(|e| e.to_string())
    }
    /// Keep a recoverable starting point before the first desktop edit.
    pub fn save_with_baseline(&mut self, db: &Store) -> Result<i64, String> {
        self.doc.validate()?;
        if self.head.is_none() && self.dirty() {
            let bytes = serde_json::to_vec(&self.saved).map_err(|e| e.to_string())?;
            self.head = Some(db.commit(None, &bytes)?);
        }
        self.save(db)
    }
    pub fn save(&mut self, db: &Store) -> Result<i64, String> {
        self.doc.validate()?;
        let payload = serde_json::to_vec(&self.doc).map_err(|e| e.to_string())?;
        let id = db.commit(self.head, &payload)?;
        self.head = Some(id);
        self.saved = self.doc.clone();
        Ok(id)
    }
    pub fn revision(&self, db: Option<&Store>, id: Option<i64>) -> Result<Document, String> {
        let mut doc = if let Some(id) = id {
            match db.ok_or("Хранилище недоступно")?.read(id)? {
                Snapshot::Legacy(flags) => Document {
                    flags,
                    ..self.original.clone()
                },
                Snapshot::Document(data) => {
                    serde_json::from_slice(&data).map_err(|e| e.to_string())?
                }
            }
        } else {
            self.original.clone()
        };
        doc.normalize_zone_keys()?;
        doc.validate()?;
        Ok(doc)
    }
    pub fn restore(&mut self, db: Option<&Store>, id: Option<i64>) -> Result<(), String> {
        self.doc = self.revision(db, id)?;
        self.rebuild();
        Ok(())
    }
    pub fn load_head(&mut self, db: &Store) -> Result<(), String> {
        let head = db.list()?.first().map(|v| v.id);
        self.restore(Some(db), head)?;
        self.head = head;
        self.saved = self.doc.clone();
        Ok(())
    }
    pub fn set_app_zone(
        &mut self,
        path: &str,
        zone: rivet_policy::NetworkZone,
        action: rivet_policy::Action,
    ) -> Result<usize, String> {
        use rivet_policy::{Action, NetworkZone};
        const ALL: [NetworkZone; 5] = [
            NetworkZone::Loopback,
            NetworkZone::Lan,
            NetworkZone::LinkLocal,
            NetworkZone::Cgnat,
            NetworkZone::Wan,
        ];
        let i = self.add_app(path)?;
        let key = path.to_lowercase();
        let entry = self.doc.app_zones.entry(key.clone()).or_default();
        entry.insert(zone, action);
        if ALL.iter().all(|z| entry.get(z) == Some(&Action::Block)) {
            self.doc.flags[i] = false;
        } else if ALL.iter().all(|z| entry.get(z) == Some(&Action::Allow)) {
            self.doc.flags[i] = true;
            self.doc.app_zones.remove(&key);
        }
        self.rebuild();
        Ok(i)
    }

    pub fn block_app_all(&mut self, i: usize) -> bool {
        use rivet_policy::{Action, NetworkZone};
        let Some(path) = self.doc.apps.get(i).cloned() else {
            return false;
        };
        let key = path.to_lowercase();
        let mut zones = rivet_policy::ZoneAccess::new();
        for z in [
            NetworkZone::Loopback,
            NetworkZone::Lan,
            NetworkZone::LinkLocal,
            NetworkZone::Cgnat,
            NetworkZone::Wan,
        ] {
            zones.insert(z, Action::Block);
        }
        let changed = self.doc.flags[i] || self.doc.app_zones.get(&key) != Some(&zones);
        self.doc.flags[i] = false;
        self.doc.app_zones.insert(key, zones);
        if changed {
            self.rebuild();
        }
        changed
    }

    pub fn clear_app_zone(&mut self, path: &str, zone: rivet_policy::NetworkZone) {
        let key = path.to_lowercase();
        if let Some(zones) = self.doc.app_zones.get_mut(&key) {
            zones.remove(&zone);
            if zones.is_empty() {
                self.doc.app_zones.remove(&key);
            }
            self.rebuild();
        }
    }

    pub fn set_app_access(&mut self, i: usize, allowed: bool) -> bool {
        let Some(path) = self.doc.apps.get(i) else {
            return false;
        };
        let cleared = self.doc.app_zones.remove(&path.to_lowercase()).is_some();
        let changed = self.doc.flags[i] != allowed || cleared;
        self.doc.flags[i] = allowed;
        changed
    }

    pub fn add_app(&mut self, path: &str) -> Result<usize, String> {
        if !valid_path(path) {
            return Err("Некорректный путь программы".into());
        }
        if let Some(i) = self
            .doc
            .apps
            .iter()
            .position(|a| rivet_policy::same_app(a, path))
        {
            return Ok(i);
        }
        let i = self.doc.apps.len();
        self.doc.flags.insert(i, false);
        self.doc.added.insert(
            path.into(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
        self.doc.apps.push(path.to_owned());
        self.rebuild();
        Ok(i)
    }
    /// Register a rule and any referenced valid applications/services/SIDs as one atomic edit.
    /// Invalid drafts must not leave new applications behind in the profile.
    pub fn put_rule_auto_apps(
        &mut self,
        index: Option<usize>,
        rule: Rule,
    ) -> Result<(Option<usize>, usize), String> {
        let mut allowed_paths: HashSet<String> =
            self.doc.apps.iter().map(|a| a.to_lowercase()).collect();
        for app in &rule.apps {
            if !app.contains(['*', '?']) {
                if !valid_path(app) {
                    return Err(format!("Некорректный путь или имя приложения: {app}"));
                }
                allowed_paths.insert(app.to_lowercase());
            }
        }
        validate_rule(&rule, &allowed_paths)?;
        let mut first_app = None;
        for app in &rule.apps {
            if !app.contains(['*', '?']) {
                let idx = self.add_app(app)?;
                if first_app.is_none() {
                    first_app = Some(idx);
                }
            }
        }
        let i = if let Some(i) = index {
            *self.doc.rules.get_mut(i).ok_or("Правило не найдено")? = rule;
            i
        } else {
            self.doc.rules.push(rule);
            self.doc.flags.push(true);
            self.doc.rules.len() - 1
        };
        self.rebuild();
        Ok((first_app, i))
    }
    /// Register a running executable and its first rule as one edit. Invalid
    /// drafts must not leave a new application behind in the profile.
    pub fn add_scoped_rule(&mut self, rule: Rule) -> Result<(usize, usize), String> {
        let [path] = rule.apps.as_slice() else {
            return Err("Нужно одно приложение".into());
        };
        validate_rule(&rule, &HashSet::from([path.to_lowercase()]))?;
        let app = self.add_app(path)?;
        let index = self.doc.rules.len();
        self.doc.rules.push(rule);
        self.doc.flags.push(true);
        self.rebuild();
        Ok((app, index))
    }
    pub fn put_rule(&mut self, index: Option<usize>, rule: Rule) -> Result<usize, String> {
        validate_rule(
            &rule,
            &self.doc.apps.iter().map(|a| a.to_lowercase()).collect(),
        )?;
        let i = if let Some(i) = index {
            *self.doc.rules.get_mut(i).ok_or("Правило не найдено")? = rule;
            i
        } else {
            self.doc.rules.push(rule);
            self.doc.flags.push(true);
            self.doc.rules.len() - 1
        };
        self.rebuild();
        Ok(i)
    }
    pub fn remove_rule(&mut self, i: usize) -> Result<(), String> {
        if i >= self.doc.rules.len() {
            return Err("Правило не найдено".into());
        }
        if self.doc.rules[i].is_system && self.doc.rules[i].blocklist.is_none() {
            return Err("Системные правила нельзя удалять".into());
        }
        self.doc.rules.remove(i);
        self.doc.flags.remove(self.doc.apps.len() + i);
        self.rebuild();
        Ok(())
    }

    pub fn is_protected_app(path: &str) -> bool {
        let lower = path.to_lowercase();
        let base = lower.rsplit('\\').next().unwrap_or(&lower);
        matches!(
            base,
            "system" | "ntoskrnl.exe" | "svchost.exe" | "rivet-ui.exe" | "rivet-service.exe"
        )
    }

    /// Removes an application and strips it from single-app rules (protecting critical system binaries).
    pub fn remove_app(&mut self, index: usize) -> Result<String, String> {
        let path = self
            .doc
            .apps
            .get(index)
            .ok_or("Приложение не найдено")?
            .clone();
        if Self::is_protected_app(&path) {
            return Err("Системный процесс защищён от удаления".into());
        }
        self.doc.added.remove(&path);
        self.doc.app_zones.remove(&path.to_lowercase());
        self.doc.apps.remove(index);
        self.doc.flags.remove(index);
        // Remove rules exclusively targeting the deleted app; unlink from multi-app rules.
        let mut r_idx = 0;
        while r_idx < self.doc.rules.len() {
            let r = &mut self.doc.rules[r_idx];
            if !r.apps.is_empty() {
                r.apps.retain(|a| !rivet_policy::same_app(a, &path));
                if r.apps.is_empty() {
                    self.doc.rules.remove(r_idx);
                    self.doc.flags.remove(self.doc.apps.len() + r_idx);
                    continue;
                }
            }
            r_idx += 1;
        }
        self.rebuild();
        Ok(path)
    }

    pub fn missing_exe(p: &str) -> bool {
        let path = std::path::Path::new(p);
        p.as_bytes().get(1..3) == Some(b":\\")
            && p.to_lowercase().ends_with(".exe")
            && !Self::is_protected_app(p)
            && std::path::Path::new(&p[..3]).is_dir()
            && matches!(path.try_exists(), Ok(false))
    }
    /// Purges file-based applications whose executable no longer exists on disk
    /// (skipping protected entries, services, System, and UWP package SIDs).
    pub fn purge_unused(&mut self) -> usize {
        let missing: Vec<usize> = self
            .doc
            .apps
            .iter()
            .enumerate()
            .filter(|(_, p)| Self::missing_exe(p))
            .map(|(i, _)| i)
            .collect();
        let mut removed = 0;
        for idx in missing.into_iter().rev() {
            if self.remove_app(idx).is_ok() {
                removed += 1;
            }
        }
        removed
    }

    /// Disables all active rules whose timer (`expires_at`) has elapsed.
    pub fn purge_expired_timers(&mut self, now_unix: u64) -> usize {
        let offset = self.doc.apps.len();
        let mut disabled = 0;
        for (i, rule) in self.doc.rules.iter().enumerate() {
            if self.doc.flags[offset + i] && rule.is_expired(Some(now_unix)) {
                self.doc.flags[offset + i] = false;
                disabled += 1;
            }
        }
        if disabled > 0 {
            self.rebuild();
        }
        disabled
    }

    pub fn blocklist_mode(
        &self,
        category: rivet_policy::BlocklistCategory,
    ) -> rivet_policy::BlocklistMode {
        use rivet_policy::{Action, BlocklistMode};
        let offset = self.doc.apps.len();
        let mut active = self.doc.rules.iter().enumerate().filter(|(i, r)| {
            self.doc.flags[offset + i] && r.blocklist_category() == Some(category)
        });
        let Some((_, first)) = active.next() else {
            return BlocklistMode::Disabled;
        };
        let mut expected = rivet_policy::blocklist_rules(category, first.action);
        for rule in std::iter::once(first).chain(active.map(|(_, r)| r)) {
            let mut entry = rule.clone();
            entry.blocklist = Some(category);
            let Some(pos) = expected.iter().position(|r| r == &entry) else {
                return BlocklistMode::Mixed;
            };
            expected.swap_remove(pos);
        }
        if !expected.is_empty() {
            BlocklistMode::Mixed
        } else if first.action == Action::Block {
            BlocklistMode::Block
        } else {
            BlocklistMode::Allow
        }
    }
    /// Applies one of simplewall's 3 blocklist categories (Disabled / Allow / Block).
    pub fn apply_blocklist(
        &mut self,
        category: rivet_policy::BlocklistCategory,
        mode: rivet_policy::BlocklistMode,
    ) {
        if mode == rivet_policy::BlocklistMode::Mixed {
            return;
        }
        let mut idx = 0;
        while idx < self.doc.rules.len() {
            if self.doc.rules[idx].blocklist_category() == Some(category) {
                self.doc.rules.remove(idx);
                self.doc.flags.remove(self.doc.apps.len() + idx);
            } else {
                idx += 1;
            }
        }
        let action = match mode {
            rivet_policy::BlocklistMode::Mixed => unreachable!(),
            rivet_policy::BlocklistMode::Disabled => {
                self.rebuild();
                return;
            }
            rivet_policy::BlocklistMode::Allow => rivet_policy::Action::Allow,
            rivet_policy::BlocklistMode::Block => rivet_policy::Action::Block,
        };
        for rule in rivet_policy::blocklist_rules(category, action) {
            self.doc.rules.push(rule);
            self.doc.flags.push(true);
        }
        self.rebuild();
    }
    pub fn to_profile(&self) -> Profile {
        let disabled = self
            .doc
            .rules
            .iter()
            .zip(&self.doc.flags[self.doc.apps.len()..])
            .filter_map(|(r, on)| (!*on).then_some(r.clone()))
            .collect();
        Profile {
            version: 6,
            apps: self.doc.apps.clone(),
            added: self.doc.added.clone(),
            disabled,
            policy: self.policy.clone(),
        }
    }

    pub fn diff_from_original(&self) -> DocumentDiff {
        diff_documents(&self.original, &self.doc)
    }

    pub fn diagnostics(&self, now_unix: Option<u64>) -> Vec<Diagnostic> {
        analyze_document(&self.doc, now_unix)
    }

    /// Seed a new profile with the configured defaults.
    pub fn ensure_system_rules(&mut self) -> usize {
        self.add_system_rules(true)
    }

    /// Complete the desktop catalog without changing the active policy or
    /// committing a revision just because an existing profile was opened.
    pub fn complete_system_catalog(&mut self) {
        let clean = !self.dirty();
        let mut promoted = false;
        for existing in &mut self.doc.rules {
            if !existing.is_system
                && existing.blocklist.is_none()
                && rivet_policy::system_rule_by_name(&existing.name)
                    .is_some_and(|tpl| tpl.is_system)
            {
                existing.is_system = true;
                promoted = true;
            }
        }
        self.add_system_rules(false);
        if self.doc.allow_loopback {
            let offset = self.doc.apps.len();
            if let Some(pos) =
                self.doc.rules.iter().position(|r| {
                    r.is_system && r.name.eq_ignore_ascii_case("Loopback (localhost)")
                })
            {
                self.doc.flags[offset + pos] = true;
            }
            self.doc.allow_loopback = false;
            promoted = true;
        }
        if promoted {
            self.rebuild();
        }
        if clean {
            self.saved = self.doc.clone();
        }
    }
    fn add_system_rules(&mut self, defaults: bool) -> usize {
        let mut added = 0;
        for (rule, enabled) in rivet_policy::system_rules() {
            if self.doc.rules.iter().any(|existing| {
                existing.is_system && existing.name.eq_ignore_ascii_case(&rule.name)
            }) {
                continue;
            }
            self.doc.rules.push(rule);
            self.doc.flags.push(defaults && enabled);
            added += 1;
        }
        if added > 0 {
            self.rebuild();
        }
        added
    }

    pub fn toggle_service(&mut self, name: &str, allowed: bool) {
        self.doc
            .allowed_services
            .retain(|s| !s.eq_ignore_ascii_case(name));
        if allowed {
            self.doc.allowed_services.push(name.to_owned());
        }
        self.rebuild();
    }

    pub fn is_service_allowed(&self, name: &str) -> bool {
        self.doc
            .allowed_services
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name))
    }

    pub fn toggle_package(&mut self, family: &str, allowed: bool) {
        self.doc
            .allowed_packages
            .retain(|p| !p.eq_ignore_ascii_case(family));
        if allowed {
            self.doc.allowed_packages.push(family.to_owned());
        }
        self.rebuild();
    }

    pub fn is_package_allowed(&self, family: &str) -> bool {
        self.doc
            .allowed_packages
            .iter()
            .any(|p| p.eq_ignore_ascii_case(family))
    }

    pub fn rebuild(&mut self) {
        let (apps, rules) = self.doc.flags.split_at(self.doc.apps.len());
        self.policy.app_zones = self.doc.app_zones.clone();
        self.policy.allowed_apps = self
            .doc
            .apps
            .iter()
            .zip(apps)
            .filter(|(_, on)| **on)
            .map(|(a, _)| a.clone())
            .collect();
        self.policy.rules = self
            .doc
            .rules
            .iter()
            .zip(rules)
            .filter(|(_, on)| **on)
            .map(|(r, _)| r.clone())
            .collect();
        self.policy.allowed_services = self.doc.allowed_services.clone();
        self.policy.allowed_packages = self.doc.allowed_packages.clone();
        self.policy.network_profile = self.doc.network_profile;
        self.policy.block_outbound = self.doc.block_outbound;
        self.policy.block_inbound = self.doc.block_inbound;
        self.policy.allow_loopback = self.doc.allow_loopback;
    }
}

pub fn storage(bytes: &[u8]) -> Result<Store, String> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA недоступен")?;
    let dir = std::path::PathBuf::from(root).join("Rivetwall");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Store::open(&dir.join("simulator.db"), bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rivet_policy::{Action, Direction, Flow};
    #[test]
    fn backup_preserves_policy_and_app_dates() {
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let path = r"C:\Demo\Added.exe";
        m.add_app(path).unwrap();
        m.toggle_package("Test_123", true);
        m.toggle_service("Dnscache", true);
        let restored = Model::from_backup(&m.backup().unwrap()).unwrap();
        assert_eq!(m.doc, restored.doc);
        assert!(!restored.dirty());
        assert_eq!(
            rivet_import::parse(rivet_import::export_xml(&m.to_profile()).as_bytes())
                .unwrap()
                .added,
            m.doc.added
        );
        assert!(Model::from_backup(br#"{"apps":["System"],"rules":[],"flags":[]}"#).is_err());
    }
    #[test]
    fn missing_ignores_services_and_special_paths() {
        for p in [
            "System",
            "Dnscache",
            "S-1-15-2-1",
            r"C:\unknown.dll",
            r"\Device\HarddiskVolume2\anything.exe",
        ] {
            assert!(!Model::missing_exe(p))
        }
    }
    #[test]
    fn catalog_keeps_scopes_flags_and_user_rules_across_formats() {
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/empty.xml")).unwrap());
        let expected_total = rivet_policy::system_rules().len();
        let expected_enabled = rivet_policy::system_rules()
            .into_iter()
            .filter(|(_, on)| *on)
            .count();
        assert_eq!(m.ensure_system_rules(), expected_total);
        assert_eq!(m.policy.rules.len(), expected_enabled);
        assert!(m.doc.apps.is_empty());
        assert!(m.doc.rules.iter().all(|r| r.is_system));
        let lookup = |name: &str| m.doc.rules.iter().find(|r| r.name == name).unwrap();
        assert_eq!(lookup("IGMP").protocol, Some(2));
        assert_eq!(lookup("ICMPv4").protocol, Some(1));
        assert_eq!(lookup("IMAP").remote.len(), 2);
        assert_eq!(lookup("POP3").remote.len(), 2);
        assert_eq!(lookup("SMTP").remote.len(), 4);
        assert_eq!(lookup("DHCP").local.len(), 2);
        assert_eq!(lookup("SMB [inbound]").local[0].input(), "445");
        assert_eq!(lookup("RDP [inbound]").local[0].input(), "3389");
        assert_eq!(
            lookup("Windows Update Delivery service").apps,
            ["DoSvc", "UsoSvc"]
        );
        assert_eq!(lookup("Printer Service").apps, ["Spooler"]);
        assert_eq!(lookup("mDNS").remote.len(), 2);
        assert!(m.remove_rule(0).is_err());
        assert_eq!(Model::from_backup(&m.backup().unwrap()).unwrap().doc, m.doc);
        let xml = rivet_import::export_xml(&m.to_profile());
        let p = rivet_import::parse(xml.as_bytes()).unwrap();
        assert_eq!(p.policy.rules, m.policy.rules);
        assert_eq!(p.disabled.len(), expected_total - expected_enabled);
    }
    #[test]
    fn filling_an_existing_profile_does_not_enable_rules_or_change_apps() {
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let old = m.doc.clone();
        let active = m.policy.rules.clone();
        m.complete_system_catalog();
        m.complete_system_catalog();
        assert_eq!(
            m.doc.rules.len(),
            old.rules.len() + rivet_policy::system_rules().len()
        );
        assert_eq!(m.doc.apps, old.apps);
        assert_eq!(m.policy.rules, active);
        assert!(!m.dirty());
        m.backup().unwrap();
    }
    #[test]
    fn category_changes_preserve_user_names_and_recognize_legacy_and_mixed_states() {
        use rivet_policy::{BlocklistCategory::Spyware, BlocklistMode as Mode};
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/empty.xml")).unwrap());
        let mut user = rivet_policy::blocklist_rules(Spyware, Action::Block).remove(0);
        user.is_system = false;
        user.blocklist = None;
        m.put_rule(None, user.clone()).unwrap();
        assert_eq!(m.blocklist_mode(Spyware), Mode::Disabled);
        m.apply_blocklist(Spyware, Mode::Allow);
        assert_eq!(m.blocklist_mode(Spyware), Mode::Allow);
        for r in &mut m.doc.rules {
            r.blocklist = None;
        }
        assert_eq!(m.blocklist_mode(Spyware), Mode::Allow);
        m.doc.flags[1] = false;
        assert_eq!(m.blocklist_mode(Spyware), Mode::Mixed);
        m.apply_blocklist(Spyware, Mode::Block);
        assert_eq!(m.blocklist_mode(Spyware), Mode::Block);
        let xml = rivet_import::export_xml(&m.to_profile());
        let mut loaded = Model::new(rivet_import::parse(xml.as_bytes()).unwrap());
        assert_eq!(loaded.blocklist_mode(Spyware), Mode::Block);
        loaded.apply_blocklist(Spyware, Mode::Disabled);
        assert_eq!(loaded.doc.rules, vec![user]);
        assert_eq!(loaded.doc.flags, vec![true]);
    }

    #[test]
    fn undo_resets_blocklist_mode() {
        use rivet_policy::{BlocklistCategory::Spyware, BlocklistMode};
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        m.apply_blocklist(Spyware, BlocklistMode::Block);
        assert_eq!(m.blocklist_mode(Spyware), BlocklistMode::Block);
        m.undo();
        assert_eq!(m.blocklist_mode(Spyware), BlocklistMode::Disabled);
    }
    #[test]
    fn disabled_rule_can_be_enabled_and_reverted() {
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let f = Flow {
            app: r"C:\Demo\Client.exe",
            direction: Direction::Out,
            protocol: 6,
            remote: "192.168.1.10:80".parse().unwrap(),
        };
        assert_eq!(m.policy.explain(&f).action, Action::Block);
        *m.doc.flags.last_mut().unwrap() = true;
        m.rebuild();
        assert_eq!(m.policy.explain(&f).action, Action::Allow);
        m.doc.flags.clone_from(&m.original.flags);
        m.rebuild();
        assert_eq!(m.policy.explain(&f).action, Action::Block);
    }

    #[test]
    fn system_rules_are_idempotent_and_diagnostics_catch_shadowed_and_expired() {
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let first = m.ensure_system_rules();
        assert!(first >= 6);
        assert_eq!(m.ensure_system_rules(), 0);
        assert!(!m.diff_from_original().is_empty());

        // Add an expired rule and verify diagnostics flags it.
        let mut exp = rivet_policy::AppPreset::HttpsOnly.build(r"C:\Demo\Client.exe");
        exp.expires_at = Some(100);
        m.put_rule(None, exp).unwrap();
        let diags = m.diagnostics(Some(200));
        assert!(diags.iter().any(|d| d.message.contains("Истёк таймер")));

        // Timer expiration disables the rule automatically.
        assert_eq!(m.purge_expired_timers(200), 1);
        assert_eq!(m.purge_expired_timers(200), 0);

        // Protected apps cannot be removed; regular apps can.
        let svc_idx = m.add_app(r"C:\Windows\System32\svchost.exe").unwrap();
        assert!(m.remove_app(svc_idx).is_err());
        let custom_idx = m.add_app(r"C:\Demo\Removable.exe").unwrap();
        assert!(m.remove_app(custom_idx).is_ok());

        // Blocklist categories toggle cleanly without duplicates.
        m.apply_blocklist(
            rivet_policy::BlocklistCategory::Spyware,
            rivet_policy::BlocklistMode::Block,
        );
        let spy_count = m
            .doc
            .rules
            .iter()
            .filter(|r| {
                r.name
                    .starts_with(rivet_policy::BlocklistCategory::Spyware.prefix())
            })
            .count();
        assert!(spy_count >= 2);
        m.apply_blocklist(
            rivet_policy::BlocklistCategory::Spyware,
            rivet_policy::BlocklistMode::Disabled,
        );
        assert_eq!(
            m.doc
                .rules
                .iter()
                .filter(|r| r
                    .name
                    .starts_with(rivet_policy::BlocklistCategory::Spyware.prefix()))
                .count(),
            0
        );
    }

    #[test]
    fn block_app_all_and_five_zone_normalization_avoid_contradictions() {
        use rivet_policy::NetworkZone;
        let mut m =
            Model::new(rivet_import::parse(include_bytes!("../../../fixtures/demo.xml")).unwrap());
        let app = m.doc.apps[0].clone();
        let rules_before = m.doc.rules.len();
        m.set_app_access(0, true);
        m.rebuild();
        assert!(m.doc.flags[0]);

        // Blocking all 5 zones clears general access without creating a rule.
        assert!(m.block_app_all(0));
        assert!(!m.doc.flags[0]);
        assert_eq!(m.doc.rules.len(), rules_before);
        for addr in ["127.0.0.1:443", "192.168.1.1:443", "203.0.113.1:443"] {
            let f = Flow {
                app: &app,
                direction: Direction::Out,
                protocol: 6,
                remote: addr.parse().unwrap(),
            };
            assert_eq!(m.policy.explain(&f).action, Action::Block);
        }

        // Allowing all 5 zones individually normalizes to general access (no redundant zone map).
        for z in [
            NetworkZone::Loopback,
            NetworkZone::Lan,
            NetworkZone::LinkLocal,
            NetworkZone::Cgnat,
            NetworkZone::Wan,
        ] {
            m.set_app_zone(&app, z, Action::Allow).unwrap();
        }
        assert!(m.doc.flags[0]);
        assert!(!m.doc.app_zones.contains_key(&app.to_lowercase()));
    }

    #[test]
    fn combine_and_split_multi_ip_port_inputs() {
        // Multiple IPs + multiple ports/ranges produce Cartesian product and round-trip cleanly.
        let eps =
            combine_remote_inputs("1.1.1.1, 8.8.8.8; 10.0.0.0/8", "80, 443; 8000-8080", false)
                .unwrap();
        assert_eq!(eps.len(), 9);
        let (ips, ports) = split_remote_for_editor(&eps, false);
        assert_eq!(ips, "1.1.1.1/32; 8.8.8.8/32; 10.0.0.0/8");
        assert_eq!(ports, "80; 443; 8000-8080");

        // Multiple ports with domains (no explicit IPs) stay port-only for DNS expansion.
        let dom_ports = combine_remote_inputs("", "80; 443; 8443", true).unwrap();
        assert_eq!(dom_ports.len(), 3);
        assert!(dom_ports.iter().all(|e| e.network().is_none()));
        let (d_ips, d_ports) = split_remote_for_editor(&dom_ports, true);
        assert!(d_ips.is_empty());
        assert_eq!(d_ports, "80; 443; 8443");

        // Domains only (empty IPs and empty ports) yield wildcard endpoint.
        let dom_only = combine_remote_inputs("", "", true).unwrap();
        assert_eq!(dom_only, vec![Endpoint::default()]);
        let (o_ips, o_ports) = split_remote_for_editor(&dom_only, true);
        assert!(o_ips.is_empty());
        assert!(o_ports.is_empty());

        // Multi-line lists with blank lines, trailing commas, and comments.
        let multiline_ips =
            "10.0.0.1\n10.0.0.2\n10.0.0.3\n\n10.0.0.4,\n10.0.0.5,\n10.0.0.6,\n# comment\n";
        let multiline_ports = "80,\n443,\n8000-8080,\n";
        let multi = combine_remote_inputs(multiline_ips, multiline_ports, false).unwrap();
        assert_eq!(multi.len(), 6 * 3);
        let doms =
            rivet_policy::parse_domains("api.github.com,\n*.example.org\n\ncloudflare.com;\n")
                .unwrap();
        assert_eq!(
            doms,
            vec!["api.github.com", "*.example.org", "cloudflare.com"]
        );
    }
}
