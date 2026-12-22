//! Pure, offline model of the Rivetwall firewall policy (rules, ranges, zones, wildcards, timers).
#![forbid(unsafe_code)]

pub mod presets;
pub mod zone;

pub use presets::{
    AppPreset, BlocklistCategory, BlocklistMode, NetworkProfile, blocklist_rules,
    system_rule_by_name, system_rules,
};
pub use zone::NetworkZone;

use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Direction {
    Out,
    In,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Action {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Family {
    V4,
    V6,
    Any,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Endpoint {
    network: Option<IpNet>,
    port: Option<u16>,
    #[serde(default)]
    port_end: Option<u16>,
}

fn parse_port_spec(s: &str) -> Option<(u16, Option<u16>)> {
    if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a.trim().parse().ok()?;
        let end: u16 = b.trim().parse().ok()?;
        if start <= end {
            return Some((start, (end > start).then_some(end)));
        }
        return None;
    }
    let port: u16 = s.trim().parse().ok()?;
    Some((port, None))
}

impl FromStr for Endpoint {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if let Ok(addr) = s.parse::<SocketAddr>() {
            return Ok(Self {
                network: Some(addr.ip().into()),
                port: Some(addr.port()),
                port_end: None,
            });
        }
        if let Some((start, end)) = parse_port_spec(s) {
            return Ok(Self {
                network: None,
                port: Some(start),
                port_end: end,
            });
        }
        // Support `ip:start-end` or `[v6]:start-end`
        if let Some((host_part, port_part)) = s.rsplit_once(':')
            && let Some((start, end)) = parse_port_spec(port_part)
        {
            let host = host_part
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host_part);
            if let Ok(net) = host
                .parse::<IpNet>()
                .or_else(|_| host.parse::<IpAddr>().map(IpNet::from))
            {
                return Ok(Self {
                    network: Some(net),
                    port: Some(start),
                    port_end: end,
                });
            }
        }
        let network = s
            .parse::<IpNet>()
            .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| format!("неподдерживаемый адрес или порт «{s}»"))?;
        Ok(Self {
            network: Some(network),
            port: None,
            port_end: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Rule {
    pub name: String,
    pub apps: Vec<String>,
    pub direction: Direction,
    pub protocol: Option<u8>,
    pub family: Family,
    pub remote: Vec<Endpoint>,
    #[serde(default)]
    pub local: Vec<Endpoint>,
    pub action: Action,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub until_pid: Option<u32>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub zone: Option<NetworkZone>,
    #[serde(default)]
    pub interface_luid: Option<u64>,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocklist: Option<BlocklistCategory>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

/// Parses and validates a list of domain names separated by newlines, `;`, `,`, or whitespace.
/// Supports exact hostnames (`api.github.com`) and wildcard prefixes (`*.github.com`),
/// ignoring blank lines, trailing separators, and `#` comments.
pub fn parse_domains(input: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for line in input.lines() {
        let line = line.split('#').next().unwrap_or("");
        for raw in line.split(|c: char| c == ';' || c == ',' || c.is_whitespace()) {
            let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            let host = trimmed.strip_prefix("*.").unwrap_or(&trimmed);
            if host.is_empty()
                || !host.contains('.')
                || host.len() > 253
                || host.split('.').any(|lbl| {
                    lbl.is_empty()
                        || lbl.len() > 63
                        || lbl.starts_with('-')
                        || lbl.ends_with('-')
                        || !lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(format!("Некорректный домен: «{raw}»"));
            }
            if !out.contains(&trimmed) {
                out.push(trimmed);
            }
        }
    }
    Ok(out)
}

impl Rule {
    pub fn default_empty() -> Self {
        Self {
            name: String::new(),
            apps: Vec::new(),
            direction: Direction::Out,
            protocol: Some(6),
            family: Family::Any,
            remote: vec![Endpoint::default()],
            local: Vec::new(),
            action: Action::Block,
            comment: String::new(),
            expires_at: None,
            until_pid: None,
            service: None,
            package: None,
            zone: None,
            interface_luid: None,
            is_system: false,
            blocklist: None,
            domains: Vec::new(),
        }
    }

    pub fn is_expired(&self, now_unix: Option<u64>) -> bool {
        match (self.expires_at, now_unix) {
            (Some(exp), Some(now)) => now >= exp,
            _ => false,
        }
    }
}

#[derive(Debug)]
pub struct Flow<'a> {
    pub app: &'a str,
    pub direction: Direction,
    pub protocol: u8,
    pub remote: SocketAddr,
}

pub type ZoneAccess = std::collections::BTreeMap<NetworkZone, Action>;
pub type AppZones = std::collections::BTreeMap<String, ZoneAccess>;

#[derive(Debug, Clone)]
pub struct Policy {
    pub app_zones: AppZones,
    pub rules: Vec<Rule>,
    pub allowed_apps: Vec<String>,
    pub allowed_services: Vec<String>,
    pub allowed_packages: Vec<String>,
    pub network_profile: NetworkProfile,
    pub block_outbound: bool,
    pub block_inbound: bool,
    pub allow_loopback: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            app_zones: AppZones::new(),
            rules: Vec::new(),
            allowed_apps: Vec::new(),
            allowed_services: Vec::new(),
            allowed_packages: Vec::new(),
            network_profile: NetworkProfile::Standard,
            block_outbound: true,
            block_inbound: true,
            allow_loopback: false,
        }
    }
}

#[derive(Debug)]
pub struct Decision<'a> {
    pub action: Action,
    pub reason: &'a str,
    pub matches: Vec<&'a str>,
}

/// Case-insensitive glob matcher supporting `*` and `?` for versioned Windows paths.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn same_app(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || (!a.is_ascii() && a.to_lowercase() == b.to_lowercase())
}

pub fn app_matches(pattern: &str, app: &str) -> bool {
    if pattern.contains(['*', '?']) {
        wildcard_match(pattern, app)
    } else {
        same_app(pattern, app)
    }
}

impl Rule {
    fn matches(&self, f: &Flow<'_>, local: Option<SocketAddr>, now_unix: Option<u64>) -> bool {
        if self.is_expired(now_unix) {
            return false;
        }
        let ip = f.remote.ip();
        let local_ok = self.local.is_empty()
            || local.is_some_and(|loc| {
                let lip = loc.ip();
                self.local.iter().any(|e| {
                    e.network.is_none_or(|n| n.contains(&lip)) && e.matches_port(loc.port())
                })
            });
        local_ok
            && (self.apps.is_empty() || self.apps.iter().any(|a| app_matches(a, f.app)))
            && (self.direction == Direction::Both || self.direction == f.direction)
            && self.protocol.is_none_or(|p| p == f.protocol)
            && (self.family == Family::Any || (self.family == Family::V4) == ip.is_ipv4())
            && self.zone.is_none_or(|z| NetworkZone::classify(ip) == z)
            && self.remote.iter().any(|e| {
                e.network.is_none_or(|n| n.contains(&ip)) && e.matches_port(f.remote.port())
            })
    }
}

impl Policy {
    pub fn allowed_app_count(&self) -> usize {
        let mut count = self.allowed_apps.len();
        if !self.app_zones.is_empty() {
            let full: std::collections::HashSet<_> =
                self.allowed_apps.iter().map(|a| a.to_lowercase()).collect();
            count += self
                .app_zones
                .iter()
                .filter(|(path, zones)| {
                    zones.values().any(|a| *a == Action::Allow) && !full.contains(*path)
                })
                .count();
        }
        count
    }
    pub fn explain(&self, f: &Flow<'_>) -> Decision<'_> {
        self.explain_with_local(f, None, None)
    }

    pub fn explain_at(&self, f: &Flow<'_>, now_unix: Option<u64>) -> Decision<'_> {
        self.explain_with_local(f, None, now_unix)
    }

    pub fn has_wildcards(&self) -> bool {
        self.allowed_apps.iter().any(|a| a.contains(['*', '?']))
            || self
                .rules
                .iter()
                .any(|r| r.apps.iter().any(|a| a.contains(['*', '?'])))
    }

    /// Expands wildcard app patterns and filters out missing on-disk EXE paths for live WFP.
    /// Rules whose app list consisted solely of unmatched wildcards or missing files are omitted (never widened to global).
    pub fn prepare_for_live<F, G>(&self, resolve_wildcard: F, file_exists: G) -> (Self, Vec<String>)
    where
        F: Fn(&str) -> Vec<String>,
        G: Fn(&str) -> bool,
    {
        let is_disk_path =
            |s: &str| s.contains(['\\', '/', ':']) && !s.eq_ignore_ascii_case("System");
        let mut skipped = Vec::new();
        let mut out = self.clone();

        let mut resolved_apps = Vec::new();
        for app in &self.allowed_apps {
            if app.contains(['*', '?']) {
                let found = resolve_wildcard(app);
                if found.is_empty() {
                    skipped.push(app.clone());
                } else {
                    resolved_apps.extend(found);
                }
            } else if is_disk_path(app) && !file_exists(app) {
                skipped.push(app.clone());
            } else {
                resolved_apps.push(app.clone());
            }
        }
        out.allowed_apps = resolved_apps;
        out.app_zones.retain(|app, _| {
            if is_disk_path(app) && !file_exists(app) {
                skipped.push(app.clone());
                false
            } else {
                true
            }
        });

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|t| t.as_secs());
        let mut resolved_rules = Vec::with_capacity(self.rules.len());
        for rule in &self.rules {
            if rule.is_expired(now) {
                continue;
            }
            if rule.apps.is_empty() {
                resolved_rules.push(rule.clone());
                continue;
            }
            let mut apps = Vec::new();
            for app in &rule.apps {
                if app.contains(['*', '?']) {
                    let found = resolve_wildcard(app);
                    if found.is_empty() {
                        skipped.push(app.clone());
                    } else {
                        apps.extend(found);
                    }
                } else if is_disk_path(app) && !file_exists(app) {
                    skipped.push(app.clone());
                } else {
                    apps.push(app.clone());
                }
            }
            if !apps.is_empty() {
                let mut r = rule.clone();
                r.apps = apps;
                resolved_rules.push(r);
            }
        }
        out.rules = resolved_rules;
        (out, skipped)
    }

    /// Expands rules that specify DNS domains (`rule.domains`) into concrete IP endpoints
    /// using the supplied resolver. Preserves any port filters from `rule.remote`.
    /// A domain-only rule whose domains fail to resolve is omitted so it never widens to `*`.
    pub fn expand_domains<F: Fn(&str) -> Vec<IpAddr>>(&mut self, resolve: F) {
        let mut next_rules = Vec::with_capacity(self.rules.len());
        for mut rule in std::mem::take(&mut self.rules) {
            if rule.domains.is_empty() {
                next_rules.push(rule);
                continue;
            }
            let explicit_ip_endpoints: Vec<Endpoint> = rule
                .remote
                .iter()
                .filter(|e| e.network.is_some())
                .cloned()
                .collect();
            let port_templates: Vec<(Option<u16>, Option<u16>)> = {
                let ports: Vec<_> = rule
                    .remote
                    .iter()
                    .filter(|e| e.network.is_none() && e.port.is_some())
                    .map(|e| (e.port, e.port_end))
                    .collect();
                if ports.is_empty() {
                    vec![(None, None)]
                } else {
                    ports
                }
            };

            let mut resolved_ips = Vec::new();
            for dom in &rule.domains {
                if let Some(base) = dom.strip_prefix("*.") {
                    for candidate in [base.to_string(), format!("www.{base}")] {
                        for ip in resolve(&candidate) {
                            if !resolved_ips.contains(&ip) {
                                resolved_ips.push(ip);
                            }
                        }
                    }
                } else {
                    for ip in resolve(dom) {
                        if !resolved_ips.contains(&ip) {
                            resolved_ips.push(ip);
                        }
                    }
                }
            }

            let mut expanded = explicit_ip_endpoints;
            for ip in resolved_ips {
                if (rule.family == Family::V4 && !ip.is_ipv4())
                    || (rule.family == Family::V6 && !ip.is_ipv6())
                {
                    continue;
                }
                for &(port, port_end) in &port_templates {
                    expanded.push(Endpoint {
                        network: Some(ip.into()),
                        port,
                        port_end,
                    });
                }
            }
            if !expanded.is_empty() {
                rule.remote = expanded;
                next_rules.push(rule);
            }
        }
        self.rules = next_rules;
    }

    /// Expands wildcard app patterns into concrete on-disk paths for WFP compilation.
    /// Rules whose app list consisted solely of unmatched wildcards are omitted (never widened to global).
    pub fn expand_wildcards<F: Fn(&str) -> Vec<String>>(&self, resolve: F) -> Self {
        self.prepare_for_live(resolve, |_| true).0
    }

    pub fn explain_with_local(
        &self,
        f: &Flow<'_>,
        local: Option<SocketAddr>,
        now_unix: Option<u64>,
    ) -> Decision<'_> {
        let zone = NetworkZone::classify(f.remote.ip());
        match self.network_profile {
            NetworkProfile::Offline => {
                return Decision {
                    action: Action::Block,
                    reason: "Сетевой профиль: Офлайн",
                    matches: vec!["Сетевой профиль: Офлайн"],
                };
            }
            NetworkProfile::Public
                if f.direction == Direction::In && zone != NetworkZone::Loopback =>
            {
                return Decision {
                    action: Action::Block,
                    reason: "Сетевой профиль: Публичная сеть",
                    matches: vec!["Сетевой профиль: Публичная сеть"],
                };
            }
            NetworkProfile::VpnOnly if zone == NetworkZone::Wan => {
                return Decision {
                    action: Action::Block,
                    reason: "Сетевой профиль: Только VPN",
                    matches: vec!["Сетевой профиль: Только VPN"],
                };
            }
            _ => {}
        }

        let mut matches = Vec::new();
        let mut winner = None;
        for rule in self.rules.iter().filter(|r| r.matches(f, local, now_unix)) {
            matches.push(rule.name.as_str());
            if winner.is_none()
                || (rule.action == Action::Block && matches!(winner, Some((Action::Allow, _))))
            {
                winner = Some((rule.action, rule.name.as_str()));
            }
        }
        if let Some(&action) = self
            .app_zones
            .get(&f.app.to_lowercase())
            .and_then(|zones| zones.get(&zone))
        {
            let name = "Доступ приложения по зоне";
            matches.push(name);
            winner.get_or_insert((action, name));
        }
        if self.allow_loopback && zone == NetworkZone::Loopback {
            let name = "Разрешение Loopback";
            matches.push(name);
            winner.get_or_insert((Action::Allow, name));
        }
        if self.allowed_apps.iter().any(|a| app_matches(a, f.app)) {
            let name = "Разрешение приложения";
            matches.push(name);
            winner.get_or_insert((Action::Allow, name));
        }
        let default = match f.direction {
            Direction::Out if !self.block_outbound => {
                (Action::Allow, "Разрешение исходящих по умолчанию")
            }
            Direction::In if !self.block_inbound => {
                (Action::Allow, "Разрешение входящих по умолчанию")
            }
            _ => (Action::Block, "Запрет по умолчанию"),
        };
        let (action, reason) = winner.unwrap_or(default);
        Decision {
            action,
            reason,
            matches,
        }
    }
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.network, self.port, self.port_end) {
            (Some(net), Some(start), Some(end)) => write!(f, "{net}:{start}-{end}"),
            (Some(net), Some(port), None) => write!(f, "{}", SocketAddr::new(net.addr(), port)),
            (Some(net), None, _) => write!(f, "{net}"),
            (None, Some(start), Some(end)) => write!(f, "Порты {start}-{end}"),
            (None, Some(port), None) => write!(f, "Порт {port}"),
            (None, None, _) => f.write_str("Любой адрес"),
        }
    }
}

impl Endpoint {
    pub fn from_parts(network: Option<IpNet>, port: Option<u16>, port_end: Option<u16>) -> Self {
        Self {
            network,
            port,
            port_end: port
                .and(port_end)
                .filter(|&end| port.is_some_and(|s| end > s)),
        }
    }

    pub fn network(&self) -> Option<IpNet> {
        self.network
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn port_end(&self) -> Option<u16> {
        self.port_end
    }

    pub fn port_range(&self) -> Option<(u16, u16)> {
        self.port
            .map(|start| (start, self.port_end.unwrap_or(start)))
    }

    pub fn matches_port(&self, port: u16) -> bool {
        match self.port_range() {
            Some((start, end)) => port >= start && port <= end,
            None => true,
        }
    }

    pub fn input(&self) -> String {
        match (self.network, self.port, self.port_end) {
            (None, None, _) => "*".into(),
            (None, Some(start), Some(end)) => format!("{start}-{end}"),
            (None, Some(p), None) => p.to_string(),
            (Some(net), Some(start), Some(end)) => format!("{net}:{start}-{end}"),
            _ => self.to_string(),
        }
    }

    pub fn valid_for(&self, family: Family) -> bool {
        self.network
            .is_none_or(|n| family == Family::Any || (family == Family::V4) == n.addr().is_ipv4())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_ranges_wildcards_zones_and_timers_work() {
        let ep: Endpoint = "192.168.1.0/24:8000-8080".parse().unwrap();
        assert_eq!(ep.port_range(), Some((8000, 8080)));
        assert!(ep.matches_port(8040));
        assert!(!ep.matches_port(8081));

        assert!(wildcard_match(
            r"C:\Users\*\AppData\Local\Discord\app-*\Discord.exe",
            r"C:\Users\reality\AppData\Local\Discord\app-1.0.9163\Discord.exe"
        ));
        assert!(!wildcard_match(
            r"C:\Users\*\Discord.exe",
            r"C:\Users\reality\Other.exe"
        ));

        let mut rule = AppPreset::LanOnly.build(r"C:\Demo\App.exe");
        rule.expires_at = Some(1_000);
        let policy = Policy {
            rules: vec![rule],
            ..Policy::default()
        };
        let flow = Flow {
            app: r"C:\Demo\App.exe",
            direction: Direction::Out,
            protocol: 6,
            remote: "192.168.1.50:443".parse().unwrap(),
        };
        assert_eq!(policy.explain_at(&flow, Some(500)).action, Action::Allow);
        assert_eq!(policy.explain_at(&flow, Some(1_000)).action, Action::Block);
        let (live, _) = policy.prepare_for_live(|_| vec![], |_| true);
        assert!(live.rules.is_empty());
    }

    #[test]
    fn network_profiles_defaults_and_wildcard_expansion() {
        let mut policy = Policy {
            allowed_apps: vec![r"C:\Demo\App.exe".into()],
            ..Policy::default()
        };
        let wan_out = Flow {
            app: r"C:\Demo\App.exe",
            direction: Direction::Out,
            protocol: 6,
            remote: "203.0.113.10:443".parse().unwrap(),
        };
        let vpn_out = Flow {
            remote: "100.64.1.5:443".parse().unwrap(),
            ..wan_out
        };
        let lan_in = Flow {
            direction: Direction::In,
            remote: "192.168.1.5:8080".parse().unwrap(),
            ..wan_out
        };

        policy.network_profile = NetworkProfile::Offline;
        assert_eq!(policy.explain(&wan_out).action, Action::Block);
        assert_eq!(policy.explain(&vpn_out).action, Action::Block);

        policy.network_profile = NetworkProfile::VpnOnly;
        assert_eq!(policy.explain(&wan_out).action, Action::Block);
        assert_eq!(policy.explain(&vpn_out).action, Action::Allow);

        policy.network_profile = NetworkProfile::Public;
        assert_eq!(policy.explain(&lan_in).action, Action::Block);
        assert_eq!(policy.explain(&wan_out).action, Action::Allow);

        policy.network_profile = NetworkProfile::Standard;
        policy.allowed_apps.clear();
        policy.block_outbound = false;
        assert_eq!(policy.explain(&wan_out).action, Action::Allow);
        assert_eq!(policy.explain(&lan_in).action, Action::Block);

        // Unmatched wildcard rule must be dropped, never widened to global.
        policy.rules.push(Rule {
            name: "Wildcard".into(),
            apps: vec![r"C:\Missing\app-*\demo.exe".into()],
            action: Action::Allow,
            ..Rule::default_empty()
        });
        assert!(policy.has_wildcards());
        let expanded = policy.expand_wildcards(|_| Vec::new());
        assert!(expanded.rules.is_empty());
    }

    #[test]
    fn domain_rule_expands_ports_and_never_widens_on_empty_dns() {
        assert_eq!(
            parse_domains("api.github.com; *.Example.ORG ").unwrap(),
            vec!["api.github.com", "*.example.org"]
        );
        assert!(parse_domains("not_a_domain").is_err());

        let mut p = Policy::default();
        let mut r_ok = Rule::default_empty();
        r_ok.name = "github".into();
        r_ok.action = Action::Allow;
        r_ok.remote = vec!["443".parse().unwrap()];
        r_ok.domains = vec!["api.github.com".into()];

        let mut r_miss = Rule::default_empty();
        r_miss.name = "missing".into();
        r_miss.action = Action::Allow;
        r_miss.domains = vec!["nxdomain.invalid".into()];

        p.rules = vec![r_ok, r_miss];
        p.expand_domains(|host| {
            if host == "api.github.com" {
                vec!["140.82.121.6".parse().unwrap()]
            } else {
                Vec::new()
            }
        });
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].name, "github");
        let hit = Flow {
            app: r"C:\Demo\App.exe",
            direction: Direction::Out,
            protocol: 6,
            remote: "140.82.121.6:443".parse().unwrap(),
        };
        let wrong_port = Flow {
            app: r"C:\Demo\App.exe",
            direction: Direction::Out,
            protocol: 6,
            remote: "140.82.121.6:80".parse().unwrap(),
        };
        assert_eq!(p.explain(&hit).action, Action::Allow);
        assert_eq!(p.explain(&wrong_port).action, Action::Block);
    }
}
