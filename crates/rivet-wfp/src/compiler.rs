//! Pure, deterministic compiler from `rivet_policy::Policy` into WFP filter descriptors.
use crate::aggregate::{IpRange, merge_v4, merge_v6};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rivet_policy::{Action, Direction, Family, Flow, Policy};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;

/// Rivetwall's dedicated WFP provider GUID (v4 random, fixed per product).
pub const PROVIDER_GUID: &str = "7f4a2e10-9c83-4d2b-a5f1-3e8b6c19d401";
/// Rivetwall's dedicated WFP sublayer GUID.
pub const SUBLAYER_GUID: &str = "7f4a2e10-9c83-4d2b-a5f1-3e8b6c19d402";
/// Sublayer weight chosen below VPN kill-switch layers (0xFFFF) and above default Windows layers.
pub const SUBLAYER_WEIGHT: u16 = 0x7FFF;

pub const WEIGHT_PROFILE_BLOCK: u8 = 15;
pub const WEIGHT_EXPLICIT_BLOCK: u8 = 14;
pub const WEIGHT_EXPLICIT_ALLOW: u8 = 12;
pub const WEIGHT_LOOPBACK_ALLOW: u8 = 9;
pub const WEIGHT_APP_ALLOW: u8 = 8;
pub const WEIGHT_DEFAULT_BLOCK: u8 = 1;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum WfpLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
}

impl WfpLayer {
    pub fn name(self) -> &'static str {
        match self {
            Self::AleAuthConnectV4 => "ALE_AUTH_CONNECT_V4",
            Self::AleAuthConnectV6 => "ALE_AUTH_CONNECT_V6",
            Self::AleAuthRecvAcceptV4 => "ALE_AUTH_RECV_ACCEPT_V4",
            Self::AleAuthRecvAcceptV6 => "ALE_AUTH_RECV_ACCEPT_V6",
        }
    }

    pub fn is_v4(self) -> bool {
        matches!(self, Self::AleAuthConnectV4 | Self::AleAuthRecvAcceptV4)
    }

    pub fn direction(self) -> Direction {
        match self {
            Self::AleAuthConnectV4 | Self::AleAuthConnectV6 => Direction::Out,
            Self::AleAuthRecvAcceptV4 | Self::AleAuthRecvAcceptV6 => Direction::In,
        }
    }

    pub fn for_flow(f: &Flow<'_>) -> Option<Self> {
        match (f.direction, f.remote.is_ipv4()) {
            (Direction::Out, true) => Some(Self::AleAuthConnectV4),
            (Direction::Out, false) => Some(Self::AleAuthConnectV6),
            (Direction::In, true) => Some(Self::AleAuthRecvAcceptV4),
            (Direction::In, false) => Some(Self::AleAuthRecvAcceptV6),
            (Direction::Both, _) => None,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct FilterKey(pub [u8; 16]);

impl fmt::Display for FilterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FilterSource {
    NetworkProfile(String),
    Rule(String),
    AppZone(String),
    LoopbackAllow,
    AppAllow(String),
    ServiceAllow(String),
    PackageAllow(String),
    DefaultAllow,
    DefaultBlock,
}

impl fmt::Display for FilterSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkProfile(name) => write!(f, "Сетевой профиль: {name}"),
            Self::AppZone(name) => write!(f, "Доступ приложения: {name}"),
            Self::Rule(name) => write!(f, "Правило: {name}"),
            Self::LoopbackAllow => f.write_str("Разрешение Loopback"),
            Self::AppAllow(_) => f.write_str("Разрешение приложения"),
            Self::ServiceAllow(s) => write!(f, "Служба: {s}"),
            Self::PackageAllow(p) => write!(f, "Пакет UWP: {p}"),
            Self::DefaultAllow => f.write_str("Разрешение по умолчанию"),
            Self::DefaultBlock => f.write_str("Запрет по умолчанию"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompiledFilter {
    pub key: FilterKey,
    pub layer: WfpLayer,
    pub weight: u8,
    pub action: Action,
    pub app: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub package: Option<String>,
    pub protocol: Option<u8>,
    pub remote_range: Option<IpRange>,
    pub remote_port: Option<(u16, u16)>,
    #[serde(default)]
    pub local_range: Option<IpRange>,
    #[serde(default)]
    pub local_port: Option<(u16, u16)>,
    pub zone: Option<rivet_policy::NetworkZone>,
    #[serde(default)]
    pub interface_luid: Option<u64>,
    pub source: FilterSource,
}

impl CompiledFilter {
    pub fn matches(&self, flow: &Flow<'_>) -> bool {
        if WfpLayer::for_flow(flow) != Some(self.layer) {
            return false;
        }
        if let Some(app) = &self.app
            && !rivet_policy::app_matches(app, flow.app)
        {
            return false;
        }
        if self.app.is_none()
            && self
                .service
                .as_ref()
                .or(self.package.as_ref())
                .is_some_and(|id| !id.eq_ignore_ascii_case(flow.app))
        {
            return false;
        }
        if let Some(proto) = self.protocol
            && proto != flow.protocol
        {
            return false;
        }
        if let Some(z) = self.zone
            && rivet_policy::NetworkZone::classify(flow.remote.ip()) != z
        {
            return false;
        }
        if let Some(range) = &self.remote_range
            && !range.contains(flow.remote.ip())
        {
            return false;
        }
        if let Some((start, end)) = self.remote_port {
            let p = flow.remote.port();
            if p < start || p > end {
                return false;
            }
        }
        true
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(svc) = &self.service {
            parts.push(format!("NT SERVICE\\{svc}"));
        } else if let Some(pkg) = &self.package {
            parts.push(format!("UWP:{pkg}"));
        } else if let Some(app) = &self.app {
            let name = app.rsplit('\\').next().unwrap_or(app);
            parts.push(name.to_owned());
        } else {
            parts.push("*".into());
        }
        if let Some(p) = self.protocol {
            parts.push(match p {
                1 => "ICMP".into(),
                6 => "TCP".into(),
                17 => "UDP".into(),
                58 => "ICMPv6".into(),
                other => format!("proto:{other}"),
            });
        }
        if let Some(z) = self.zone {
            parts.push(z.label().into());
        }
        if let Some(luid) = self.interface_luid {
            parts.push(format!("if:0x{luid:x}"));
        }
        let port_str = self.remote_port.map(|(s, e)| {
            if s == e {
                s.to_string()
            } else {
                format!("{s}-{e}")
            }
        });
        match (&self.remote_range, port_str) {
            (Some(r), Some(p)) => parts.push(format!("{r}:{p}")),
            (Some(r), None) => parts.push(r.to_string()),
            (None, Some(p)) => parts.push(format!("*:{p}")),
            (None, None) => {
                if self.zone.is_none() {
                    parts.push("any".into());
                }
            }
        }
        parts.join(" · ")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompilationStats {
    pub input_rules: usize,
    pub input_apps: usize,
    pub raw_endpoints: usize,
    pub aggregated_ranges: usize,
    pub total_filters: usize,
    pub connect_v4: usize,
    pub connect_v6: usize,
    pub recv_v4: usize,
    pub recv_v6: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FilterPlan {
    pub provider_guid: String,
    pub sublayer_guid: String,
    pub sublayer_weight: u16,
    pub filters: Vec<CompiledFilter>,
    pub stats: CompilationStats,
}

impl FilterPlan {
    /// Evaluates a single flow using WFP's highest-weight-wins semantics within the sublayer.
    pub fn evaluate(&self, flow: &Flow<'_>) -> Option<&CompiledFilter> {
        self.filters
            .iter()
            .filter(|f| f.matches(flow))
            .max_by_key(|f| (f.weight, f.action == Action::Block))
    }
}

fn finalize_filter(mut filter: CompiledFilter) -> CompiledFilter {
    filter.key = filter_key(&filter, true);
    filter
}

pub(crate) fn previous_app_key(filter: &CompiledFilter) -> Option<FilterKey> {
    filter
        .app
        .as_ref()
        .filter(|a| !a.is_ascii())
        .map(|_| filter_key(filter, false))
}

fn filter_key(filter: &CompiledFilter, unicode_id: bool) -> FilterKey {
    let mut hasher = Sha256::new();
    hasher.update(PROVIDER_GUID.as_bytes());
    hasher.update(SUBLAYER_GUID.as_bytes());
    hasher.update([filter.layer as u8, filter.weight, filter.action as u8]);
    if let Some(a) = &filter.app {
        hasher.update(b"app:");
        if unicode_id && !a.is_ascii() {
            hasher.update(b"utf16-nt-v2:");
            hasher.update(a.to_lowercase().as_bytes());
        } else {
            hasher.update(a.to_ascii_lowercase().as_bytes());
        }
    }
    if let Some(s) = &filter.service {
        hasher.update(b"svc:");
        hasher.update(s.to_ascii_lowercase().as_bytes());
    }
    if let Some(p) = &filter.package {
        hasher.update(b"pkg:");
        hasher.update(p.to_ascii_lowercase().as_bytes());
    }
    if let Some(p) = filter.protocol {
        hasher.update([b'p', p]);
    }
    if let Some(r) = filter.remote_range {
        hasher.update(b"r:");
        hasher.update(r.to_string().as_bytes());
    }
    if let Some((start, end)) = filter.remote_port {
        hasher.update(b"pt:");
        hasher.update(start.to_be_bytes());
        hasher.update(end.to_be_bytes());
    }
    if let Some(lr) = filter.local_range {
        hasher.update(b"lr:");
        hasher.update(lr.to_string().as_bytes());
    }
    if let Some((start, end)) = filter.local_port {
        hasher.update(b"lpt:");
        hasher.update(start.to_be_bytes());
        hasher.update(end.to_be_bytes());
    }
    if let Some(z) = filter.zone {
        hasher.update([b'z', z as u8]);
    }
    if let Some(luid) = filter.interface_luid {
        hasher.update(b"if:");
        hasher.update(luid.to_be_bytes());
    }
    hasher.update(b"src:");
    hasher.update(filter.source.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    FilterKey(key)
}

fn layers_for(direction: Direction, family: Family) -> Vec<WfpLayer> {
    let dirs = match direction {
        Direction::Out => [Some(Direction::Out), None],
        Direction::In => [Some(Direction::In), None],
        Direction::Both => [Some(Direction::Out), Some(Direction::In)],
    };
    let fams = match family {
        Family::V4 => [Some(true), None],
        Family::V6 => [Some(false), None],
        Family::Any => [Some(true), Some(false)],
    };
    let mut out = Vec::new();
    for d in dirs.into_iter().flatten() {
        for v4 in fams.into_iter().flatten() {
            out.push(match (d, v4) {
                (Direction::Out, true) => WfpLayer::AleAuthConnectV4,
                (Direction::Out, false) => WfpLayer::AleAuthConnectV6,
                (Direction::In, true) => WfpLayer::AleAuthRecvAcceptV4,
                (Direction::In, false) => WfpLayer::AleAuthRecvAcceptV6,
                (Direction::Both, _) => unreachable!(),
            });
        }
    }
    out
}

fn classify_app_target(app: &str) -> (Option<String>, Option<String>, Option<String>) {
    if app.to_ascii_uppercase().starts_with("S-1-15-2-") {
        (None, None, Some(app.to_ascii_uppercase()))
    } else if !app.eq_ignore_ascii_case("System") && !app.contains(['\\', '/', ':', '*', '?']) {
        (None, Some(app.to_owned()), None)
    } else {
        (Some(app.to_owned()), None, None)
    }
}

fn zone_ranges(zone: rivet_policy::NetworkZone, v4: bool) -> Vec<IpRange> {
    if zone == rivet_policy::NetworkZone::Wan {
        return wan_ranges(v4);
    }
    if v4 {
        merge_v4(
            &zone
                .v4_cidrs()
                .iter()
                .map(|s| s.parse().expect("static IPv4 zone"))
                .collect::<Vec<_>>(),
        )
    } else {
        merge_v6(
            &zone
                .v6_cidrs()
                .iter()
                .map(|s| s.parse().expect("static IPv6 zone"))
                .collect::<Vec<_>>(),
        )
    }
}

pub fn compile(policy: &Policy) -> FilterPlan {
    let mut filters = Vec::new();
    let mut seen_keys = HashSet::new();
    let mut stats = CompilationStats {
        input_rules: policy.rules.len(),
        input_apps: policy.allowed_apps.len(),
        ..Default::default()
    };

    let mut push_filter = |f: CompiledFilter| {
        if seen_keys.insert(f.key) {
            match f.layer {
                WfpLayer::AleAuthConnectV4 => stats.connect_v4 += 1,
                WfpLayer::AleAuthConnectV6 => stats.connect_v6 += 1,
                WfpLayer::AleAuthRecvAcceptV4 => stats.recv_v4 += 1,
                WfpLayer::AleAuthRecvAcceptV6 => stats.recv_v6 += 1,
            }
            filters.push(f);
        }
    };

    // Reuse the endpoint expansion for zones without exposing synthetic rules in the profile.
    let zone_rules: Vec<_> = policy
        .app_zones
        .iter()
        .flat_map(|(app, zones)| {
            zones
                .iter()
                .map(move |(&zone, &action)| rivet_policy::Rule {
                    name: format!("{app} · {zone}"),
                    apps: vec![app.clone()],
                    direction: rivet_policy::Direction::Both,
                    protocol: None,
                    action,
                    zone: Some(zone),
                    ..rivet_policy::Rule::default_empty()
                })
        })
        .collect();
    for (rule, is_zone) in policy
        .rules
        .iter()
        .map(|r| (r, false))
        .chain(zone_rules.iter().map(|r| (r, true)))
    {
        let weight = if is_zone {
            WEIGHT_LOOPBACK_ALLOW + 1
        } else {
            match rule.action {
                Action::Block => WEIGHT_EXPLICIT_BLOCK,
                Action::Allow => WEIGHT_EXPLICIT_ALLOW,
            }
        };
        let apps: Vec<Option<String>> = if rule.apps.is_empty() {
            vec![None]
        } else {
            rule.apps.iter().cloned().map(Some).collect()
        };
        let source = if is_zone {
            FilterSource::AppZone(rule.name.clone())
        } else {
            FilterSource::Rule(rule.name.clone())
        };

        for layer in layers_for(rule.direction, rule.family) {
            let v4 = layer.is_v4();
            // Group matching endpoints by port range so CIDR ranges sharing a port collapse together.
            type PortBucket = (bool, Vec<Ipv4Net>, Vec<Ipv6Net>);
            let mut by_port: BTreeMap<Option<(u16, u16)>, PortBucket> = BTreeMap::new();

            for ep in &rule.remote {
                stats.raw_endpoints += 1;
                match ep.network() {
                    None => {
                        let entry = by_port.entry(ep.port_range()).or_default();
                        entry.0 = true;
                    }
                    Some(IpNet::V4(net)) if v4 => {
                        let entry = by_port.entry(ep.port_range()).or_default();
                        entry.1.push(net);
                    }
                    Some(IpNet::V6(net)) if !v4 => {
                        let entry = by_port.entry(ep.port_range()).or_default();
                        entry.2.push(net);
                    }
                    _ => {}
                }
            }

            // WFP has no zone condition. Enforce both the address and the zone in the actual ranges.
            let zone = rule.zone.map(|z| zone_ranges(z, v4));
            for (port, (any_ip, v4_nets, v6_nets)) in by_port {
                let ranges: Vec<Option<IpRange>> = if any_ip {
                    match &zone {
                        None => vec![None],
                        Some(nets) => nets.iter().copied().map(Some).collect(),
                    }
                } else {
                    let nets = if v4 {
                        merge_v4(&v4_nets)
                    } else {
                        merge_v6(&v6_nets)
                    };
                    if let Some(bounds) = &zone {
                        nets.into_iter()
                            .flat_map(|net| bounds.iter().filter_map(move |b| net.intersection(*b)))
                            .map(Some)
                            .collect()
                    } else {
                        nets.into_iter().map(Some).collect()
                    }
                };
                stats.aggregated_ranges += ranges.iter().flatten().count();

                type LocalSpec = (Option<IpRange>, Option<(u16, u16)>);
                let local_specs: Vec<LocalSpec> = if rule.local.is_empty() {
                    vec![(None, None)]
                } else {
                    rule.local
                        .iter()
                        .filter_map(|le| {
                            let lr = match le.network() {
                                Some(IpNet::V4(n)) if v4 => Some(IpRange::V4 {
                                    start: n.network(),
                                    end: n.broadcast(),
                                }),
                                Some(IpNet::V6(n)) if !v4 => Some(IpRange::V6 {
                                    start: n.network(),
                                    end: n.broadcast(),
                                }),
                                Some(_) => return None,
                                None => None,
                            };
                            Some((lr, le.port_range()))
                        })
                        .collect()
                };

                for app in &apps {
                    for &remote_range in &ranges {
                        for &(local_range, local_port) in &local_specs {
                            let (f_app, f_svc, f_pkg) = match app.as_deref() {
                                Some(a) => {
                                    let (aa, ss, pp) = classify_app_target(a);
                                    (aa, rule.service.clone().or(ss), rule.package.clone().or(pp))
                                }
                                None => (None, rule.service.clone(), rule.package.clone()),
                            };
                            push_filter(finalize_filter(CompiledFilter {
                                key: FilterKey([0; 16]),
                                layer,
                                weight,
                                action: rule.action,
                                app: f_app,
                                service: f_svc,
                                package: f_pkg,
                                protocol: rule.protocol,
                                remote_range,
                                remote_port: port,
                                local_range,
                                local_port,
                                zone: rule.zone,
                                interface_luid: rule.interface_luid,
                                source: source.clone(),
                            }));
                        }
                    }
                }
            }
        }
    }

    for app in &policy.allowed_apps {
        let (f_app, f_svc, f_pkg) = classify_app_target(app);
        let source = if let Some(s) = &f_svc {
            FilterSource::ServiceAllow(s.clone())
        } else if let Some(p) = &f_pkg {
            FilterSource::PackageAllow(p.clone())
        } else {
            FilterSource::AppAllow(app.clone())
        };
        for layer in [
            WfpLayer::AleAuthConnectV4,
            WfpLayer::AleAuthConnectV6,
            WfpLayer::AleAuthRecvAcceptV4,
            WfpLayer::AleAuthRecvAcceptV6,
        ] {
            push_filter(finalize_filter(CompiledFilter {
                key: FilterKey([0; 16]),
                layer,
                weight: WEIGHT_APP_ALLOW,
                action: Action::Allow,
                app: f_app.clone(),
                service: f_svc.clone(),
                package: f_pkg.clone(),
                protocol: None,
                remote_range: None,
                remote_port: None,
                local_range: None,
                local_port: None,
                zone: None,
                interface_luid: None,
                source: source.clone(),
            }));
        }
    }

    for svc in &policy.allowed_services {
        let source = FilterSource::ServiceAllow(svc.clone());
        for layer in [
            WfpLayer::AleAuthConnectV4,
            WfpLayer::AleAuthConnectV6,
            WfpLayer::AleAuthRecvAcceptV4,
            WfpLayer::AleAuthRecvAcceptV6,
        ] {
            push_filter(finalize_filter(CompiledFilter {
                key: FilterKey([0; 16]),
                layer,
                weight: WEIGHT_APP_ALLOW,
                action: Action::Allow,
                app: None,
                service: Some(svc.clone()),
                package: None,
                protocol: None,
                remote_range: None,
                remote_port: None,
                local_range: None,
                local_port: None,
                zone: None,
                interface_luid: None,
                source: source.clone(),
            }));
        }
    }

    for pkg in &policy.allowed_packages {
        let source = FilterSource::PackageAllow(pkg.clone());
        for layer in [
            WfpLayer::AleAuthConnectV4,
            WfpLayer::AleAuthConnectV6,
            WfpLayer::AleAuthRecvAcceptV4,
            WfpLayer::AleAuthRecvAcceptV6,
        ] {
            push_filter(finalize_filter(CompiledFilter {
                key: FilterKey([0; 16]),
                layer,
                weight: WEIGHT_APP_ALLOW,
                action: Action::Allow,
                app: None,
                service: None,
                package: Some(pkg.clone()),
                protocol: None,
                remote_range: None,
                remote_port: None,
                local_range: None,
                local_port: None,
                zone: None,
                interface_luid: None,
                source: source.clone(),
            }));
        }
    }

    let all_layers = [
        WfpLayer::AleAuthConnectV4,
        WfpLayer::AleAuthConnectV6,
        WfpLayer::AleAuthRecvAcceptV4,
        WfpLayer::AleAuthRecvAcceptV6,
    ];

    match policy.network_profile {
        rivet_policy::NetworkProfile::Offline => {
            for layer in all_layers {
                push_filter(finalize_filter(CompiledFilter {
                    key: FilterKey([0; 16]),
                    layer,
                    weight: WEIGHT_PROFILE_BLOCK,
                    action: Action::Block,
                    app: None,
                    service: None,
                    package: None,
                    protocol: None,
                    remote_range: None,
                    remote_port: None,
                    local_range: None,
                    local_port: None,
                    zone: None,
                    interface_luid: None,
                    source: FilterSource::NetworkProfile("Офлайн".into()),
                }));
            }
        }
        rivet_policy::NetworkProfile::Public => {
            for (layer, ranges) in [
                (
                    WfpLayer::AleAuthRecvAcceptV4,
                    vec![
                        IpRange::V4 {
                            start: "0.0.0.0".parse().unwrap(),
                            end: "126.255.255.255".parse().unwrap(),
                        },
                        IpRange::V4 {
                            start: "128.0.0.0".parse().unwrap(),
                            end: "255.255.255.255".parse().unwrap(),
                        },
                    ],
                ),
                (
                    WfpLayer::AleAuthRecvAcceptV6,
                    vec![
                        IpRange::V6 {
                            start: "::".parse().unwrap(),
                            end: "::".parse().unwrap(),
                        },
                        IpRange::V6 {
                            start: "::2".parse().unwrap(),
                            end: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
                        },
                    ],
                ),
            ] {
                for range in ranges {
                    push_filter(finalize_filter(CompiledFilter {
                        key: FilterKey([0; 16]),
                        layer,
                        weight: WEIGHT_PROFILE_BLOCK,
                        action: Action::Block,
                        app: None,
                        service: None,
                        package: None,
                        protocol: None,
                        remote_range: Some(range),
                        remote_port: None,
                        local_range: None,
                        local_port: None,
                        zone: None,
                        interface_luid: None,
                        source: FilterSource::NetworkProfile("Публичная сеть".into()),
                    }));
                }
            }
        }
        rivet_policy::NetworkProfile::VpnOnly => {
            let v4_wan = [
                ("0.0.0.0", "9.255.255.255"),
                ("11.0.0.0", "100.63.255.255"),
                ("100.128.0.0", "126.255.255.255"),
                ("128.0.0.0", "169.253.255.255"),
                ("169.255.0.0", "172.15.255.255"),
                ("172.32.0.0", "192.167.255.255"),
                ("192.169.0.0", "255.255.255.255"),
            ];
            let v6_wan = [
                ("::", "::"),
                ("::2", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
                ("fe00::", "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
                ("fec0::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ];
            for layer in [WfpLayer::AleAuthConnectV4, WfpLayer::AleAuthRecvAcceptV4] {
                for (a, b) in v4_wan {
                    push_filter(finalize_filter(CompiledFilter {
                        key: FilterKey([0; 16]),
                        layer,
                        weight: WEIGHT_PROFILE_BLOCK,
                        action: Action::Block,
                        app: None,
                        service: None,
                        package: None,
                        protocol: None,
                        remote_range: Some(IpRange::V4 {
                            start: a.parse().unwrap(),
                            end: b.parse().unwrap(),
                        }),
                        remote_port: None,
                        local_range: None,
                        local_port: None,
                        zone: None,
                        interface_luid: None,
                        source: FilterSource::NetworkProfile("Только VPN".into()),
                    }));
                }
            }
            for layer in [WfpLayer::AleAuthConnectV6, WfpLayer::AleAuthRecvAcceptV6] {
                for (a, b) in v6_wan {
                    push_filter(finalize_filter(CompiledFilter {
                        key: FilterKey([0; 16]),
                        layer,
                        weight: WEIGHT_PROFILE_BLOCK,
                        action: Action::Block,
                        app: None,
                        service: None,
                        package: None,
                        protocol: None,
                        remote_range: Some(IpRange::V6 {
                            start: a.parse().unwrap(),
                            end: b.parse().unwrap(),
                        }),
                        remote_port: None,
                        local_range: None,
                        local_port: None,
                        zone: None,
                        interface_luid: None,
                        source: FilterSource::NetworkProfile("Только VPN".into()),
                    }));
                }
            }
        }
        _ => {}
    }

    if policy.allow_loopback {
        for layer in all_layers {
            let range = if layer.is_v4() {
                IpRange::V4 {
                    start: "127.0.0.0".parse().unwrap(),
                    end: "127.255.255.255".parse().unwrap(),
                }
            } else {
                IpRange::V6 {
                    start: "::1".parse().unwrap(),
                    end: "::1".parse().unwrap(),
                }
            };
            push_filter(finalize_filter(CompiledFilter {
                key: FilterKey([0; 16]),
                layer,
                weight: WEIGHT_LOOPBACK_ALLOW,
                action: Action::Allow,
                app: None,
                service: None,
                package: None,
                protocol: None,
                remote_range: Some(range),
                remote_port: None,
                local_range: None,
                local_port: None,
                zone: None,
                interface_luid: None,
                source: FilterSource::LoopbackAllow,
            }));
        }
    }

    for layer in all_layers {
        let block = match layer.direction() {
            Direction::Out => policy.block_outbound,
            Direction::In => policy.block_inbound,
            Direction::Both => true,
        };
        push_filter(finalize_filter(CompiledFilter {
            key: FilterKey([0; 16]),
            layer,
            weight: WEIGHT_DEFAULT_BLOCK,
            action: if block { Action::Block } else { Action::Allow },
            app: None,
            service: None,
            package: None,
            protocol: None,
            remote_range: None,
            remote_port: None,
            local_range: None,
            local_port: None,
            zone: None,
            interface_luid: None,
            source: if block {
                FilterSource::DefaultBlock
            } else {
                FilterSource::DefaultAllow
            },
        }));
    }

    filters.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.layer.cmp(&b.layer))
            .then_with(|| a.key.cmp(&b.key))
    });
    stats.total_filters = filters.len();

    FilterPlan {
        provider_guid: PROVIDER_GUID.into(),
        sublayer_guid: SUBLAYER_GUID.into(),
        sublayer_weight: SUBLAYER_WEIGHT,
        filters,
        stats,
    }
}

/// Complement IP ranges for `NetworkZone::Wan` — excludes Loopback, LAN, Link-Local, and CGNAT
/// so a WAN-only rule in real Windows WFP never accidentally permits local network traffic.
fn wan_ranges(v4: bool) -> Vec<IpRange> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    if v4 {
        vec![
            IpRange::V4 {
                start: Ipv4Addr::new(1, 0, 0, 0),
                end: Ipv4Addr::new(9, 255, 255, 255),
            },
            IpRange::V4 {
                start: Ipv4Addr::new(11, 0, 0, 0),
                end: Ipv4Addr::new(100, 63, 255, 255),
            },
            IpRange::V4 {
                start: Ipv4Addr::new(100, 128, 0, 0),
                end: Ipv4Addr::new(126, 255, 255, 255),
            },
            IpRange::V4 {
                start: Ipv4Addr::new(128, 0, 0, 0),
                end: Ipv4Addr::new(169, 253, 255, 255),
            },
            IpRange::V4 {
                start: Ipv4Addr::new(169, 255, 0, 0),
                end: Ipv4Addr::new(172, 15, 255, 255),
            },
            IpRange::V4 {
                start: Ipv4Addr::new(172, 32, 0, 0),
                end: Ipv4Addr::new(192, 167, 255, 255),
            },
            IpRange::V4 {
                start: Ipv4Addr::new(192, 169, 0, 0),
                end: Ipv4Addr::new(255, 255, 255, 255),
            },
        ]
    } else {
        vec![
            IpRange::V6 {
                start: Ipv6Addr::from(2u128),
                end: Ipv6Addr::new(
                    0xfbff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                ),
            },
            IpRange::V6 {
                start: Ipv6Addr::new(0xfe00, 0, 0, 0, 0, 0, 0, 0),
                end: Ipv6Addr::new(
                    0xfe7f, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                ),
            },
            IpRange::V6 {
                start: Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),
                end: Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                ),
            },
        ]
    }
}

#[cfg(test)]
mod wan_zone_tests {
    use super::*;
    use rivet_policy::{Endpoint, NetworkZone, Rule};

    #[test]
    fn wan_only_allow_rule_excludes_lan_loopback_and_cgnat() {
        let mut policy = Policy::default();
        policy.rules.push(Rule {
            name: "app · Интернет".into(),
            apps: vec![r"C:\App\client.exe".into()],
            remote: vec![Endpoint::default()],
            action: Action::Allow,
            direction: Direction::Both,
            zone: Some(NetworkZone::Wan),
            ..Rule::default_empty()
        });
        let plan = compile(&policy);
        let wan_filters: Vec<_> = plan
            .filters
            .iter()
            .filter(|f| f.action == Action::Allow && f.zone == Some(NetworkZone::Wan))
            .collect();
        assert!(!wan_filters.is_empty());
        assert!(wan_filters.iter().all(|f| f.remote_range.is_some()));

        let matches_ip = |ip: &str| {
            let addr: std::net::IpAddr = ip.parse().unwrap();
            wan_filters
                .iter()
                .any(|f| f.remote_range.is_some_and(|r| r.contains(addr)))
        };
        assert!(matches_ip("1.1.1.1"));
        assert!(matches_ip("8.8.8.8"));
        assert!(matches_ip("2001:4860:4860::8888"));
        assert!(!matches_ip("127.0.0.1"));
        assert!(!matches_ip("::1"));
        assert!(!matches_ip("192.168.1.10"));
        assert!(!matches_ip("10.0.0.1"));
        assert!(!matches_ip("172.16.5.5"));
        assert!(!matches_ip("100.64.0.1"));
        assert!(!matches_ip("169.254.1.1"));
        assert!(!matches_ip("fe80::1"));
        assert!(!matches_ip("fc00::1"));
    }

    #[test]
    fn wan_ranges_form_exact_partition_with_non_wan_zones() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let v4_ranges = wan_ranges(true);
        // Deterministic LCG sweep across all /8 blocks and boundary addresses
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut samples_v4: Vec<Ipv4Addr> = (1u8..=255)
            .flat_map(|a| {
                [
                    Ipv4Addr::new(a, 0, 0, 0),
                    Ipv4Addr::new(a, 64, 0, 1),
                    Ipv4Addr::new(a, 127, 255, 255),
                    Ipv4Addr::new(a, 168, 1, 1),
                    Ipv4Addr::new(a, 255, 255, 255),
                ]
            })
            .collect();
        for _ in 0..2000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let raw = (seed >> 32) as u32;
            let ip = Ipv4Addr::from(raw);
            if ip.octets()[0] != 0 {
                samples_v4.push(ip);
            }
        }
        for ip in samples_v4 {
            let in_wan = v4_ranges.iter().any(|r| r.contains(IpAddr::V4(ip)));
            let is_wan = NetworkZone::classify(IpAddr::V4(ip)) == NetworkZone::Wan;
            assert_eq!(in_wan, is_wan, "IPv4 mismatch for {ip}");
        }

        let v6_ranges = wan_ranges(false);
        let samples_v6 = [
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2),
            Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(
                0xfbff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(
                0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            Ipv6Addr::new(0xfe00, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(
                0xfebf, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            ),
            Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2),
        ];
        for ip in samples_v6 {
            let in_wan = v6_ranges.iter().any(|r| r.contains(IpAddr::V6(ip)));
            let is_wan = NetworkZone::classify(IpAddr::V6(ip)) == NetworkZone::Wan;
            assert_eq!(in_wan, is_wan, "IPv6 mismatch for {ip}");
        }
    }

    #[test]
    fn unknown_app_is_strictly_blocked_on_default_profile() {
        let mut policy = Policy::default();
        // Enable all default-on system rules just like a fresh Rivetwall profile.
        for (rule, enabled) in rivet_policy::system_rules() {
            if enabled {
                policy.rules.push(rule);
            }
        }
        let plan = compile(&policy);
        let unknown = r"C:\Users\Test\Downloads\UnknownApp.exe";
        for (dir, proto, addr) in [
            (Direction::Out, 6, "1.1.1.1:443"),
            (Direction::Out, 6, "93.184.216.34:80"),
            (Direction::Out, 17, "8.8.8.8:53"),
            (Direction::Out, 17, "142.250.74.14:443"),
            (Direction::Out, 6, "[2606:4700:4700::1111]:443"),
            (Direction::In, 6, "203.0.113.5:8080"),
            (Direction::In, 17, "[2001:db8::1]:5353"),
        ] {
            let flow = Flow {
                app: unknown,
                direction: dir,
                protocol: proto,
                remote: addr.parse().unwrap(),
            };
            let matched = plan
                .evaluate(&flow)
                .expect("default block filter must match");
            assert_eq!(
                matched.action,
                Action::Block,
                "Unknown app must be blocked for {dir:?} proto={proto} {addr}"
            );
            assert_eq!(matched.source, FilterSource::DefaultBlock);
        }
    }
}
