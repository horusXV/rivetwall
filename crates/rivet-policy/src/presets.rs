//! Built-in simplewall-compatible Windows system rules, network profiles, and per-app presets.
use crate::{Action, Direction, Endpoint, Family, NetworkZone, Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum NetworkProfile {
    #[default]
    Standard,
    Home,
    Work,
    Public,
    VpnOnly,
    Offline,
}

impl NetworkProfile {
    pub const ALL: [Self; 6] = [
        Self::Standard,
        Self::Home,
        Self::Work,
        Self::Public,
        Self::VpnOnly,
        Self::Offline,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Standard => "Обычный",
            Self::Home => "Домашняя сеть",
            Self::Work => "Рабочая сеть",
            Self::Public => "Публичная сеть",
            Self::VpnOnly => "Только VPN",
            Self::Offline => "Офлайн (Блок)",
        }
    }
}

// simplewall bin/profile_internal.xml (v1.0.0 tree). Service-host and kernel
// targets are explicit so a missing application never grants every process access.
// name, new-profile default, direction, IP protocol (0 = any), remote, local, targets
type Template = (
    &'static str,
    bool,
    Direction,
    u8,
    &'static str,
    &'static str,
    &'static str,
);
use Direction::{Both, In, Out};
#[rustfmt::skip]
const SYSTEM: &[Template] = &[
    ("Cryptographic service", true, Out, 0, "", "", r"CryptSvc"),
    ("DHCP", true, Both, 17, "67-68;546-547", "67-68;546-547", r"%systemroot%\system32\svchost.exe"),
    ("DNS", true, Out, 17, "53", "", r"%systemroot%\system32\svchost.exe"),
    ("DNS over TLS (DoT)", false, Out, 6, "853", "", r""),
    ("FTP", false, Out, 6, "20-21", "", r""),
    ("HTTP / HTTPS", false, Out, 6, "80;443", "", r""),
    ("ICMPv4", false, Both, 1, "", "", r""),
    ("ICMPv6", false, Both, 58, "", "", r""),
    ("IGMP", true, Both, 2, "224.0.0.0/4", "", r"%systemroot%\system32\svchost.exe|System"),
    ("IKEv2/IPSEC/L2TP", true, Out, 17, "500;1701;4500", "", r"%systemroot%\system32\svchost.exe"),
    ("IMAP", false, Out, 6, "143;993", "", r""),
    ("KMS service", false, Out, 6, "1688", "", r"%systemroot%\system32\SppExtComObj.exe"),
    ("LLMNR", false, Out, 17, "224.0.0.252:5355;[ff02::1:3]:5355", "", r"%systemroot%\system32\svchost.exe"),
    ("mDNS", true, Out, 17, "224.0.0.251:5353;[ff02::fb]:5353", "", r"%systemroot%\system32\svchost.exe"),
    ("Microsoft account", true, Out, 0, "", "", r"wlidsvc"),
    ("NetBIOS [inbound]", false, In, 0, "", "137-139", r"%systemroot%\system32\svchost.exe"),
    ("NetBIOS [outbound]", false, Out, 0, "137-139", "", r"%systemroot%\system32\svchost.exe"),
    ("NCSI", true, Out, 0, "", "", r"NlaSvc"),
    ("NTP", true, Out, 17, "123", "", r"%systemroot%\system32\svchost.exe"),
    ("OpenVPN", false, Out, 17, "1194", "", r""),
    ("POP3", false, Out, 6, "110;995", "", r""),
    ("Printer Service", true, Out, 6, "515;631", "", r"Spooler"),
    ("QUIC / HTTP3", false, Out, 17, "443", "", r""),
    ("RDP [inbound]", true, In, 0, "", "3389", r"%systemroot%\system32\svchost.exe"),
    ("RDP [outbound]", true, Out, 0, "3389", "", r"%systemroot%\system32\svchost.exe"),
    ("Security policy", true, Out, 0, "", "", r"%systemroot%\system32\lsass.exe"),
    ("SMB [inbound]", true, In, 6, "", "445", r"%systemroot%\system32\svchost.exe"),
    ("SMB [outbound]", true, Out, 6, "445", "", r"%systemroot%\system32\svchost.exe"),
    ("SMTP", false, Out, 6, "25;465;587;2525", "", r""),
    ("SNMP", false, Both, 17, "161-162", "", r"%systemroot%\system32\svchost.exe"),
    ("SSDP [inbound]", false, In, 17, "", "1900", r"%systemroot%\system32\svchost.exe"),
    ("SSDP [outbound]", false, Out, 17, "1900", "", r"%systemroot%\system32\svchost.exe"),
    ("SSH", false, Out, 6, "22", "", r""),
    ("STUN / WebRTC", false, Out, 17, "3478;19302", "", r""),
    ("UPnP", true, Out, 0, "2869;5000", "", r"%systemroot%\system32\svchost.exe"),
    ("Windows Update service", false, Out, 0, "", "", r"wuauserv"),
    ("Windows Update Delivery service", false, Out, 0, "", "", r"DoSvc|UsoSvc"),
    ("WireGuard", false, Out, 17, "51820", "", r""),
    ("WS-Discovery", true, Out, 17, "3702", "", r"%systemroot%\system32\svchost.exe"),
    ("WS-Discovery [events]", true, Out, 6, "5357-5358", "", r"%systemroot%\system32\svchost.exe"),
];

// Legacy simplewall rules_config templates that may exist in imported profiles.
#[rustfmt::skip]
const LEGACY_SYSTEM_PRESETS: &[Template] = &[
    ("IMAP/POP3/SMTP", false, Out, 6, "25;110;143;465;587;993;995;2525", "", r""),
];

// Optional simplewall user templates that remain in the user rules section.
#[rustfmt::skip]
const USER_PRESETS: &[Template] = &[
    ("DNS protocol", false, Out, 17, "53", "", r""),
    ("HTTP", false, Out, 6, "80;443;8000;8008;8080;8443-8444", "", r""),
    ("QUIC", false, Out, 17, "443", "", r""),
    ("Telnet", false, Out, 6, "23", "", r""),
];

fn from_template(
    &(name, _, direction, proto, remote, local, apps): &Template,
    is_system: bool,
) -> Rule {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let endpoints = |raw: &str| {
        raw.split_terminator(';')
            .map(|s| s.parse::<Endpoint>().expect("invalid built-in endpoint"))
            .collect::<Vec<_>>()
    };
    Rule {
        name: name.into(),
        direction,
        protocol: (proto != 0).then_some(proto),
        family: match proto {
            1 | 2 => Family::V4,
            58 => Family::V6,
            _ => Family::Any,
        },
        remote: if remote.is_empty() {
            vec![Endpoint::default()]
        } else {
            endpoints(remote)
        },
        local: endpoints(local),
        apps: apps
            .split_terminator('|')
            .map(|a| a.replace("%systemroot%", &root))
            .collect(),
        action: Action::Allow,
        is_system,
        ..Rule::default_empty()
    }
}
pub fn system_rules() -> Vec<(Rule, bool)> {
    SYSTEM
        .iter()
        .map(|t| (from_template(t, true), t.1))
        .collect()
}
pub fn system_rule_by_name(name: &str) -> Option<Rule> {
    let matches = |t: &&Template| t.0.eq_ignore_ascii_case(name.trim());
    SYSTEM
        .iter()
        .chain(LEGACY_SYSTEM_PRESETS.iter())
        .find(matches)
        .map(|t| from_template(t, true))
        .or_else(|| {
            USER_PRESETS
                .iter()
                .find(matches)
                .map(|t| from_template(t, false))
        })
}

/// Quick one-click rule presets for a specific application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPreset {
    HttpsOnly,
    LanOnly,
    LocalhostOnly,
    BlockAll,
}

impl AppPreset {
    pub fn build(self, app_path: &str) -> Rule {
        let base = app_path.rsplit('\\').next().unwrap_or(app_path);
        match self {
            Self::HttpsOnly => Rule {
                name: format!("{base} · Только HTTPS"),
                apps: vec![app_path.into()],
                direction: Direction::Out,
                protocol: Some(6),
                family: Family::Any,
                remote: vec!["443".parse().unwrap()],
                action: Action::Allow,
                comment: "Пресет: разрешён только исходящий TCP 443".into(),
                ..Rule::default_empty()
            },
            Self::LanOnly => Rule {
                name: format!("{base} · Только LAN"),
                apps: vec![app_path.into()],
                direction: Direction::Out,
                protocol: None,
                family: Family::Any,
                remote: vec![Endpoint::default()],
                action: Action::Allow,
                zone: Some(NetworkZone::Lan),
                comment: "Пресет: доступ только к локальной сети".into(),
                ..Rule::default_empty()
            },
            Self::LocalhostOnly => Rule {
                name: format!("{base} · Только Localhost"),
                apps: vec![app_path.into()],
                direction: Direction::Both,
                protocol: None,
                family: Family::Any,
                remote: vec![Endpoint::default()],
                action: Action::Allow,
                zone: Some(NetworkZone::Loopback),
                comment: "Пресет: только локальные соединения 127.0.0.1 / ::1".into(),
                ..Rule::default_empty()
            },
            Self::BlockAll => Rule {
                name: format!("{base} · Полная блокировка"),
                apps: vec![app_path.into()],
                direction: Direction::Both,
                protocol: None,
                family: Family::Any,
                remote: vec![Endpoint::default()],
                action: Action::Block,
                comment: "Пресет: явный запрет всего сетевого трафика".into(),
                ..Rule::default_empty()
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum BlocklistMode {
    #[default]
    Disabled,
    Mixed,
    Allow,
    Block,
}

impl BlocklistMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Откл",
            Self::Mixed => "Смешанный",
            Self::Allow => "Разрешить",
            Self::Block => "Блокировать",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum BlocklistCategory {
    Spyware,
    WindowsUpdate,
    Extra,
}

impl BlocklistCategory {
    pub const ALL: [Self; 3] = [Self::Spyware, Self::WindowsUpdate, Self::Extra];
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Spyware => "[Блоклист: Телеметрия]",
            Self::WindowsUpdate => "[Блоклист: Обновления]",
            Self::Extra => "[Блоклист: Дополнительно]",
        }
    }
}

pub fn blocklist_rules(category: BlocklistCategory, action: Action) -> Vec<Rule> {
    let prefix = category.prefix();
    let entries: &[(&str, &[&str], &str)] = match category {
        BlocklistCategory::Spyware => &[
            (
                "Телеметрия Windows (DiagTrack)",
                &["20.42.65.88/29", "20.42.73.24/29", "52.182.143.208/28"],
                "Блокировка основных узлов телеметрии Microsoft",
            ),
            (
                "Отчёты об ошибках (Watson)",
                &["20.189.173.0/24", "13.107.4.50/32"],
                "Отправка дампов и диагностических отчётов",
            ),
        ],
        BlocklistCategory::WindowsUpdate => &[(
            "Узлы Windows Update",
            &["13.107.4.50/32", "20.190.128.0/18"],
            "Центр обновления Windows (WU / Delivery Optimization)",
        )],
        BlocklistCategory::Extra => &[(
            "Рекламные и трекинговые узлы (Extra)",
            &["20.190.159.0/24", "40.77.226.0/24"],
            "Дополнительные узлы рекламы и трекинга ОС",
        )],
    };
    entries
        .iter()
        .map(|(name, cidrs, comment)| Rule {
            name: format!("{prefix} {name}"),
            apps: Vec::new(),
            direction: Direction::Out,
            protocol: Some(6),
            family: Family::V4,
            remote: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
            action,
            comment: (*comment).into(),
            is_system: true,
            blocklist: Some(category),
            ..Rule::default_empty()
        })
        .collect()
}

impl Rule {
    // Older imports marked the optional simplewall user templates as system rules.
    pub fn is_user_preset(&self) -> bool {
        USER_PRESETS
            .iter()
            .any(|t| t.0.eq_ignore_ascii_case(&self.name))
    }
    pub fn blocklist_category(&self) -> Option<BlocklistCategory> {
        if !self.is_system {
            return None;
        }
        if let Some(category) = self.blocklist {
            return Some(category);
        }
        // Before 1.0.4 there was no category field. Recognize only unmodified
        // generated entries; a similarly named user rule must never be removed.
        if !self.name.starts_with("[Блоклист:") {
            return None;
        }
        use BlocklistCategory::*;
        [Spyware, WindowsUpdate, Extra].into_iter().find(|cat| {
            self.name.starts_with(cat.prefix())
                && blocklist_rules(*cat, self.action)
                    .into_iter()
                    .any(|mut old| {
                        old.blocklist = None;
                        old == *self
                    })
        })
    }
}
