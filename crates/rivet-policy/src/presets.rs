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

fn sys_rule(
    name: &str,
    protocol: Option<u8>,
    direction: Direction,
    family: Family,
    remote: &[&str],
    zone: Option<NetworkZone>,
    comment: &str,
) -> Rule {
    Rule {
        name: name.into(),
        apps: Vec::new(),
        direction,
        protocol,
        family,
        remote: remote
            .iter()
            .map(|s| {
                if *s == "*" {
                    Endpoint::default()
                } else {
                    s.parse().unwrap()
                }
            })
            .collect(),
        local: Vec::new(),
        action: Action::Allow,
        comment: comment.into(),
        expires_at: None,
        until_pid: None,
        service: None,
        package: None,
        zone,
        interface_luid: None,
        is_system: true,
    }
}

/// Standard Windows system rules inspired by simplewall's "System rules" tab.
pub fn system_rules() -> Vec<(Rule, bool)> {
    vec![
        (
            sys_rule(
                "DHCP",
                Some(17),
                Direction::Out,
                Family::Any,
                &["67", "68", "547"],
                None,
                "Получение IP-адреса от маршрутизатора",
            ),
            true,
        ),
        (
            sys_rule(
                "DNS",
                Some(17),
                Direction::Out,
                Family::Any,
                &["53"],
                None,
                "Разрешение доменных имён (UDP 53)",
            ),
            true,
        ),
        (
            sys_rule(
                "NTP (синхронизация времени)",
                Some(17),
                Direction::Out,
                Family::Any,
                &["123"],
                None,
                "Служба времени Windows (W32Time)",
            ),
            true,
        ),
        (
            sys_rule(
                "Loopback (localhost)",
                None,
                Direction::Both,
                Family::Any,
                &["*"],
                Some(NetworkZone::Loopback),
                "Локальные межпроцессные соединения 127.0.0.0/8 и ::1",
            ),
            true,
        ),
        (
            sys_rule(
                "ICMP (ping / диагностика)",
                Some(1),
                Direction::Out,
                Family::V4,
                &["*"],
                None,
                "Исходящие ICMPv4-пакеты диагностики",
            ),
            false,
        ),
        (
            sys_rule(
                "mDNS (локальное обнаружение)",
                Some(17),
                Direction::Both,
                Family::Any,
                &["5353"],
                Some(NetworkZone::Lan),
                "Обнаружение принтеров и устройств в локальной сети",
            ),
            false,
        ),
        (
            sys_rule(
                "SSDP / UPnP",
                Some(17),
                Direction::Out,
                Family::Any,
                &["1900"],
                Some(NetworkZone::Lan),
                "Обнаружение UPnP-устройств в LAN",
            ),
            false,
        ),
        (
            sys_rule(
                "Mesh-VPN (CGNAT 100.64.0.0/10)",
                None,
                Direction::Both,
                Family::V4,
                &["100.64.0.0/10"],
                Some(NetworkZone::Cgnat),
                "Трафик Tailscale / NetBird / WireGuard CGNAT",
            ),
            false,
        ),
    ]
}

/// Resolves a named simplewall `<rules_config>` system rule into a concrete `Rule`.
pub fn system_rule_by_name(name: &str) -> Option<Rule> {
    let key = name.trim().to_ascii_lowercase();
    let rule = match key.as_str() {
        "http" | "ssh" | "ftp" | "telnet" => {
            let (title, ports): (_, &[&str]) = match key.as_str() {
                "http" => ("HTTP", &["80", "443", "8000", "8008", "8080", "8443-8444"]),
                "ssh" => ("SSH", &["22"]),
                "ftp" => ("FTP", &["20-21"]),
                _ => ("Telnet", &["23"]),
            };
            sys_rule(
                title,
                Some(6),
                Direction::Out,
                Family::Any,
                ports,
                None,
                "simplewall",
            )
        }
        "imap/pop3/smtp" => sys_rule(
            "IMAP/POP3/SMTP",
            Some(6),
            Direction::Out,
            Family::Any,
            &["25", "110", "143", "465", "587", "993", "995"],
            None,
            "Почтовые протоколы IMAP, POP3 и SMTP",
        ),
        "icmpv4" => sys_rule(
            "ICMPv4",
            Some(1),
            Direction::Both,
            Family::V4,
            &["*"],
            None,
            "Пакеты ICMPv4 (ping / диагностика сети)",
        ),
        "smb [inbound]" => {
            let mut smb = sys_rule(
                "SMB [inbound]",
                Some(6),
                Direction::In,
                Family::Any,
                &["*"],
                Some(NetworkZone::Lan),
                "Входящие подключения SMB (общие папки)",
            );
            smb.local.push("445".parse().unwrap());
            smb
        }
        "smb [outbound]" => sys_rule(
            "SMB [outbound]",
            Some(6),
            Direction::Out,
            Family::Any,
            &["445"],
            Some(NetworkZone::Lan),
            "Исходящие подключения SMB (общие папки)",
        ),
        "ikev2/ipsec/l2tp" => sys_rule(
            "IKEv2/IPSEC/L2TP",
            Some(17),
            Direction::Out,
            Family::Any,
            &["500", "1701", "4500"],
            None,
            "VPN-туннели IKEv2 / IPsec / L2TP",
        ),
        "microsoft account" => {
            let mut r = sys_rule(
                "Microsoft account",
                Some(6),
                Direction::Out,
                Family::Any,
                &["443"],
                None,
                "Служба учётной записи Microsoft (wlidsvc)",
            );
            r.apps = vec!["wlidsvc".into()];
            r.service = Some("wlidsvc".into());
            r
        }
        "printer service" => {
            let mut printer = sys_rule(
                "Printer Service",
                Some(6),
                Direction::Out,
                Family::Any,
                &["515", "631"],
                Some(NetworkZone::Lan),
                "Сетевая печать (Spooler / IPP)",
            );
            printer.apps.push("Spooler".into());
            printer
        }
        "rdp [outbound]" => sys_rule(
            "RDP [outbound]",
            Some(6),
            Direction::Out,
            Family::Any,
            &["3389"],
            None,
            "Исходящий удалённый рабочий стол (RDP)",
        ),
        "rdp [inbound]" => sys_rule(
            "RDP [inbound]",
            Some(6),
            Direction::In,
            Family::Any,
            &["3389"],
            None,
            "Входящий удалённый рабочий стол (RDP)",
        ),
        "ssdp [inbound]" => sys_rule(
            "SSDP [inbound]",
            Some(17),
            Direction::In,
            Family::Any,
            &["1900"],
            Some(NetworkZone::Lan),
            "Входящий SSDP / UPnP",
        ),
        "ssdp [outbound]" => sys_rule(
            "SSDP [outbound]",
            Some(17),
            Direction::Out,
            Family::Any,
            &["1900"],
            Some(NetworkZone::Lan),
            "Исходящий SSDP / UPnP",
        ),
        "netbios [inbound]" => sys_rule(
            "NetBIOS [inbound]",
            Some(17),
            Direction::In,
            Family::V4,
            &["137", "138"],
            Some(NetworkZone::Lan),
            "Входящий NetBIOS",
        ),
        "netbios [outbound]" => sys_rule(
            "NetBIOS [outbound]",
            Some(17),
            Direction::Out,
            Family::V4,
            &["137", "138"],
            Some(NetworkZone::Lan),
            "Исходящий NetBIOS",
        ),
        "llmnr" => sys_rule(
            "LLMNR",
            Some(17),
            Direction::Both,
            Family::Any,
            &["5355"],
            Some(NetworkZone::Lan),
            "Локальное разрешение имён LLMNR",
        ),
        "kms service" => sys_rule(
            "KMS service",
            Some(6),
            Direction::Out,
            Family::Any,
            &["1688"],
            None,
            "Служба активации KMS",
        ),
        _ => {
            return system_rules()
                .into_iter()
                .map(|(r, _)| r)
                .find(|r| r.name.eq_ignore_ascii_case(name));
        }
    };
    Some(rule)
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
    Allow,
    Block,
}

impl BlocklistMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "Откл",
            Self::Allow => "Разрешить",
            Self::Block => "Блокировать",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlocklistCategory {
    Spyware,
    WindowsUpdate,
    Extra,
}

impl BlocklistCategory {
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
            ..Rule::default_empty()
        })
        .collect()
}
