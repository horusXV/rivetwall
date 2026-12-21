//! Network zone classification for WAN, LAN (RFC 1918 / ULA), Loopback, Link-Local, and CGNAT (mesh-VPN).
use std::fmt;
use std::net::IpAddr;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum NetworkZone {
    Loopback,
    Lan,
    LinkLocal,
    Cgnat,
    Wan,
}

impl NetworkZone {
    pub fn classify(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if v4.is_loopback() {
                    Self::Loopback
                } else if v4.is_link_local() {
                    Self::LinkLocal
                } else if o[0] == 100 && (64..=127).contains(&o[1]) {
                    // RFC 6598 Shared Address Space (100.64.0.0/10 — Tailscale, NetBird, CGNAT)
                    Self::Cgnat
                } else if v4.is_private() {
                    Self::Lan
                } else {
                    Self::Wan
                }
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                if v6.is_loopback() {
                    Self::Loopback
                } else if (seg[0] & 0xffc0) == 0xfe80 {
                    Self::LinkLocal
                } else if (seg[0] & 0xfe00) == 0xfc00 {
                    // Unique Local Address (fc00::/7)
                    Self::Lan
                } else {
                    Self::Wan
                }
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Loopback => "Localhost",
            Self::Lan => "Локальная сеть (LAN)",
            Self::LinkLocal => "Link-Local",
            Self::Cgnat => "CGNAT / Mesh-VPN",
            Self::Wan => "Интернет (WAN)",
        }
    }

    pub fn v4_cidrs(self) -> &'static [&'static str] {
        match self {
            Self::Loopback => &["127.0.0.0/8"],
            Self::Lan => &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            Self::LinkLocal => &["169.254.0.0/16"],
            Self::Cgnat => &["100.64.0.0/10"],
            Self::Wan => &[],
        }
    }

    pub fn v6_cidrs(self) -> &'static [&'static str] {
        match self {
            Self::Loopback => &["::1/128"],
            Self::Lan => &["fc00::/7"],
            Self::LinkLocal => &["fe80::/10"],
            Self::Cgnat => &[],
            Self::Wan => &[],
        }
    }
}

impl fmt::Display for NetworkZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv4_and_ipv6_zones_accurately() {
        assert_eq!(
            NetworkZone::classify("127.0.0.1".parse().unwrap()),
            NetworkZone::Loopback
        );
        assert_eq!(
            NetworkZone::classify("::1".parse().unwrap()),
            NetworkZone::Loopback
        );
        assert_eq!(
            NetworkZone::classify("192.168.1.10".parse().unwrap()),
            NetworkZone::Lan
        );
        assert_eq!(
            NetworkZone::classify("10.0.0.5".parse().unwrap()),
            NetworkZone::Lan
        );
        assert_eq!(
            NetworkZone::classify("fd12:3456::1".parse().unwrap()),
            NetworkZone::Lan
        );
        assert_eq!(
            NetworkZone::classify("169.254.1.1".parse().unwrap()),
            NetworkZone::LinkLocal
        );
        assert_eq!(
            NetworkZone::classify("fe80::1".parse().unwrap()),
            NetworkZone::LinkLocal
        );
        assert_eq!(
            NetworkZone::classify("100.64.0.1".parse().unwrap()),
            NetworkZone::Cgnat
        );
        assert_eq!(
            NetworkZone::classify("100.127.255.254".parse().unwrap()),
            NetworkZone::Cgnat
        );
        assert_eq!(
            NetworkZone::classify("203.0.113.15".parse().unwrap()),
            NetworkZone::Wan
        );
        assert_eq!(
            NetworkZone::classify("2001:db8::1".parse().unwrap()),
            NetworkZone::Wan
        );
    }
}
