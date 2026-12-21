//! Adjacent and overlapping IPv4/IPv6 CIDR aggregation into minimal WFP `FWP_MATCH_RANGE` spans.
use ipnet::{Ipv4Net, Ipv6Net};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum IpRange {
    V4 { start: Ipv4Addr, end: Ipv4Addr },
    V6 { start: Ipv6Addr, end: Ipv6Addr },
}

impl IpRange {
    pub(crate) fn intersection(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::V4 { start: a, end: b }, Self::V4 { start: c, end: d }) if a <= d && c <= b => {
                Some(Self::V4 {
                    start: a.max(c),
                    end: b.min(d),
                })
            }
            (Self::V6 { start: a, end: b }, Self::V6 { start: c, end: d }) if a <= d && c <= b => {
                Some(Self::V6 {
                    start: a.max(c),
                    end: b.min(d),
                })
            }
            _ => None,
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpRange::V4 { start, end }, IpAddr::V4(v4)) => v4 >= start && v4 <= end,
            (IpRange::V6 { start, end }, IpAddr::V6(v6)) => v6 >= start && v6 <= end,
            _ => false,
        }
    }
}

impl fmt::Display for IpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpRange::V4 { start, end } if start == end => write!(f, "{start}"),
            IpRange::V4 { start, end } => write!(f, "{start}-{end}"),
            IpRange::V6 { start, end } if start == end => write!(f, "{start}"),
            IpRange::V6 { start, end } => write!(f, "{start}-{end}"),
        }
    }
}

pub fn merge_v4(nets: &[Ipv4Net]) -> Vec<IpRange> {
    if nets.is_empty() {
        return Vec::new();
    }
    let mut intervals: Vec<(u32, u32)> = nets
        .iter()
        .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
        .collect();
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = merged.last_mut()
            && start <= last_end.saturating_add(1)
        {
            if end > *last_end {
                *last_end = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
        .into_iter()
        .map(|(s, e)| IpRange::V4 {
            start: Ipv4Addr::from(s),
            end: Ipv4Addr::from(e),
        })
        .collect()
}

pub fn merge_v6(nets: &[Ipv6Net]) -> Vec<IpRange> {
    if nets.is_empty() {
        return Vec::new();
    }
    let mut intervals: Vec<(u128, u128)> = nets
        .iter()
        .map(|n| (u128::from(n.network()), u128::from(n.broadcast())))
        .collect();
    intervals.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, last_end)) = merged.last_mut()
            && start <= last_end.saturating_add(1)
        {
            if end > *last_end {
                *last_end = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
        .into_iter()
        .map(|(s, e)| IpRange::V6 {
            start: Ipv6Addr::from(s),
            end: Ipv6Addr::from(e),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_and_overlapping_v4_cidrs_collapse() {
        let nets: Vec<Ipv4Net> = vec![
            "192.168.1.0/25".parse().unwrap(),
            "192.168.1.128/25".parse().unwrap(),
            "192.168.2.0/24".parse().unwrap(),
            "192.168.1.10/32".parse().unwrap(),
            "10.0.0.1/32".parse().unwrap(),
        ];
        let ranges = merge_v4(&nets);
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[0].to_string(), "10.0.0.1");
        assert_eq!(ranges[1].to_string(), "192.168.1.0-192.168.2.255");
        assert!(ranges[1].contains("192.168.1.255".parse().unwrap()));
        assert!(ranges[1].contains("192.168.2.0".parse().unwrap()));
        assert!(!ranges[1].contains("192.168.3.0".parse().unwrap()));
    }

    #[test]
    fn adjacent_v6_cidrs_collapse_without_overflow() {
        let nets: Vec<Ipv6Net> = vec![
            "2001:db8::/64".parse().unwrap(),
            "2001:db8:0:1::/64".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
                .parse()
                .unwrap(),
        ];
        let ranges = merge_v6(&nets);
        assert_eq!(ranges.len(), 2);
        assert!(ranges[0].contains("2001:db8:0:1::42".parse().unwrap()));
        assert!(ranges[1].contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
    }
}
