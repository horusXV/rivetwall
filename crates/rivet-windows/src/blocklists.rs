//! Custom URL IP/CIDR blocklist fetcher/cache, DNS domain resolver, and Windows network category probe.
use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use windows::{
    Win32::System::Registry::*,
    core::{HSTRING, PCWSTR, PWSTR, w},
};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 5_000;

/// Parses a plain-text IP/CIDR blocklist (`#` or `;` comments, one IPv4/IPv6/CIDR per line).
pub fn parse_ip_list(text: &str) -> Vec<rivet_policy::Endpoint> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // Support both plain IP/CIDR lines and hosts-style "0.0.0.0 <ip>" (skip hostnames).
        let token = line.split_whitespace().next().unwrap_or("");
        if token.is_empty() || token == "0.0.0.0" || token == "127.0.0.1" || token == "::1" {
            continue;
        }
        if let Ok(ep) = token.parse::<rivet_policy::Endpoint>() {
            let norm = ep.input();
            if seen.insert(norm) {
                out.push(ep);
                if out.len() >= MAX_ENTRIES {
                    break;
                }
            }
        }
    }
    out
}

/// Downloads an HTTPS (or HTTP) blocklist URL and parses valid IP/CIDR entries.
pub fn fetch_url_blocklist(url: &str) -> Result<(String, Vec<rivet_policy::Endpoint>), String> {
    let trimmed = url.trim();
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("URL должен начинаться с https:// или http://".into());
    };
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("Некорректный хост в URL".into());
    }
    let bytes = crate::http::get(host, path, https, MAX_BYTES, 15_000)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let endpoints = parse_ip_list(&text);
    if endpoints.is_empty() {
        return Err("В списке не найдено ни одного IP или CIDR-диапазона".into());
    }
    Ok((text, endpoints))
}

fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = s.trim_matches('_');
    if trimmed.is_empty() {
        "custom".into()
    } else {
        trimmed.chars().take(48).collect()
    }
}

pub fn cache_path(name: &str) -> Option<PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA")?;
    Some(
        PathBuf::from(root)
            .join("Rivetwall")
            .join("blocklists")
            .join(format!("{}.txt", slug(name))),
    )
}

pub fn save_cached(name: &str, text: &str) -> Result<(), String> {
    let path = cache_path(name).ok_or("LOCALAPPDATA недоступен")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, text.as_bytes()).map_err(|e| e.to_string())
}

pub fn load_cached(name: &str) -> Vec<rivet_policy::Endpoint> {
    cache_path(name)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|text| parse_ip_list(&text))
        .unwrap_or_default()
}

pub fn delete_cached(name: &str) {
    if let Some(path) = cache_path(name) {
        let _ = std::fs::remove_file(path);
    }
}

/// Resolves a DNS hostname to deduplicated IPv4/IPv6 addresses via the OS resolver.
pub fn resolve_domain(host: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if let Ok(addrs) = (host, 0u16).to_socket_addrs() {
        for addr in addrs {
            let ip = addr.ip();
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsNetCategory {
    Public,
    Private,
    Domain,
}

/// Reads the most recently connected Windows NetworkList profile category from the registry.
/// (`0 = Public`, `1 = Private`, `2 = DomainAuthenticated`).
pub fn active_network_category() -> Option<WindowsNetCategory> {
    let mut root_key = HKEY::default();
    let open_res = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"),
            Some(0),
            KEY_READ,
            &mut root_key,
        )
    };
    if open_res.is_err() {
        return None;
    }

    let mut best_stamp: [u8; 16] = [0; 16];
    let mut best_cat: Option<WindowsNetCategory> = None;

    let mut idx = 0u32;
    loop {
        let mut name_buf = [0u16; 128];
        let mut name_len = name_buf.len() as u32;
        let enum_res = unsafe {
            RegEnumKeyExW(
                root_key,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                None,
                None,
                None,
            )
        };
        if enum_res.is_err() {
            break;
        }
        idx += 1;

        let sub_name = HSTRING::from_wide(&name_buf[..name_len as usize]);
        let mut sub_key = HKEY::default();
        if unsafe { RegOpenKeyExW(root_key, &sub_name, Some(0), KEY_READ, &mut sub_key) }.is_err() {
            continue;
        }

        let mut cat_val = 0u32;
        let mut cat_size = 4u32;
        let cat_ok = unsafe {
            RegGetValueW(
                sub_key,
                PCWSTR::null(),
                w!("Category"),
                RRF_RT_REG_DWORD,
                None,
                Some(std::ptr::from_mut(&mut cat_val).cast()),
                Some(&mut cat_size),
            )
            .is_ok()
        };

        let mut stamp = [0u8; 16];
        let mut stamp_size = 16u32;
        let stamp_ok = unsafe {
            RegGetValueW(
                sub_key,
                PCWSTR::null(),
                w!("DateLastConnected"),
                RRF_RT_REG_BINARY,
                None,
                Some(stamp.as_mut_ptr().cast()),
                Some(&mut stamp_size),
            )
            .is_ok()
        };

        unsafe {
            let _ = RegCloseKey(sub_key);
        }

        if cat_ok && stamp_ok && stamp_size == 16 {
            // SYSTEMTIME binary layout: compare year, month, day, hour, minute, second (big-endian tuple)
            let key_tuple = |b: &[u8; 16]| {
                (
                    u16::from_le_bytes([b[0], b[1]]),
                    u16::from_le_bytes([b[2], b[3]]),
                    u16::from_le_bytes([b[6], b[7]]),
                    u16::from_le_bytes([b[8], b[9]]),
                    u16::from_le_bytes([b[10], b[11]]),
                    u16::from_le_bytes([b[12], b[13]]),
                )
            };
            if best_cat.is_none() || key_tuple(&stamp) > key_tuple(&best_stamp) {
                best_stamp = stamp;
                best_cat = Some(match cat_val {
                    1 => WindowsNetCategory::Private,
                    2 => WindowsNetCategory::Domain,
                    _ => WindowsNetCategory::Public,
                });
            }
        }
    }

    unsafe {
        let _ = RegCloseKey(root_key);
    }
    best_cat
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ip_and_cidr_blocklist_ignoring_comments_and_loopback() {
        let raw = "\
# comment
1.2.3.4 # inline comment
10.20.0.0/16
0.0.0.0
127.0.0.1
2001:db8::/32
not-an-ip
1.2.3.4
";
        let list = parse_ip_list(raw);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].input(), "1.2.3.4/32");
        assert_eq!(list[1].input(), "10.20.0.0/16");
        assert_eq!(list[2].input(), "2001:db8::/32");
    }

    #[test]
    fn detects_windows_network_category_without_panicking() {
        let _ = active_network_category();
    }
}
