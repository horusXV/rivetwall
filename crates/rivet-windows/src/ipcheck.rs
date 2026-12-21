//! Lightweight, opt-in external IP geolocation & hosting/ASN lookup over native Windows WinHTTP.
use rivet_policy::zone::NetworkZone;
use std::net::IpAddr;
use windows::{
    Win32::Networking::WinHttp::*,
    core::{HSTRING, PCWSTR},
};

const MAX_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpInfo {
    pub country_code: String,
    pub country: String,
    pub city: Option<String>,
    pub provider: String,
    pub asn: Option<u32>,
}

impl IpInfo {
    /// Unicode Regional Indicator flag emoji for a 2-letter ISO 3166-1 alpha-2 code (e.g. `"US"` -> `"🇺🇸"`).
    pub fn flag_emoji(&self) -> Option<String> {
        let bytes = self.country_code.as_bytes();
        if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
            return None;
        }
        let a = char::from_u32(0x1F1E6 + u32::from(bytes[0].to_ascii_uppercase() - b'A'))?;
        let b = char::from_u32(0x1F1E6 + u32::from(bytes[1].to_ascii_uppercase() - b'A'))?;
        let mut s = String::with_capacity(8);
        s.push(a);
        s.push(b);
        Some(s)
    }

    /// Short localized country name, e.g. `"США"` for `"US"`.
    pub fn country_ru(&self) -> &str {
        country_name_ru(&self.country_code).unwrap_or(self.country.as_str())
    }

    /// Compact location label like `"US · США"` or `"DE · Германия, Frankfurt"`.
    pub fn location_label(&self) -> String {
        let ru = self.country_ru();
        if self.country_code.is_empty() {
            ru.to_owned()
        } else if ru.is_empty() || ru.eq_ignore_ascii_case(&self.country_code) {
            self.country_code.clone()
        } else {
            format!("{} · {ru}", self.country_code)
        }
    }

    /// Compact hosting/provider label like `"Cloudflare, Inc. (AS13335)"`.
    pub fn hosting_label(&self) -> String {
        match (self.provider.is_empty(), self.asn) {
            (false, Some(asn)) => format!("{} (AS{asn})", self.provider),
            (false, None) => self.provider.clone(),
            (true, Some(asn)) => format!("AS{asn}"),
            (true, None) => "—".into(),
        }
    }
}

fn country_name_ru(code: &str) -> Option<&'static str> {
    Some(match code {
        "US" => "США",
        "DE" => "Германия",
        "NL" => "Нидерланды",
        "FI" => "Финляндия",
        "RU" => "Россия",
        "GB" | "UK" => "Великобритания",
        "FR" => "Франция",
        "SE" => "Швеция",
        "NO" => "Норвегия",
        "PL" => "Польша",
        "IE" => "Ирландия",
        "CH" => "Швейцария",
        "AT" => "Австрия",
        "CZ" => "Чехия",
        "IT" => "Италия",
        "ES" => "Испания",
        "CA" => "Канада",
        "SG" => "Сингапур",
        "JP" => "Япония",
        "KR" => "Южная Корея",
        "HK" => "Гонконг",
        "CN" => "Китай",
        "TR" => "Турция",
        "KZ" => "Казахстан",
        "BY" => "Беларусь",
        "UA" => "Украина",
        "LV" => "Латвия",
        "LT" => "Литва",
        "EE" => "Эстония",
        "AU" => "Австралия",
        "BR" => "Бразилия",
        "IN" => "Индия",
        "AE" => "ОАЭ",
        "IL" => "Израиль",
        "LU" => "Люксембург",
        "BE" => "Бельгия",
        "DK" => "Дания",
        "RO" => "Румыния",
        "BG" => "Болгария",
        _ => return None,
    })
}

/// Queries country and hosting/ASN for a public WAN IP address. Run on a background thread.
pub fn lookup(ip: IpAddr) -> Option<IpInfo> {
    lookup_detailed(ip).ok()
}

/// Queries country and hosting/ASN, returning a diagnostic reason on failure.
pub fn lookup_detailed(ip: IpAddr) -> Result<IpInfo, String> {
    if ip.is_multicast() || ip.is_unspecified() || NetworkZone::classify(ip) != NetworkZone::Wan {
        return Err("Непубличный адрес".into());
    }
    let ip_str = ip.to_string();
    let mut errs = Vec::new();
    match http_get("ipwho.is", &format!("/{ip_str}"), true) {
        Ok(body) => {
            if let Some(info) = parse_ipwhois(&body) {
                return Ok(info);
            }
            errs.push("ipwho.is: пустой ответ".to_owned());
        }
        Err(e) => errs.push(format!("ipwho.is: {e}")),
    }
    match http_get("ipinfo.io", &format!("/{ip_str}/json"), true) {
        Ok(body) => {
            if let Some(info) = parse_ipinfo(&body) {
                return Ok(info);
            }
            errs.push("ipinfo.io: пустой ответ".to_owned());
        }
        Err(e) => errs.push(format!("ipinfo.io: {e}")),
    }
    match http_get(
        "ip-api.com",
        &format!("/json/{ip_str}?fields=status,country,countryCode,city,isp,org,as"),
        false,
    ) {
        Ok(body) => {
            if let Some(info) = parse_ipapi(&body) {
                return Ok(info);
            }
            errs.push("ip-api.com: пустой ответ".to_owned());
        }
        Err(e) => errs.push(format!("ip-api.com: {e}")),
    }
    Err(errs.join("; "))
}

struct WinHttpHandle(*mut core::ffi::c_void);
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn http_get(host: &str, path: &str, https: bool) -> Result<Vec<u8>, String> {
    let agent = HSTRING::from("Rivetwall/0.1");
    let host_w = HSTRING::from(host);
    let path_w = HSTRING::from(path);
    let method = HSTRING::from("GET");

    unsafe {
        let session = WinHttpHandle(WinHttpOpen(
            &agent,
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ));
        if session.0.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let _ = WinHttpSetTimeouts(session.0, 3000, 3000, 3000, 3000);

        let port = if https { 443 } else { 80 };
        let connect = WinHttpHandle(WinHttpConnect(session.0, &host_w, port, 0));
        if connect.0.is_null() {
            return Err("WinHttpConnect failed".into());
        }

        let flags = if https {
            WINHTTP_FLAG_SECURE
        } else {
            WINHTTP_OPEN_REQUEST_FLAGS(0)
        };
        let request = WinHttpHandle(WinHttpOpenRequest(
            connect.0,
            &method,
            &path_w,
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            flags,
        ));
        if request.0.is_null() {
            return Err("WinHttpOpenRequest failed".into());
        }

        WinHttpSendRequest(request.0, None, None, 0, 0, 0).map_err(|e| e.to_string())?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut()).map_err(|e| e.to_string())?;

        let mut status_code = 0u32;
        let mut status_len = size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status_code as *mut u32).cast()),
            &mut status_len,
            std::ptr::null_mut(),
        )
        .map_err(|e| e.to_string())?;
        if status_code != 200 {
            return Err(format!("HTTP {status_code}"));
        }

        let mut out = Vec::with_capacity(1024);
        let mut chunk = [0u8; 2048];
        loop {
            let mut read = 0u32;
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            )
            .map_err(|e| e.to_string())?;
            if read == 0 {
                break;
            }
            let take = (read as usize).min(MAX_RESPONSE_BYTES.saturating_sub(out.len()));
            out.extend_from_slice(&chunk[..take]);
            if out.len() >= MAX_RESPONSE_BYTES {
                break;
            }
        }
        if out.is_empty() {
            Err("пустое тело ответа".into())
        } else {
            Ok(out)
        }
    }
}

fn parse_ipapi(bytes: &[u8]) -> Option<IpInfo> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if v.get("status").and_then(|s| s.as_str()) != Some("success") {
        return None;
    }
    let country_code = v
        .get("countryCode")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let country = v
        .get("country")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_owned();
    let city = v
        .get("city")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let raw_as = v.get("as").and_then(|s| s.as_str()).unwrap_or("").trim();
    let asn = raw_as
        .strip_prefix("AS")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse::<u32>().ok());
    let org = v
        .get("org")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let isp = v
        .get("isp")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let provider = org.or(isp).unwrap_or("").to_owned();
    if country_code.is_empty() && provider.is_empty() {
        return None;
    }
    Some(IpInfo {
        country_code,
        country,
        city,
        provider,
        asn,
    })
}

fn parse_ipwhois(bytes: &[u8]) -> Option<IpInfo> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if v.get("success").and_then(|s| s.as_bool()) == Some(false) {
        return None;
    }
    let country_code = v
        .get("country_code")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let country = v
        .get("country")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_owned();
    let city = v
        .get("city")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let conn = v.get("connection");
    let asn = conn
        .and_then(|c| c.get("asn"))
        .and_then(|a| a.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0);
    let org = conn
        .and_then(|c| c.get("org"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let isp = conn
        .and_then(|c| c.get("isp"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let provider = org.or(isp).unwrap_or("").to_owned();
    if country_code.is_empty() && country.is_empty() && provider.is_empty() {
        return None;
    }
    Some(IpInfo {
        country_code,
        country,
        city,
        provider,
        asn,
    })
}

fn parse_ipinfo(bytes: &[u8]) -> Option<IpInfo> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let country_code = v
        .get("country")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let city = v
        .get("city")
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let raw_org = v.get("org").and_then(|s| s.as_str()).unwrap_or("").trim();
    let (asn, provider) = if let Some(rest) = raw_org.strip_prefix("AS") {
        if let Some((num, name)) = rest.split_once(' ') {
            (num.parse::<u32>().ok(), name.trim().to_owned())
        } else {
            (rest.parse::<u32>().ok(), String::new())
        }
    } else {
        (None, raw_org.to_owned())
    };
    if country_code.is_empty() && provider.is_empty() {
        return None;
    }
    let country = country_name_ru(&country_code)
        .unwrap_or(&country_code)
        .to_owned();
    Some(IpInfo {
        country_code,
        country,
        city,
        provider,
        asn,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipwhois_and_ipinfo_payloads() {
        let whois = br#"{"success":true,"country":"United States","country_code":"US","city":"San Francisco","connection":{"asn":13335,"org":"Cloudflare, Inc.","isp":"Cloudflare, Inc."}}"#;
        let info = parse_ipwhois(whois).unwrap();
        assert_eq!(info.location_label(), "US · США");
        assert_eq!(info.flag_emoji().as_deref(), Some("🇺🇸"));
        assert_eq!(info.hosting_label(), "Cloudflare, Inc. (AS13335)");

        let ipinfo = br#"{"ip":"1.1.1.1","city":"Los Angeles","country":"DE","org":"AS24940 Hetzner Online GmbH"}"#;
        let info2 = parse_ipinfo(ipinfo).unwrap();
        assert_eq!(info2.location_label(), "DE · Германия");
        assert_eq!(info2.flag_emoji().as_deref(), Some("🇩🇪"));
        assert_eq!(info2.hosting_label(), "Hetzner Online GmbH (AS24940)");
    }

    #[test]
    fn skips_non_wan_addresses() {
        assert!(lookup("127.0.0.1".parse().unwrap()).is_none());
        assert!(lookup("192.168.1.10".parse().unwrap()).is_none());
        assert!(lookup("100.64.0.5".parse().unwrap()).is_none());
    }
}
