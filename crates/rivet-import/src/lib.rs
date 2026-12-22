//! Read-only simplewall XML import. Never approximate unknown active constraints.
#![forbid(unsafe_code)]
use rivet_policy::{Action, Direction, Endpoint, Family, Policy, Rule};
use roxmltree::{Document, Node, ParsingOptions};
use std::{fs::File, io::Read, path::Path};

const LIMIT: usize = 16 * 1024 * 1024;
const SWC_HEADER_LEN: usize = 3 + 1 + 32;
const SWC_ID_PLAIN: u8 = 0x30;
const SWC_ID_COMPRESSED: u8 = 0x31;
const SWC_ID_ENCRYPTED: u8 = 0x32;

/// Decompresses an MS-XCA LZNT1 stream (used by simplewall `.swc` containers) with a hard output limit.
fn decompress_lznt1(input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= input.len() {
        let header = u16::from_le_bytes([input[pos], input[pos + 1]]);
        pos += 2;
        if header == 0 {
            break;
        }
        let chunk_len = ((header & 0x0FFF) as usize) + 1;
        let is_compressed = (header & 0x8000) != 0;
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| "Повреждённый заголовок LZNT1".to_owned())?;
        if chunk_end > input.len() {
            return Err("Обрыв сжатых данных LZNT1 в контейнере SWC".into());
        }
        if !is_compressed {
            if out.len() + chunk_len > limit {
                return Err("Распакованный контейнер SWC превышает 16 МиБ".into());
            }
            out.extend_from_slice(&input[pos..chunk_end]);
            pos = chunk_end;
            continue;
        }
        let chunk_start = out.len();
        while pos < chunk_end {
            let flags = input[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= chunk_end {
                    break;
                }
                if (flags & (1 << bit)) == 0 {
                    if out.len() >= limit {
                        return Err("Распакованный контейнер SWC превышает 16 МиБ".into());
                    }
                    out.push(input[pos]);
                    pos += 1;
                } else {
                    if pos + 2 > chunk_end {
                        return Err("Повреждённый токен LZNT1 в контейнере SWC".into());
                    }
                    let token = u16::from_le_bytes([input[pos], input[pos + 1]]);
                    pos += 2;
                    let chunk_pos = out.len() - chunk_start;
                    if chunk_pos == 0 {
                        return Err("Некорректная обратная ссылка LZNT1 в начале блока".into());
                    }
                    let mut i = (chunk_pos - 1) as u32;
                    let mut l_mask = 0x0FFFu32;
                    let mut o_shift = 12u32;
                    while i >= 0x10 {
                        l_mask >>= 1;
                        o_shift -= 1;
                        i >>= 1;
                    }
                    let length = ((u32::from(token) & l_mask) + 3) as usize;
                    let offset = ((u32::from(token) >> o_shift) + 1) as usize;
                    if offset > chunk_pos {
                        return Err("Некорректное смещение LZNT1 в контейнере SWC".into());
                    }
                    if out.len() + length > limit {
                        return Err("Распакованный контейнер SWC превышает 16 МиБ".into());
                    }
                    for _ in 0..length {
                        let byte = out[out.len() - offset];
                        out.push(byte);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Unwraps a simplewall `.swc` container, verifying its SHA-256 checksum and decompressing LZNT1.
pub fn unwrap_swc(bytes: &[u8]) -> Result<Vec<u8>, String> {
    use sha2::{Digest, Sha256};
    let mut current = bytes.to_vec();
    for _depth in 0..2 {
        if !current.starts_with(b"SWC") {
            return Ok(current);
        }
        if current.len() < SWC_HEADER_LEN {
            return Err("Повреждённый контейнер SWC: файл короче заголовка".into());
        }
        let kind = current[3];
        let expected_hash = &current[4..36];
        let body = &current[36..];
        let decoded = match kind {
            SWC_ID_PLAIN => body.to_vec(),
            SWC_ID_COMPRESSED => decompress_lznt1(body, LIMIT)?,
            SWC_ID_ENCRYPTED => {
                return Err(
                    "Зашифрованный контейнер SWC (тип 0x32) не поддерживается без расшифровки: экспортируйте открытый XML из simplewall."
                        .into(),
                );
            }
            other => {
                return Err(format!("Неизвестный тип контейнера SWC: 0x{other:02X}"));
            }
        };
        let actual_hash = Sha256::digest(&decoded);
        if actual_hash.as_slice() != expected_hash {
            return Err("Несовпадение контрольной суммы SHA-256 в контейнере SWC".into());
        }
        current = decoded;
    }
    if current.starts_with(b"SWC") {
        return Err("Слишком глубокая вложенность контейнера SWC".into());
    }
    Ok(current)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainerFormat {
    PlainXml,
    Utf8BomXml,
    SwcContainer { version_byte: Option<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    pub format: ContainerFormat,
    pub xml_version: u8,
    pub apps_count: usize,
    pub allowed_apps_count: usize,
    pub enabled_rules_count: usize,
    pub disabled_rules_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub struct Profile {
    pub version: u8,
    pub apps: Vec<String>,
    pub added: std::collections::BTreeMap<String, u64>,
    pub disabled: Vec<Rule>,
    pub policy: Policy,
}

pub fn detect_format(bytes: &[u8]) -> ContainerFormat {
    if bytes.starts_with(b"SWC") {
        ContainerFormat::SwcContainer {
            version_byte: bytes.get(3).copied(),
        }
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        ContainerFormat::Utf8BomXml
    } else {
        ContainerFormat::PlainXml
    }
}

pub fn load(path: &Path) -> Result<Profile, String> {
    parse(&read(path)?)
}

pub fn analyze(bytes: &[u8]) -> Result<(Profile, MigrationReport), String> {
    let format = detect_format(bytes);
    let profile = parse(bytes)?;
    let report = MigrationReport {
        format,
        xml_version: profile.version,
        apps_count: profile.apps.len(),
        allowed_apps_count: profile.policy.allowed_app_count(),
        enabled_rules_count: profile.policy.rules.len(),
        disabled_rules_count: profile.disabled.len(),
        warnings: Vec::new(),
    };
    Ok((profile, report))
}

/// Atomically writes bytes to `path` via temp file in the same directory -> sync_all -> rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Некорректное имя файла: {}", path.display()))?;
    let tmp = parent.join(format!(".{file_name}.rivetwall.tmp"));
    let mut file = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{}: {e}", tmp.display())
        })?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("Не удалось заменить {}: {e}", path.display())
    })
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[derive(Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleScope {
    zone: Option<rivet_policy::NetworkZone>,
    interface_luid: Option<u64>,
    service: Option<String>,
    package: Option<String>,
    expires_at: Option<u64>,
    until_pid: Option<u32>,
    is_system: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocklist: Option<rivet_policy::BlocklistCategory>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
}

impl From<&Rule> for RuleScope {
    fn from(r: &Rule) -> Self {
        Self {
            zone: r.zone,
            interface_luid: r.interface_luid,
            service: r.service.clone(),
            package: r.package.clone(),
            expires_at: r.expires_at,
            until_pid: r.until_pid,
            is_system: r.is_system,
            blocklist: r.blocklist,
            domains: r.domains.clone(),
        }
    }
}

/// XML v6 with Rivetwall attributes for constraints that simplewall cannot represent.
pub fn export_xml(profile: &Profile) -> String {
    let allowed: std::collections::HashSet<String> = profile
        .policy
        .allowed_apps
        .iter()
        .map(|a| a.to_lowercase())
        .collect();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let policy = &profile.policy;
    let mut extra = String::new();
    if policy.network_profile != Default::default()
        || !policy.block_inbound
        || !policy.block_outbound
        || policy.allow_loopback
    {
        let config = (
            policy.network_profile,
            policy.block_inbound,
            policy.block_outbound,
            policy.allow_loopback,
        );
        extra = format!(
            r#" rivet_policy="{}""#,
            xml_escape(&serde_json::to_string(&config).expect("policy flags"))
        );
    }
    xml.push_str(&format!(
        "<root type=\"3\" version=\"{}\"{extra}>\n",
        profile.version.clamp(3, 6)
    ));
    if !profile.apps.is_empty()
        || !policy.allowed_services.is_empty()
        || !policy.allowed_packages.is_empty()
    {
        xml.push_str("  <apps>\n");
        for path in &profile.apps {
            let stamp = profile
                .added
                .get(path)
                .map(|t| format!(r#" timestamp="{t}""#))
                .unwrap_or_default();
            let zones = profile
                .policy
                .app_zones
                .get(&path.to_lowercase())
                .map(|z| {
                    format!(
                        r#" rivet_zones="{}""#,
                        xml_escape(&serde_json::to_string(z).expect("zone map"))
                    )
                })
                .unwrap_or_default();
            let on = usize::from(allowed.contains(&path.to_lowercase()));
            xml.push_str(&format!(
                "    <item path=\"{}\" is_enabled=\"{on}\"{stamp}{zones} />\n",
                xml_escape(path)
            ));
        }
        for identity in policy
            .allowed_services
            .iter()
            .chain(&policy.allowed_packages)
        {
            xml.push_str(&format!(
                "    <item path=\"{}\" is_enabled=\"1\" />\n",
                xml_escape(identity)
            ));
        }
        xml.push_str("  </apps>\n");
    }
    if !profile.policy.rules.is_empty() || !profile.disabled.is_empty() {
        xml.push_str("  <rules_custom>\n");
        for (rule, enabled) in profile
            .policy
            .rules
            .iter()
            .map(|r| (r, 1))
            .chain(profile.disabled.iter().map(|r| (r, 0)))
        {
            let dir = match rule.direction {
                Direction::Out => "0",
                Direction::In => "1",
                Direction::Both => "2",
            };
            let proto = rule.protocol.unwrap_or(0);
            let fam = match rule.family {
                Family::Any => "0",
                Family::V4 => "2",
                Family::V6 => "23",
            };
            let is_block = usize::from(rule.action == Action::Block);
            xml.push_str(&format!(
                "    <item name=\"{}\" dir=\"{dir}\" protocol=\"{proto}\" version=\"{fam}\" is_block=\"{is_block}\" is_enabled=\"{enabled}\"",
                xml_escape(&rule.name)
            ));
            let scope = RuleScope::from(rule);
            if scope != RuleScope::default() {
                let json = serde_json::to_string(&scope).expect("rule scope");
                xml.push_str(&format!(r#" rivet_scope="{}""#, xml_escape(&json)));
            }
            if !rule.apps.is_empty() {
                xml.push_str(&format!(" apps=\"{}\"", xml_escape(&rule.apps.join("|"))));
            }
            let remote: Vec<String> = rule.remote.iter().map(|e| e.input()).collect();
            if !(remote.len() == 1 && remote[0] == "*") {
                xml.push_str(&format!(" rule=\"{}\"", xml_escape(&remote.join(";"))));
            }
            if !rule.local.is_empty() {
                let local: Vec<String> = rule.local.iter().map(|e| e.input()).collect();
                xml.push_str(&format!(" rule_local=\"{}\"", xml_escape(&local.join(";"))));
            }
            if !rule.comment.trim().is_empty() {
                xml.push_str(&format!(" comment=\"{}\"", xml_escape(rule.comment.trim())));
            }
            xml.push_str(" />\n");
        }
        xml.push_str("  </rules_custom>\n");
    }
    xml.push_str("</root>\n");
    xml
}

pub fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(LIMIT as u64 + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(bytes)
}

fn flag(n: Node, key: &str) -> Result<bool, String> {
    match n.attribute(key) {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(v) => Err(format!("{key}={v} — ожидалось логическое значение")),
    }
}

fn check(n: Node, keys: &[&str]) -> Result<(), String> {
    if n.tag_name().namespace().is_some() {
        return Err("Пространства имён XML не поддерживаются".into());
    }
    for a in n.attributes() {
        if a.namespace().is_some() || !keys.contains(&a.name()) {
            return Err(format!(
                "Не поддерживается атрибут {} в <{}>",
                a.name(),
                n.tag_name().name()
            ));
        }
    }
    if n.children()
        .any(|c| c.is_text() && !c.text().unwrap_or_default().trim().is_empty())
    {
        return Err("Неожиданный текст в профиле".into());
    }
    Ok(())
}

fn required<'a>(n: Node<'a, '_>, key: &str) -> Result<&'a str, String> {
    n.attribute(key)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("Отсутствует {key}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKind {
    App(String),
    Service(String),
    PackageSid(String),
}

fn expand_simplewall_env(s: &str) -> Result<String, String> {
    if !s.contains('%') {
        return Ok(s.to_owned());
    }
    let lower = s.to_lowercase();
    let mappings: [(&str, Option<String>, &str); 7] = [
        (
            "%programfiles% (x86)",
            std::env::var("ProgramFiles(x86)").ok(),
            r"C:\Program Files (x86)",
        ),
        (
            "%programfiles%",
            std::env::var("ProgramFiles").ok(),
            r"C:\Program Files",
        ),
        (
            "%systemroot%",
            std::env::var("SystemRoot").ok(),
            r"C:\Windows",
        ),
        (
            "%userprofile%",
            std::env::var("USERPROFILE").ok(),
            r"C:\Users\Default",
        ),
        (
            "%appdata%",
            std::env::var("APPDATA").ok(),
            r"C:\Users\Default\AppData\Roaming",
        ),
        (
            "%allusersprofile%",
            std::env::var("ALLUSERSPROFILE").ok(),
            r"C:\ProgramData",
        ),
        ("%systemdrive%", std::env::var("SystemDrive").ok(), "C:"),
    ];
    for (prefix, env_val, fallback) in mappings {
        if lower.starts_with(prefix) {
            let base = env_val.as_deref().unwrap_or(fallback);
            let rest = &s[prefix.len()..];
            let expanded = format!("{base}{rest}");
            if expanded.contains('%') {
                return Err(format!("Неизвестная переменная окружения в пути: {s}"));
            }
            return Ok(expanded);
        }
    }
    Err(format!("Неподдерживаемая переменная окружения: {s}"))
}

fn classify_entry(s: &str) -> Result<EntryKind, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("Пустой путь приложения".into());
    }
    if s.eq_ignore_ascii_case("System") {
        return Ok(EntryKind::App("System".into()));
    }
    if s.starts_with("S-1-15-2-")
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
    {
        return Ok(EntryKind::PackageSid(s.to_owned()));
    }
    // Bare Windows service name (e.g. CryptSvc, Dnscache, Netbird, wuauserv).
    if !s.contains(['\\', '/', ':', '%', '*', '?', '|'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
    {
        return Ok(EntryKind::Service(s.to_owned()));
    }
    let expanded = expand_simplewall_env(s)?;
    let b = expanded.as_bytes();
    if b.len() < 4
        || !b[0].is_ascii_alphabetic()
        || &b[1..3] != b":\\"
        || expanded.contains(['%', '*', '?', '|', '/'])
        || expanded.trim() != expanded
    {
        return Err(format!("Нужен абсолютный путь приложения: {s}"));
    }
    Ok(EntryKind::App(expanded))
}

fn app_or_target(s: &str) -> Result<String, String> {
    match classify_entry(s)? {
        EntryKind::App(p) | EntryKind::Service(p) | EntryKind::PackageSid(p) => Ok(p),
    }
}

fn drive_root(path: &str) -> bool {
    matches!(path.as_bytes(), [drive,b':',b'\\'] if drive.is_ascii_alphabetic())
}

fn targets(s: &str) -> Result<Vec<String>, String> {
    // simplewall writes a trailing separator. Empty scopes must never become global.
    let apps: Vec<_> = s
        .strip_suffix('|')
        .unwrap_or(s)
        .split('|')
        .filter(|s| !drive_root(s))
        .map(app_or_target)
        .collect::<Result<_, _>>()?;
    if apps.is_empty() {
        return Err("Нет допустимых приложений у правила".into());
    }
    Ok(apps)
}

fn rule(n: Node) -> Result<Rule, String> {
    let name = required(n, "name")?.to_owned();
    let apps = match n.attribute("apps") {
        None => vec![],
        Some(s) => targets(s)?,
    };
    let remote = match n.attribute("rule") {
        None => vec![Endpoint::default()],
        Some(s) => s
            .strip_suffix(';')
            .unwrap_or(s)
            .split(';')
            .map(str::parse)
            .collect::<Result<_, _>>()?,
    };
    let local = match n.attribute("rule_local") {
        None => vec![],
        Some(s) => s
            .strip_suffix(';')
            .unwrap_or(s)
            .split(';')
            .map(str::parse)
            .collect::<Result<_, _>>()?,
    };
    let direction = match n.attribute("dir").unwrap_or("0") {
        "0" => Direction::Out,
        "1" => Direction::In,
        "2" => Direction::Both,
        v => return Err(format!("Неизвестное направление {v}")),
    };
    let protocol = match n.attribute("protocol").unwrap_or("0") {
        "0" => None,
        "1" => Some(1),
        "2" => Some(2),
        "6" => Some(6),
        "17" => Some(17),
        "58" => Some(58),
        v => return Err(format!("Не поддерживается протокол {v}")),
    };
    let family = match n.attribute("version").unwrap_or("0") {
        "0" => Family::Any,
        "2" => Family::V4,
        "23" => Family::V6,
        v => return Err(format!("Неизвестное семейство адресов {v}")),
    };
    let action = if flag(n, "is_block")? {
        Action::Block
    } else {
        Action::Allow
    };
    let comment = n.attribute("comment").unwrap_or_default().to_owned();
    let scope: RuleScope = n
        .attribute("rivet_scope")
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| "Некорректные ограничения правила")?
        .unwrap_or_default();
    if scope.service.as_ref().is_some_and(|s| s.trim().is_empty())
        || scope.package.as_ref().is_some_and(|s| s.trim().is_empty())
    {
        return Err("Пустой идентификатор службы или пакета".into());
    }
    Ok(Rule {
        name,
        apps,
        remote,
        local,
        direction,
        protocol,
        family,
        action,
        comment,
        zone: scope.zone,
        interface_luid: scope.interface_luid,
        service: scope.service,
        package: scope.package,
        expires_at: scope.expires_at,
        until_pid: scope.until_pid,
        is_system: scope.is_system,
        blocklist: scope.blocklist,
        domains: scope.domains,
    })
}

pub fn parse(bytes: &[u8]) -> Result<Profile, String> {
    if bytes.len() > LIMIT {
        return Err("Профиль больше 16 МиБ".into());
    }
    let unwrapped;
    let payload = if bytes.starts_with(b"SWC") {
        unwrapped = unwrap_swc(bytes)?;
        unwrapped.as_slice()
    } else {
        bytes
    };
    let raw = payload.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(payload);
    let s = std::str::from_utf8(raw).map_err(|_| "Нужен XML в UTF-8")?;
    let doc = Document::parse_with_options(
        s,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 200_000,
            ..Default::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if !root.has_tag_name("root") || root.attribute("type") != Some("3") {
        return Err("Нужен пользовательский профиль simplewall типа 3".into());
    }
    check(root, &["type", "version", "timestamp", "rivet_policy"])?;
    let version = required(root, "version")?
        .parse::<u8>()
        .map_err(|_| "Некорректная версия")?;
    if !(3..=6).contains(&version) {
        return Err(format!("Неизвестная версия {version}"));
    }
    let mut p = Profile {
        version,
        apps: vec![],
        added: Default::default(),
        disabled: vec![],
        policy: Policy::default(),
    };
    if let Some(raw) = root.attribute("rivet_policy") {
        (
            p.policy.network_profile,
            p.policy.block_inbound,
            p.policy.block_outbound,
            p.policy.allow_loopback,
        ) = serde_json::from_str(raw).map_err(|_| "Некорректный режим сети")?;
    }
    let mut sections = std::collections::HashSet::new();
    let mut paths = std::collections::HashSet::new();
    for group in root.children().filter(Node::is_element) {
        check(group, &[])?;
        let key = group.tag_name().name();
        if !matches!(key, "apps" | "rules_custom" | "rules_config") || !sections.insert(key) {
            return Err(format!("Неизвестный или повторный раздел {key}"));
        }
        for item in group.children().filter(Node::is_element) {
            if !item.has_tag_name("item") || item.children().any(|c| c.is_element()) {
                return Err(format!("Некорректная запись {key}"));
            }
            let enabled = flag(item, "is_enabled")?;
            match key {
                "apps" => {
                    check(
                        item,
                        &[
                            "path",
                            "is_enabled",
                            "timestamp",
                            "comment",
                            "rivet_zones",
                            "is_silent",
                            "is_undeletable",
                        ],
                    )?;
                    let entry = if let Some(raw) = item.attribute("rivet_zones") {
                        let path = app_or_target(required(item, "path")?)?;
                        let zones: rivet_policy::ZoneAccess = serde_json::from_str(raw)
                            .map_err(|_| "Некорректные зоны приложения")?;
                        if zones.is_empty() {
                            return Err("Пустой набор зон".into());
                        }
                        p.policy.app_zones.insert(path.to_lowercase(), zones);
                        EntryKind::App(path)
                    } else {
                        let path = required(item, "path")?;
                        if drive_root(path) {
                            continue;
                        }
                        classify_entry(path)?
                    };
                    match entry {
                        EntryKind::App(path) => {
                            if !paths.insert(path.to_lowercase()) {
                                return Err(format!("Повтор приложения {path}"));
                            }
                            if enabled {
                                p.policy.allowed_apps.push(path.clone())
                            }
                            if let Some(ts) =
                                item.attribute("timestamp").and_then(|s| s.parse().ok())
                            {
                                p.added.insert(path.clone(), ts);
                            }
                            p.apps.push(path)
                        }
                        EntryKind::Service(svc) => {
                            if enabled {
                                p.policy.allowed_services.push(svc);
                            }
                        }
                        EntryKind::PackageSid(sid) => {
                            if enabled {
                                p.policy.allowed_packages.push(sid);
                            }
                        }
                    }
                }
                "rules_custom" => {
                    check(
                        item,
                        &[
                            "name",
                            "apps",
                            "rule",
                            "rule_local",
                            "rivet_scope",
                            "dir",
                            "protocol",
                            "version",
                            "is_enabled",
                            "is_block",
                            "comment",
                        ],
                    )?;
                    let r = rule(item).map_err(|e| {
                        format!("{}: {e}", item.attribute("name").unwrap_or("item"))
                    })?;
                    if enabled {
                        p.policy.rules.push(r)
                    } else {
                        p.disabled.push(r)
                    }
                }
                _ => {
                    check(item, &["name", "is_enabled", "apps"])?;
                    let name = required(item, "name")?;
                    match rivet_policy::system_rule_by_name(name) {
                        Some(mut r) => {
                            if let Some(raw) = item.attribute("apps") {
                                r.apps = targets(raw)?;
                            }
                            if enabled {
                                p.policy.rules.push(r);
                            } else {
                                p.disabled.push(r);
                            }
                        }
                        None => {
                            return Err(format!(
                                "Неизвестное системное правило в rules_config: {name}"
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn wrap_swc(kind: u8, payload: &[u8], hash_of: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SWC_HEADER_LEN + payload.len());
        out.extend_from_slice(b"SWC");
        out.push(kind);
        out.extend_from_slice(&Sha256::digest(hash_of));
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parses_plain_swc_and_verifies_sha256() {
        let xml = b"<?xml version=\"1.0\"?><root type=\"3\" version=\"5\"></root>";
        let swc = wrap_swc(SWC_ID_PLAIN, xml, xml);
        let (profile, report) = analyze(&swc).expect("plain SWC should parse");
        assert_eq!(profile.version, 5);
        assert_eq!(
            report.format,
            ContainerFormat::SwcContainer {
                version_byte: Some(SWC_ID_PLAIN)
            }
        );

        let mut corrupted = swc.clone();
        corrupted[10] ^= 0xFF;
        let err = parse(&corrupted).unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
    }

    #[test]
    fn decompresses_lznt1_swc_with_backreferences() {
        // Compressed LZNT1 chunk encoding "ABCABCABC" (3 literals + 1 copy token len=6, offset=3)
        // chunk_pos=3 -> i=2 < 0x10 -> o_shift=12, l_mask=0x0FFF
        // token = ((offset-1) << 12) | (len-3) = (2 << 12) | 3 = 0x2003
        let raw_chunk = [0x08u8, b'A', b'B', b'C', 0x03, 0x20];
        let header: u16 = 0x8000 | 0x3000 | ((raw_chunk.len() as u16) - 1);
        let mut lznt1 = Vec::new();
        lznt1.extend_from_slice(&header.to_le_bytes());
        lznt1.extend_from_slice(&raw_chunk);
        lznt1.extend_from_slice(&0u16.to_le_bytes());

        let swc = wrap_swc(SWC_ID_COMPRESSED, &lznt1, b"ABCABCABC");
        assert_eq!(unwrap_swc(&swc).unwrap(), b"ABCABCABC");
    }

    #[test]
    fn rejects_encrypted_and_truncated_swc() {
        assert!(parse(b"SWC1short").unwrap_err().contains("заголовка"));
        let enc = wrap_swc(SWC_ID_ENCRYPTED, b"ciphertext", b"plain");
        assert!(parse(&enc).unwrap_err().contains("Зашифрованный"));
    }
}
