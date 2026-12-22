//! Persisted application settings (theme, firewall modes, notifications, blocklists, logging).
use rivet_policy::BlocklistMode;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TableColumns {
    // Apps tab
    pub apps_rules: bool,
    pub apps_access: bool,
    // Rules tab
    pub rules_details: bool,
    pub rules_action: bool,
    // Connections tab
    pub conn_pid: bool,
    pub conn_proto: bool,
    pub conn_state: bool,
    pub conn_local: bool,
    pub conn_remote: bool,
    pub conn_speed: bool,
    pub conn_traffic: bool,
    pub conn_zone: bool,
    pub conn_policy: bool,
    // Log tab
    pub log_time: bool,
    pub log_proto: bool,
    pub log_dir: bool,
    pub log_remote: bool,
    pub log_count: bool,
    pub log_filter: bool,
    // Packet log tab
    pub pkt_time: bool,
    pub pkt_proto: bool,
    pub pkt_dir: bool,
    pub pkt_local: bool,
    pub pkt_remote: bool,
    pub pkt_zone: bool,
    pub pkt_filter: bool,
}

impl Default for TableColumns {
    fn default() -> Self {
        Self {
            apps_rules: true,
            apps_access: true,
            rules_details: true,
            rules_action: true,
            conn_pid: true,
            conn_proto: true,
            conn_state: true,
            conn_local: true,
            conn_remote: true,
            conn_speed: true,
            conn_traffic: true,
            conn_zone: true,
            conn_policy: true,
            log_time: true,
            log_proto: true,
            log_dir: true,
            log_remote: true,
            log_count: true,
            log_filter: true,
            pkt_time: true,
            pkt_proto: true,
            pkt_dir: true,
            pkt_local: true,
            pkt_remote: true,
            pkt_zone: true,
            pkt_filter: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct CustomBlocklist {
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub last_updated: u64,
    pub entry_count: usize,
}

impl Default for CustomBlocklist {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            enabled: true,
            last_updated: 0,
            entry_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub check_updates_on_start: bool,
    /// UI language: `"system"`, `"ru"`, or `"en"`.
    pub language: String,
    pub dark_theme: bool,
    pub system_theme: bool,
    pub system_accent: bool,
    pub accent_rgb: Option<u32>,
    pub show_filenames_only: bool,
    pub show_app_icons: bool,
    pub show_section_hints: bool,
    pub show_sidebar_counts: bool,
    pub show_status_stripes: bool,
    pub show_port_services: bool,
    pub show_tray_icon: bool,
    /// Legacy preference for the close button.
    pub minimize_to_tray: bool,
    pub hide_on_minimize: bool,
    pub block_outbound: bool,
    pub block_inbound: bool,
    pub allow_loopback: bool,
    pub confirm_protection_toggle: bool,
    pub confirm_exit_while_filtering: bool,
    pub notifications_enabled: bool,
    pub notification_sound: bool,
    pub notify_mute_secs: u64,
    pub fullscreen_silent: bool,
    pub notify_exclude_system: bool,
    pub ipcheck_enabled: bool,
    pub logging_enabled: bool,
    pub packet_logging_enabled: bool,
    pub log_max_entries: usize,
    pub packet_max_entries: usize,
    pub file_logging: bool,
    pub file_log_max_mb: u64,
    pub log_dedup_secs: u64,
    pub auto_refresh_connections: bool,
    pub conn_refresh_secs: u64,
    pub auto_sync_service: bool,
    pub mcp_read_write: bool,
    pub watch_binary_hashes: bool,
    pub auto_public_profile: bool,
    pub custom_blocklists: Vec<CustomBlocklist>,
    pub blocklist_spy: BlocklistMode,
    pub blocklist_update: BlocklistMode,
    pub blocklist_extra: BlocklistMode,
    pub columns: TableColumns,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            check_updates_on_start: false,
            language: "system".into(),
            dark_theme: true,
            system_theme: false,
            system_accent: false,
            accent_rgb: None,
            show_filenames_only: false,
            show_app_icons: true,
            show_section_hints: true,
            show_sidebar_counts: true,
            show_status_stripes: true,
            show_port_services: true,
            show_tray_icon: true,
            minimize_to_tray: true,
            hide_on_minimize: false,
            block_outbound: true,
            block_inbound: true,
            allow_loopback: true,
            confirm_protection_toggle: true,
            confirm_exit_while_filtering: true,
            notifications_enabled: true,
            notification_sound: true,
            notify_mute_secs: 15,
            fullscreen_silent: true,
            notify_exclude_system: true,
            ipcheck_enabled: true,
            logging_enabled: true,
            packet_logging_enabled: true,
            log_max_entries: 2000,
            packet_max_entries: 4000,
            file_logging: false,
            file_log_max_mb: 10,
            log_dedup_secs: 3,
            auto_refresh_connections: true,
            conn_refresh_secs: 2,
            auto_sync_service: false,
            mcp_read_write: false,
            watch_binary_hashes: true,
            auto_public_profile: false,
            custom_blocklists: Vec::new(),
            blocklist_spy: BlocklistMode::Disabled,
            blocklist_update: BlocklistMode::Disabled,
            blocklist_extra: BlocklistMode::Disabled,
            columns: TableColumns::default(),
        }
    }
}

impl AppSettings {
    pub fn default_path() -> Option<PathBuf> {
        let root = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(root).join("Rivetwall").join("settings.json"))
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| {
                let raw = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                serde_json::from_slice(raw).ok()
            })
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        rivet_import::write_atomic(path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_manual_theme_and_preferences_round_trip() {
        let mut settings: AppSettings = serde_json::from_str(r#"{"dark_theme":false}"#).unwrap();
        assert!(!settings.dark_theme && !settings.system_theme && !settings.system_accent);
        assert!(settings.show_app_icons);
        assert!(settings.show_section_hints);
        assert!(settings.show_sidebar_counts);
        assert!(settings.show_tray_icon && settings.minimize_to_tray);
        assert!(!settings.hide_on_minimize);
        settings.hide_on_minimize = true;
        assert!(!settings.check_updates_on_start);
        assert_eq!(settings.language, "system");
        settings.language = "en".into();
        settings.check_updates_on_start = true;
        assert!(settings.confirm_protection_toggle);
        assert!(settings.notify_exclude_system);
        assert_eq!(settings.log_dedup_secs, 3);
        assert!(settings.auto_refresh_connections);
        assert!(!settings.auto_sync_service);
        assert!(!settings.mcp_read_write);
        settings.mcp_read_write = true;
        settings.system_theme = true;
        settings.system_accent = true;
        settings.accent_rgb = Some(0xaa4433);
        settings.show_app_icons = false;
        settings.log_dedup_secs = 5;
        settings.auto_sync_service = true;
        assert_eq!(
            settings,
            serde_json::from_slice(&serde_json::to_vec(&settings).unwrap()).unwrap()
        );
    }
}
