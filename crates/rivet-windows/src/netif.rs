//! Read-only Windows network interface inventory with LUIDs for WFP `FWPM_CONDITION_IP_LOCAL_INTERFACE`.
use windows::Win32::NetworkManagement::{
    IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2},
    Ndis::{IfOperStatusUp, NET_IF_ADMIN_STATUS_UP},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInterface {
    pub luid: u64,
    pub alias: String,
    pub description: String,
    pub kind: &'static str,
    pub up: bool,
}

fn wide_str(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

fn classify_kind(if_type: u32, alias: &str, desc: &str) -> &'static str {
    let combined = format!("{alias} {desc}").to_ascii_lowercase();
    if if_type == 24 {
        "Loopback"
    } else if if_type == 53
        || if_type == 131
        || combined.contains("wintun")
        || combined.contains("wireguard")
        || combined.contains("tailscale")
        || combined.contains("netbird")
        || combined.contains("sing-box")
        || combined.contains("tun")
        || combined.contains("vpn")
        || combined.contains("tap-windows")
    {
        "VPN / TUN"
    } else if combined.contains("wsl")
        || combined.contains("hyper-v")
        || combined.contains("vethernet")
        || combined.contains("vmware")
        || combined.contains("virtualbox")
    {
        "Виртуальный"
    } else if if_type == 71 {
        "Wi-Fi"
    } else if if_type == 6 {
        "Ethernet"
    } else {
        "Сеть"
    }
}

/// Enumerates physical, VPN/TUN, and virtual Windows network interfaces with their 64-bit LUIDs.
pub fn list() -> Result<Vec<NetworkInterface>, String> {
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let err = GetIfTable2(&mut table);
        if err.0 != 0 || table.is_null() {
            return Err(format!("GetIfTable2 failed: {}", err.0));
        }
        struct TableGuard(*mut MIB_IF_TABLE2);
        impl Drop for TableGuard {
            fn drop(&mut self) {
                unsafe { FreeMibTable(self.0.cast()) };
            }
        }
        let _guard = TableGuard(table);

        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        let mut out = Vec::new();
        for row in rows {
            // Skip low-level NDIS filter/lightweight miniport wrappers.
            if row.InterfaceAndOperStatusFlags._bitfield & 0x02 != 0 {
                continue;
            }
            let alias = wide_str(&row.Alias);
            let description = wide_str(&row.Description);
            if alias.is_empty() && description.is_empty() {
                continue;
            }
            let luid = row.InterfaceLuid.Value;
            if luid == 0 {
                continue;
            }
            let up = row.OperStatus == IfOperStatusUp && row.AdminStatus == NET_IF_ADMIN_STATUS_UP;
            let kind = classify_kind(row.Type, &alias, &description);
            out.push(NetworkInterface {
                luid,
                alias,
                description,
                kind,
                up,
            });
        }
        out.sort_by(|a, b| {
            b.up.cmp(&a.up)
                .then_with(|| a.alias.to_lowercase().cmp(&b.alias.to_lowercase()))
        });
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_local_interfaces_with_luids() {
        let items = list().expect("Windows network interfaces");
        assert!(!items.is_empty());
        assert!(items.iter().all(|i| i.luid != 0));
        assert_eq!(classify_kind(53, "Tailscale", "Wintun"), "VPN / TUN");
        assert_eq!(
            classify_kind(6, "vEthernet (WSL)", "Hyper-V"),
            "Виртуальный"
        );
    }
}
